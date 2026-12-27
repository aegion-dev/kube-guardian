package rbacinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// pageSize bounds each list response.
const pageSize = 500

// maxBody bounds one post, under the broker's 2 MiB request limit.
const maxBody = 1 << 20

// MaxInterval keeps rows well inside the hour after which the broker stops
// trusting them.
const MaxInterval = 15 * time.Minute

// retryMin is the wait after a first failed pass. It doubles with each further
// failure, up to Interval: an upgrade starts this before the new broker answers,
// and waiting a whole Interval would leave every workload unknown meanwhile.
const retryMin = 15 * time.Second

// Runner posts the RBAC of every ServiceAccount in use, once per Interval.
//
// It lists rather than watches. A watch whose permission is revoked keeps
// serving its last cache, and re-posting that would refresh stale rows as if
// they were current; a failed list posts nothing and the rows age.
type Runner struct {
	Client kubernetes.Interface
	// ServiceAccounts returns the ServiceAccounts pods run as.
	ServiceAccounts func() []ServiceAccount
	BrokerURL       string
	// Token is the broker's rbac-scope token. The broker refuses posts
	// without one.
	Token    string
	Interval time.Duration
	Log      *logrus.Logger
	HTTP     *http.Client

	retry time.Duration // first retry wait; 0 is retryMin
}

// Run makes a pass at once and then every Interval until ctx is done. A failed
// pass is retried sooner.
func (r *Runner) Run(ctx context.Context) {
	first := r.retry
	if first <= 0 {
		first = retryMin
	}
	backoff := first
	for {
		wait := r.Interval
		if sent, err := r.Pass(ctx); err != nil {
			wait = min(backoff, r.Interval)
			backoff = min(backoff*2, r.Interval)
			if ctx.Err() == nil {
				r.Log.WithError(err).WithFields(logrus.Fields{"sent": sent, "retry_in": wait.String()}).Warn("rbac inventory pass failed; retrying")
			}
		} else {
			backoff = first
			r.Log.WithField("service_accounts", sent).Debug("rbac inventory pass done")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Pass lists the cluster's RBAC and posts every ServiceAccount in use. It
// returns how many were accepted. When the broker rejects a body, a truncated
// post with no roles replaces it, so the row stored before cannot go on
// reading as clean; any other failure would hit every post, so it ends the pass.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	snap, err := r.list(ctx)
	if err != nil {
		return 0, err
	}
	res := NewResolver(snap)
	sent := 0
	for _, sa := range r.ServiceAccounts() {
		p := res.For(sa)
		status, err := r.post(ctx, p)
		if err == nil && (status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge) {
			r.Log.WithFields(logrus.Fields{"namespace": sa.Namespace, "service_account": sa.Name, "status": status}).
				Warn("broker rejected this ServiceAccount's RBAC; reporting it as truncated")
			status, err = r.post(ctx, Post{ServiceAccount: sa, BoundRoles: []BoundRole{}, Truncated: true})
		}
		switch {
		case err != nil:
			return sent, err
		case status >= 200 && status < 300:
			sent++
		case status == http.StatusUnauthorized, status == http.StatusForbidden:
			return sent, fmt.Errorf("broker returned %d for /rbac/spec: check the rbac key of the broker auth Secret", status)
		default:
			return sent, fmt.Errorf("broker returned %d for /rbac/spec", status)
		}
	}
	return sent, nil
}

func (r *Runner) list(ctx context.Context) (Snapshot, error) {
	rbac := r.Client.RbacV1()
	var s Snapshot
	// Bindings before roles: a role created in between is then still found.
	err := pages("clusterrolebindings", func(o metav1.ListOptions) (string, error) {
		l, err := rbac.ClusterRoleBindings().List(ctx, o)
		if err != nil {
			return "", err
		}
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, l.Items...)
		return l.Continue, nil
	})
	if err != nil {
		return s, err
	}
	err = pages("rolebindings", func(o metav1.ListOptions) (string, error) {
		l, err := rbac.RoleBindings(metav1.NamespaceAll).List(ctx, o)
		if err != nil {
			return "", err
		}
		s.RoleBindings = append(s.RoleBindings, l.Items...)
		return l.Continue, nil
	})
	if err != nil {
		return s, err
	}
	err = pages("clusterroles", func(o metav1.ListOptions) (string, error) {
		l, err := rbac.ClusterRoles().List(ctx, o)
		if err != nil {
			return "", err
		}
		s.ClusterRoles = append(s.ClusterRoles, l.Items...)
		return l.Continue, nil
	})
	if err != nil {
		return s, err
	}
	err = pages("roles", func(o metav1.ListOptions) (string, error) {
		l, err := rbac.Roles(metav1.NamespaceAll).List(ctx, o)
		if err != nil {
			return "", err
		}
		s.Roles = append(s.Roles, l.Items...)
		return l.Continue, nil
	})
	return s, err
}

func pages(what string, page func(metav1.ListOptions) (string, error)) error {
	o := metav1.ListOptions{Limit: pageSize}
	for {
		next, err := page(o)
		if err != nil {
			return fmt.Errorf("listing %s: %w", what, err)
		}
		if next == "" {
			return nil
		}
		o.Continue = next
	}
}

// encode marshals p, leaving out roles that do not fit in limit bytes and
// marking the post truncated when it does.
func encode(p Post, limit int) ([]byte, error) {
	body, err := json.Marshal(p)
	if err != nil || len(body) <= limit {
		return body, err
	}
	kept := []BoundRole{}
	size := 1024 // the envelope: names are at most 253 bytes each
	for _, b := range p.BoundRoles {
		role, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		if size+len(role)+1 <= limit {
			size += len(role) + 1
			kept = append(kept, b)
		}
	}
	p.BoundRoles, p.Truncated = kept, true
	return json.Marshal(p)
}

func (r *Runner) post(ctx context.Context, p Post) (int, error) {
	body, err := encode(p, maxBody)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(r.BrokerURL, "/")+"/rbac/spec", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	c := r.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}
