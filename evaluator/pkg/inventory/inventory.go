// Package inventory is what the evaluator's inventories share: listing any kind
// of object, looking for kinds that are not read, and posting to the broker on
// an interval.
package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
)

const (
	// PageSize is how many objects one list call asks for.
	PageSize = 500
	// MaxBody bounds one post, under the broker's 2 MiB request limit.
	MaxBody = 1 << 20
	// MaxInterval keeps rows well inside the hour after which the broker
	// stops trusting them.
	MaxInterval = 15 * time.Minute
	retryMin    = 15 * time.Second
)

// Loop makes a pass at once and then every interval until ctx is done. A failed
// pass is retried sooner. pass returns how many posts were accepted.
func Loop(ctx context.Context, interval time.Duration, log *logrus.Logger, name string, pass func(context.Context) (int, error)) {
	backoff := retryMin
	for {
		wait := interval
		if sent, err := pass(ctx); err != nil {
			wait = min(backoff, interval)
			backoff = min(backoff*2, interval)
			if ctx.Err() == nil {
				log.WithError(err).WithFields(logrus.Fields{"sent": sent, "retry_in": wait.String()}).Warn(name + " pass failed; retrying")
			}
		} else {
			backoff = retryMin
			log.WithField("sent", sent).Debug(name + " pass done")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Each calls f for every object of a kind. One that is not installed has none.
func Each(ctx context.Context, dyn dynamic.Interface, gvr schema.GroupVersionResource, f func(*unstructured.Unstructured)) error {
	o := metav1.ListOptions{Limit: PageSize}
	for {
		l, err := dyn.Resource(gvr).List(ctx, o)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("listing %s: %w", gvr.Resource, err)
		}
		for i := range l.Items {
			f(&l.Items[i])
		}
		if o.Continue = l.GetContinue(); o.Continue == "" {
			return nil
		}
	}
}

// InUse reports whether any of the resources exists in the group, or might:
// what cannot be listed counts.
func InUse(ctx context.Context, disco discovery.DiscoveryInterface, dyn dynamic.Interface, g metav1.APIGroup, resources []string) bool {
	if len(g.Versions) == 0 {
		// Discovery drops the versions of an API whose server does not answer.
		return true
	}
	for _, v := range g.Versions {
		l, err := disco.ServerResourcesForGroupVersion(v.GroupVersion)
		if err != nil {
			return true
		}
		for _, res := range l.APIResources {
			if !slices.Contains(resources, res.Name) {
				continue
			}
			gvr := schema.GroupVersionResource{Group: g.Name, Version: v.Version, Resource: res.Name}
			found, err := dyn.Resource(gvr).List(ctx, metav1.ListOptions{Limit: 1})
			if err != nil || len(found.Items) > 0 {
				return true
			}
		}
	}
	return false
}

// ErrRefused is an answer about one post, not about the broker as a whole.
var ErrRefused = errors.New("broker refused the post")

// Broker posts to the broker with its rbac-scope token.
type Broker struct {
	URL   string
	Token string
	HTTP  *http.Client
}

// Post sends one body.
func (b Broker) Post(ctx context.Context, path string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(b.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if b.Token != "" {
		req.Header.Set("Authorization", "Bearer "+b.Token)
	}
	c := b.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("broker returned %d for %s: check the rbac key of the broker auth Secret", resp.StatusCode, path)
	}
	return fmt.Errorf("%w with %d: %s", ErrRefused, resp.StatusCode, answer)
}
