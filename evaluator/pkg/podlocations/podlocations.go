// Package podlocations tells the broker which node each pod runs on, as the API
// server has it. The broker holds the writes of the node agents against that.
package podlocations

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
)

const (
	// Interval is short: a new pod's first writes wait for its location.
	Interval = 30 * time.Second
	// maxBody bounds one post, under the broker's 2 MiB request limit.
	maxBody = 1 << 20
)

// Post is the body of POST /pod/locations: pods as namespace/name, by node.
type Post struct {
	Nodes map[string][]string `json:"nodes"`
}

// Runner posts where the running pods are once per Interval.
type Runner struct {
	Pods      func() []*corev1.Pod
	BrokerURL string
	// Token is the broker's rbac-scope token.
	Token string
	Log   *logrus.Logger
	HTTP  *http.Client
}

// Run makes a pass at once and then every Interval until ctx is done.
func (r *Runner) Run(ctx context.Context) {
	failing := false
	for {
		sent, err := r.Pass(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && !failing:
			// Once per outage: a line every 30 seconds says nothing new.
			r.Log.WithError(err).Warn("could not tell the broker where pods run; retrying")
		case err == nil && failing:
			r.Log.WithField("pods", sent).Info("telling the broker where pods run again")
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-time.After(Interval):
		}
	}
}

// Pass posts every pod that has a node. It returns how many were sent.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	sent := 0
	for _, p := range split(r.Pods(), maxBody) {
		body, err := json.Marshal(p)
		if err != nil {
			return sent, err
		}
		if err := r.post(ctx, body); err != nil {
			return sent, err
		}
		for _, pods := range p.Nodes {
			sent += len(pods)
		}
	}
	return sent, nil
}

// split groups the pods by node, in posts of at most limit bytes.
func split(pods []*corev1.Pod, limit int) []Post {
	placed := make([]*corev1.Pod, 0, len(pods))
	for _, p := range pods {
		if p.Spec.NodeName != "" {
			placed = append(placed, p)
		}
	}
	sort.Slice(placed, func(i, j int) bool {
		a, b := placed[i], placed[j]
		if a.Spec.NodeName != b.Spec.NodeName {
			return a.Spec.NodeName < b.Spec.NodeName
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	const envelope = len(`{"nodes":{}}`)
	var out []Post
	size := limit
	for _, p := range placed {
		id := p.Namespace + "/" + p.Name
		node := p.Spec.NodeName
		// Quotes and a comma, and for a new node its key and brackets.
		need := len(id) + 3
		if len(out) == 0 || out[len(out)-1].Nodes[node] == nil {
			need += len(node) + 6
		}
		if size+need > limit {
			out = append(out, Post{Nodes: map[string][]string{}})
			size = envelope
			need = len(id) + 3 + len(node) + 6
		}
		last := out[len(out)-1].Nodes
		last[node] = append(last[node], id)
		size += need
	}
	return out
}

func (r *Runner) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(r.BrokerURL, "/")+"/pod/locations", bytes.NewReader(body))
	if err != nil {
		return err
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
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("broker returned %d for /pod/locations: check the rbac key of the broker auth Secret", resp.StatusCode)
	}
	return fmt.Errorf("broker returned %d for /pod/locations: %s", resp.StatusCode, answer)
}
