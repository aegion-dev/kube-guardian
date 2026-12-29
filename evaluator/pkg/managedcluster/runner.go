package managedcluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	// MaxInterval keeps reports well inside the two hours after which the
	// broker stops trusting them.
	MaxInterval = 45 * time.Minute
	retryMin    = 30 * time.Second
)

// Source is the provider this cluster runs on.
type Source interface {
	Provider() string
	Cluster() string
	Read(context.Context) (Checks, error)
}

// NewSource reads the settings the chart makes.
func NewSource(getenv func(string) string) (Source, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	need := func(keys ...string) error {
		for _, k := range keys {
			if env(k) == "" {
				return fmt.Errorf("MANAGED_CLUSTER_PROVIDER=%s requires %s", env("MANAGED_CLUSTER_PROVIDER"), k)
			}
		}
		return nil
	}
	switch p := env("MANAGED_CLUSTER_PROVIDER"); p {
	case "eks":
		return &EKS{Region: env("MANAGED_CLUSTER_REGION"), Name: env("MANAGED_CLUSTER_NAME")},
			need("MANAGED_CLUSTER_REGION", "MANAGED_CLUSTER_NAME")
	case "gke":
		return &GKE{Project: env("MANAGED_CLUSTER_PROJECT"), Location: env("MANAGED_CLUSTER_REGION"), Name: env("MANAGED_CLUSTER_NAME")},
			need("MANAGED_CLUSTER_PROJECT", "MANAGED_CLUSTER_REGION", "MANAGED_CLUSTER_NAME")
	case "aks":
		a := &AKS{ResourceID: env("MANAGED_CLUSTER_RESOURCE_ID")}
		if a.Cluster() == "" {
			return nil, errors.New("MANAGED_CLUSTER_RESOURCE_ID must be /subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.ContainerService/managedClusters/<name>")
		}
		return a, nil
	default:
		return nil, fmt.Errorf("MANAGED_CLUSTER_PROVIDER=%q must be eks, gke or aks", p)
	}
}

// Post is the body of POST /cloud/cluster.
type Post struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Checks   Checks `json:"checks"`
}

// Runner asks the provider once per Interval and tells the broker.
type Runner struct {
	Source    Source
	BrokerURL string
	// Token is the broker's rbac-scope token.
	Token    string
	Interval time.Duration
	Log      *logrus.Logger
	HTTP     *http.Client
}

// Run makes a pass at once and then every Interval until ctx is done. A failed
// pass is retried sooner. The broker calls an old report unknown.
func (r *Runner) Run(ctx context.Context) {
	backoff := retryMin
	for {
		wait := r.Interval
		if err := r.Pass(ctx); err != nil {
			wait = min(backoff, r.Interval)
			backoff = min(backoff*2, r.Interval)
			if ctx.Err() == nil {
				r.Log.WithError(err).WithField("retry_in", wait.String()).Warnf("could not check the %s cluster; retrying", r.Source.Provider())
			}
		} else {
			backoff = retryMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (r *Runner) Pass(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	checks, err := r.Source.Read(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(Post{Provider: r.Source.Provider(), Name: r.Source.Cluster(), Checks: checks})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(r.BrokerURL, "/")+"/cloud/cluster", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		said, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("broker returned %d for /cloud/cluster: %s", resp.StatusCode, said)
	}
	return nil
}
