package netpolicyinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

const (
	pageSize = 500
	// maxBody bounds one post, under the broker's 2 MiB request limit.
	maxBody = 1 << 20
	// MaxInterval keeps rows well inside the hour after which the broker
	// stops trusting them.
	MaxInterval = 15 * time.Minute
	retryMin    = 15 * time.Second
)

// Group is the pods of a namespace that share the same coverage.
type Group struct {
	Pods    []string `json:"pods"`
	Ingress Side     `json:"ingress"`
	Egress  Side     `json:"egress"`
	// CiliumEndpoint: Cilium manages the pods.
	CiliumEndpoint bool `json:"ciliumEndpoint"`
}

// Post is the body of POST /network/policies.
type Post struct {
	Namespace string  `json:"namespace"`
	Groups    []Group `json:"groups"`
}

// otherEngines are the policies that are not evaluated, by API group. Their
// other kinds do not count: the AWS CNI keeps its copy of every NetworkPolicy
// in its own group.
var otherEngines = map[string]struct {
	name      string
	resources []string
}{
	"crd.projectcalico.org":    {"Calico policies", []string{"networkpolicies", "globalnetworkpolicies"}},
	"projectcalico.org":        {"Calico policies", []string{"networkpolicies", "globalnetworkpolicies"}},
	"crd.antrea.io":            {"Antrea policies", []string{"networkpolicies", "clusternetworkpolicies"}},
	"policy.networking.k8s.io": {"cluster-wide admin policies", []string{"adminnetworkpolicies", "baselineadminnetworkpolicies", "clusternetworkpolicies"}},
	"networking.k8s.aws":       {"AWS policies", []string{"clusternetworkpolicies", "applicationnetworkpolicies"}},
	"networking.gke.io":        {"GKE FQDN policies", []string{"fqdnnetworkpolicies"}},
	"k8s.ovn.org":              {"OVN egress firewalls", []string{"egressfirewalls"}},
}

var ciliumPolicies = []schema.GroupVersionResource{
	{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"},
	{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"},
}

// Cilium keeps one for every pod it manages, under the pod's name.
var ciliumEndpoints = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"}

// Runner posts the coverage of every namespace with running pods, once per
// Interval. Policies are listed, not watched: a list that fails posts nothing
// and the stored rows age out, where a stale watch would keep refreshing them.
type Runner struct {
	Client          kubernetes.Interface
	Dynamic         dynamic.Interface
	Pods            func() []*corev1.Pod
	NamespaceLabels func(string) map[string]string
	BrokerURL       string
	// Token is the broker's rbac-scope token.
	Token    string
	Interval time.Duration
	Log      *logrus.Logger
	HTTP     *http.Client
}

// Run makes a pass at once and then every Interval until ctx is done. A failed
// pass is retried sooner.
func (r *Runner) Run(ctx context.Context) {
	backoff := retryMin
	for {
		wait := r.Interval
		if sent, err := r.Pass(ctx); err != nil {
			wait = min(backoff, r.Interval)
			backoff = min(backoff*2, r.Interval)
			if ctx.Err() == nil {
				r.Log.WithError(err).WithFields(logrus.Fields{"sent": sent, "retry_in": wait.String()}).Warn("network policy inventory pass failed; retrying")
			}
		} else {
			backoff = retryMin
			r.Log.WithField("namespaces", sent).Debug("network policy inventory pass done")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Pass reads the policies and posts every namespace. It returns how many
// namespaces were accepted.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	e, err := r.read(ctx)
	if err != nil {
		return 0, err
	}
	sent := 0
	var failed error
	for _, p := range e.posts(r.Pods()) {
		body, err := encode(p, maxBody)
		if err != nil {
			return sent, err
		}
		err = r.post(ctx, body)
		if errors.Is(err, errRefused) {
			// One namespace's trouble does not hold up the rest.
			failed = fmt.Errorf("namespace %s: %w", p.Namespace, err)
			continue
		}
		if err != nil {
			return sent, err
		}
		sent++
	}
	return sent, failed
}

func (r *Runner) read(ctx context.Context) (*Evaluator, error) {
	e := &Evaluator{}
	groups, err := r.Client.Discovery().ServerGroups()
	if err != nil {
		return nil, fmt.Errorf("reading the API groups: %w", err)
	}
	cilium := false
	for _, g := range groups.Groups {
		cilium = cilium || g.Name == "cilium.io"
		if o, ok := otherEngines[g.Name]; ok && !slices.Contains(e.unread, o.name) && r.inUse(ctx, g, o.resources) {
			e.unread = append(e.unread, o.name)
		}
	}
	sort.Strings(e.unread)
	o := metav1.ListOptions{Limit: pageSize}
	for {
		l, err := r.Client.NetworkingV1().NetworkPolicies(metav1.NamespaceAll).List(ctx, o)
		if err != nil {
			return nil, fmt.Errorf("listing networkpolicies: %w", err)
		}
		for i := range l.Items {
			e.policies = append(e.policies, fromNetworkPolicy(&l.Items[i]))
		}
		if o.Continue = l.Continue; o.Continue == "" {
			break
		}
	}
	e.cilium = cilium
	if !cilium {
		return e, nil
	}
	for _, gvr := range ciliumPolicies {
		if err := r.each(ctx, gvr, func(u *unstructured.Unstructured) {
			e.policies = append(e.policies, fromCilium(u, r.NamespaceLabels)...)
		}); err != nil {
			return nil, err
		}
	}
	e.managed = map[string]bool{}
	if err := r.each(ctx, ciliumEndpoints, func(u *unstructured.Unstructured) {
		e.managed[u.GetNamespace()+"/"+u.GetName()] = true
	}); err != nil {
		return nil, err
	}
	return e, nil
}

// each calls f for every object of a kind. One that is not installed has none.
func (r *Runner) each(ctx context.Context, gvr schema.GroupVersionResource, f func(*unstructured.Unstructured)) error {
	o := metav1.ListOptions{Limit: pageSize}
	for {
		l, err := r.Dynamic.Resource(gvr).List(ctx, o)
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

// inUse reports whether any of the resources exists in the group, or might:
// what cannot be listed counts.
func (r *Runner) inUse(ctx context.Context, g metav1.APIGroup, resources []string) bool {
	for _, v := range g.Versions {
		l, err := r.Client.Discovery().ServerResourcesForGroupVersion(v.GroupVersion)
		if err != nil {
			return true
		}
		for _, res := range l.APIResources {
			if !slices.Contains(resources, res.Name) {
				continue
			}
			gvr := schema.GroupVersionResource{Group: g.Name, Version: v.Version, Resource: res.Name}
			found, err := r.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{Limit: 1})
			if err != nil || len(found.Items) > 0 {
				return true
			}
		}
	}
	return false
}

// posts groups pods by namespace and by equal coverage, in a stable order so
// an unchanged namespace gives an unchanged body.
func (e *Evaluator) posts(pods []*corev1.Pod) []Post {
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Namespace != pods[j].Namespace {
			return pods[i].Namespace < pods[j].Namespace
		}
		return pods[i].Name < pods[j].Name
	})
	var out []Post
	var index map[string]int
	for _, pod := range pods {
		if len(out) == 0 || out[len(out)-1].Namespace != pod.Namespace {
			out = append(out, Post{Namespace: pod.Namespace})
			index = map[string]int{}
		}
		p := &out[len(out)-1]
		in, eg := e.sides(pod)
		managed := e.managed[pod.Namespace+"/"+pod.Name]
		key := fmt.Sprintf("%q %v", []any{in, eg}, managed)
		i, ok := index[key]
		if !ok {
			i = len(p.Groups)
			index[key] = i
			p.Groups = append(p.Groups, Group{Ingress: in, Egress: eg, CiliumEndpoint: managed})
		}
		p.Groups[i].Pods = append(p.Groups[i].Pods, pod.Name)
	}
	return out
}

// encode marshals p. Groups that do not fit are left out: the broker reports a
// pod it was told nothing about as unknown.
func encode(p Post, limit int) ([]byte, error) {
	for {
		body, err := json.Marshal(p)
		if err != nil || len(body) <= limit || len(p.Groups) == 0 {
			return body, err
		}
		last := &p.Groups[len(p.Groups)-1]
		if n := len(last.Pods); n > 1 {
			kept := *last
			kept.Pods = last.Pods[:n/2]
			p.Groups = append(append([]Group{}, p.Groups[:len(p.Groups)-1]...), kept)
			continue
		}
		p.Groups = p.Groups[:len(p.Groups)-1]
	}
}

func (r *Runner) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(r.BrokerURL, "/")+"/network/policies", bytes.NewReader(body))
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
		return fmt.Errorf("broker returned %d for /network/policies: check the rbac key of the broker auth Secret", resp.StatusCode)
	}
	return fmt.Errorf("%w with %d: %s", errRefused, resp.StatusCode, answer)
}

// errRefused is an answer about one post, not about the broker as a whole.
var errRefused = errors.New("broker refused the post")
