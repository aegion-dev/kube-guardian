package netpolicyinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/kguardian-dev/kguardian/evaluator/pkg/inventory"
	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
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
	inventory.Loop(ctx, r.Interval, r.Log, "network policy inventory", r.Pass)
}

// Pass reads the policies and posts every namespace. It returns how many
// namespaces were accepted.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	e, err := r.read(ctx)
	if err != nil {
		return 0, err
	}
	broker := inventory.Broker{URL: r.BrokerURL, Token: r.Token, HTTP: r.HTTP}
	sent := 0
	var failed error
	for _, p := range e.posts(r.Pods()) {
		body, err := encode(p, inventory.MaxBody)
		if err != nil {
			return sent, err
		}
		err = broker.Post(ctx, "/network/policies", body)
		if errors.Is(err, inventory.ErrRefused) {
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
		if o, ok := otherEngines[g.Name]; ok && !slices.Contains(e.unread, o.name) && inventory.InUse(ctx, r.Client.Discovery(), r.Dynamic, g, o.resources) {
			e.unread = append(e.unread, o.name)
		}
	}
	sort.Strings(e.unread)
	o := metav1.ListOptions{Limit: inventory.PageSize}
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
		if err := inventory.Each(ctx, r.Dynamic, gvr, func(u *unstructured.Unstructured) {
			e.policies = append(e.policies, fromCilium(u, r.NamespaceLabels)...)
		}); err != nil {
			return nil, err
		}
	}
	e.managed = map[string]bool{}
	if err := inventory.Each(ctx, r.Dynamic, ciliumEndpoints, func(u *unstructured.Unstructured) {
		e.managed[u.GetNamespace()+"/"+u.GetName()] = true
	}); err != nil {
		return nil, err
	}
	return e, nil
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
