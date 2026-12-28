package netpolicyinventory

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"
)

func pod(ns, name string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels}, Spec: corev1.PodSpec{ServiceAccountName: "web"}}
}

func nsLabels(ns string) map[string]string {
	return map[string]string{"kubernetes.io/metadata.name": ns, "team": "shop"}
}

func np(t *testing.T, y string) policy {
	t.Helper()
	var p networkingv1.NetworkPolicy
	if err := yaml.UnmarshalStrict([]byte("metadata: {name: p, namespace: shop}\nspec:\n"+y), &p); err != nil {
		t.Fatal(err)
	}
	return fromNetworkPolicy(&p)
}

func cnp(t *testing.T, kind, y string) []policy {
	t.Helper()
	ns := ", namespace: shop"
	if kind == "CiliumClusterwideNetworkPolicy" {
		ns = ""
	}
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte("apiVersion: cilium.io/v2\nkind: "+kind+"\nmetadata: {name: c"+ns+"}\n"+y), &u.Object); err != nil {
		t.Fatal(err)
	}
	return fromCilium(u, nsLabels)
}

func states(e *Evaluator, p *corev1.Pod) string {
	in, eg := e.sides(p)
	return in.State + "/" + eg.State
}

func TestKubernetesPolicies(t *testing.T) {
	web := pod("shop", "web-1", map[string]string{"app": "web"})
	for name, c := range map[string]struct {
		policies []string
		want     string
	}{
		"none":                        {nil, "open/open"},
		"default deny both":           {[]string{"  podSelector: {}\n  policyTypes: [Ingress, Egress]"}, "restricted/restricted"},
		"types default to ingress":    {[]string{"  podSelector: {}"}, "restricted/open"},
		"other pods":                  {[]string{"  podSelector: {matchLabels: {app: db}}"}, "open/open"},
		"allow all":                   {[]string{"  podSelector: {}\n  ingress: [{}]"}, "open/open"},
		"allow all addresses":         {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]"}, "open/open"},
		"all addresses on one port":   {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 443}]}]"}, "restricted/open"},
		"deny undone by an allow all": {[]string{"  podSelector: {}", "  podSelector: {}\n  ingress: [{}]"}, "open/open"},
		"egress rules without a type": {[]string{"  podSelector: {}\n  egress: [{to: [{podSelector: {}}]}]"}, "restricted/restricted"},
		"all addresses but some":      {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}]}]"}, "restricted/open"},
	} {
		e := &Evaluator{}
		for _, y := range c.policies {
			e.policies = append(e.policies, np(t, y))
		}
		if got := states(e, web); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
		if got := states(e, pod("other", "web-1", web.Labels)); got != "open/open" {
			t.Errorf("%s: reached another namespace: %s", name, got)
		}
	}
	host := pod("shop", "agent", nil)
	host.Spec.HostNetwork = true
	if got := states(&Evaluator{policies: []policy{np(t, "  podSelector: {}")}}, host); got != "open/open" {
		t.Errorf("host network pod: %s", got)
	}
}

func TestCiliumPolicies(t *testing.T) {
	const c, cw = "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"
	web := pod("shop", "web-1", map[string]string{"app": "web"})
	for name, tc := range map[string]struct{ kind, y, want string }{
		"rule":                     {c, "spec: {endpointSelector: {matchLabels: {app: web}}, ingress: [{fromEndpoints: [{}]}]}", "restricted/open"},
		"empty rule denies":        {c, "spec: {endpointSelector: {}, ingress: [{}], egress: [{}]}", "restricted/restricted"},
		"no rules do nothing":      {c, "spec: {endpointSelector: {}}", "open/open"},
		"empty list does nothing":  {c, "spec: {endpointSelector: {}, ingress: []}", "open/open"},
		"default deny off":         {c, "spec: {endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingress: [{fromEntities: [cluster]}]}", "open/open"},
		"entity all":               {c, "spec: {endpointSelector: {}, egress: [{toEntities: [all]}]}", "open/open"},
		"entity all on a port":     {c, "spec: {endpointSelector: {}, egress: [{toEntities: [all], toPorts: [{ports: [{port: '53'}]}]}]}", "open/restricted"},
		"deny rule":                {c, "spec: {endpointSelector: {}, ingressDeny: [{fromEntities: [world]}]}", "restricted/open"},
		"k8s prefix":               {c, "spec: {endpointSelector: {matchLabels: {'k8s:app': web}}, ingress: [{}]}", "restricted/open"},
		"any prefix, other pod":    {c, "spec: {endpointSelector: {matchLabels: {'any:app': db}}, ingress: [{}]}", "open/open"},
		"unknown label source":     {c, "spec: {endpointSelector: {matchLabels: {'container:x': val}}, ingress: [{}]}", "unknown/open"},
		"specs":                    {c, "specs: [{endpointSelector: {}, ingress: [{}]}, {endpointSelector: {}, egress: [{}]}]", "restricted/restricted"},
		"clusterwide by namespace": {cw, "spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': shop}}, ingress: [{}]}", "restricted/open"},
		"clusterwide elsewhere":    {cw, "spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': ops}}, ingress: [{}]}", "open/open"},
		"by namespace label":       {cw, "spec: {endpointSelector: {matchExpressions: [{key: 'k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name', operator: In, values: [shop]}]}, ingress: [{}]}", "restricted/open"},
		"by ServiceAccount":        {cw, "spec: {endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: web}}, egress: [{}]}", "open/restricted"},
		"host firewall":            {cw, "spec: {nodeSelector: {}, ingress: [{}]}", "open/open"},
		"unreadable":               {c, "spec: {endpointSelector: {}, ingress: wrong}", "unknown/unknown"},
	} {
		e := &Evaluator{policies: cnp(t, tc.kind, tc.y)}
		if got := states(e, web); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

func TestUnreadEnginesNeverReadAsOpen(t *testing.T) {
	web := pod("shop", "web-1", nil)
	e := &Evaluator{unread: []string{"Calico policies"}}
	if got := states(e, web); got != "unknown/unknown" {
		t.Errorf("got %s", got)
	}
	e.policies = []policy{np(t, "  podSelector: {}")}
	if got := states(e, web); got != "restricted/unknown" {
		t.Errorf("got %s", got)
	}
}

func groupList(c *fake.Clientset, names ...string) {
	d := c.Discovery().(*fakediscovery.FakeDiscovery)
	for _, n := range names {
		d.Resources = append(d.Resources, &metav1.APIResourceList{GroupVersion: n + "/v2"})
	}
}

// The broker's test parses this same file: a field the two disagree on would
// be dropped silently.
func TestPassPostsWhatTheBrokerReads(t *testing.T) {
	var got []Post
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network/policies" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("%s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var p Post
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &p); err != nil {
			t.Error(err)
		}
		got = append(got, p)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	deny := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "default-deny", Namespace: "shop"}, Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{"Ingress"}}}
	c := fake.NewClientset(deny)
	groupList(c, "cilium.io")
	egress := &unstructured.Unstructured{}
	_ = yaml.Unmarshal([]byte("apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: db-egress, namespace: shop}\nspec: {endpointSelector: {matchLabels: {app: db}}, egress: [{}]}"), &egress.Object)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		ciliumPolicies[0]: "CiliumNetworkPolicyList", ciliumPolicies[1]: "CiliumClusterwideNetworkPolicyList",
	}, egress)
	log := logrus.New()
	log.SetOutput(io.Discard)
	r := &Runner{Client: c, Dynamic: dyn, NamespaceLabels: nsLabels, BrokerURL: srv.URL, Token: "tok", Log: log, Pods: func() []*corev1.Pod {
		return []*corev1.Pod{pod("shop", "web-2", nil), pod("ops", "job", nil), pod("shop", "db-0", map[string]string{"app": "db"}), pod("shop", "web-1", nil)}
	}}
	if n, err := r.Pass(context.Background()); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	raw, err := os.ReadFile("../../../test/fixtures/contracts/network-policies-post.json")
	if err != nil {
		t.Fatal(err)
	}
	var want Post
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got[1], want) {
		b, _ := json.MarshalIndent(got[1], "", "  ")
		t.Errorf("posted:\n%s", b)
	}
	status = http.StatusForbidden
	if _, err := r.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "rbac key") {
		t.Errorf("got %v", err)
	}
}

func TestEncodeLeavesPodsOut(t *testing.T) {
	p := Post{Namespace: "shop", Groups: []Group{{Pods: make([]string, 1000)}}}
	for i := range p.Groups[0].Pods {
		p.Groups[0].Pods[i] = "a-pod-with-a-name"
	}
	b, err := encode(p, 4096)
	var got Post
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &got) != nil || len(got.Groups) != 1 || len(got.Groups[0].Pods) == 0 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	if len(p.Groups[0].Pods) != 1000 {
		t.Error("the input was changed")
	}
}
