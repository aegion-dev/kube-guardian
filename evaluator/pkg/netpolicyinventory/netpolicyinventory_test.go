package netpolicyinventory

import (
	"context"
	"encoding/json"
	"errors"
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
	k8stesting "k8s.io/client-go/testing"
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
		"all addresses in halves":     {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/1}}]}, {from: [{ipBlock: {cidr: 128.0.0.0/1}}]}]"}, "open/open"},
		"all of TCP and UDP":          {[]string{"  podSelector: {}\n  ingress: [{ports: [{protocol: TCP}, {protocol: UDP, port: 1, endPort: 65535}]}]"}, "open/open"},
		"all of TCP":                  {[]string{"  podSelector: {}\n  ingress: [{ports: [{protocol: TCP}]}]"}, "restricted/open"},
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
		"rule":                             {c, "spec: {endpointSelector: {matchLabels: {app: web}}, ingress: [{fromEndpoints: [{}]}]}", "restricted/open"},
		"empty rule denies":                {c, "spec: {endpointSelector: {}, ingress: [{}], egress: [{}]}", "restricted/restricted"},
		"no rules do nothing":              {c, "spec: {endpointSelector: {}}", "open/open"},
		"empty list does nothing":          {c, "spec: {endpointSelector: {}, ingress: []}", "open/open"},
		"default deny off":                 {c, "spec: {endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingress: [{fromEntities: [cluster]}]}", "open/open"},
		"entity all":                       {c, "spec: {endpointSelector: {}, egress: [{toEntities: [all]}]}", "open/open"},
		"entity all on a port":             {c, "spec: {endpointSelector: {}, egress: [{toEntities: [all], toPorts: [{ports: [{port: '53'}]}]}]}", "open/restricted"},
		"deny rule":                        {c, "spec: {endpointSelector: {}, ingressDeny: [{fromEntities: [world]}]}", "restricted/open"},
		"k8s prefix":                       {c, "spec: {endpointSelector: {matchLabels: {'k8s:app': web}}, ingress: [{}]}", "restricted/open"},
		"any prefix, other pod":            {c, "spec: {endpointSelector: {matchLabels: {'any:app': db}}, ingress: [{}]}", "open/open"},
		"unknown label source":             {c, "spec: {endpointSelector: {matchLabels: {'container:x': val}}, ingress: [{}]}", "unknown/open"},
		"specs":                            {c, "specs: [{endpointSelector: {}, ingress: [{}]}, {endpointSelector: {}, egress: [{}]}]", "restricted/restricted"},
		"clusterwide by namespace":         {cw, "spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': shop}}, ingress: [{}]}", "restricted/open"},
		"clusterwide elsewhere":            {cw, "spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': ops}}, ingress: [{}]}", "open/open"},
		"by namespace label":               {cw, "spec: {endpointSelector: {matchExpressions: [{key: 'k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name', operator: In, values: [shop]}]}, ingress: [{}]}", "restricted/open"},
		"by ServiceAccount":                {cw, "spec: {endpointSelector: {matchLabels: {io.cilium.k8s.policy.serviceaccount: web}}, egress: [{}]}", "open/restricted"},
		"host firewall":                    {cw, "spec: {nodeSelector: {}, ingress: [{}]}", "open/open"},
		"unreadable":                       {c, "spec: {endpointSelector: {}, ingress: wrong}", "unknown/unknown"},
		"default deny on without a rule":   {c, "spec: {endpointSelector: {}, enableDefaultDeny: {ingress: true}, egress: [{toEntities: [world]}]}", "open/restricted"},
		"cluster and world":                {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster, world]}]}", "open/open"},
		"cluster and any address":          {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster]}, {fromCIDRSet: [{cidr: 0.0.0.0/0}]}]}", "open/open"},
		"cluster and most addresses":       {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster]}, {fromCIDRSet: [{cidr: 0.0.0.0/0, except: [10.0.0.0/8]}]}]}", "restricted/open"},
		"any address is not the cluster":   {c, "spec: {endpointSelector: {}, ingress: [{fromCIDR: [0.0.0.0/0]}]}", "restricted/open"},
		"clusterwide, every pod and world": {cw, "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{}]}, {fromEntities: [world]}]}", "open/open"},
		"all, empty port list":             {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [], icmps: []}]}", "open/open"},
		"all, port 0":                      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [{ports: [{port: '0', protocol: ANY}]}]}]}", "open/open"},
		"all, port 0 with HTTP rules":      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [{ports: [{port: '0', protocol: ANY}], rules: {http: [{method: GET}]}}]}]}", "restricted/open"},
		"all, authentication off":          {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], authentication: {mode: disabled}}]}", "open/open"},
		"all, authentication on":           {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], authentication: {mode: required}}]}", "restricted/open"},
		"every name":                       {c, "spec: {endpointSelector: {}, egress: [{toEntities: [cluster]}, {toFQDNs: [{matchPattern: '*'}]}]}", "open/open"},
		"label Cilium ignores":             {c, "spec: {endpointSelector: {matchLabels: {statefulset.kubernetes.io/pod-name: web-1}}, ingress: [{}]}", "unknown/open"},
		"two kinds of peer in a rule":      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster], fromCIDR: [10.0.0.0/8]}]}", "unknown/open"},
		"rejected by Cilium":               {c, "spec: {endpointSelector: {}, ingress: [{}]}\nstatus: {conditions: [{type: Valid, status: 'False'}]}", "unknown/unknown"},
		"rejected, other pods":             {c, "spec: {endpointSelector: {matchLabels: {app: db}}, ingress: [{}]}\nstatus: {conditions: [{type: Valid, status: 'False'}]}", "open/open"},
		"nodes in a namespaced policy":     {c, "specs: [{nodeSelector: {}, ingress: [{}]}, {endpointSelector: {}, ingress: [{}]}]", "unknown/unknown"},
		"allow all, deny some":             {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all]}], ingressDeny: [{fromEntities: [world]}]}", "unknown/open"},
		"deny only, default deny off":      {c, "spec: {endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingressDeny: [{fromEntities: [all]}]}", "unknown/open"},
		"another namespace is overridden":  {c, "spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': other}}, ingress: [{}]}", "restricted/open"},
		"reserved labels":                  {cw, "spec: {endpointSelector: {matchLabels: {'reserved:ingress': ''}}, ingress: [{}]}", "open/open"},
		"not reserved":                     {cw, "spec: {endpointSelector: {matchExpressions: [{key: 'reserved:ingress', operator: DoesNotExist}]}, ingress: [{}]}", "restricted/open"},
	} {
		e := &Evaluator{policies: cnp(t, tc.kind, tc.y)}
		if got := states(e, web); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

func TestUnreadEnginesMakeEverythingUnknown(t *testing.T) {
	// They can allow or deny before a NetworkPolicy is looked at.
	for _, y := range []string{"  podSelector: {}\n  policyTypes: [Ingress, Egress]", "  podSelector: {}\n  ingress: [{}]\n  egress: [{}]"} {
		e := &Evaluator{unread: []string{"Calico policies"}, policies: []policy{np(t, y)}}
		if got := states(e, pod("shop", "web-1", nil)); got != "unknown/unknown" {
			t.Errorf("got %s", got)
		}
	}
}

func TestAPodCannotClaimAnotherNamespacesLabels(t *testing.T) {
	forged := pod("shop", "web-1", map[string]string{
		"io.cilium.k8s.namespace.labels.tier": "locked", "io.kubernetes.pod.namespace": "locked",
		"io.cilium.k8s.policy.serviceaccount": "locked", "reserved.invalid/ingress": "",
	})
	for _, sel := range []string{
		"matchLabels: {'k8s:io.cilium.k8s.namespace.labels.tier': locked}", "matchLabels: {'k8s:io.kubernetes.pod.namespace': locked}",
		"matchLabels: {io.cilium.k8s.policy.serviceaccount: locked}", "matchLabels: {'reserved:ingress': ''}",
	} {
		e := &Evaluator{policies: cnp(t, "CiliumClusterwideNetworkPolicy", "spec: {endpointSelector: {"+sel+"}, ingress: [{}]}")}
		if got := states(e, forged); got != "open/open" {
			t.Errorf("%s: got %s", sel, got)
		}
	}
}

func TestPoliciesAddUp(t *testing.T) {
	const c = "CiliumNetworkPolicy"
	in := func(rules string) string { return "spec: {endpointSelector: {}, " + rules + "}" }
	web := pod("shop", "web-1", nil)
	for name, tc := range map[string]struct {
		k8s    string
		cilium []string
		want   string
	}{
		"world and cluster in two policies": {"", []string{in("ingress: [{fromEntities: [world]}]"), in("ingress: [{fromEntities: [cluster]}]")}, "open/open"},
		"allow all beside a deny rule":      {"  podSelector: {}\n  ingress: [{}]", []string{in("ingressDeny: [{fromEntities: [world]}]")}, "unknown/open"},
		"deny rule beside a default deny":   {"  podSelector: {}", []string{in("enableDefaultDeny: {ingress: false}, ingressDeny: [{fromEntities: [world]}]")}, "restricted/open"},
	} {
		e := &Evaluator{}
		if tc.k8s != "" {
			e.policies = append(e.policies, np(t, tc.k8s))
		}
		for _, y := range tc.cilium {
			e.policies = append(e.policies, cnp(t, c, y)...)
		}
		if got := states(e, web); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

func TestEveryAddress(t *testing.T) {
	for _, c := range []struct {
		cidrs string
		want  bool
	}{
		{"", false}, {"0.0.0.0/0", true}, {"10.0.0.0/0", true}, {"::/0", true}, {"0.0.0.0/1", false},
		{"0.0.0.0/1 128.0.0.0/1", true}, {"0.0.0.0/2 64.0.0.0/2 128.0.0.0/1", true}, {"0.0.0.0/2 128.0.0.0/1", false},
		{"0.0.0.0/1 8000::/1", false}, {"::/1 8000::/1", true}, {"nonsense", false}, {"10.0.0.1", false},
	} {
		if got := everyAddress(strings.Fields(c.cidrs)); got != c.want {
			t.Errorf("%q: %v", c.cidrs, got)
		}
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

// Engines are unread only while they hold policies; one that cannot be listed
// counts as holding some.
func TestInUse(t *testing.T) {
	gvr := schema.GroupVersionResource{Group: "networking.k8s.aws", Version: "v1alpha1", Resource: "clusternetworkpolicies"}
	obj := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ClusterNetworkPolicy", "metadata": map[string]any{"name": "a"}}}
	for name, tc := range map[string]struct {
		objs   []runtime.Object
		listed string
		fail   bool
		want   int
	}{
		"none exist":                      {nil, gvr.Resource, false, 0},
		"one exists":                      {[]runtime.Object{obj}, gvr.Resource, false, 1},
		"not listable":                    {nil, gvr.Resource, true, 1},
		"only its own copies of policies": {nil, "policyendpoints", false, 0},
	} {
		c := fake.NewClientset()
		d := c.Discovery().(*fakediscovery.FakeDiscovery)
		d.Resources = []*metav1.APIResourceList{{GroupVersion: "networking.k8s.aws/v1alpha1", APIResources: []metav1.APIResource{{Name: tc.listed}}}}
		dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr: "ClusterNetworkPolicyList"}, tc.objs...)
		if tc.fail {
			dyn.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("forbidden") })
		}
		e, err := (&Runner{Client: c, Dynamic: dyn, NamespaceLabels: nsLabels}).read(context.Background())
		if err != nil || len(e.unread) != tc.want {
			t.Errorf("%s: %v %v", name, e, err)
		}
	}
}

func TestOneRefusedNamespaceDoesNotStopTheRest(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if posts++; posts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	r := &Runner{Client: fake.NewClientset(), NamespaceLabels: nsLabels, BrokerURL: srv.URL, Pods: func() []*corev1.Pod {
		return []*corev1.Pod{pod("a", "x", nil), pod("b", "x", nil)}
	}}
	if n, err := r.Pass(context.Background()); n != 1 || err == nil || !strings.Contains(err.Error(), "namespace a") {
		t.Errorf("%d %v", n, err)
	}
}
