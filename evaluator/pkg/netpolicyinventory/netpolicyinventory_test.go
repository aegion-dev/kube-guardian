package netpolicyinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels}, Spec: corev1.PodSpec{ServiceAccountName: "web"},
		Status: corev1.PodStatus{PodIPs: []corev1.PodIP{{IP: "10.0.0.1"}}}}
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
		"none":                                       {nil, "open/open"},
		"default deny both":                          {[]string{"  podSelector: {}\n  policyTypes: [Ingress, Egress]"}, "restricted/restricted"},
		"types default to ingress":                   {[]string{"  podSelector: {}"}, "restricted/open"},
		"other pods":                                 {[]string{"  podSelector: {matchLabels: {app: db}}"}, "open/open"},
		"allow all":                                  {[]string{"  podSelector: {}\n  ingress: [{}]"}, "open/open"},
		"allow all addresses":                        {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]"}, "open/open"},
		"all addresses on one port":                  {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 443}]}]"}, "restricted/open"},
		"deny undone by an allow all":                {[]string{"  podSelector: {}", "  podSelector: {}\n  ingress: [{}]"}, "open/open"},
		"egress rules without a type":                {[]string{"  podSelector: {}\n  egress: [{to: [{podSelector: {}}]}]"}, "restricted/restricted"},
		"all addresses but some":                     {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}]}]"}, "restricted/open"},
		"all addresses in halves":                    {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/1}}]}, {from: [{ipBlock: {cidr: 128.0.0.0/1}}]}]"}, "open/open"},
		"TCP and UDP in two rules":                   {[]string{"  podSelector: {}\n  ingress: [{ports: [{protocol: TCP}]}, {ports: [{protocol: UDP}]}]"}, "open/open"},
		"ports in halves":                            {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 1, endPort: 32767}, {protocol: UDP}]}, {ports: [{port: 32768, endPort: 65535}]}]"}, "open/open"},
		"ports with a gap":                           {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 1, endPort: 32766}, {protocol: UDP}]}, {ports: [{port: 32768, endPort: 65535}]}]"}, "restricted/open"},
		"addresses in halves, two policies":          {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/1}}]}]", "  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 128.0.0.0/1}}]}]"}, "open/open"},
		"halves on different ports":                  {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/1}}]}, {from: [{ipBlock: {cidr: 128.0.0.0/1}}], ports: [{port: 80}]}]"}, "restricted/open"},
		"internet and private ranges in two rules":   {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]}}]}, {from: [{ipBlock: {cidr: 10.0.0.0/8}}, {ipBlock: {cidr: 172.16.0.0/12}}, {ipBlock: {cidr: 192.168.0.0/16}}]}]"}, "open/open"},
		"exceptions that fill each other":            {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}, {ipBlock: {cidr: 0.0.0.0/0, except: [192.168.0.0/16]}}]}]"}, "open/open"},
		"exceptions that overlap":                    {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}, {ipBlock: {cidr: 0.0.0.0/0, except: [10.1.0.0/16]}}]}]"}, "restricted/open"},
		"every pod, and all but a range":             {[]string{"  podSelector: {}\n  ingress: [{from: [{namespaceSelector: {}}, {ipBlock: {cidr: 0.0.0.0/0, except: [10.244.0.0/16]}}]}]"}, "unknown/open"},
		"a named port in the only gap":               {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 1, endPort: 79}, {port: 81, endPort: 65535}, {port: http}, {protocol: UDP}]}]"}, "unknown/open"},
		"two named ports in a gap of two":            {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 1, endPort: 79}, {port: 82, endPort: 65535}, {port: http}, {port: admin}, {protocol: UDP}]}]"}, "unknown/open"},
		"every pod, and a range that cannot be read": {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 000.0.0.0/0}}]}]"}, "unknown/open"},
		"a named port in a wide gap":                 {[]string{"  podSelector: {}\n  ingress: [{ports: [{port: 1, endPort: 79}, {port: 90, endPort: 65535}, {port: http}, {protocol: UDP}]}]"}, "restricted/open"},
		"the other address family":                   {[]string{"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: '::/0'}}]}]"}, "unknown/open"},
		"every namespace":                            {[]string{"  podSelector: {}\n  ingress: [{from: [{namespaceSelector: {}}]}]"}, "restricted/open"},
		"all of TCP and UDP":                         {[]string{"  podSelector: {}\n  ingress: [{ports: [{protocol: TCP}, {protocol: UDP, port: 1, endPort: 65535}]}]"}, "open/open"},
		"all of TCP":                                 {[]string{"  podSelector: {}\n  ingress: [{ports: [{protocol: TCP}]}]"}, "restricted/open"},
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
		"no rules is rejected":             {c, "spec: {endpointSelector: {}}", "unknown/unknown"},
		"empty list is rejected":           {c, "spec: {endpointSelector: {}, ingress: []}", "unknown/unknown"},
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
		"cluster and most addresses":       {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster]}, {fromCIDRSet: [{cidr: 0.0.0.0/0, except: [10.0.0.0/8]}]}]}", "unknown/open"},
		"any address is not the cluster":   {c, "spec: {endpointSelector: {}, ingress: [{fromCIDR: [0.0.0.0/0]}]}", "restricted/open"},
		"clusterwide, every pod and world": {cw, "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{}]}, {fromEntities: [world]}]}", "unknown/open"},
		"all, empty port list":             {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [], icmps: []}]}", "open/open"},
		"all, port 0":                      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [{ports: [{port: '0', protocol: ANY}]}]}]}", "open/open"},
		"all, port 0 with HTTP rules":      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [{ports: [{port: '0', protocol: ANY}], rules: {http: [{method: GET}]}}]}]}", "restricted/open"},
		"all, authentication off":          {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], authentication: {mode: disabled}}]}", "open/open"},
		"all, authentication on":           {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], authentication: {mode: required}}]}", "restricted/open"},
		"every name":                       {c, "spec: {endpointSelector: {}, egress: [{toEntities: [cluster]}, {toFQDNs: [{matchPattern: '*'}]}]}", "open/unknown"},
		"label Cilium ignores":             {c, "spec: {endpointSelector: {matchLabels: {statefulset.kubernetes.io/pod-name: web-1}}, ingress: [{}]}", "unknown/open"},
		"two kinds of peer in a rule":      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster], fromCIDR: [10.0.0.0/8]}]}", "unknown/unknown"},
		"rejected by Cilium":               {c, "spec: {endpointSelector: {}, ingress: [{}]}\nstatus: {conditions: [{type: Valid, status: 'False'}]}", "unknown/unknown"},
		"rejected, other pods":             {c, "spec: {endpointSelector: {matchLabels: {app: db}}, ingress: [{}]}\nstatus: {conditions: [{type: Valid, status: 'False'}]}", "open/open"},
		"nodes in a namespaced policy":     {c, "specs: [{nodeSelector: {}, ingress: [{}]}, {endpointSelector: {}, ingress: [{}]}]", "unknown/unknown"},
		"allow all, deny some":             {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all]}], ingressDeny: [{fromEntities: [world]}]}", "unknown/open"},
		"deny only, default deny off":      {c, "spec: {endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingressDeny: [{fromEntities: [all]}]}", "unknown/open"},
		"another namespace is overridden":  {c, "spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': other}}, ingress: [{}]}", "restricted/open"},
		"cluster and a CIDR group":         {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster]}, {fromCIDRSet: [{cidrGroupRef: any}]}]}", "unknown/open"},
		"a CIDR group":                     {c, "spec: {endpointSelector: {}, ingress: [{fromCIDRSet: [{cidrGroupRef: any}]}]}", "restricted/open"},
		"ICMP types and ports":             {c, "spec: {endpointSelector: {}, ingress: [{icmps: [{fields: [{type: 8}]}], toPorts: [{ports: [{port: '80'}]}]}]}", "unknown/unknown"},
		"every pod by ServiceAccount":      {cw, "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchExpressions: [{key: io.cilium.k8s.policy.serviceaccount, operator: Exists}]}]}, {fromEntities: [world]}]}", "unknown/open"},
		"ports without peers":              {c, "spec: {endpointSelector: {}, ingress: [{toPorts: [{ports: [{port: '1', endPort: 65535}]}]}]}", "open/open"},
		"one port without peers":           {c, "spec: {endpointSelector: {}, ingress: [{toPorts: [{ports: [{port: '80'}]}]}]}", "restricted/open"},
		"ports with an empty peer list":    {c, "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [], toPorts: [{ports: [{port: '0'}]}]}]}", "restricted/open"},
		"all on TCP and on UDP":            {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [all], toPorts: [{ports: [{port: '0', protocol: TCP}]}]}, {fromEntities: [all], toPorts: [{ports: [{port: '0', protocol: UDP}]}]}]}", "open/open"},
		"TLS names":                        {c, "spec: {endpointSelector: {}, egress: [{toEntities: [all], toPorts: [{ports: [{port: '1', endPort: 65535}], serverNames: [a.com]}]}]}", "open/restricted"},
		"cluster and world by family":      {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster, world-ipv4]}]}", "open/open"},
		"cluster and the other family":     {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster, world-ipv6]}]}", "unknown/open"},
		"an unknown entity":                {c, "spec: {endpointSelector: {}, ingress: [{fromEntities: [galaxy]}]}", "unknown/open"},
		"every pod by label, and world":    {c, "spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchExpressions: [{key: 'k8s:io.kubernetes.pod.namespace', operator: Exists}]}]}, {fromEntities: [world]}]}", "unknown/open"},
		"one bad spec rejects them all":    {c, "specs: [{endpointSelector: {}, ingress: []}, {endpointSelector: {}, ingress: [{}]}]", "unknown/unknown"},
		"another namespace, unprefixed":    {c, "spec: {endpointSelector: {matchLabels: {io.kubernetes.pod.namespace: other}}, ingress: [{}]}", "open/open"},
		"zone label":                       {c, "spec: {endpointSelector: {matchLabels: {topology.kubernetes.io/zone: a}}, ingress: [{}]}", "unknown/open"},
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
		cidrs          string
		v4, v6, either level
	}{
		{"", no, no, no}, {"0.0.0.0/0", yes, maybe, maybe}, {"10.0.0.0/0", yes, maybe, maybe}, {"::/0", maybe, yes, maybe},
		{"0.0.0.0/1", no, no, no}, {"0.0.0.0/1 128.0.0.0/1", yes, maybe, maybe}, {"0.0.0.0/2 64.0.0.0/2 128.0.0.0/1", yes, maybe, maybe},
		{"0.0.0.0/2 128.0.0.0/1", no, no, no}, {"0.0.0.0/1 8000::/1", no, no, no}, {"0.0.0.0/0 ::/1 8000::/1", yes, yes, yes},
		{"nonsense", no, no, no}, {"10.0.0.1", no, no, no},
	} {
		var set []netip.Prefix
		for _, f := range strings.Fields(c.cidrs) {
			if p, ok := prefix(f); ok {
				set = append(set, p)
			}
		}
		if a, b, d := everyAddress(set, true, false), everyAddress(set, false, true), everyAddress(set, true, true); a != c.v4 || b != c.v6 || d != c.either {
			t.Errorf("%q: %v %v %v", c.cidrs, a, b, d)
		}
	}
	if everyAddress([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, false, false) != maybe {
		t.Error("a pod without an address yet is a maybe")
	}
}

// Cilium does not count pods as part of an address range, and does not see
// every label.
func TestNetworkPoliciesOnCilium(t *testing.T) {
	web := pod("shop", "web-1", map[string]string{"app": "web", "pod-template-hash": "x"})
	for y, want := range map[string][2]string{
		"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]":                                           {"open/open", "unknown/open"},
		"  podSelector: {}\n  ingress: [{}]":                                                                               {"open/open", "open/open"},
		"  podSelector: {}\n  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/1}}]}, {from: [{ipBlock: {cidr: 128.0.0.0/1}}]}]": {"open/open", "unknown/open"},
		"  podSelector: {matchLabels: {pod-template-hash: x}}":                                                             {"restricted/open", "unknown/open"},
		"  podSelector: {matchLabels: {app: web}}":                                                                         {"restricted/open", "restricted/open"},
	} {
		for i, cilium := range []bool{false, true} {
			if got := states(&Evaluator{cilium: cilium, policies: []policy{np(t, y)}}, web); got != want[i] {
				t.Errorf("cilium %v, %s: got %s, want %s", cilium, y, got, want[i])
			}
		}
	}
}

// The calculation against trying every address and port, on random rules.
func TestEverythingMatchesBruteForce(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	block := func() string { // a random /0 to /3
		n := rnd.IntN(4)
		return fmt.Sprintf("%d.0.0.0/%d", rnd.IntN(1<<n)<<(8-n), n)
	}
	cuts := []int{1, 80, 81, 1000, maxPort + 1}
	count := map[level]int{}
	for range 200000 {
		type raw struct {
			cidr, except string
			spans        []span
		}
		var raws []raw
		var allows []allow
		for range 1 + rnd.IntN(5) {
			x := raw{cidr: block()}
			a := allow{podBlocks: true}
			var except []string
			if rnd.IntN(3) == 0 {
				x.except = block()
				except = []string{x.except}
			}
			for _, proto := range []corev1.Protocol{"TCP", "UDP"} {
				i := rnd.IntN(len(cuts) - 1)
				j := i + 1 + rnd.IntN(len(cuts)-1-i)
				if rnd.IntN(2) == 0 {
					i, j = 0, len(cuts)-1
				}
				x.spans = append(x.spans, span{proto, cuts[i], cuts[j] - 1})
			}
			a.add(x.cidr, except)
			a.ports = x.spans
			raws, allows = append(raws, x), append(allows, a)
		}
		want := yes
		for addr := range 8 {
			ip := netip.AddrFrom4([4]byte{byte(addr << 5), 1, 1, 1})
			for _, proto := range []corev1.Protocol{"TCP", "UDP"} {
				for _, port := range []int{1, 79, 80, 81, 999, 1000, maxPort} {
					if !slices.ContainsFunc(raws, func(x raw) bool {
						return netip.MustParsePrefix(x.cidr).Contains(ip) && (x.except == "" || !netip.MustParsePrefix(x.except).Contains(ip)) &&
							slices.ContainsFunc(x.spans, func(s span) bool { return s.proto == proto && s.from <= port && port <= s.to })
					}) {
						want = no
					}
				}
			}
		}
		if got := everything(allows, true, false, false); got != want {
			t.Fatalf("%+v: got %v, want %v", raws, got, want)
		}
		count[want]++
	}
	if count[yes] < 1000 || count[no] < 1000 {
		t.Errorf("lopsided: %v", count)
	}
}

// A policy written to be slow is a maybe, quickly.
func TestHugePoliciesAreBounded(t *testing.T) {
	var a allow
	var except []string
	for i := range 60000 {
		a.ports = append(a.ports, span{"TCP", i + 1, i + 1})
		except = append(except, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	start := time.Now()
	a.add("0.0.0.0/0", except)
	if got := everything([]allow{a}, true, false, false); got != maybe || time.Since(start) > time.Second {
		t.Errorf("%v in %s", got, time.Since(start))
	}
}

// Small to write, large once the exceptions are taken out.
func TestExpandedPoliciesAreBounded(t *testing.T) {
	for _, n := range []int{20, 100, 240, 480} { // around and past the bound
		allows := []allow{{ports: everyPort()}, {}}
		var except []string
		for i := range n {
			c := fmt.Sprintf("%x:%x::1/128", i*131, i)
			except = append(except, c)
			allows[1].add(c, nil)
			allows[1].ports = append(allows[1].ports, span{"TCP", i*100%maxPort + 1, maxPort})
		}
		allows[0].add("::/0", except)
		start := time.Now()
		got := everything(allows[:], false, true, false)
		if took := time.Since(start); took > time.Second || got == yes {
			t.Errorf("%d: %v in %s", n, got, took)
		} else {
			t.Logf("%d: %v in %s", n, got, took)
		}
	}
}

func endpoint(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumEndpoint", "metadata": map[string]any{"namespace": "shop", "name": name}}}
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
		ciliumPolicies[0]: "CiliumNetworkPolicyList", ciliumPolicies[1]: "CiliumClusterwideNetworkPolicyList", ciliumEndpoints: "CiliumEndpointList",
	}, egress, endpoint("web-1"), endpoint("web-2"))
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
