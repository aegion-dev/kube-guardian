package connectionrules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/evaluator/pkg/matcher"
	v1alpha1 "github.com/kguardian-dev/kguardian/evaluator/pkg/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"
)

func pod(ns, name string, ips ...string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(ns + "-" + name), Labels: map[string]string{"app": name}},
		Spec: corev1.PodSpec{NodeName: "n1", Containers: []corev1.Container{{Ports: []corev1.ContainerPort{
			{Name: "http", ContainerPort: 8080}, {Name: "dns", ContainerPort: 5353, Protocol: corev1.ProtocolUDP},
		}}}},
		Status: corev1.PodStatus{HostIP: "192.168.0.1", HostIPs: []corev1.HostIP{{IP: "192.168.0.1"}}},
	}
	for i, ip := range ips {
		if i == 0 {
			p.Status.PodIP = ip
		}
		p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: ip})
	}
	return p
}

func guarded(t *testing.T, ns, name, spec string) *v1alpha1.AuditNetworkPolicy {
	t.Helper()
	p := &v1alpha1.AuditNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Annotations: map[string]string{Annotation: "on"}}}
	if err := yaml.UnmarshalStrict([]byte(spec), &p.Spec); err != nil {
		t.Fatal(err)
	}
	return p
}

func service1(ns, name, ip string, port int32, backends ...string) (*corev1.Service, *discoveryv1.EndpointSlice) {
	tcp, target, portName := corev1.ProtocolTCP, int32(8080), ""
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.ServiceSpec{
		ClusterIP: ip, ClusterIPs: []string{ip}, Ports: []corev1.ServicePort{{Port: port, Protocol: tcp}},
	}}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: name + "-1", Labels: map[string]string{discoveryv1.LabelServiceName: name}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: &portName, Port: &target, Protocol: &tcp}},
	}
	for _, b := range backends {
		es.Endpoints = append(es.Endpoints, discoveryv1.Endpoint{Addresses: []string{b}})
	}
	return svc, es
}

func cluster(t *testing.T, spec string) *Cluster {
	c := &Cluster{
		Pods: []*corev1.Pod{
			pod("shop", "web", "10.0.0.1", "fd00::1"), pod("shop", "db", "10.0.0.2", "fd00::2"),
			pod("pay", "api", "10.0.0.3"), pod("pay", "db", "10.0.0.4"),
		},
		NamespaceLabels: func(ns string) map[string]string { return map[string]string{"ns": ns} },
		Policies:        []*v1alpha1.AuditNetworkPolicy{guarded(t, "shop", "web", "podSelector: {matchLabels: {app: web}}\npolicyTypes: [Egress]\n"+spec)},
	}
	add := func(svc *corev1.Service, es *discoveryv1.EndpointSlice) {
		c.Services = append(c.Services, svc)
		c.EndpointSlices = append(c.EndpointSlices, es)
	}
	add(service1("shop", "db", "10.96.0.2", 80, "10.0.0.2"))
	add(service1("pay", "both", "10.96.0.3", 80, "10.0.0.3", "10.0.0.4"))
	return c
}

func entries(t *testing.T, c *Cluster) string {
	t.Helper()
	nodes, problems := c.Compile()
	if len(problems) > 0 || nodes["n1"] == nil || len(nodes["n1"].Sets) != 1 {
		t.Fatalf("problems %v, rules %+v", problems, nodes["n1"])
	}
	var out []string
	for _, e := range nodes["n1"].Sets[0].Entries {
		out = append(out, e.CIDR.String()+strings.ReplaceAll(fmt.Sprint(e.Ports), " ", ","))
	}
	return strings.Join(out, " ")
}

func TestEntries(t *testing.T) {
	for name, tc := range map[string]struct{ spec, want string }{
		"nothing":         {"egress: []", ""},
		"everything":      {"egress: [{}]", "0.0.0.0/0[[0,0,65535]] ::/0[[0,0,65535]]"},
		"a port anywhere": {"egress: [{ports: [{port: 443}]}]", "0.0.0.0/0[[6,443,443]] ::/0[[6,443,443]]"},
		// Its Service too, as all that is behind it is allowed.
		"a pod": {"egress: [{to: [{podSelector: {matchLabels: {app: db}}}], ports: [{port: 8080}]}]",
			"10.0.0.2/32[[6,8080,8080]] 10.96.0.2/32[[6,80,80]] fd00::2/128[[6,8080,8080]]"},
		"a port by name": {"egress: [{to: [{podSelector: {matchLabels: {app: db}}}], ports: [{port: http}, {port: dns, protocol: UDP}, {port: dns}]}]",
			"10.0.0.2/32[[6,8080,8080],[17,5353,5353]] 10.96.0.2/32[[6,80,80]] fd00::2/128[[6,8080,8080],[17,5353,5353]]"},
		// One pod behind `both` is not allowed, so neither is the Service.
		"part of a Service": {"egress: [{to: [{namespaceSelector: {matchLabels: {ns: pay}}, podSelector: {matchLabels: {app: api}}}]}]",
			"10.0.0.3/32[[0,0,65535]]"},
		"all of a Service": {"egress: [{to: [{namespaceSelector: {matchLabels: {ns: pay}}}]}]",
			"10.0.0.3/32[[0,0,65535]] 10.0.0.4/32[[0,0,65535]] 10.96.0.3/32[[6,80,80]]"},
		"a block": {"egress: [{to: [{ipBlock: {cidr: 203.0.113.0/24, except: [203.0.113.128/25]}}], ports: [{port: 1, endPort: 5}, {port: 4, endPort: 9}]}]",
			"203.0.113.0/24[[6,1,9]] 203.0.113.128/25[]"},
		// What the wider block allows holds in the narrower one.
		"blocks in blocks": {"egress: [{to: [{ipBlock: {cidr: 203.0.113.0/24}}], ports: [{port: 1}]}, {to: [{ipBlock: {cidr: 203.0.113.0/28}}], ports: [{port: 3}]}]",
			"203.0.113.0/24[[6,1,1]] 203.0.113.0/28[[6,1,1],[6,3,3]]"},
		"a pod in a block": {"egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8}}], ports: [{port: 1}]}, {to: [{podSelector: {matchLabels: {app: db}}}], ports: [{port: 8080}]}]",
			"10.0.0.0/8[[6,1,1]] 10.0.0.2/32[[6,1,1],[6,8080,8080]] 10.96.0.2/32[[6,1,1],[6,80,80]] fd00::2/128[[6,8080,8080]]"},
		// ::/0 has the kernel's form of IPv4 in it.
		"all of IPv6 only": {"egress: [{to: [{ipBlock: {cidr: \"::/0\"}}]}]", "0.0.0.0/0[] ::/0[[0,0,65535]]"},
	} {
		if got := entries(t, cluster(t, tc.spec)); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

func TestWhichPods(t *testing.T) {
	c := cluster(t, "egress: [{}]")
	c.Pods[1].Labels["app"] = "web"
	c.Pods[1].Spec.HostNetwork = true
	other := pod("shop", "other", "10.0.0.9")
	other.Labels["app"], other.Spec.NodeName = "web", "n2"
	pending := pod("shop", "pending")
	pending.Labels["app"], pending.Spec.NodeName = "web", ""
	c.Pods = append(c.Pods, other, pending)
	nodes, _ := c.Compile()
	if len(nodes) != 2 || len(nodes["n1"].Pods) != 1 || len(nodes["n2"].Pods) != 1 {
		t.Fatalf("%+v", nodes)
	}
	got, want := nodes["n1"].Pods[0], PodRule{"shop-web", "shop: shop/web", []netip.Addr{
		netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1"), netip.MustParseAddr("192.168.0.1"),
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	written, err := write(nodes)
	if err != nil {
		t.Fatal(err)
	}
	// As controller/src/connection_guard_tests.rs reads it.
	a := written["n1"]
	got1 := string(bytes.Join(a.pieces(nil), nil))
	want1 := `{"revision":"` + a.revision + `","pods":[{"uid":"shop-web","set":"shop: shop/web","own":["10.0.0.1","fd00::1","192.168.0.1"]}],"sets":[{"key":"shop: shop/web","revision":"` + a.sets[0].revision + `","entries":[{"cidr":"0.0.0.0/0","ports":[[0,0,65535]]},{"cidr":"::/0","ports":[[0,0,65535]]}]}]}`
	if got1 != want1 {
		t.Errorf("got %s\nwant %s", got1, want1)
	}
	if s := string(bytes.Join(a.pieces([]string{"x", a.sets[0].revision}), nil)); !strings.HasSuffix(s, `"revision":"`+a.sets[0].revision+`","same":true}]}`) || !json.Valid([]byte(s)) {
		t.Error(s)
	}

	// Not before it has addresses, or it would be refused its own.
	for _, change := range []func(*corev1.Pod){
		func(p *corev1.Pod) { p.Status.PodIP, p.Status.PodIPs = "", nil },
		func(p *corev1.Pod) { p.Status.HostIP, p.Status.HostIPs = "", nil },
	} {
		c := cluster(t, "egress: []")
		change(c.Pods[0])
		if nodes, _ := c.Compile(); len(nodes) != 0 {
			t.Errorf("%+v", nodes)
		}
	}

	// Without the annotation, or without egress, nobody is restricted.
	for _, change := range []func(*v1alpha1.AuditNetworkPolicy){
		func(p *v1alpha1.AuditNetworkPolicy) { p.Annotations = nil },
		func(p *v1alpha1.AuditNetworkPolicy) { p.Annotations[Annotation] = "off" },
		func(p *v1alpha1.AuditNetworkPolicy) { p.Spec.PolicyTypes = []networkingv1.PolicyType{"Ingress"} },
	} {
		c := cluster(t, "egress: []")
		change(c.Policies[0])
		if nodes, _ := c.Compile(); len(nodes) != 0 {
			t.Errorf("%+v", nodes)
		}
	}
}

func TestPoliciesTogether(t *testing.T) {
	c := cluster(t, "egress: [{to: [{ipBlock: {cidr: 203.0.113.1/32}}]}]")
	c.Policies = append(c.Policies, guarded(t, "shop", "all", "podSelector: {}\negress: [{to: [{ipBlock: {cidr: 203.0.113.2/32}}]}]"))
	cp := &v1alpha1.AuditClusterNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "wide", Annotations: map[string]string{Annotation: "On"}}}
	if err := yaml.Unmarshal([]byte("namespaceSelector: {matchLabels: {ns: pay}}\npodSelector: {}\negress: [{to: [{podSelector: {}}]}]"), &cp.Spec); err != nil {
		t.Fatal(err)
	}
	c.ClusterPolicies = append(c.ClusterPolicies, cp)
	nodes, _ := c.Compile()
	got := map[string]int{}
	for _, s := range nodes["n1"].Sets {
		got[s.Key] = len(s.Entries)
	}
	// Peers without a namespace are those of the pod's own: two pods and the
	// Service in front of both.
	want := map[string]int{"shop: shop/all, shop/web": 2, "shop: shop/all": 1, "pay: /wide": 3}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Anyone can make a Service or a pod: neither may end the rules, nor open them
// to an address that is not the cluster's.
func TestOthersCannotLiftTheRules(t *testing.T) {
	const db = "10.0.0.2/32[[6,8080,8080]]"
	spec := "egress: [{to: [{podSelector: {matchLabels: {app: db}}}], ports: [{port: 8080}]}]"
	c := cluster(t, spec)
	c.Pods[1].Status.PodIPs = c.Pods[1].Status.PodIPs[:1]
	c.Services, c.EndpointSlices = nil, nil
	if got := entries(t, c); got != db {
		t.Fatal(got)
	}
	// Seventeen ports are more than an address can have.
	many := &corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.9"}}
	for i := range int32(17) {
		many.Spec.Ports = append(many.Spec.Ports, corev1.ServicePort{Port: 2*i + 1})
	}
	headless := &corev1.Service{
		Spec:   corev1.ServiceSpec{ClusterIP: "None", ExternalIPs: []string{"203.0.113.7"}, Ports: []corev1.ServicePort{{Port: 443}}},
		Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "203.0.113.8"}}}},
	}
	other := headless.DeepCopy()
	other.Spec.ClusterIP = "10.96.0.10"
	c.Services = []*corev1.Service{many, headless, other}
	nodes, problems := c.Compile()
	if got := nodes["n1"].Sets[0].Entries; len(got) != 3 || len(got[1].Ports) != maxPorts || len(got[2].Ports) != 1 || got[2].CIDR.String() != "10.96.0.10/32" {
		t.Error(got)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "for 1 addresses, the first is 10.96.0.9:") {
		t.Error(problems)
	}
	// Nor can more Services than there is room for.
	c.Services = nil
	for i := range maxEntries + 5 {
		ip := netip.AddrFrom4([4]byte{10, 100, byte(i >> 8), byte(i)}).String()
		c.Services = append(c.Services, &corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: ip, Ports: []corev1.ServicePort{{Port: 1}}}})
	}
	nodes, problems = c.Compile()
	// One address is the db's own.
	if len(problems) != 1 || !strings.Contains(problems[0], "for 6 addresses, the first is 10.100.78.31:") || len(nodes["n1"].Sets[0].Entries) != maxEntries || nodes["n1"].Sets[0].Entries[0].CIDR.String() != "10.0.0.2/32" {
		t.Error(problems)
	}
	// A pod with one name on many ports.
	c = cluster(t, strings.Replace(spec, "8080", "http", 1))
	c.Services = nil
	for i := range int32(17) {
		c.Pods[1].Spec.Containers = append(c.Pods[1].Spec.Containers, corev1.Container{Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 2*i + 1}}})
	}
	nodes, problems = c.Compile()
	if got := nodes["n1"].Sets[0].Entries; len(problems) != 1 || len(got) == 0 || len(got[0].Ports) != maxPorts {
		t.Error(got, problems)
	}
}

func TestWhatCannotBeEnforced(t *testing.T) {
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf("{port: %d}", 2*i+1)
	}
	for name, spec := range map[string]string{
		"address":  "egress: [{to: [{ipBlock: {cidr: nonsense}}]}]",
		"except":   "egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8, except: [x]}}]}]",
		"mapped":   "egress: [{to: [{ipBlock: {cidr: \"::ffff:10.0.0.0/104\"}}]}]",
		"protocol": "egress: [{ports: [{protocol: ICMP}]}]",
		"range":    "egress: [{ports: [{port: 9, endPort: 1}]}]",
		"selector": "egress: [{to: [{podSelector: {matchExpressions: [{key: a, operator: Maybe}]}}]}]",
		"too much": "egress: [{ports: [" + strings.Join(many, ",") + "]}]",
	} {
		// The pod is there, so that the Controller can say that it is not guarded.
		if nodes, problems := cluster(t, spec).Compile(); len(nodes["n1"].Pods) != 1 || len(nodes["n1"].Sets) != 0 || len(problems) != 1 {
			t.Errorf("%s: %v %v", name, nodes, problems)
		}
	}
}

// The rules say of every pod, port and protocol what the matcher says, which
// is what people saw before they switched a policy on.
func TestAsTheMatcherSays(t *testing.T) {
	specs := []string{
		"egress: []", "egress: [{}]",
		"egress: [{to: [{podSelector: {}}], ports: [{port: http}]}]",
		"egress: [{to: [{namespaceSelector: {}, podSelector: {matchLabels: {app: db}}}], ports: [{protocol: UDP}]}]",
		"egress: [{to: [{ipBlock: {cidr: 10.0.0.0/30, except: [10.0.0.2/31]}}, {podSelector: {matchLabels: {app: db}}}], ports: [{port: 80, endPort: 90}]}, {ports: [{port: dns, protocol: UDP}]}]",
		"egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}]}, {to: [{namespaceSelector: {matchLabels: {ns: pay}}}], ports: [{port: 8080}]}]",
	}
	for _, spec := range specs {
		c := cluster(t, spec)
		nodes, _ := c.Compile()
		set := nodes["n1"].Sets[0]
		allowed := func(ip string, proto, port uint16) bool {
			a := netip.MustParseAddr(ip)
			best := -1
			var ports []Ports
			for _, e := range set.Entries {
				if e.CIDR.Contains(a) && e.CIDR.Bits() > best {
					best, ports = e.CIDR.Bits(), e.Ports
				}
			}
			for _, p := range ports {
				if (p[0] == 0 || p[0] == proto) && port >= p[1] && port <= p[2] {
					return true
				}
			}
			return false
		}
		for _, to := range []*corev1.Pod{c.Pods[1], c.Pods[2], c.Pods[3], pod("", "", "203.0.113.5")} {
			for _, port := range []uint16{79, 80, 85, 90, 91, 5353, 8080} {
				for proto, number := range map[matcher.Protocol]uint16{"TCP": 6, "UDP": 17} {
					flow := matcher.Flow{SrcPodNamespace: "shop", SrcPodName: "web", DstPodNamespace: to.Namespace, DstPodName: to.Name,
						DstIP: to.Status.PodIP, DstPort: int32(port), Protocol: proto}
					want := matcher.Match(flow, c.Policies[0], lookup{c})[0].Verdict == matcher.VerdictAllow
					if got := allowed(to.Status.PodIP, number, port); got != want {
						t.Errorf("%s\n%s/%s %s:%d %s: got %v, want %v", spec, to.Namespace, to.Name, to.Status.PodIP, port, proto, got, want)
					}
				}
			}
		}
	}
}

type lookup struct{ c *Cluster }

func (l lookup) GetNamespaceLabels(ns string) map[string]string { return l.c.NamespaceLabels(ns) }
func (l lookup) PodsSelected(ns string, sel map[string]string) []*corev1.Pod {
	var out []*corev1.Pod
	for _, p := range l.c.Pods {
		if p.Namespace == ns && labels.SelectorFromSet(sel).Matches(labels.Set(p.Labels)) {
			out = append(out, p)
		}
	}
	return out
}
func (l lookup) GetPod(ns, name string) *corev1.Pod {
	for _, p := range l.c.Pods {
		if p.Namespace == ns && p.Name == name {
			return p
		}
	}
	return nil
}

// 5000 pods on 100 nodes, all allowed by the policies of 20 namespaces.
func BenchmarkLargeCluster(b *testing.B) {
	c := &Cluster{NamespaceLabels: func(ns string) map[string]string { return map[string]string{"ns": ns} }}
	for i := range 5000 {
		p := pod(fmt.Sprintf("ns%d", i%20), fmt.Sprintf("p%d", i), netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).String())
		p.Spec.NodeName = fmt.Sprintf("n%d", i/50)
		c.Pods = append(c.Pods, p)
	}
	for i := range 20 {
		c.Policies = append(c.Policies, &v1alpha1.AuditNetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: fmt.Sprintf("ns%d", i), Name: "all", Annotations: map[string]string{Annotation: "on"}},
			Spec: networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}},
			}}},
		})
	}
	b.ReportAllocs()
	for b.Loop() {
		nodes, _ := c.Compile()
		written, err := write(nodes)
		if err != nil || len(written) != 100 {
			b.Fatal(err)
		}
		b.ReportMetric(float64(len(bytes.Join(written["n0"].pieces(nil), nil))), "B/answer")
	}
}
