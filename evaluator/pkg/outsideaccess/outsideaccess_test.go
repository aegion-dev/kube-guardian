package outsideaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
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

const (
	pod  = "apiVersion: v1\nkind: Pod\nmetadata: {name: web-1, namespace: shop}\nspec: {nodeName: n1, containers: [{name: a}]}\nstatus: {podIPs: [{ip: 10.0.0.5}]}"
	node = "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\nstatus: {addresses: [{type: InternalIP, address: 192.168.1.4}]}"
	// The Service web, with web-1 behind it.
	slice   = "apiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\nmetadata: {name: web-x, namespace: shop, labels: {kubernetes.io/service-name: web}}\nendpoints: [{addresses: [10.0.0.5], conditions: {ready: false}, targetRef: {kind: Pod, name: web-1}}]"
	plain   = "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {type: ClusterIP, clusterIPs: [10.96.0.7], ports: [{port: 80}]}"
	class   = "apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata: {name: envoy}\nspec: {controllerName: example.com/envoy}"
	gw      = "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: edge, namespace: net}\nspec: {gatewayClassName: envoy, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: Selector}}}, {name: https, port: 443, protocol: HTTPS, allowedRoutes: {namespaces: {from: All}}}, {name: game, port: 25565, protocol: TCP, allowedRoutes: {namespaces: {from: All}}}]}\nstatus: {addresses: [{type: IPAddress, value: 203.0.113.9}]}"
	routeTo = "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: web, namespace: %s}\nspec: {parentRefs: [{name: edge, namespace: net, sectionName: https}], hostnames: [shop.example.com], rules: [{backendRefs: [{name: web, namespace: shop, port: 80}]}]}\nstatus: {parents: [{controllerName: %s, parentRef: {name: edge, namespace: net, sectionName: https}, conditions: [{type: Accepted, status: '%s'}, {type: ResolvedRefs, status: '%s'}]}]}"
)

var kinds = map[string]string{
	"gatewayclasses": "GatewayClass", "gateways": "Gateway", "httproutes": "HTTPRoute", "grpcroutes": "GRPCRoute",
	"tcproutes": "TCPRoute", "udproutes": "UDPRoute",
}

// pass runs a whole pass over the objects and returns what was posted.
func pass(t *testing.T, groups []*metav1.APIResourceList, docs ...string) ([]Post, error) {
	t.Helper()
	var typed []runtime.Object
	var custom []*unstructured.Unstructured
	var pods []*corev1.Pod
	for _, d := range docs {
		var kind metav1.TypeMeta
		if err := yaml.Unmarshal([]byte(d), &kind); err != nil {
			t.Fatal(err)
		}
		into, ok := map[string]runtime.Object{
			"Pod": &corev1.Pod{}, "Node": &corev1.Node{}, "Service": &corev1.Service{}, "EndpointSlice": &discoveryv1.EndpointSlice{}, "Ingress": &networkingv1.Ingress{},
		}[kind.Kind]
		if !ok {
			u := &unstructured.Unstructured{}
			if err := yaml.Unmarshal([]byte(d), &u.Object); err != nil {
				t.Fatal(err)
			}
			custom = append(custom, u)
			continue
		}
		if err := yaml.UnmarshalStrict([]byte(d), into); err != nil {
			t.Fatal(err)
		}
		if p, ok := into.(*corev1.Pod); ok {
			pods = append(pods, p)
			continue
		}
		typed = append(typed, into)
	}
	lists := map[schema.GroupVersionResource]string{{Group: "networking.istio.io", Version: "v1", Resource: "gateways"}: "GatewayList"}
	g := &metav1.APIResourceList{GroupVersion: gatewayGroup + "/v1"}
	for r, k := range kinds {
		lists[schema.GroupVersionResource{Group: gatewayGroup, Version: "v1", Resource: r}] = k + "List"
		g.APIResources = append(g.APIResources, metav1.APIResource{Name: r, Kind: k})
	}
	var got []Post
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/network/outside-access" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("%s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var p Post
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		got = append(got, p)
	}))
	defer srv.Close()
	c := fake.NewClientset(typed...)
	c.Discovery().(*fakediscovery.FakeDiscovery).Resources = append(groups, g)
	log := logrus.New()
	log.SetOutput(io.Discard)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists)
	for _, u := range custom {
		// Not handed to the constructor, which takes the plural to be "gatewaies".
		gv := u.GroupVersionKind().GroupVersion()
		for gvr, kind := range lists {
			if gvr.GroupVersion() == gv && kind == u.GetKind()+"List" {
				if _, err := dyn.Resource(gvr).Namespace(u.GetNamespace()).Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	r := &Runner{Client: c, Dynamic: dyn,
		Pods: func() []*corev1.Pod { return pods }, BrokerURL: srv.URL, Token: "tok", Log: log}
	_, err := r.Pass(context.Background())
	return got, err
}

// one is the answer for the pod web-1.
func one(t *testing.T, docs ...string) Group {
	t.Helper()
	got, err := pass(t, nil, docs...)
	if err != nil || len(got) != 1 || len(got[0].Groups) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	return got[0].Groups[0]
}

func service(spec, status string) string {
	return "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {clusterIPs: [10.96.0.7], " + spec + "}\nstatus: {loadBalancer: {ingress: [" + status + "]}}"
}

// brief is a group in one line: kind, ports and scope of every way.
func brief(g Group) string {
	out := []string{g.State}
	for _, w := range g.Ways {
		s := w.Kind + " " + strings.Join(w.Ports, ",") + " " + w.Scope
		if w.Limited {
			s += " limited"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestServices(t *testing.T) {
	const ports = "ports: [{port: 80, nodePort: 30080}]"
	for _, x := range []struct{ svc, want string }{
		{plain, "none"},
		{service("type: LoadBalancer, "+ports, "{ip: 203.0.113.9}"), "open; LoadBalancer TCP/80 public"},
		{service("type: LoadBalancer, "+ports, "{ip: 192.168.1.9}"), "open; LoadBalancer TCP/80 private"},
		{service("type: LoadBalancer, "+ports, "{ip: '2001:db8::1'}"), "open; LoadBalancer TCP/80 public"},
		{service("type: LoadBalancer, "+ports, "{ip: 'fd00::1'}"), "open; LoadBalancer TCP/80 private"},
		{service("type: LoadBalancer, "+ports, "{ip: 100.64.1.1}"), "open; LoadBalancer TCP/80 private"},
		{service("type: LoadBalancer, "+ports, "{hostname: x.elb.example.com}"), "open; LoadBalancer TCP/80 unknown"},
		{service("type: LoadBalancer, "+ports, "{ip: 192.168.1.9}, {hostname: x.example.com}, {ip: 203.0.113.9}"), "open; LoadBalancer TCP/80 public"},
		// Node ports are not held to the ranges, so they are named beside it.
		{service("type: LoadBalancer, loadBalancerSourceRanges: [198.51.100.0/24], "+ports, "{ip: 203.0.113.9}"), "open; LoadBalancer TCP/80 public limited; NodePort TCP/30080 private"},
		{service("type: LoadBalancer, loadBalancerSourceRanges: [198.51.100.0/24, 0.0.0.0/0], "+ports, "{ip: 203.0.113.9}"), "open; LoadBalancer TCP/80 public"},
		// No address yet, but the node ports work.
		{service("type: LoadBalancer, "+ports, ""), "open; NodePort TCP/30080 private"},
		{service("type: LoadBalancer, ports: [{port: 80}]", ""), "unknown"},
		{service("type: NodePort, ports: [{port: 53, protocol: UDP, nodePort: 30053}]", ""), "open; NodePort UDP/30053 private"},
		{service("type: ClusterIP, externalIPs: [203.0.113.7], ports: [{port: 80}]", ""), "open; ExternalIP TCP/80 public"},
	} {
		if got := brief(one(t, pod, node, slice, x.svc)); got != x.want {
			t.Errorf("%s\n got %s\nwant %s", x.svc, got, x.want)
		}
	}
	// Endpoints written by hand, by address.
	byHand := strings.Replace(slice, ", targetRef: {kind: Pod, name: web-1}", "", 1)
	open := service("type: LoadBalancer, ports: [{port: 80}]", "{ip: 203.0.113.9}")
	if got := one(t, pod, byHand, open); got.State != Open {
		t.Error(brief(got))
	}
	if got := one(t, pod, strings.Replace(byHand, "10.0.0.5", "10.0.0.6", 1), open); got.State != None {
		t.Error(brief(got))
	}
	// The address decides, not the pod it says it belongs to.
	lying := strings.Replace(slice, "name: web-1}", "name: other}", 1)
	if got := one(t, pod, lying, open); got.State != Open {
		t.Error(brief(got))
	}
	publicNode := strings.Replace(node, "]}", ", {type: ExternalIP, address: 203.0.113.4}]}", 1)
	if got := one(t, pod, publicNode, slice, service("type: NodePort, "+ports, "")); got.Ways[0].Scope != Public || got.Ways[0].Addresses[0] != "203.0.113.4" {
		t.Error(brief(got))
	}
	// A private load balancer beside node ports on internet addresses.
	if got := brief(one(t, pod, publicNode, slice, service("type: LoadBalancer, "+ports, "{ip: 192.168.1.9}"))); got != "open; NodePort TCP/30080 public; LoadBalancer TCP/80 private" {
		t.Error(got)
	}
}

func TestExternalNamesAreFollowed(t *testing.T) {
	alias := func(to string) string {
		return "apiVersion: v1\nkind: Service\nmetadata: {name: front, namespace: blog}\nspec: {type: ExternalName, externalName: " + to + "}"
	}
	in := "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: blog, namespace: blog}\nspec: {defaultBackend: {service: {name: front, port: {number: 80}}}}\nstatus: {loadBalancer: {ingress: [{ip: 203.0.113.9}]}}"
	for to, want := range map[string]string{
		"web.shop.svc.cluster.local": Open, "web.shop.svc": Open, "web-1.web.shop.svc.cluster.local": Open, "web.shop.svc.svc.example": Open, "front.blog.svc": None, "web.example.com": None, "gone.shop.svc": None,
	} {
		got := one(t, pod, slice, plain, alias(to), in)
		if got.State != want {
			t.Errorf("%s: %s", to, brief(got))
		}
		if want == Open && got.Ways[0].Name != "Ingress/blog/blog" {
			t.Errorf("a pod elsewhere needs the namespace: %q", got.Ways[0].Name)
		}
	}
}

func TestServicesAndNamespacesCalledSvc(t *testing.T) {
	r := strings.NewReplacer("namespace: shop", "namespace: svc")
	alias := "apiVersion: v1\nkind: Service\nmetadata: {name: front, namespace: svc}\nspec: {type: ExternalName, externalName: web.svc.svc.cluster.local}"
	in := "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: a, namespace: svc}\nspec: {defaultBackend: {service: {name: front, port: {number: 80}}}}\nstatus: {loadBalancer: {ingress: [{ip: 203.0.113.9}]}}"
	if got := one(t, r.Replace(pod), r.Replace(slice), r.Replace(plain), alias, in); got.State != Open {
		t.Error(brief(got))
	}
	// A selector left on it does nothing.
	labelled := strings.Replace(r.Replace(pod), "namespace: svc}", "namespace: svc, labels: {app: web}}", 1)
	away := strings.Replace(alias, "web.svc.svc.cluster.local", "example.com, selector: {app: web}", 1)
	if got := one(t, labelled, away, in); got.State != None {
		t.Error(brief(got))
	}
}

func TestScopes(t *testing.T) {
	for at, want := range map[string]string{
		"203.0.113.9": Public, "::ffff:203.0.113.9": Public, "::ffff:10.1.1.1": Private, "198.18.0.1": Private, "240.0.0.1": Private,
		"127.0.0.1": Private, "169.254.1.1": Private, "fe80::1": Private, "a.example.com": Unknown,
	} {
		if got := scopeOf([]string{at}); got != want {
			t.Errorf("%s: %s", at, got)
		}
	}
}

func TestPodsThatAreStartingOrHaveTheirOwnAddress(t *testing.T) {
	starting := strings.NewReplacer("{podIPs: [{ip: 10.0.0.5}]}", "{phase: Pending}", "namespace: shop}", "namespace: shop, labels: {app: web}}").Replace(pod)
	open := service("type: LoadBalancer, selector: {app: web}, ports: [{port: 80}]", "{ip: 203.0.113.9}")
	if got := one(t, starting, open); got.State != Open {
		t.Error(brief(got))
	}
	if got := one(t, starting, plain); got.State != Unknown || got.Reason != "the pod has no address yet" {
		t.Error(brief(got), got.Reason)
	}
	if got := one(t, strings.Replace(pod, "10.0.0.5", "'2001:db8::5'", 1)); got.State != Unknown {
		t.Error(brief(got))
	}
}

func TestADoubtStaysBesideWhatWasFound(t *testing.T) {
	in := "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web, namespace: shop}\nspec: {defaultBackend: {service: {name: web, port: {number: 80}}}}"
	got := one(t, pod, node, slice, service("type: NodePort, ports: [{port: 80, nodePort: 30080}]", ""), in)
	if got.State != Open || !strings.Contains(got.Reason, "Ingress/web") {
		t.Errorf("%s %q", brief(got), got.Reason)
	}
}

func TestACutListSaysSo(t *testing.T) {
	var ports []string
	for i := range 13 {
		ports = append(ports, fmt.Sprintf("{port: %d}", 80+i))
	}
	w := one(t, pod, slice, service("type: LoadBalancer, ports: ["+strings.Join(ports, ", ")+"]", "{ip: 203.0.113.9}")).Ways[0]
	if len(w.Ports) != maxList || w.More != 3 {
		t.Error(w)
	}
}

func TestPodsOnTheNode(t *testing.T) {
	with := func(spec string) string { return strings.Replace(pod, "containers: [{name: a}]", spec, 1) }
	for _, x := range []struct{ spec, want string }{
		{"containers: [{name: a, ports: [{containerPort: 80}]}]", "none"},
		{"containers: [{name: a, ports: [{containerPort: 80, hostPort: 8080}, {containerPort: 53, hostPort: 53, protocol: UDP}]}]", "open; HostPort TCP/8080,UDP/53 private"},
		{"containers: [{name: a, ports: [{containerPort: 80, hostPort: 8080, hostIP: 127.0.0.1}]}]", "none"},
		{"containers: [{name: a, ports: [{containerPort: 80, hostPort: 8080, hostIP: 0.0.0.0}]}]", "open; HostPort TCP/8080 private"},
		{"containers: [{name: a, ports: [{containerPort: 80, hostPort: 8080, hostIP: 203.0.113.4}]}]", "open; HostPort TCP/8080 public"},
		{"hostNetwork: true, containers: [{name: a, ports: [{containerPort: 80, hostPort: 80}]}]", "open; HostNetwork TCP/80 private"},
		{"containers: [{name: a}], initContainers: [{name: s, restartPolicy: Always, ports: [{containerPort: 80, hostPort: 81}]}]", "open; HostPort TCP/81 private"},
		{"containers: [{name: a}], initContainers: [{name: s, ports: [{containerPort: 80, hostPort: 81}]}]", "none"},
	} {
		if got := brief(one(t, with(x.spec), node)); got != x.want {
			t.Errorf("%s: got %s, want %s", x.spec, got, x.want)
		}
	}
}

func TestIngresses(t *testing.T) {
	in := func(spec, status string) string {
		return "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web, namespace: shop}\nspec: {" + spec + "}\nstatus: {loadBalancer: {ingress: [" + status + "]}}"
	}
	const rules = "rules: [{host: shop.example.com, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}}]"
	for _, x := range []struct{ doc, want string }{
		{in(rules, "{ip: 203.0.113.9}"), "open; Ingress TCP/80 public"},
		{in("tls: [{hosts: [a]}], "+rules, "{hostname: x.example.com}"), "open; Ingress TCP/443,TCP/80 unknown"},
		{in("defaultBackend: {service: {name: web, port: {number: 80}}}", "{ip: 192.168.1.9}"), "open; Ingress TCP/80 private"},
		{in("defaultBackend: {service: {name: other, port: {number: 80}}}", "{ip: 192.168.1.9}"), "none"},
		// Nobody serves it, or only inside the cluster.
		{in(rules, ""), "unknown"},
		{in(rules, "{ip: 10.96.0.7}"), "unknown"},
		{in(rules, "{hostname: nginx.net.svc.cluster.local}"), "unknown"},
	} {
		if got := brief(one(t, pod, node, slice, plain, x.doc)); got != x.want {
			t.Errorf("%s\n got %s\nwant %s", x.doc, got, x.want)
		}
	}
}

func TestGatewayRoutes(t *testing.T) {
	const ours = "example.com/envoy"
	good := fmt.Sprintf(routeTo, "shop", ours, "True", "True")
	base := []string{pod, node, slice, plain, class, gw}
	for _, x := range []struct{ name, doc, want string }{
		{"served", good, "open; Gateway TCP/443 public"},
		{"refused", fmt.Sprintf(routeTo, "shop", ours, "False", "True"), "none"},
		{"refused before it was changed", strings.Replace(fmt.Sprintf(routeTo, "shop", ours, "False", "True"), "name: web, namespace: shop}\n", "name: web, namespace: shop, generation: 2}\n", 1), "unknown"},
		// The status of a controller that was replaced stays on the route.
		{"another controller's word", fmt.Sprintf(routeTo, "shop", "example.com/old", "True", "True"), "unknown"},
		{"no answer yet", good[:strings.Index(good, "\nstatus:")], "unknown"},
		// As NGINX Gateway Fabric writes it: one status per listener.
		{"a status for a listener the route does not name", strings.Replace(good, "namespace: net, sectionName: https}], host", "namespace: net}], host", 1), "open; Gateway TCP/443 public"},
		{"a status without the port", strings.Replace(strings.Replace(good, "sectionName: https}], host", "port: 443}], host", 1), ", sectionName: https}, cond", "}, cond", 1), "open; Gateway TCP/443 public"},
		{"another listener's status", strings.Replace(good, "sectionName: https}, conditions", "sectionName: http}, conditions", 1), "unknown"},
		{"no such gateway", strings.ReplaceAll(good, "name: edge", "name: gone"), "none"},
		{"every listener", strings.ReplaceAll(good, ", sectionName: https", ""), "open; Gateway TCP/443,TCP/80 public"},
		{"by port", strings.ReplaceAll(good, "sectionName: https", "port: 80"), "open; Gateway TCP/80 public"},
		{"no traffic", strings.Replace(good, "port: 80}]}]}", "port: 80, weight: 0}]}]}", 1), "none"},
		{"a mirror", strings.Replace(good, "rules: [{backendRefs: [{name: web, namespace: shop, port: 80}]}]", "rules: [{filters: [{type: RequestMirror, requestMirror: {backendRef: {name: web}}}]}]", 1), "open; Gateway TCP/443 public"},
		{"from another namespace", fmt.Sprintf(routeTo, "blog", ours, "True", "True"), "open; Gateway TCP/443 public"},
		{"from another namespace, not resolved", fmt.Sprintf(routeTo, "blog", ours, "True", "False"), "unknown"},
		{"one backend of several missing", fmt.Sprintf(routeTo, "shop", ours, "True", "False"), "open; Gateway TCP/443 public"},
		{"a mesh", strings.ReplaceAll(good, "{name: edge, namespace: net, sectionName: https}", "{group: '', kind: Service, name: web}"), "none"},
		{"a listener set", strings.ReplaceAll(good, "{name: edge, namespace: net, sectionName: https}", "{kind: ListenerSet, name: more}"), "unknown"},
		{"a listener set, to something else", strings.NewReplacer("{name: edge, namespace: net, sectionName: https}", "{kind: ListenerSet, name: more}", "{name: web, namespace: shop, port: 80}", "{group: gateway.envoyproxy.io, kind: Backend, name: x}").Replace(good), "unknown"},
		{"tcp", strings.NewReplacer("HTTPRoute", "TCPRoute", "sectionName: https", "sectionName: game").Replace(good), "open; Gateway TCP/25565 public"},
		{"another kind of backend", strings.Replace(good, "{name: web, namespace: shop, port: 80}", "{group: gateway.envoyproxy.io, kind: Backend, name: x}", 1), "unknown"},
	} {
		if got := brief(one(t, append(slices.Clone(base), x.doc)...)); got != x.want {
			t.Errorf("%s: got %s, want %s", x.name, got, x.want)
		}
	}
	noClass := []string{pod, node, slice, plain, gw, good}
	if got := one(t, noClass...); got.State != Unknown {
		t.Errorf("a Gateway of a class that is not there: %s", brief(got))
	}
	own := strings.Replace(gw, "from: Selector", "from: Same", 1)
	if got := brief(one(t, pod, node, slice, plain, class, own, strings.ReplaceAll(good, ", sectionName: https", ""))); got != "open; Gateway TCP/443 public" {
		t.Errorf("a listener that does not take routes from elsewhere: %s", got)
	}
	for at, want := range map[string]string{"10.96.0.7": "unknown", "192.168.1.9": "open; Gateway TCP/443 private"} {
		if got := brief(one(t, pod, node, slice, plain, class, strings.Replace(gw, "203.0.113.9", at, 1), good)); got != want {
			t.Errorf("gateway at %s: got %s, want %s", at, got, want)
		}
	}
	g := one(t, append(base, good)...).Ways[0]
	if g.Name != "HTTPRoute/web" || g.Through != "net/edge" || !slices.Equal(g.Hosts, []string{"shop.example.com"}) {
		t.Error(g)
	}
}

func TestARouterThatIsNotReadLeavesItUnknown(t *testing.T) {
	istio := []*metav1.APIResourceList{{GroupVersion: "networking.istio.io/v1", APIResources: []metav1.APIResource{{Name: "gateways", Kind: "Gateway"}}}}
	const used = "apiVersion: networking.istio.io/v1\nkind: Gateway\nmetadata: {name: mesh, namespace: net}"
	// Installed but not used says nothing.
	for docs, want := range map[string]string{"": None, used: Unknown} {
		all := []string{pod, node, slice, plain}
		if docs != "" {
			all = append(all, docs)
		}
		got, err := pass(t, istio, all...)
		if err != nil || got[0].Groups[0].State != want {
			t.Errorf("%q: %v %v", docs, got, err)
		}
	}
	got, _ := pass(t, istio, pod, slice, used, service("type: LoadBalancer, ports: [{port: 80}]", "{ip: 203.0.113.9}"))
	if got[0].Groups[0].State != Open {
		t.Error("what was found stands")
	}
}

// The broker's test parses this same file.
func TestPassPostsWhatTheBrokerReads(t *testing.T) {
	named := func(name string) string { return strings.Replace(pod, "web-1", name, 1) }
	got, err := pass(t, nil, named("web-2"), pod, named("db-0"), strings.Replace(named("job"), "shop", "ops", 1),
		slice, strings.NewReplacer("web-x", "web-y", "name: web-1", "name: web-2").Replace(slice),
		service("type: LoadBalancer, loadBalancerSourceRanges: [198.51.100.0/24], ports: [{port: 80}]", "{ip: 192.168.1.9}"), class, gw, fmt.Sprintf(routeTo, "shop", "example.com/envoy", "True", "True"))
	if err != nil || len(got) != 2 || got[0].Namespace != "ops" {
		t.Fatalf("%v %v", got, err)
	}
	raw, err := os.ReadFile("../../../test/fixtures/contracts/outside-access-post.json")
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
}

func TestEncodeLeavesOutWhatDoesNotFit(t *testing.T) {
	p := Post{Namespace: "shop"}
	for i := range 50 {
		p.Groups = append(p.Groups, Group{Pods: []string{fmt.Sprint("web-", i)}, State: None, Ways: []Way{}})
	}
	b, err := encode(p, 1000)
	var back Post
	if err != nil || len(b) > 1000 || json.Unmarshal(b, &back) != nil || len(back.Groups) == 0 {
		t.Errorf("%d %v", len(b), err)
	}
}
