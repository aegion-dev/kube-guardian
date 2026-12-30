package outsideaccess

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
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// otherRouters bring traffic in and are not read, by API group. While one is in
// use, a pod without a known way in is unknown.
var otherRouters = map[string]struct {
	name      string
	resources []string
}{
	"networking.istio.io":             {"Istio gateways", []string{"gateways"}},
	"traefik.io":                      {"Traefik routes", []string{"ingressroutes", "ingressroutetcps", "ingressrouteudps"}},
	"traefik.containo.us":             {"Traefik routes", []string{"ingressroutes", "ingressroutetcps", "ingressrouteudps"}},
	"projectcontour.io":               {"Contour proxies", []string{"httpproxies"}},
	"route.openshift.io":              {"OpenShift routes", []string{"routes"}},
	"getambassador.io":                {"Emissary mappings", []string{"mappings", "tcpmappings"}},
	"configuration.konghq.com":        {"Kong routes", []string{"tcpingresses", "udpingresses"}},
	"apisix.apache.org":               {"APISIX routes", []string{"apisixroutes"}},
	"gateway.solo.io":                 {"Gloo virtual services", []string{"virtualservices"}},
	"k8s.nginx.org":                   {"NGINX virtual servers", []string{"virtualservers", "transportservers"}},
	"networking.internal.knative.dev": {"Knative routes", []string{"ingresses"}},
	"eks.amazonaws.com":               {"AWS target group bindings", []string{"targetgroupbindings"}},
	"elbv2.k8s.aws":                   {"AWS target group bindings", []string{"targetgroupbindings"}},
	"networking.gke.io":               {"GKE network endpoint groups", []string{"servicenetworkendpointgroups"}},
}

// Runner posts how the pods of every namespace can be reached, once per
// Interval. Everything is listed, not watched: a list that fails posts nothing
// and the stored rows age out.
type Runner struct {
	Client    kubernetes.Interface
	Dynamic   dynamic.Interface
	Pods      func() []*corev1.Pod
	BrokerURL string
	// Token is the broker's rbac-scope token.
	Token    string
	Interval time.Duration
	Log      *logrus.Logger
	HTTP     *http.Client
}

// Run posts until ctx is done.
func (r *Runner) Run(ctx context.Context) {
	inventory.Loop(ctx, r.Interval, r.Log, "outside access", r.Pass)
}

// Pass reads the cluster and posts every namespace. It returns how many were
// accepted.
func (r *Runner) Pass(ctx context.Context) (int, error) {
	c, err := r.read(ctx)
	if err != nil {
		return 0, err
	}
	broker := inventory.Broker{URL: r.BrokerURL, Token: r.Token, HTTP: r.HTTP}
	sent := 0
	var failed error
	for _, p := range c.posts() {
		body, err := encode(p, inventory.MaxBody)
		if err != nil {
			return sent, err
		}
		err = broker.Post(ctx, "/network/outside-access", body)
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

// pages calls list for every page and add for what it holds.
func pages[L metav1.ListInterface](what string, list func(metav1.ListOptions) (L, error), add func(L)) error {
	o := metav1.ListOptions{Limit: inventory.PageSize}
	for {
		l, err := list(o)
		if err != nil {
			return fmt.Errorf("listing %s: %w", what, err)
		}
		add(l)
		if o.Continue = l.GetContinue(); o.Continue == "" {
			return nil
		}
	}
}

func (r *Runner) read(ctx context.Context) (*cluster, error) {
	groups, err := r.Client.Discovery().ServerGroups()
	if err != nil {
		return nil, fmt.Errorf("reading the API groups: %w", err)
	}
	// Before the lists: a pod that starts in between is left out, not judged on
	// lists that are older than it is.
	pods := r.Pods()
	var nodes []corev1.Node
	var services []corev1.Service
	var endpoints []discoveryv1.EndpointSlice
	var ingresses []networkingv1.Ingress
	all := metav1.NamespaceAll
	err = errors.Join(
		pages("nodes", func(o metav1.ListOptions) (*corev1.NodeList, error) { return r.Client.CoreV1().Nodes().List(ctx, o) },
			func(l *corev1.NodeList) { nodes = append(nodes, l.Items...) }),
		pages("services", func(o metav1.ListOptions) (*corev1.ServiceList, error) {
			return r.Client.CoreV1().Services(all).List(ctx, o)
		},
			func(l *corev1.ServiceList) { services = append(services, l.Items...) }),
		pages("endpointslices", func(o metav1.ListOptions) (*discoveryv1.EndpointSliceList, error) {
			return r.Client.DiscoveryV1().EndpointSlices(all).List(ctx, o)
		}, func(l *discoveryv1.EndpointSliceList) { endpoints = append(endpoints, l.Items...) }),
		pages("ingresses", func(o metav1.ListOptions) (*networkingv1.IngressList, error) {
			return r.Client.NetworkingV1().Ingresses(all).List(ctx, o)
		}, func(l *networkingv1.IngressList) { ingresses = append(ingresses, l.Items...) }),
	)
	if err != nil {
		return nil, err
	}
	c := newCluster(pods, nodes, services, endpoints)
	for _, g := range groups.Groups {
		if g.Name == gatewayGroup {
			if err := r.readGateways(ctx, g, c); err != nil {
				return nil, err
			}
		}
		if o, ok := otherRouters[g.Name]; ok && !slices.Contains(c.unread, o.name) && inventory.InUse(ctx, r.Client.Discovery(), r.Dynamic, g, o.resources) {
			c.unread = append(c.unread, o.name)
		}
	}
	sort.Strings(c.unread)
	c.readServices()
	c.readPods()
	c.readIngresses(ingresses)
	return c, nil
}

func (r *Runner) readGateways(ctx context.Context, g metav1.APIGroup, c *cluster) error {
	// The first version that has a resource, in the server's own order.
	at := map[string]schema.GroupVersionResource{}
	for _, v := range g.Versions {
		l, err := r.Client.Discovery().ServerResourcesForGroupVersion(v.GroupVersion)
		if err != nil {
			return fmt.Errorf("reading %s: %w", v.GroupVersion, err)
		}
		for _, res := range l.APIResources {
			if _, ok := at[res.Name]; !ok {
				at[res.Name] = schema.GroupVersionResource{Group: g.Name, Version: v.Version, Resource: res.Name}
			}
		}
	}
	var classes []gatewayClass
	var gateways []gateway
	var routes []route
	if err := objects(ctx, r.Dynamic, at, "gatewayclasses", func(x gatewayClass) { classes = append(classes, x) }); err != nil {
		return err
	}
	if err := objects(ctx, r.Dynamic, at, "gateways", func(x gateway) { gateways = append(gateways, x) }); err != nil {
		return err
	}
	for _, resource := range routeResources {
		if err := objects(ctx, r.Dynamic, at, resource, func(x route) { routes = append(routes, x) }); err != nil {
			return err
		}
	}
	c.readRoutes(classes, gateways, routes)
	return nil
}

func objects[T any](ctx context.Context, dyn dynamic.Interface, at map[string]schema.GroupVersionResource, resource string, add func(T)) error {
	gvr, ok := at[resource]
	if !ok {
		return nil
	}
	var bad error
	err := inventory.Each(ctx, dyn, gvr, func(u *unstructured.Unstructured) {
		var x T
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &x); err != nil {
			bad = fmt.Errorf("reading %s %s/%s: %w", resource, u.GetNamespace(), u.GetName(), err)
			return
		}
		add(x)
	})
	return errors.Join(err, bad)
}

// encode marshals p. Groups that do not fit are left out: the broker reports a
// pod it was told nothing about as unknown.
func encode(p Post, limit int) ([]byte, error) {
	for {
		body, err := json.Marshal(p)
		if err != nil || len(body) <= limit || len(p.Groups) == 0 {
			return body, err
		}
		p.Groups = p.Groups[:len(p.Groups)*3/4]
	}
}
