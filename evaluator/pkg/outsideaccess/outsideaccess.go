// Package outsideaccess reports to the broker, for every running pod, how it
// can be reached from outside the cluster.
//
// It reads Services, EndpointSlices, Ingresses, the Gateway API, host ports and
// the host network. It never says that a pod cannot be reached: a tunnel, or a
// router it does not read, may still lead to one. Nor does it say whether a
// network policy or a login stands in the way.
package outsideaccess

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/labels"
)

const (
	// Open: the configuration opens the pod to addresses outside the cluster.
	Open = "open"
	// None: no way in was found.
	None = "none"
	// Unknown: something that was not read may open it.
	Unknown = "unknown"

	// Public: one of the addresses is an internet address.
	Public = "public"
	// Private: all are private addresses. Whatever forwards to them is not seen.
	Private = "private"
)

// Bounds on what is listed per pod.
const (
	maxWays = 50
	maxList = 10
)

// Way is one way in.
type Way struct {
	// Kind: LoadBalancer, NodePort, ExternalIP, HostPort, HostNetwork, Ingress
	// or Gateway.
	Kind string `json:"kind"`
	// Name is the object that opens it, as "Kind/name", with the namespace when
	// it is not the pod's own.
	Name string `json:"name"`
	// Through is the Gateway, as "namespace/name".
	Through   string   `json:"through"`
	Ports     []string `json:"ports"`
	Addresses []string `json:"addresses"`
	Hosts     []string `json:"hosts"`
	// Scope: Public, Private, or Unknown when an address is only a name.
	Scope string `json:"scope"`
	// Limited: the load balancer lets in listed address ranges only.
	Limited bool `json:"limited"`
	// More is how many ports, addresses and hosts are not listed.
	More int `json:"more"`
}

// cluster is what one pass read, and what it makes of it.
type cluster struct {
	pods     []*corev1.Pod
	nodes    map[string]*corev1.Node
	services map[string]*corev1.Service
	// behind are the running pods of each Service.
	behind map[string][]string
	// inside are the addresses of Services, which only work in the cluster.
	inside map[string]bool
	// unread names the routers that are in use and not read.
	unread []string

	ways   map[string][]Way
	unsure map[string][]string
}

func key(ns, name string) string { return ns + "/" + name }

func newCluster(pods []*corev1.Pod, nodes []corev1.Node, services []corev1.Service, slicesOf []discoveryv1.EndpointSlice) *cluster {
	c := &cluster{
		pods: pods, nodes: map[string]*corev1.Node{}, services: map[string]*corev1.Service{}, behind: map[string][]string{},
		inside: map[string]bool{}, ways: map[string][]Way{}, unsure: map[string][]string{},
	}
	for i := range nodes {
		c.nodes[nodes[i].Name] = &nodes[i]
	}
	for i := range services {
		s := &services[i]
		c.services[key(s.Namespace, s.Name)] = s
		for _, ip := range s.Spec.ClusterIPs {
			c.inside[ip] = true
		}
	}
	running := map[string]bool{}
	byIP := map[string]string{}
	for _, p := range pods {
		k := key(p.Namespace, p.Name)
		running[k] = true
		if p.Spec.HostNetwork {
			continue
		}
		for _, ip := range p.Status.PodIPs {
			byIP[ip.IP] = k
		}
	}
	// Endpoints that are not ready count too: they may be at any moment.
	for _, s := range slicesOf {
		svc := s.Labels[discoveryv1.LabelServiceName]
		if svc == "" {
			continue
		}
		svc = key(s.Namespace, svc)
		for _, e := range s.Endpoints {
			// Traffic goes to the address, whatever the reference says. The
			// reference is for pods on the host network, which share theirs.
			var found []string
			for _, a := range e.Addresses {
				found = append(found, byIP[a])
			}
			if e.TargetRef != nil && e.TargetRef.Kind == "Pod" {
				found = append(found, key(s.Namespace, e.TargetRef.Name))
			}
			for _, k := range found {
				if running[k] && !slices.Contains(c.behind[svc], k) {
					c.behind[svc] = append(c.behind[svc], k)
				}
			}
		}
	}
	// By selector as well: a slice lags behind, and holds no pod that is still
	// starting.
	inNamespace := map[string][]*corev1.Pod{}
	for _, p := range pods {
		inNamespace[p.Namespace] = append(inNamespace[p.Namespace], p)
	}
	for k, s := range c.services {
		// One for an external name does not use its selector.
		if len(s.Spec.Selector) == 0 || s.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		sel := labels.SelectorFromSet(s.Spec.Selector)
		for _, p := range inNamespace[s.Namespace] {
			if pk := key(p.Namespace, p.Name); sel.Matches(labels.Set(p.Labels)) && !slices.Contains(c.behind[k], pk) {
				c.behind[k] = append(c.behind[k], pk)
			}
		}
	}
	for k := range c.services {
		if to := c.alias(k); to != k {
			c.behind[k] = c.behind[to]
		}
	}
	return c
}

// alias follows ExternalName Services to the Service they stand for. One that
// names a host outside the cluster has no pods.
func (c *cluster) alias(k string) string {
	for range 5 {
		s := c.services[k]
		if s == nil || s.Spec.Type != corev1.ServiceTypeExternalName {
			break
		}
		// name.namespace.svc and the cluster's own domain, with the name of one
		// pod before it or not
		part := strings.Split(strings.ToLower(s.Spec.ExternalName), ".")
		// A Service and a namespace may themselves be called svc.
		if len(part) < 3 {
			break
		}
		i := slices.Index(part[2:], "svc")
		if i < 0 {
			break
		}
		k = key(part[i+1], part[i])
	}
	return k
}

// open records a way in to every pod behind a Service.
func (c *cluster) open(service string, w Way) {
	ns, _, _ := strings.Cut(service, "/")
	for _, p := range c.behind[service] {
		x := w
		if kind, name, _ := strings.Cut(w.Name, "/"); !strings.HasPrefix(p, ns+"/") && !strings.Contains(name, "/") {
			x.Name = kind + "/" + key(ns, name)
		}
		c.add(p, x)
	}
}

func (c *cluster) add(pod string, w Way) {
	for i := range c.ways[pod] {
		o := &c.ways[pod][i]
		if o.Kind == w.Kind && o.Name == w.Name && o.Through == w.Through && o.Limited == w.Limited && o.Scope == w.Scope {
			o.Ports = append(slices.Clone(o.Ports), w.Ports...)
			o.Hosts = append(slices.Clone(o.Hosts), w.Hosts...)
			o.Addresses = append(slices.Clone(o.Addresses), w.Addresses...)
			return
		}
	}
	c.ways[pod] = append(c.ways[pod], w)
}

func (c *cluster) doubt(service, why string) {
	for _, p := range c.behind[service] {
		c.unsure[p] = append(c.unsure[p], why)
	}
}

// outer drops the addresses that only work inside the cluster.
func (c *cluster) outer(addresses []string) []string {
	return slices.DeleteFunc(slices.Clone(addresses), func(a string) bool {
		return a == "" || c.inside[a] || strings.HasSuffix(a, ".svc") || strings.Contains(a, ".svc.")
	})
}

// reserved are ranges that are not on the internet, beside those netip knows.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
}

func onInternet(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func scopeOf(addresses []string) string {
	scope := Private
	for _, a := range addresses {
		ip, err := netip.ParseAddr(a)
		switch {
		case err != nil:
			scope = Unknown
		case onInternet(ip):
			return Public
		}
	}
	if len(addresses) == 0 {
		return Unknown
	}
	return scope
}

func nodeAddresses(nodes ...*corev1.Node) []string {
	var external, internal []string
	for _, n := range nodes {
		if n == nil {
			continue
		}
		for _, a := range n.Status.Addresses {
			switch a.Type {
			case corev1.NodeExternalIP:
				external = append(external, a.Address)
			case corev1.NodeInternalIP:
				internal = append(internal, a.Address)
			}
		}
	}
	return append(external, internal...)
}

func (c *cluster) allNodes() []string {
	names := make([]string, 0, len(c.nodes))
	for n := range c.nodes {
		names = append(names, n)
	}
	sort.Strings(names)
	nodes := make([]*corev1.Node, 0, len(names))
	for _, n := range names {
		nodes = append(nodes, c.nodes[n])
	}
	return nodeAddresses(nodes...)
}

func proto(p corev1.Protocol) string {
	if p == "" {
		return "TCP"
	}
	return string(p)
}

func port(p corev1.Protocol, n int32) string { return fmt.Sprintf("%s/%d", proto(p), n) }

// limited reports whether the ranges leave anyone out.
func limited(ranges []string) bool {
	for _, r := range ranges {
		if strings.HasSuffix(strings.TrimSpace(r), "/0") {
			return false
		}
	}
	return len(ranges) > 0
}

func (c *cluster) readServices() {
	nodes := c.allNodes()
	names := make([]string, 0, len(c.services))
	for n := range c.services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, k := range names {
		s := c.services[k]
		if s.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		var ports, nodePorts []string
		for _, p := range s.Spec.Ports {
			ports = append(ports, port(p.Protocol, p.Port))
			if p.NodePort != 0 {
				nodePorts = append(nodePorts, port(p.Protocol, p.NodePort))
			}
		}
		name := "Service/" + s.Name
		if len(s.Spec.ExternalIPs) > 0 {
			c.open(k, Way{Kind: "ExternalIP", Name: name, Ports: ports, Addresses: s.Spec.ExternalIPs, Scope: scopeOf(s.Spec.ExternalIPs)})
		}
		beside := true
		if s.Spec.Type == corev1.ServiceTypeLoadBalancer {
			var at []string
			for _, i := range s.Status.LoadBalancer.Ingress {
				at = append(at, i.IP, i.Hostname)
			}
			if at = c.outer(at); len(at) > 0 {
				w := Way{Kind: "LoadBalancer", Name: name, Ports: ports, Addresses: at, Scope: scopeOf(at), Limited: limited(s.Spec.LoadBalancerSourceRanges)}
				c.open(k, w)
				beside = w.Limited || (w.Scope != Public && scopeOf(nodes) != Private)
			} else if len(nodePorts) == 0 {
				c.doubt(k, name+" has no load balancer address yet")
			}
		}
		// A load balancer brings node ports along. They are worth their own line
		// only where they let in more than the load balancer does.
		if len(nodePorts) > 0 && beside {
			c.open(k, Way{Kind: "NodePort", Name: name, Ports: nodePorts, Addresses: nodes, Scope: scopeOf(nodes)})
		}
	}
}

func (c *cluster) readPods() {
	for _, p := range c.pods {
		k := key(p.Namespace, p.Name)
		if len(p.Status.PodIPs) == 0 && !p.Spec.HostNetwork {
			c.unsure[k] = append(c.unsure[k], "the pod has no address yet")
		}
		for _, ip := range p.Status.PodIPs {
			if !p.Spec.HostNetwork && scopeOf([]string{ip.IP}) == Public {
				c.unsure[k] = append(c.unsure[k], "the pod has an internet address of its own, and routing and firewalls decide who reaches that")
				break
			}
		}
		at := nodeAddresses(c.nodes[p.Spec.NodeName])
		containers := slices.Clone(p.Spec.Containers)
		for _, i := range p.Spec.InitContainers {
			if i.RestartPolicy != nil && *i.RestartPolicy == corev1.ContainerRestartPolicyAlways {
				containers = append(containers, i)
			}
		}
		var declared []string
		for _, ct := range containers {
			for _, cp := range ct.Ports {
				declared = append(declared, port(cp.Protocol, cp.ContainerPort))
				if p.Spec.HostNetwork || cp.HostPort == 0 {
					continue
				}
				on := at
				if ip, err := netip.ParseAddr(cp.HostIP); err == nil && !ip.IsUnspecified() {
					if ip.IsLoopback() {
						continue
					}
					on = []string{cp.HostIP}
				}
				c.add(k, Way{Kind: "HostPort", Name: "Pod", Ports: []string{port(cp.Protocol, cp.HostPort)}, Addresses: on, Scope: scopeOf(on)})
			}
		}
		if p.Spec.HostNetwork {
			c.add(k, Way{Kind: "HostNetwork", Name: "Pod", Ports: declared, Addresses: at, Scope: scopeOf(at)})
		}
	}
}

func (c *cluster) readIngresses(all []networkingv1.Ingress) {
	for _, in := range all {
		type to struct{ service, host string }
		var backends []to
		if b := in.Spec.DefaultBackend; b != nil && b.Service != nil {
			backends = append(backends, to{b.Service.Name, ""})
		}
		for _, r := range in.Spec.Rules {
			if r.HTTP == nil {
				continue
			}
			for _, p := range r.HTTP.Paths {
				if p.Backend.Service != nil {
					backends = append(backends, to{p.Backend.Service.Name, r.Host})
				}
			}
		}
		var at []string
		for _, i := range in.Status.LoadBalancer.Ingress {
			at = append(at, i.IP, i.Hostname)
		}
		published := len(at) > 0
		at = c.outer(at)
		for _, b := range backends {
			k := key(in.Namespace, b.service)
			switch {
			case len(at) > 0:
				w := Way{Kind: "Ingress", Name: "Ingress/" + in.Name, Ports: []string{"TCP/80"}, Addresses: at, Scope: scopeOf(at)}
				if len(in.Spec.TLS) > 0 {
					w.Ports = append(w.Ports, "TCP/443")
				}
				if b.host != "" {
					w.Hosts = []string{b.host}
				}
				c.open(k, w)
			case published:
				c.doubt(k, "Ingress/"+in.Name+" only has an address inside the cluster, and something may lead to that")
			default:
				c.doubt(k, "Ingress/"+in.Name+" names it, but no controller has given that an address")
			}
		}
	}
}

// Group is the pods of a namespace with the same answer.
type Group struct {
	Pods  []string `json:"pods"`
	State string   `json:"state"`
	Ways  []Way    `json:"ways"`
	// Reason says why the state is unknown, or why there may be more ways in.
	Reason string `json:"reason"`
}

// Post is the body of POST /network/outside-access.
type Post struct {
	Namespace string  `json:"namespace"`
	Groups    []Group `json:"groups"`
}

// tidy drops repeats and cuts the list, and counts what it cut.
func tidy(l []string, more *int) []string {
	out := []string{}
	for _, x := range l {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	if n := len(out) - maxList; n > 0 {
		*more += n
		out = out[:maxList]
	}
	return out
}

func (c *cluster) of(pod string) Group {
	g := Group{State: None, Ways: []Way{}}
	for _, w := range c.ways[pod] {
		// Pods behind one Service share these.
		w.Ports, w.Hosts, w.Addresses = slices.Clone(w.Ports), slices.Clone(w.Hosts), slices.Clone(w.Addresses)
		sort.Strings(w.Ports)
		sort.Strings(w.Hosts)
		// Internet addresses first, for the same reason as below.
		sort.SliceStable(w.Addresses, func(i, j int) bool {
			return scopeOf(w.Addresses[i:i+1]) == Public && scopeOf(w.Addresses[j:j+1]) != Public
		})
		w.Ports, w.Hosts, w.Addresses = tidy(w.Ports, &w.More), tidy(w.Hosts, &w.More), tidy(w.Addresses, &w.More)
		g.Ways = append(g.Ways, w)
	}
	// The widest first, so a cut never hides an internet address.
	rank := map[string]int{Public: 0, Unknown: 1, Private: 2}
	sort.Slice(g.Ways, func(i, j int) bool {
		a, b := g.Ways[i], g.Ways[j]
		if a.Scope != b.Scope {
			return rank[a.Scope] < rank[b.Scope]
		}
		return fmt.Sprint(a) < fmt.Sprint(b)
	})
	switch why := c.unsure[pod]; {
	case len(g.Ways) > maxWays:
		g.Ways, g.Reason = g.Ways[:maxWays], fmt.Sprintf("only %d of %d ways in are listed", maxWays, len(g.Ways))
	case len(why) > 0:
		sort.Strings(why)
		g.State, g.Reason = Unknown, why[0]
	case len(c.unread) > 0:
		g.State, g.Reason = Unknown, "the cluster also uses "+strings.Join(c.unread, " and ")+", which kguardian does not read"
	}
	if len(g.Ways) > 0 {
		g.State = Open
	}
	return g
}

// posts groups pods by namespace and by equal answer, in a stable order so an
// unchanged namespace gives an unchanged body.
func (c *cluster) posts() []Post {
	pods := slices.Clone(c.pods)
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
		g := c.of(key(pod.Namespace, pod.Name))
		b, _ := json.Marshal(g) // strings and slices only: cannot fail
		id := string(b)
		i, ok := index[id]
		if !ok {
			i = len(p.Groups)
			index[id] = i
			p.Groups = append(p.Groups, g)
		}
		p.Groups[i].Pods = append(p.Groups[i].Pods, pod.Name)
	}
	return out
}
