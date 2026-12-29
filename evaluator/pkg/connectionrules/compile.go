// Package connectionrules turns the egress rules of AuditNetworkPolicies into
// addresses and ports, for the Controller's connection guard. The guard judges
// a connection where the program starts it, by the address the program named,
// and has nothing else to go by there.
//
// Only policies with the annotation Annotation take part: applying a policy to
// try it out must not enforce it.
package connectionrules

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	v1alpha1 "github.com/kguardian-dev/kguardian/evaluator/pkg/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	// Annotation, "on" on a policy, has its egress rules enforced where the
	// connection guard blocks. On a pod the same key chooses the pod's mode.
	Annotation = "kguardian.dev/connection-guard"

	// The Controller's lists in the kernel hold this much.
	maxPorts   = 16
	maxEntries = 20_000
)

// Rules is what one node is told.
type Rules struct {
	Revision  string    `json:"revision"`
	Unchanged bool      `json:"unchanged,omitempty"`
	Pods      []PodRule `json:"pods,omitempty"`
	Sets      []RuleSet `json:"sets,omitempty"`
}

// PodRule is a pod that some guarded policy selects.
type PodRule struct {
	UID string `json:"uid"`
	Set string `json:"set"`
	// Own are the addresses of the pod and of its node, which a policy never
	// restricts.
	Own []netip.Addr `json:"own,omitempty"`
}

// RuleSet is what the same policies allow together.
type RuleSet struct {
	Key     string  `json:"key"`
	Entries []Entry `json:"entries"`
}

// Entry is what is allowed to the addresses of CIDR that no narrower entry of
// the set has. No ports: nothing.
type Entry struct {
	CIDR  netip.Prefix `json:"cidr"`
	Ports []Ports      `json:"ports"`
}

// Ports is protocol number (0: any), first and last port.
type Ports [3]uint16

const allPorts = 65535

var anything = Ports{0, 0, allPorts}

// Cluster is what the rules are made from.
type Cluster struct {
	// Pods that have not finished.
	Pods            []*corev1.Pod
	NamespaceLabels func(string) map[string]string
	Policies        []*v1alpha1.AuditNetworkPolicy
	ClusterPolicies []*v1alpha1.AuditClusterNetworkPolicy
	Services        []*corev1.Service
	EndpointSlices  []*discoveryv1.EndpointSlice
}

// policy is one guarded policy of either kind.
type policy struct {
	key string
	// Empty for a cluster-wide one.
	namespace  string
	namespaces labels.Selector
	pods       labels.Selector
	egress     []networkingv1.NetworkPolicyEgressRule
}

func hasEgress(types []networkingv1.PolicyType, rules []networkingv1.NetworkPolicyEgressRule) bool {
	if len(types) == 0 {
		return len(rules) > 0
	}
	return slices.Contains(types, networkingv1.PolicyTypeEgress)
}

func (c *Cluster) guarded() []policy {
	var out []policy
	on := func(m metav1.ObjectMeta) bool {
		return strings.EqualFold(strings.TrimSpace(m.Annotations[Annotation]), "on") && m.DeletionTimestamp == nil
	}
	for _, p := range c.Policies {
		if !on(p.ObjectMeta) || !hasEgress(p.Spec.PolicyTypes, p.Spec.Egress) {
			continue
		}
		if pods, err := metav1.LabelSelectorAsSelector(&p.Spec.PodSelector); err == nil {
			out = append(out, policy{key: p.Namespace + "/" + p.Name, namespace: p.Namespace, pods: pods, egress: p.Spec.Egress})
		}
	}
	for _, p := range c.ClusterPolicies {
		if !on(p.ObjectMeta) || !hasEgress(p.Spec.PolicyTypes, p.Spec.Egress) {
			continue
		}
		pods, err := metav1.LabelSelectorAsSelector(&p.Spec.PodSelector)
		namespaces := labels.Everything()
		if err == nil && p.Spec.NamespaceSelector != nil {
			namespaces, err = metav1.LabelSelectorAsSelector(p.Spec.NamespaceSelector)
		}
		if err == nil {
			out = append(out, policy{key: "/" + p.Name, namespaces: namespaces, pods: pods, egress: p.Spec.Egress})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

func (c *Cluster) selects(p *policy, pod *corev1.Pod) bool {
	if !p.pods.Matches(labels.Set(pod.Labels)) {
		return false
	}
	if p.namespaces == nil {
		return pod.Namespace == p.namespace
	}
	ns := c.NamespaceLabels(pod.Namespace)
	return ns != nil && p.namespaces.Matches(labels.Set(ns))
}

// Compile returns the rules by node, without their revisions. problems has a
// line for each set of policies that cannot be enforced; their pods are left
// out, and so not restricted.
func (c *Cluster) Compile() (byNode map[string]*Rules, problems []string) {
	byNode = map[string]*Rules{}
	policies := c.guarded()
	if len(policies) == 0 {
		return byNode, nil
	}
	peers := c.peers()
	services := c.services()
	sets := map[string]*RuleSet{}
	for _, pod := range c.Pods {
		// A pod on the node's network is not restricted by a NetworkPolicy.
		if pod.Spec.NodeName == "" || pod.Spec.HostNetwork {
			continue
		}
		var mine []*policy
		var keys []string
		for i := range policies {
			if c.selects(&policies[i], pod) {
				mine = append(mine, &policies[i])
				keys = append(keys, policies[i].key)
			}
		}
		if len(mine) == 0 {
			continue
		}
		// The namespace is part of it: in a cluster-wide policy a peer without
		// a namespace selector means the pod's own.
		key := pod.Namespace + ": " + strings.Join(keys, ", ")
		set, done := sets[key]
		if !done {
			entries, err := c.entries(mine, pod.Namespace, peers, services)
			if err != nil {
				problems = append(problems, key+": "+err.Error())
			} else {
				set = &RuleSet{Key: key, Entries: entries}
			}
			sets[key] = set
		}
		if set == nil {
			continue
		}
		node := byNode[pod.Spec.NodeName]
		if node == nil {
			node = &Rules{}
			byNode[pod.Spec.NodeName] = node
		}
		node.Pods = append(node.Pods, PodRule{UID: string(pod.UID), Set: key, Own: ownAddresses(pod)})
		if !slices.ContainsFunc(node.Sets, func(s RuleSet) bool { return s.Key == key }) {
			node.Sets = append(node.Sets, *set)
		}
	}
	for _, n := range byNode {
		sort.Slice(n.Pods, func(i, j int) bool { return n.Pods[i].UID < n.Pods[j].UID })
		sort.Slice(n.Sets, func(i, j int) bool { return n.Sets[i].Key < n.Sets[j].Key })
	}
	sort.Strings(problems)
	return byNode, problems
}

func parse(ips ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil && !slices.Contains(out, a.Unmap()) {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func podAddresses(pod *corev1.Pod) []netip.Addr {
	ips := []string{pod.Status.PodIP}
	for _, p := range pod.Status.PodIPs {
		ips = append(ips, p.IP)
	}
	return parse(ips...)
}

func ownAddresses(pod *corev1.Pod) []netip.Addr {
	ips := []string{pod.Status.HostIP}
	for _, h := range pod.Status.HostIPs {
		ips = append(ips, h.IP)
	}
	return append(podAddresses(pod), parse(ips...)...)
}

type peer struct {
	pod       *corev1.Pod
	addresses []netip.Addr
}

// peers are the pods a selector can mean: not those on their node's network.
func (c *Cluster) peers() []peer {
	var out []peer
	for _, pod := range c.Pods {
		if a := podAddresses(pod); len(a) > 0 && !pod.Spec.HostNetwork {
			out = append(out, peer{pod, a})
		}
	}
	return out
}

// block is an ipBlock with what is allowed to it.
type block struct {
	cidr   netip.Prefix
	except []netip.Prefix
	ports  []Ports
}

func (b *block) has(p netip.Prefix) bool {
	covers := func(outer netip.Prefix) bool { return outer.Bits() <= p.Bits() && outer.Contains(p.Addr()) }
	return covers(b.cidr) && !slices.ContainsFunc(b.except, covers)
}

type builder struct {
	blocks []block
	// What is allowed to single addresses besides.
	single map[netip.Addr][]Ports
}

func one(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

func (b *builder) of(p netip.Prefix) []Ports {
	var ports []Ports
	for i := range b.blocks {
		if b.blocks[i].has(p) {
			ports = append(ports, b.blocks[i].ports...)
		}
	}
	return ports
}

func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if p.Addr().Is4In6() {
		return p, fmt.Errorf("%s is an IPv4 address written as IPv6", s)
	}
	return p.Masked(), nil
}

var everywhere = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// entries is everything the policies allow together to a pod of namespace. An
// error is anything in them that is not understood: a rule left out would
// refuse what it allows.
func (c *Cluster) entries(policies []*policy, namespace string, peers []peer, services []service) ([]Entry, error) {
	b := builder{single: map[netip.Addr][]Ports{}}
	for _, p := range policies {
		for i := range p.egress {
			if err := c.rule(&b, &p.egress[i], namespace, peers); err != nil {
				return nil, fmt.Errorf("policy %s, egress rule %d: %w", p.key, i+1, err)
			}
		}
	}
	// A Service is allowed where all it leads to is.
	through := map[netip.Addr][]Ports{}
	for i := range services {
		s := &services[i]
		if slices.ContainsFunc(s.leadsTo, func(e endpoint) bool { return !b.allows(e) }) {
			continue
		}
		for _, a := range s.addresses {
			through[a] = append(through[a], Ports{s.protocol, s.port, s.port})
		}
	}
	for a, ports := range through {
		b.single[a] = append(b.single[a], ports...)
	}
	return b.entries()
}

func (c *Cluster) rule(b *builder, r *networkingv1.NetworkPolicyEgressRule, namespace string, peers []peer) error {
	numbered, named, err := splitPorts(r.Ports)
	if err != nil {
		return err
	}
	to := r.To
	var all []*networkingv1.IPBlock
	if len(to) == 0 {
		for _, p := range everywhere {
			all = append(all, &networkingv1.IPBlock{CIDR: p.String()})
		}
	}
	for i := range to {
		if to[i].IPBlock != nil {
			all = append(all, to[i].IPBlock)
			continue
		}
		selects, err := c.selector(&to[i], namespace)
		if err != nil {
			return err
		}
		for _, p := range peers {
			if !selects(p.pod) {
				continue
			}
			if ports := append(named.on(p.pod), numbered...); len(ports) > 0 {
				for _, a := range p.addresses {
					b.single[a] = append(b.single[a], ports...)
				}
			}
		}
	}
	for _, raw := range all {
		cidr, err := parsePrefix(raw.CIDR)
		if err != nil {
			return err
		}
		blk := block{cidr: cidr, ports: numbered}
		for _, e := range raw.Except {
			x, err := parsePrefix(e)
			if err != nil {
				return err
			}
			blk.except = append(blk.except, x)
		}
		b.blocks = append(b.blocks, blk)
		// The name of a port means something on a pod only.
		if len(named) == 0 {
			continue
		}
		for _, p := range peers {
			for _, a := range p.addresses {
				if blk.has(one(a)) {
					b.single[a] = append(b.single[a], named.on(p.pod)...)
				}
			}
		}
	}
	return nil
}

func (c *Cluster) selector(p *networkingv1.NetworkPolicyPeer, namespace string) (func(*corev1.Pod) bool, error) {
	pods := labels.Everything()
	var namespaces labels.Selector
	var err error
	if p.PodSelector != nil {
		if pods, err = metav1.LabelSelectorAsSelector(p.PodSelector); err != nil {
			return nil, err
		}
	}
	if p.NamespaceSelector != nil {
		if namespaces, err = metav1.LabelSelectorAsSelector(p.NamespaceSelector); err != nil {
			return nil, err
		}
	}
	return func(pod *corev1.Pod) bool {
		if namespaces == nil {
			if pod.Namespace != namespace {
				return false
			}
		} else if ns := c.NamespaceLabels(pod.Namespace); ns == nil || !namespaces.Matches(labels.Set(ns)) {
			return false
		}
		return pods.Matches(labels.Set(pod.Labels))
	}, nil
}

func protocol(p *corev1.Protocol) (uint16, error) {
	if p == nil || *p == "" {
		return 6, nil
	}
	switch *p {
	case corev1.ProtocolTCP:
		return 6, nil
	case corev1.ProtocolUDP:
		return 17, nil
	case corev1.ProtocolSCTP:
		return 132, nil
	}
	return 0, fmt.Errorf("protocol %q is not known", *p)
}

// names are ports a rule has by name, each with its protocol.
type names map[string][]uint16

func (n names) on(pod *corev1.Pod) []Ports {
	if len(n) == 0 {
		return nil
	}
	var out []Ports
	containers := pod.Spec.Containers
	// A sidecar listens as well.
	for _, c := range pod.Spec.InitContainers {
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			containers = append(slices.Clone(containers), c)
		}
	}
	for _, c := range containers {
		for i := range c.Ports {
			number, err := protocol(&c.Ports[i].Protocol)
			if err == nil && slices.Contains(n[c.Ports[i].Name], number) {
				port := uint16(c.Ports[i].ContainerPort) // #nosec G115 -- the API server has checked it
				out = append(out, Ports{number, port, port})
			}
		}
	}
	return out
}

func splitPorts(ports []networkingv1.NetworkPolicyPort) ([]Ports, names, error) {
	if len(ports) == 0 {
		return []Ports{anything}, nil, nil
	}
	var numbered []Ports
	named := names{}
	for _, p := range ports {
		number, err := protocol(p.Protocol)
		if err != nil {
			return nil, nil, err
		}
		if p.Port == nil {
			numbered = append(numbered, Ports{number, 0, allPorts})
			continue
		}
		if p.Port.Type == intstr.String {
			named[p.Port.StrVal] = append(named[p.Port.StrVal], number)
			continue
		}
		lo, hi := p.Port.IntVal, p.Port.IntVal
		if p.EndPort != nil {
			hi = *p.EndPort
		}
		if lo < 0 || hi > allPorts || lo > hi {
			return nil, nil, fmt.Errorf("ports %d to %d are not a range", lo, hi)
		}
		numbered = append(numbered, Ports{number, uint16(lo), uint16(hi)}) // #nosec G115 -- checked above
	}
	return numbered, named, nil
}

// merge sorts ports and joins what overlaps or meets.
func merge(ports []Ports) []Ports {
	if slices.Contains(ports, anything) {
		return []Ports{anything}
	}
	ports = slices.Clone(ports)
	slices.SortFunc(ports, func(a, b Ports) int { return slices.Compare(a[:], b[:]) })
	out := []Ports{}
	for _, p := range ports {
		if n := len(out); n > 0 && out[n-1][0] == p[0] && int(p[1]) <= int(out[n-1][2])+1 {
			out[n-1][2] = max(out[n-1][2], p[2])
			continue
		}
		out = append(out, p)
	}
	return out
}

func (b *builder) entries() ([]Entry, error) {
	bounds := map[netip.Prefix]bool{}
	for i := range b.blocks {
		bounds[b.blocks[i].cidr] = true
		for _, e := range b.blocks[i].except {
			bounds[e] = true
		}
	}
	// The kernel has IPv4 as ::ffff:a.b.c.d, which is in the widest IPv6
	// prefixes. They do not mean it.
	for p := range bounds {
		if p.Addr().Is6() && p.Contains(netip.MustParseAddr("::ffff:0:0")) {
			bounds[everywhere[0]] = true
			break
		}
	}
	out := []Entry{}
	add := func(p netip.Prefix, ports []Ports) error {
		if len(ports) > maxPorts {
			return fmt.Errorf("%d separate port ranges for %s, over the %d that can be enforced", len(ports), p, maxPorts)
		}
		out = append(out, Entry{CIDR: p, Ports: ports})
		return nil
	}
	for p := range bounds {
		ports := b.of(p)
		if p.IsSingleIP() {
			ports = append(ports, b.single[p.Addr()]...)
		}
		if err := add(p, merge(ports)); err != nil {
			return nil, err
		}
	}
	for a, own := range b.single {
		p := one(a)
		around := merge(b.of(p))
		all := merge(append(slices.Clone(around), own...))
		if bounds[p] || slices.Equal(all, around) {
			continue
		}
		if err := add(p, all); err != nil {
			return nil, err
		}
	}
	if len(out) > maxEntries {
		return nil, fmt.Errorf("%d addresses, over the %d that can be enforced; use ipBlock for what they have in common", len(out), maxEntries)
	}
	slices.SortFunc(out, func(x, y Entry) int {
		if c := x.CIDR.Addr().Compare(y.CIDR.Addr()); c != 0 {
			return c
		}
		return x.CIDR.Bits() - y.CIDR.Bits()
	})
	return out, nil
}

type endpoint struct {
	address  netip.Addr
	protocol uint16
	port     uint16
}

func (b *builder) allows(e endpoint) bool {
	ports := append(b.of(one(e.address)), b.single[e.address]...)
	return slices.ContainsFunc(ports, func(p Ports) bool {
		return (p[0] == 0 || p[0] == e.protocol) && e.port >= p[1] && e.port <= p[2]
	})
}

// service is one port of a Service.
type service struct {
	addresses []netip.Addr
	protocol  uint16
	port      uint16
	// None: there is nothing behind it that would answer.
	leadsTo []endpoint
}

// services by address family, as each has endpoints of its own.
func (c *Cluster) services() []service {
	slicesOf := map[string][]*discoveryv1.EndpointSlice{}
	for _, s := range c.EndpointSlices {
		key := s.Namespace + "/" + s.Labels[discoveryv1.LabelServiceName]
		slicesOf[key] = append(slicesOf[key], s)
	}
	var out []service
	for _, svc := range c.Services {
		if svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		ips := append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...)
		ips = append(ips, svc.Spec.ExternalIPs...)
		for _, i := range svc.Status.LoadBalancer.Ingress {
			ips = append(ips, i.IP)
		}
		addresses := parse(ips...)
		for _, family := range []discoveryv1.AddressType{discoveryv1.AddressTypeIPv4, discoveryv1.AddressTypeIPv6} {
			var here []netip.Addr
			for _, a := range addresses {
				if a.Is4() == (family == discoveryv1.AddressTypeIPv4) {
					here = append(here, a)
				}
			}
			if len(here) == 0 {
				continue
			}
			for i := range svc.Spec.Ports {
				p := &svc.Spec.Ports[i]
				number, err := protocol(&p.Protocol)
				if err != nil {
					continue
				}
				s := service{addresses: here, protocol: number, port: uint16(p.Port)} // #nosec G115 -- the API server has checked it
				for _, es := range slicesOf[svc.Namespace+"/"+svc.Name] {
					if es.AddressType == family {
						s.leadsTo = append(s.leadsTo, endpoints(es, p.Name, number)...)
					}
				}
				out = append(out, s)
			}
		}
	}
	return out
}

func endpoints(es *discoveryv1.EndpointSlice, name string, number uint16) []endpoint {
	var out []endpoint
	for _, p := range es.Ports {
		if n, err := protocol(p.Protocol); err != nil || n != number || p.Port == nil || (p.Name != nil && *p.Name != name) || (p.Name == nil && name != "") {
			continue
		}
		for _, e := range es.Endpoints {
			on := func(b *bool) bool { return b != nil && *b }
			// One that is shutting down is still sent to when no other is left.
			if e.Conditions.Ready != nil && !*e.Conditions.Ready && !on(e.Conditions.Serving) {
				continue
			}
			for _, a := range parse(e.Addresses...) {
				out = append(out, endpoint{a, number, uint16(*p.Port)}) // #nosec G115 -- the API server has checked it
			}
		}
	}
	return out
}
