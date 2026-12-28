// Package netpolicyinventory reports to the broker, for every running pod,
// whether an applied network policy restricts its ingress and its egress.
//
// It reads networking.k8s.io NetworkPolicies and Cilium's two policy kinds.
// Whatever it cannot read or evaluate makes a pod "unknown": "restricted" and
// "open" are only reported when they are certain. It says nothing about whether the CNI enforces the policies.
package netpolicyinventory

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/kguardian-dev/kguardian/evaluator/pkg/policycoverage"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

const (
	// Restricted: a policy selects the pod, and none allows everything.
	Restricted = "restricted"
	// Open: no policy restricts the direction.
	Open = "open"
	// Unknown: something that was not read or evaluated may change the answer.
	Unknown = "unknown"
)

// maxPolicies bounds the policy names listed per pod and direction.
const maxPolicies = 10

// Side is one direction of a pod.
type Side struct {
	State string `json:"state"`
	// Policies that select the pod, as "Kind/name".
	Policies []string `json:"policies"`
	// Reason says why the state is open or unknown.
	Reason string `json:"reason"`
}

// effect is what one policy does to one direction of a pod it selects. The
// parts add up across the policies that select a pod.
type effect struct {
	// restricts: default deny, so only what is allowed gets through.
	restricts bool
	// denies: an explicit deny rule, which wins over any allow.
	denies bool
	// all, cluster and world: everything, everything in the cluster, or
	// everything outside it is allowed on every port.
	all, cluster, world bool
	// unclear: the policy could not be read.
	unclear bool
}

// policy is one applied policy of any kind.
type policy struct {
	name      string
	namespace string // "" = the whole cluster
	selects   func(*corev1.Pod) (match, ok bool)
	ingress   effect
	egress    effect
}

// Evaluator holds the policies of one pass.
type Evaluator struct {
	policies []policy
	// unread names policy engines whose policies are not evaluated.
	unread []string
}

func (e *Evaluator) sides(pod *corev1.Pod) (ingress, egress Side) {
	if pod.Spec.HostNetwork {
		s := Side{State: Open, Policies: []string{}, Reason: "the pod uses the node's network, which policies do not cover"}
		return s, s
	}
	return e.side(pod, func(p policy) effect { return p.ingress }), e.side(pod, func(p policy) effect { return p.egress })
}

func (e *Evaluator) side(pod *corev1.Pod, dir func(policy) effect) Side {
	s := Side{State: Open, Policies: []string{}, Reason: "no policy selects it"}
	var sum effect
	var maybe []string
	for _, p := range e.policies {
		eff := dir(p)
		if eff == (effect{}) || (p.namespace != "" && p.namespace != pod.Namespace) {
			continue
		}
		match, ok := p.selects(pod)
		if !ok || (match && eff.unclear) {
			maybe = append(maybe, p.name)
			continue
		}
		if !match {
			continue
		}
		s.Policies = append(s.Policies, p.name)
		sum.restricts = sum.restricts || eff.restricts
		sum.denies = sum.denies || eff.denies
		sum.all = sum.all || eff.all
		sum.cluster = sum.cluster || eff.cluster
		sum.world = sum.world || eff.world
	}
	open := sum.all || (sum.cluster && sum.world)
	switch {
	case len(e.unread) > 0:
		// Another engine's policies can allow or deny before these are looked
		// at, so nothing is certain.
		s.State, s.Reason = Unknown, "the cluster also has policies that are not read: "+strings.Join(e.unread, ", ")
	case len(maybe) > 0:
		s.State, s.Policies, s.Reason = Unknown, append(s.Policies, maybe...), "a policy could not be evaluated"
	case sum.denies && (open || !sum.restricts):
		s.State, s.Reason = Unknown, "everything is allowed except what deny rules block, and those are not judged"
	case open:
		s.Reason = "the policies that select it allow everything"
	case sum.restricts:
		s.State, s.Reason = Restricted, ""
	}
	sort.Strings(s.Policies)
	s.Policies = slices.Compact(s.Policies)
	if len(s.Policies) > maxPolicies {
		s.Policies = s.Policies[:maxPolicies]
	}
	return s
}

// everyAddress reports whether the CIDRs together cover every IPv4 or every
// IPv6 address: 0.0.0.0/0, or for example 0.0.0.0/1 with 128.0.0.0/1.
func everyAddress(cidrs []string) bool {
	var set []netip.Prefix
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			set = append(set, p.Masked())
		} else if a, err := netip.ParseAddr(c); err == nil {
			set = append(set, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return covers(set, netip.PrefixFrom(netip.IPv4Unspecified(), 0)) ||
		covers(set, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
}

func covers(set []netip.Prefix, p netip.Prefix) bool {
	// Only prefixes inside p, or around it, can help to cover it.
	var near []netip.Prefix
	for _, s := range set {
		if s.Bits() <= p.Bits() && s.Contains(p.Addr()) {
			return true
		}
		if s.Overlaps(p) {
			near = append(near, s)
		}
	}
	if len(near) < 2 {
		return false
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	hi, _ := netip.AddrFromSlice(b)
	return covers(near, low) && covers(near, netip.PrefixFrom(hi, p.Bits()+1))
}

// everyPort reports whether the ports cover all of TCP and all of UDP. None
// listed means every port.
func everyPort(ports []networkingv1.NetworkPolicyPort) bool {
	whole := map[corev1.Protocol]bool{}
	for _, p := range ports {
		proto := corev1.ProtocolTCP
		if p.Protocol != nil {
			proto = *p.Protocol
		}
		if p.Port == nil || (p.Port.StrVal == "" && p.Port.IntVal <= 1 && p.EndPort != nil && *p.EndPort >= 65535) {
			whole[proto] = true
		}
	}
	return len(ports) == 0 || (whole[corev1.ProtocolTCP] && whole[corev1.ProtocolUDP])
}

func fromNetworkPolicy(np *networkingv1.NetworkPolicy) policy {
	var cidrs [2][]string
	add := func(e *effect, dir int, peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) {
		if !everyPort(ports) {
			return
		}
		e.all = e.all || len(peers) == 0
		for _, p := range peers {
			if p.IPBlock != nil && len(p.IPBlock.Except) == 0 {
				cidrs[dir] = append(cidrs[dir], p.IPBlock.CIDR)
			}
		}
		e.all = e.all || everyAddress(cidrs[dir])
	}
	p := policy{name: "NetworkPolicy/" + np.Name, namespace: np.Namespace}
	if policycoverage.GovernsDirection(np, policycoverage.Ingress) {
		p.ingress.restricts = true
		for _, r := range np.Spec.Ingress {
			add(&p.ingress, 0, r.From, r.Ports)
		}
	}
	if policycoverage.GovernsDirection(np, policycoverage.Egress) {
		p.egress.restricts = true
		for _, r := range np.Spec.Egress {
			add(&p.egress, 1, r.To, r.Ports)
		}
	}
	sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
	p.selects = func(pod *corev1.Pod) (bool, bool) {
		if err != nil {
			return false, false
		}
		return sel.Matches(labels.Set(pod.Labels)), true
	}
	return p
}
