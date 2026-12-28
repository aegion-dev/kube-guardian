// Package netpolicyinventory reports to the broker, for every running pod,
// whether an applied network policy restricts its ingress and its egress.
//
// It reads networking.k8s.io NetworkPolicies and Cilium's two policy kinds.
// Whatever it cannot read or evaluate makes a pod "unknown": "restricted" and
// "open" are only reported when they are certain. It says nothing about whether the CNI enforces the policies.
package netpolicyinventory

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kguardian-dev/kguardian/evaluator/pkg/policycoverage"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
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
	allows []allow
	// unclear: the policy could not be read.
	unclear bool
}

func (e effect) none() bool { return !e.restricts && !e.denies && !e.unclear && len(e.allows) == 0 }

// policy is one applied policy of any kind.
type policy struct {
	name      string
	namespace string // "" = the whole cluster
	selects   func(*corev1.Pod) (match, ok bool)
	ingress   effect
	egress    effect
	// ciliumDiffers: Cilium does not see a label its selector uses.
	ciliumDiffers bool
}

// Evaluator holds the policies of one pass.
type Evaluator struct {
	policies []policy
	// unread names policy engines whose policies are not evaluated.
	unread []string
	// cilium: Cilium is installed, and may be what applies NetworkPolicies.
	cilium bool
	// managed are the pods Cilium manages, as namespace/name.
	managed map[string]bool
	// seen keeps answers: pods selected by the same policies share one.
	seen map[string]level
}

func (e *Evaluator) sides(pod *corev1.Pod) (ingress, egress Side) {
	if pod.Spec.HostNetwork {
		s := Side{State: Open, Policies: []string{}, Reason: "the pod uses the node's network, which policies do not cover"}
		return s, s
	}
	return e.side(pod, "in", func(p policy) effect { return p.ingress }), e.side(pod, "out", func(p policy) effect { return p.egress })
}

func (e *Evaluator) side(pod *corev1.Pod, name string, dir func(policy) effect) Side {
	key := name + " "
	s := Side{State: Open, Policies: []string{}, Reason: "no policy selects it"}
	var sum effect
	var unsure []string
	for i, p := range e.policies {
		eff := dir(p)
		if eff.none() || (p.namespace != "" && p.namespace != pod.Namespace) {
			continue
		}
		match, ok := p.selects(pod)
		if !ok || (match && eff.unclear) || (e.cilium && p.ciliumDiffers) {
			unsure = append(unsure, p.name)
			continue
		}
		if !match {
			continue
		}
		s.Policies = append(s.Policies, p.name)
		sum.restricts = sum.restricts || eff.restricts
		sum.denies = sum.denies || eff.denies
		sum.allows = append(sum.allows, eff.allows...)
		key += fmt.Sprint(i, " ")
	}
	open := yes // nothing is denied by default
	if sum.restricts {
		v4, v6 := families(pod)
		key += fmt.Sprint(v4, v6)
		var done bool
		if open, done = e.seen[key]; !done {
			open = everything(sum.allows, v4, v6, e.cilium)
			if e.seen == nil {
				e.seen = map[string]level{}
			}
			e.seen[key] = open
		}
	}
	switch {
	case len(e.unread) > 0:
		// Another engine's policies can allow or deny before these are looked
		// at, so nothing is certain.
		s.State, s.Reason = Unknown, "the cluster also has policies that are not read: "+strings.Join(e.unread, ", ")
	case len(unsure) > 0:
		s.State, s.Policies, s.Reason = Unknown, append(s.Policies, unsure...), "a policy could not be evaluated"
	case sum.denies && open != no:
		s.State, s.Reason = Unknown, "everything may be allowed except what deny rules block, and those are not judged"
	case open == maybe:
		s.State, s.Reason = Unknown, "the policies that select it may allow everything"
	case open == no:
		s.State, s.Reason = Restricted, ""
	case sum.restricts:
		s.Reason = "the policies that select it allow everything"
	case len(s.Policies) > 0:
		s.Reason = "the policies that select it do not deny by default"
	}
	sort.Strings(s.Policies)
	s.Policies = slices.Compact(s.Policies)
	if len(s.Policies) > maxPolicies {
		s.Policies = s.Policies[:maxPolicies]
	}
	return s
}

// npAllow is one rule of a NetworkPolicy.
func npAllow(peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) allow {
	a := allow{podBlocks: true}
	if len(peers) == 0 {
		a.cluster, a.world = yes, yes
	}
	empty := func(s *metav1.LabelSelector) bool { return len(s.MatchLabels)+len(s.MatchExpressions) == 0 }
	for _, p := range peers {
		if p.IPBlock != nil {
			a.add(p.IPBlock.CIDR, p.IPBlock.Except)
		}
		if p.NamespaceSelector != nil && empty(p.NamespaceSelector) && (p.PodSelector == nil || empty(p.PodSelector)) {
			a.cluster = max(a.cluster, maybe) // every pod, but not the nodes
		}
	}
	if len(ports) == 0 {
		a.ports = everyPort()
	}
	for _, p := range ports {
		proto := corev1.ProtocolTCP
		if p.Protocol != nil {
			proto = *p.Protocol
		}
		switch {
		case p.Port == nil:
			a.ports = append(a.ports, whole(proto)...)
		case p.Port.Type == intstr.Int:
			s := span{proto, int(p.Port.IntVal), int(p.Port.IntVal)}
			if p.EndPort != nil {
				s.to = int(*p.EndPort)
			}
			a.ports = append(a.ports, s)
		default:
			a.named = append(a.named, proto)
		}
	}
	return a
}

func fromNetworkPolicy(np *networkingv1.NetworkPolicy) policy {
	p := policy{name: "NetworkPolicy/" + np.Name, namespace: np.Namespace}
	if policycoverage.GovernsDirection(np, policycoverage.Ingress) {
		p.ingress.restricts = true
		for _, r := range np.Spec.Ingress {
			p.ingress.allows = append(p.ingress.allows, npAllow(r.From, r.Ports))
		}
	}
	if policycoverage.GovernsDirection(np, policycoverage.Egress) {
		p.egress.restricts = true
		for _, r := range np.Spec.Egress {
			p.egress.allows = append(p.egress.allows, npAllow(r.To, r.Ports))
		}
	}
	for k := range np.Spec.PodSelector.MatchLabels {
		p.ciliumDiffers = p.ciliumDiffers || ignored(k)
	}
	for _, e := range np.Spec.PodSelector.MatchExpressions {
		p.ciliumDiffers = p.ciliumDiffers || ignored(e.Key)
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
