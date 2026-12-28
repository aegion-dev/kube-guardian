// Package netpolicyinventory reports to the broker, for every running pod,
// whether an applied network policy restricts its ingress and its egress.
//
// It reads networking.k8s.io NetworkPolicies and Cilium's two policy kinds.
// Whatever it cannot read or evaluate makes a pod "unknown" where it would
// otherwise be "open": the absence of a policy is only reported when it is
// certain. It says nothing about whether the CNI enforces the policies.
package netpolicyinventory

import (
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
	// Unknown: nothing that was read restricts it, but something unread may.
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

// effect is what one policy does to one direction of a pod it selects.
type effect int

const (
	none      effect = iota
	restricts        // default deny, with rules narrower than everything
	allowsAll        // a rule lets everything through
	unclear          // the policy may select the pod, or could not be read
)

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
	var restricted, all, maybe []string
	for _, p := range e.policies {
		eff := dir(p)
		if eff == none || (p.namespace != "" && p.namespace != pod.Namespace) {
			continue
		}
		match, ok := p.selects(pod)
		switch {
		case !ok, match && eff == unclear:
			maybe = append(maybe, p.name)
		case !match:
		case eff == allowsAll:
			all = append(all, p.name)
		default:
			restricted = append(restricted, p.name)
		}
	}
	// Allows add up across policies, so one that allows everything undoes the
	// others, and one that could not be read might.
	switch {
	case len(all) > 0:
		s.Policies, s.Reason = all, "a policy allows everything"
	case len(maybe) > 0:
		s.State, s.Policies, s.Reason = Unknown, maybe, "a policy could not be evaluated"
	case len(restricted) > 0:
		s.State, s.Policies, s.Reason = Restricted, restricted, ""
	case len(e.unread) > 0:
		s.State, s.Reason = Unknown, "no policy that was read selects it, and these are not read: "+strings.Join(e.unread, ", ")
	}
	sort.Strings(s.Policies)
	if len(s.Policies) > maxPolicies {
		s.Policies = s.Policies[:maxPolicies]
	}
	return s
}

// anywhere reports a CIDR that covers every address of its family.
func anywhere(cidr string) bool { return cidr == "0.0.0.0/0" || cidr == "::/0" }

func fromNetworkPolicy(np *networkingv1.NetworkPolicy) policy {
	open := func(peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) bool {
		return len(ports) == 0 && (len(peers) == 0 || slices.ContainsFunc(peers, func(p networkingv1.NetworkPolicyPeer) bool {
			return p.IPBlock != nil && anywhere(p.IPBlock.CIDR) && len(p.IPBlock.Except) == 0
		}))
	}
	p := policy{name: "NetworkPolicy/" + np.Name, namespace: np.Namespace}
	if policycoverage.GovernsDirection(np, policycoverage.Ingress) {
		p.ingress = restricts
		for _, r := range np.Spec.Ingress {
			if open(r.From, r.Ports) {
				p.ingress = allowsAll
			}
		}
	}
	if policycoverage.GovernsDirection(np, policycoverage.Egress) {
		p.egress = restricts
		for _, r := range np.Spec.Egress {
			if open(r.To, r.Ports) {
				p.egress = allowsAll
			}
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
