package netpolicyinventory

import (
	"encoding/json"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

// The parts of a Cilium rule that decide default deny and "allows everything".
type ciliumSpec struct {
	EndpointSelector  *metav1.LabelSelector `json:"endpointSelector"`
	NodeSelector      *metav1.LabelSelector `json:"nodeSelector"`
	EnableDefaultDeny struct {
		Ingress *bool `json:"ingress"`
		Egress  *bool `json:"egress"`
	} `json:"enableDefaultDeny"`
	Ingress     []map[string]json.RawMessage `json:"ingress"`
	IngressDeny []map[string]json.RawMessage `json:"ingressDeny"`
	Egress      []map[string]json.RawMessage `json:"egress"`
	EgressDeny  []map[string]json.RawMessage `json:"egressDeny"`
}

// fromCilium reads a CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy,
// one policy per spec. nsLabels gives a namespace's labels, nil when unknown.
func fromCilium(u *unstructured.Unstructured, nsLabels func(string) map[string]string) []policy {
	name, ns := u.GetKind()+"/"+u.GetName(), u.GetNamespace()
	broken := policy{name: name, namespace: ns, ingress: unclear, egress: unclear,
		selects: func(*corev1.Pod) (bool, bool) { return false, false }}
	raw, err := u.MarshalJSON()
	if err != nil {
		return []policy{broken}
	}
	var o struct {
		Spec  *ciliumSpec  `json:"spec"`
		Specs []ciliumSpec `json:"specs"`
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return []policy{broken}
	}
	specs := o.Specs
	if o.Spec != nil {
		specs = append(specs, *o.Spec)
	}
	var out []policy
	for _, s := range specs {
		if s.NodeSelector != nil {
			continue // host firewall: applies to nodes
		}
		if s.EndpointSelector == nil {
			out = append(out, broken)
			continue
		}
		p := policy{
			name: name, namespace: ns,
			ingress: ciliumEffect(s.EnableDefaultDeny.Ingress, s.Ingress, s.IngressDeny, "from"),
			egress:  ciliumEffect(s.EnableDefaultDeny.Egress, s.Egress, s.EgressDeny, "to"),
		}
		sel, supported := ciliumSelector(s.EndpointSelector)
		p.selects = func(pod *corev1.Pod) (bool, bool) {
			set, known := ciliumLabels(pod, nsLabels(pod.Namespace))
			if !supported || !known {
				return false, false
			}
			return sel.Matches(set), true
		}
		out = append(out, p)
	}
	return out
}

// ciliumEffect: a direction is denied by default once it has a rule of any
// kind, unless enableDefaultDeny says otherwise. An empty rule matches no peer
// and so allows nothing; allowing everything takes the entity "all" or an
// any-address CIDR, on every port.
func ciliumEffect(deny *bool, allow, denied []map[string]json.RawMessage, dir string) effect {
	open := slices.ContainsFunc(allow, func(rule map[string]json.RawMessage) bool {
		for key := range rule {
			if key == "toPorts" || key == "icmps" || key == "authentication" {
				return false
			}
		}
		var entities, cidrs []string
		if json.Unmarshal(rule[dir+"Entities"], &entities) == nil && slices.Contains(entities, "all") {
			return true
		}
		return json.Unmarshal(rule[dir+"CIDR"], &cidrs) == nil && slices.ContainsFunc(cidrs, anywhere)
	})
	isolates := len(allow)+len(denied) > 0
	if deny != nil {
		isolates = *deny
	}
	switch {
	case open:
		return allowsAll
	case isolates:
		return restricts
	}
	return none
}

const ciliumNamespaceLabels = "io.cilium.k8s.namespace.labels."

// ciliumSelector turns an endpointSelector into a plain one over
// ciliumLabels. False when it uses a label this package cannot know.
func ciliumSelector(in *metav1.LabelSelector) (labels.Selector, bool) {
	ok := true
	key := func(k string) string {
		if source, rest, found := strings.Cut(k, ":"); found {
			if source != "k8s" && source != "any" {
				ok = false
			}
			k = rest
		}
		if k == "io.cilium.k8s.policy.cluster" {
			ok = false
		}
		return k
	}
	out := metav1.LabelSelector{MatchLabels: map[string]string{}}
	for k, v := range in.MatchLabels {
		out.MatchLabels[key(k)] = v
	}
	for _, e := range in.MatchExpressions {
		e.Key = key(e.Key)
		out.MatchExpressions = append(out.MatchExpressions, e)
	}
	if !ok {
		return nil, false
	}
	sel, err := metav1.LabelSelectorAsSelector(&out)
	return sel, err == nil
}

func ciliumLabels(pod *corev1.Pod, ns map[string]string) (labels.Set, bool) {
	set := labels.Set{}
	for k, v := range pod.Labels {
		set[k] = v
	}
	set["io.kubernetes.pod.namespace"] = pod.Namespace
	set["io.cilium.k8s.policy.serviceaccount"] = pod.Spec.ServiceAccountName
	for k, v := range ns {
		set[ciliumNamespaceLabels+k] = v
	}
	return set, ns != nil
}
