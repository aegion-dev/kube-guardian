package netpolicyinventory

import (
	"encoding/json"
	"errors"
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
	broken := policy{name: name, namespace: ns, ingress: effect{unclear: true}, egress: effect{unclear: true},
		selects: func(*corev1.Pod) (bool, bool) { return false, false }}
	raw, err := u.MarshalJSON()
	if err != nil {
		return []policy{broken}
	}
	var o struct {
		Spec  *ciliumSpec  `json:"spec"`
		Specs []ciliumSpec `json:"specs"`
		// Status is what Cilium made of it.
		Status struct {
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return []policy{broken}
	}
	specs := o.Specs
	if o.Spec != nil {
		specs = append(specs, *o.Spec)
	}
	// Cilium rejects an object as a whole, and may still apply its last valid
	// version. A namespaced policy cannot select nodes.
	rejected := false
	for _, c := range o.Status.Conditions {
		rejected = rejected || (c.Type == "Valid" && c.Status == "False")
	}
	for _, s := range specs {
		rejected = rejected || (ns != "" && s.NodeSelector != nil)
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
			ingress: ciliumEffect(s.EnableDefaultDeny.Ingress, s.Ingress, s.IngressDeny, "from", ns == ""),
			egress:  ciliumEffect(s.EnableDefaultDeny.Egress, s.Egress, s.EgressDeny, "to", ns == ""),
		}
		if rejected {
			p.ingress, p.egress = effect{unclear: true}, effect{unclear: true}
		}
		sel, supported := ciliumSelector(s.EndpointSelector, ns)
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
// kind, unless enableDefaultDeny turns that off. The flag does nothing without
// a rule. An empty rule matches no peer and so allows nothing.
func ciliumEffect(deny *bool, allow, denied []map[string]json.RawMessage, dir string, clusterwide bool) effect {
	e := effect{
		restricts: len(allow)+len(denied) > 0 && (deny == nil || *deny),
		denies:    len(denied) > 0,
	}
	var cidrs []string
	for _, rule := range allow {
		// Cilium rejects a rule that names peers in two ways.
		kinds := 0
		for _, k := range []string{"Endpoints", "Entities", "CIDR", "CIDRSet", "Groups", "Nodes", "Services", "FQDNs"} {
			if filled(rule[dir+k]) {
				kinds++
			}
		}
		if kinds > 1 || filled(rule[dir+"Requires"]) {
			return effect{unclear: true}
		}
		every, err := ciliumEveryPort(rule)
		if err != nil {
			return effect{unclear: true}
		}
		if !every {
			continue
		}
		var peers struct {
			endpoints []metav1.LabelSelector
			entities  []string
			cidr      []string
			cidrSet   []struct {
				CIDR   string   `json:"cidr"`
				Except []string `json:"except"`
			}
			fqdns []struct {
				MatchPattern string `json:"matchPattern"`
			}
		}
		for k, v := range map[string]any{
			"Endpoints": &peers.endpoints, "Entities": &peers.entities, "CIDR": &peers.cidr,
			"CIDRSet": &peers.cidrSet, "FQDNs": &peers.fqdns,
		} {
			if raw := rule[dir+k]; filled(raw) && json.Unmarshal(raw, v) != nil {
				return effect{unclear: true}
			}
		}
		for _, x := range peers.entities {
			e.all = e.all || x == "all"
			e.cluster = e.cluster || x == "cluster"
			e.world = e.world || x == "world"
		}
		for _, x := range peers.endpoints {
			// {} is the policy's own namespace, or every pod if clusterwide.
			e.cluster = e.cluster || (clusterwide && len(x.MatchLabels)+len(x.MatchExpressions) == 0)
		}
		for _, x := range peers.fqdns {
			e.world = e.world || strings.Trim(x.MatchPattern, "*") == "" && x.MatchPattern != ""
		}
		cidrs = append(cidrs, peers.cidr...)
		for _, x := range peers.cidrSet {
			if len(x.Except) == 0 {
				cidrs = append(cidrs, x.CIDR)
			}
		}
	}
	// To Cilium an any-address CIDR is the world, not the cluster's own pods.
	e.world = e.world || everyAddress(cidrs)
	return e
}

// filled reports a list or object that is there and not empty.
func filled(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null", "[]", "{}":
		return false
	}
	return true
}

// ciliumEveryPort reports a rule not narrowed by port, ICMP type or
// authentication. An error when that cannot be told.
func ciliumEveryPort(rule map[string]json.RawMessage) (bool, error) {
	var auth struct {
		Mode string `json:"mode"`
	}
	if raw := rule["authentication"]; filled(raw) {
		if err := json.Unmarshal(raw, &auth); err != nil {
			return false, err
		}
	}
	if filled(rule["icmps"]) || (auth.Mode != "" && auth.Mode != "disabled") {
		return false, nil
	}
	if !filled(rule["toPorts"]) {
		return true, nil
	}
	var to []struct {
		Ports []struct {
			Port     string `json:"port"`
			EndPort  int    `json:"endPort"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
		Rules json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(rule["toPorts"], &to); err != nil {
		return false, err
	}
	whole := map[string]bool{}
	for _, t := range to {
		if len(t.Ports) == 0 {
			return false, errors.New("toPorts without ports")
		}
		if filled(t.Rules) {
			continue // narrowed further at layer 7
		}
		for _, p := range t.Ports {
			if p.Port == "0" || (p.Port == "1" && p.EndPort >= 65535) {
				whole[strings.ToUpper(p.Protocol)] = true
			}
		}
	}
	return whole[""] || whole["ANY"] || (whole["TCP"] && whole["UDP"]), nil
}

const (
	ciliumNamespaceLabels = "io.cilium.k8s.namespace.labels."
	ciliumNamespace       = "io.kubernetes.pod.namespace"
	// Stands for the "reserved:" source, which no ordinary pod has.
	reserved = "reserved.invalid/"
)

// derived reports label keys Cilium fills in itself: one a pod carries under
// such a name is dropped, or any pod could claim another namespace's labels.
func derived(key string) bool {
	return strings.HasPrefix(key, "io.cilium.k8s.") || strings.HasPrefix(key, "io.kubernetes.") || strings.HasPrefix(key, reserved)
}

// ignored reports pod labels Cilium leaves out of a pod's identity by default
// (pkg/labelsfilter), so that a policy selecting on one matches nothing. The
// list can be configured, so such a selector is unknown rather than no match.
func ignored(key string) bool {
	for _, p := range []string{
		"kubernetes.io", "k8s.io", "statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index",
		"batch.kubernetes.io/job-completion-index", "batch.kubernetes.io/controller-uid",
		"pod-template-generation", "pod-template-hash", "controller-revision-hash", "controller-uid",
		"annotation", "etcd_node",
	} {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return strings.Contains(key, "beta.kubernetes.io")
}

// ciliumSelector turns an endpointSelector into a plain one over
// ciliumLabels. False when it uses a label this package cannot know. ns is the
// policy's namespace, "" when it is clusterwide.
func ciliumSelector(in *metav1.LabelSelector, ns string) (labels.Selector, bool) {
	ok := true
	key := func(k string) string {
		if source, rest, found := strings.Cut(k, ":"); found {
			switch source {
			case "k8s", "any":
			case "reserved":
				return reserved + rest
			default:
				ok = false
			}
			k = rest
		}
		if k == "io.cilium.k8s.policy.cluster" || ignored(k) {
			ok = false
		}
		return k
	}
	out := metav1.LabelSelector{MatchLabels: map[string]string{}}
	for k, v := range in.MatchLabels {
		out.MatchLabels[key(k)] = v
	}
	if ns != "" {
		// Cilium puts the policy's own namespace over whatever it names.
		out.MatchLabels[ciliumNamespace] = ns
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
		if !derived(k) {
			set[k] = v
		}
	}
	set[ciliumNamespace] = pod.Namespace
	set["io.cilium.k8s.policy.serviceaccount"] = pod.Spec.ServiceAccountName
	for k, v := range ns {
		set[ciliumNamespaceLabels+k] = v
	}
	return set, ns != nil
}
