package netpolicyinventory

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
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
		rules := slices.Concat(s.Ingress, s.IngressDeny, s.Egress, s.EgressDeny)
		rejected = rejected || (ns != "" && s.NodeSelector != nil) || len(rules) == 0 || slices.ContainsFunc(rules, invalid)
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

var ciliumPeers = []string{"Endpoints", "Entities", "CIDR", "CIDRSet", "Groups", "Nodes", "Services", "FQDNs"}

// invalid: Cilium rejects a rule that names its peers in two ways, or has both
// ICMP types and ports.
func invalid(rule map[string]json.RawMessage) bool {
	n := 0
	for _, k := range ciliumPeers {
		if filled(rule["from"+k]) || filled(rule["to"+k]) {
			n++
		}
	}
	return n > 1 || (filled(rule["icmps"]) && filled(rule["toPorts"]))
}

// ciliumEffect: a direction is denied by default once it has a rule of any
// kind, unless enableDefaultDeny turns that off. The flag does nothing without
// a rule.
func ciliumEffect(deny *bool, rules, denied []map[string]json.RawMessage, dir string, clusterwide bool) effect {
	e := effect{
		restricts: len(rules)+len(denied) > 0 && (deny == nil || *deny),
		denies:    len(denied) > 0,
	}
	for _, rule := range rules {
		a, err := ciliumAllow(rule, dir, clusterwide)
		if err != nil {
			return effect{unclear: true}
		}
		e.allows = append(e.allows, a)
	}
	return e
}

// Entities that are a part of the cluster, or nothing.
var narrowEntities = []string{"host", "remote-node", "kube-apiserver", "ingress", "health", "init", "unmanaged", "none"}

func ciliumAllow(rule map[string]json.RawMessage, dir string, clusterwide bool) (allow, error) {
	var a allow
	if filled(rule[dir+"Requires"]) {
		return a, errors.New("requires is not evaluated")
	}
	var err error
	if a.ports, a.named, err = ciliumPorts(rule); err != nil {
		return a, err
	}
	var endpoints []metav1.LabelSelector
	var entities, cidrs []string
	var sets []struct {
		CIDR   string   `json:"cidr"`
		Except []string `json:"except"`
	}
	var names []struct {
		MatchPattern string `json:"matchPattern"`
	}
	for k, v := range map[string]any{"Endpoints": &endpoints, "Entities": &entities, "CIDR": &cidrs, "CIDRSet": &sets, "FQDNs": &names} {
		if raw := rule[dir+k]; filled(raw) {
			if err := json.Unmarshal(raw, v); err != nil {
				return a, err
			}
		}
	}
	// A rule with ports and no peers is for every peer. An empty rule, or an
	// empty list of peers, is for none.
	named := slices.ContainsFunc(ciliumPeers, func(k string) bool {
		raw, ok := rule[dir+k]
		return ok && string(raw) != "null"
	})
	if !named && filled(rule["toPorts"]) {
		a.cluster, a.world = yes, yes
	}
	for _, x := range entities {
		switch {
		case x == "all":
			a.cluster, a.world = yes, yes
		case x == "cluster":
			a.cluster = yes
		case x == "world":
			a.world = yes
		case x == "world-ipv4":
			cidrs = append(cidrs, "0.0.0.0/0")
		case x == "world-ipv6":
			cidrs = append(cidrs, "::/0")
		case !slices.Contains(narrowEntities, x):
			return a, errors.New("unknown entity")
		}
	}
	for _, x := range endpoints {
		if everyPod(x, clusterwide) {
			a.cluster = max(a.cluster, maybe) // not the nodes
		}
	}
	for _, x := range names {
		if x.MatchPattern != "" && strings.Trim(x.MatchPattern, "*") == "" {
			a.world = max(a.world, maybe) // any name, but only by name
		}
	}
	for _, x := range sets {
		if !a.block(x.CIDR, x.Except) {
			a.world = max(a.world, maybe) // a CIDR group, which is not read
		}
	}
	for _, c := range cidrs {
		a.block(c, nil)
	}
	return a, nil
}

// everyPod: {} is every pod in a clusterwide policy and the policy's own
// namespace otherwise. The namespace label exists on every pod, and so does
// the ServiceAccount's, which on its own keeps to the policy's namespace.
func everyPod(s metav1.LabelSelector, clusterwide bool) bool {
	if len(s.MatchLabels) > 0 {
		return false
	}
	all := clusterwide
	for _, e := range s.MatchExpressions {
		key := strings.TrimPrefix(strings.TrimPrefix(e.Key, "k8s:"), "any:")
		if (key != ciliumNamespace && key != ciliumServiceAccount) || e.Operator != metav1.LabelSelectorOpExists {
			return false
		}
		all = all || key == ciliumNamespace
	}
	return all
}

// filled reports a list or object that is there and not empty.
func filled(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null", "[]", "{}":
		return false
	}
	return true
}

// ciliumPorts is what a rule allows in full: nothing when it is narrowed by
// ICMP type, authentication, layer 7 rules or TLS names. An error when that
// cannot be told.
func ciliumPorts(rule map[string]json.RawMessage) (out []span, named []corev1.Protocol, err error) {
	var auth struct {
		Mode string `json:"mode"`
	}
	if raw := rule["authentication"]; filled(raw) {
		if err := json.Unmarshal(raw, &auth); err != nil {
			return nil, nil, err
		}
	}
	if filled(rule["icmps"]) || (auth.Mode != "" && auth.Mode != "disabled") {
		return nil, nil, nil
	}
	if !filled(rule["toPorts"]) {
		return everyPort(), nil, nil
	}
	var to []struct {
		Ports []struct {
			Port     string `json:"port"`
			EndPort  int    `json:"endPort"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
		Rules       json.RawMessage `json:"rules"`
		ServerNames json.RawMessage `json:"serverNames"`
	}
	if err := json.Unmarshal(rule["toPorts"], &to); err != nil {
		return nil, nil, err
	}
	for _, t := range to {
		if len(t.Ports) == 0 {
			return nil, nil, errors.New("toPorts without ports")
		}
		if filled(t.Rules) || filled(t.ServerNames) {
			continue
		}
		for _, p := range t.Ports {
			protos := []corev1.Protocol{corev1.Protocol(strings.ToUpper(p.Protocol))}
			if protos[0] == "" || protos[0] == "ANY" {
				protos = []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP}
			}
			n, err := strconv.Atoi(p.Port)
			if err != nil {
				named = append(named, protos...)
				continue
			}
			for _, proto := range protos {
				s := span{proto, n, max(n, p.EndPort)}
				if n == 0 {
					s = span{proto, 1, maxPort}
				}
				out = append(out, s)
			}
		}
	}
	return out, named, nil
}

const (
	ciliumNamespaceLabels = "io.cilium.k8s.namespace.labels."
	ciliumNamespace       = "io.kubernetes.pod.namespace"
	ciliumServiceAccount  = "io.cilium.k8s.policy.serviceaccount"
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
		"kubernetes.io", "k8s.io", "topology.kubernetes.io", "statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index",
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
		// Cilium puts the policy's own namespace over the "k8s:" spelling.
		// Any other stays a second condition, which another namespace fails.
		for _, k := range []string{ciliumNamespace, "any:" + ciliumNamespace} {
			if v, found := in.MatchLabels[k]; found && v != ns {
				return labels.Nothing(), ok
			}
		}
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
	set[ciliumServiceAccount] = pod.Spec.ServiceAccountName
	for k, v := range ns {
		set[ciliumNamespaceLabels+k] = v
	}
	return set, ns != nil
}
