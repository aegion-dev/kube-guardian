package network

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// What the CiliumNetworkPolicy of the broker has, plus the parts DNS names add.
// They stand in for github.com/cilium/cilium, which pulls in hive, statedb,
// gopacket, otel, azure-sdk and more.
//
// Field ordering in the emitted YAML is alphabetical because sigs.k8s.io/yaml
// marshals through encoding/json (which sorts map keys) then to YAML — the same
// path the library used, so ordering matches without extra effort.

// CiliumNetworkPolicy mirrors cilium.io/v2 CiliumNetworkPolicy for the subset
// the generator produces. Status is a non-omitempty empty object so the YAML
// carries `status: {}`, matching the library output.
type CiliumNetworkPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              *CiliumRule  `json:"spec,omitempty"`
	Status            CiliumStatus `json:"status"`
}

// CiliumStatus is intentionally empty — the generator never sets status, and
// the library emitted a bare `status: {}`.
type CiliumStatus struct{}

// CiliumRule is the policy spec (cilium policy/api Rule subset).
type CiliumRule struct {
	EndpointSelector  CiliumEndpointSelector `json:"endpointSelector,omitempty"`
	Description       string                 `json:"description,omitempty"`
	Ingress           []CiliumIngressRule    `json:"ingress,omitempty"`
	Egress            []CiliumEgressRule     `json:"egress,omitempty"`
	EnableDefaultDeny *CiliumDefaultDeny     `json:"enableDefaultDeny,omitempty"`
}

// CiliumEndpointSelector selects endpoints by label. Cilium serializes labels
// with their source prefix, so keys are "k8s:<key>" .
type CiliumEndpointSelector struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

// CiliumIngressRule allows traffic from endpoints, CIDRs or entities on given
// ports. Exactly one of the peer fields is set per rule. FromEntities is used
// for host-network peers ([host, remote-node]); it is a top-level rule field,
// not nested under a selector.
type CiliumIngressRule struct {
	FromEndpoints []CiliumEndpointSelector `json:"fromEndpoints,omitempty"`
	FromCIDR      []string                 `json:"fromCIDR,omitempty"`
	FromEntities  []string                 `json:"fromEntities,omitempty"`
	ToPorts       []CiliumPortRule         `json:"toPorts,omitempty"`
}

// CiliumEgressRule allows traffic to endpoints, CIDRs or entities on given
// ports. See CiliumIngressRule for the entities note.
type CiliumEgressRule struct {
	ToEndpoints []CiliumEndpointSelector `json:"toEndpoints,omitempty"`
	ToCIDR      []string                 `json:"toCIDR,omitempty"`
	ToEntities  []string                 `json:"toEntities,omitempty"`
	ToFQDNs     []CiliumFQDN             `json:"toFQDNs,omitempty"`
	ToPorts     []CiliumPortRule         `json:"toPorts,omitempty"`
}

// CiliumFQDN is a DNS name: one of the fields is set.
type CiliumFQDN struct {
	MatchName    string `json:"matchName,omitempty"`
	MatchPattern string `json:"matchPattern,omitempty"`
}

// CiliumPortRule is a set of L4 ports.
type CiliumPortRule struct {
	Ports []CiliumPortProtocol `json:"ports,omitempty"`
	Rules *CiliumL7Rules       `json:"rules,omitempty"`
}

// CiliumL7Rules has Cilium read the traffic of these ports: the names that may be
// looked up.
type CiliumL7Rules struct {
	DNS []CiliumFQDN `json:"dns,omitempty"`
}

// CiliumPortProtocol is a single port/protocol pair. Port is a string to match
// the library (it accepts named or numeric ports).
type CiliumPortProtocol struct {
	Port     string `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

// CiliumDefaultDeny toggles Cilium's default-deny per direction.
type CiliumDefaultDeny struct {
	Ingress *bool `json:"ingress,omitempty"`
	Egress  *bool `json:"egress,omitempty"`
}
