package network

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	"github.com/kguardian-dev/kguardian/advisor/pkg/common"
)

// DNS names in place of addresses in a CiliumNetworkPolicy. The rules are those
// of the UI's Policy Builder (frontend/src/utils/ciliumNames.ts) and the
// assistant (llm-bridge/src/tools/generators/ciliumNames.ts):
//
//   - Names are only used when asked for by name. Whoever owns a name decides
//     which addresses it allows, and a program that was broken into can have
//     looked up one of the attacker's.
//   - An address with more names than are known stays an address.
//   - The policy must have a rule for the cluster's own DNS server, from whose
//     answers Cilium learns where the names lead.

// AddressNames are the names a workload looked up that led to one address.
type AddressNames struct {
	Names []string
	// All is false when there are more than these.
	All bool
}

// KnownNames is what the Broker knows of the names a workload looked up.
type KnownNames struct {
	// ByCIDR is keyed by the address as a rule has it, such as 192.0.2.1/32.
	ByCIDR map[string]AddressNames
	// Complete is false when some lookups were lost, or not every node reports.
	Complete bool
}

// NameOffer is a name that could take the place of addresses in a policy.
type NameOffer struct {
	Name      string
	Addresses []string
	// Sole is true when no other name that was seen led to any of these.
	Sole bool
}

// ciliumNamespaceLabel is how an endpoint selector names a namespace.
const ciliumNamespaceLabel = "k8s:io.kubernetes.pod.namespace"

var fqdnRE = regexp.MustCompile(`^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*$`)

// NormaliseName is the form names are compared and written in; "" for one that no
// host can have. Wildcards are not names.
func NormaliseName(name string) string {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if len(n) > 253 || !fqdnRE.MatchString(n) {
		return ""
	}
	return n
}

// KnownNamesOf reads the names out of a workload's profile.
func KnownNamesOf(p *api.Profile) KnownNames {
	out := KnownNames{ByCIDR: map[string]AddressNames{}}
	d := p.Network()
	if d == nil {
		return out
	}
	out.Complete = d.DNSNames != nil && d.DNSNames.Mode == "on" && d.DNSNames.NamesComplete
	for _, row := range d.Peers {
		if len(row.Names) == 0 || row.Peer.IP == nil {
			continue
		}
		cidr, err := common.HostCIDR(*row.Peer.IP)
		if err != nil {
			continue
		}
		names := AddressNames{All: row.NamesTotal != nil && len(row.Names) >= *row.NamesTotal}
		for _, n := range row.Names {
			if n = NormaliseName(n); n != "" && !slices.Contains(names.Names, n) {
				names.Names = append(names.Names, n)
			}
		}
		// One that cannot be written is one that is not known here.
		names.All = names.All && len(names.Names) == len(row.Names)
		out.ByCIDR[cidr] = names
	}
	return out
}

// dnsServerLabels mark the cluster's DNS server, which can listen on another port
// than its Service. A label alone does not show that it is: any pod can carry it.
var (
	dnsServerLabels = [][2]string{
		{"k8s:k8s-app", "kube-dns"},
		{"k8s:app.kubernetes.io/name", "coredns"},
		{"k8s:dns.operator.openshift.io/daemonset-dns", "default"},
	}
	dnsNamespaces = []string{"kube-system", "openshift-dns"}
)

func labelledDNS(e CiliumEndpointSelector) bool {
	return slices.ContainsFunc(dnsServerLabels, func(l [2]string) bool { return e.MatchLabels[l[0]] == l[1] })
}

func portsOf(r CiliumEgressRule) []CiliumPortProtocol {
	var out []CiliumPortProtocol
	for _, p := range r.ToPorts {
		out = append(out, p.Ports...)
	}
	return out
}

// splitDNSPorts parts the ports of a rule on which it allows DNS from the rest.
func splitDNSPorts(r CiliumEgressRule) (dns, rest []CiliumPortProtocol) {
	all := portsOf(r)
	server := slices.ContainsFunc(r.ToEndpoints, labelledDNS)
	for _, p := range all {
		overUDP := slices.Contains(all, CiliumPortProtocol{Port: p.Port, Protocol: "UDP"})
		named := p.Port == "dns" || strings.HasPrefix(p.Port, "dns-")
		if p.Protocol != "SCTP" && (p.Port == "53" || server && (overUDP || named)) {
			dns = append(dns, p)
		} else {
			rest = append(rest, p)
		}
	}
	return dns, rest
}

// clusterDNS says whether everything the rule allows is the cluster's DNS server.
func clusterDNS(r CiliumEgressRule, namespace string) bool {
	if len(r.ToCIDR) > 0 || len(r.ToEntities) > 0 || len(r.ToEndpoints) == 0 {
		return false
	}
	for _, e := range r.ToEndpoints {
		ns, ok := e.MatchLabels[ciliumNamespaceLabel]
		if !ok {
			ns = namespace
		}
		if !labelledDNS(e) || !slices.Contains(dnsNamespaces, ns) {
			return false
		}
	}
	return true
}

// allowsDNS says whether a rule lets Cilium learn where a name leads.
func allowsDNS(p *CiliumNetworkPolicy) bool {
	return slices.ContainsFunc(p.Spec.Egress, func(r CiliumEgressRule) bool {
		dns, _ := splitDNSPorts(r)
		return len(dns) > 0 && clusterDNS(r, p.Namespace)
	})
}

// otherDNS lists where else the policy allows DNS. Cilium does not read those
// answers, so a name looked up there leads nowhere for it.
func otherDNS(p *CiliumNetworkPolicy) []string {
	var out []string
	for _, r := range p.Spec.Egress {
		if dns, _ := splitDNSPorts(r); len(dns) == 0 || clusterDNS(r, p.Namespace) {
			continue
		}
		to := "another pod"
		if len(r.ToCIDR) > 0 {
			to, _, _ = strings.Cut(r.ToCIDR[0], "/")
		} else if len(r.ToEntities) > 0 {
			to = "a node"
		}
		if !slices.Contains(out, to) {
			out = append(out, to)
		}
	}
	return out
}

// namesOfRule are the names of rule i when it is for one address only, nothing is
// noted about it, and all its names are known.
func namesOfRule(p *CiliumNetworkPolicy, c *PolicyComments, i int, known KnownNames) (address string, names []string) {
	r := p.Spec.Egress[i]
	if len(r.ToCIDR) != 1 || len(r.ToEndpoints) > 0 || len(r.ToEntities) > 0 || len(r.ToFQDNs) > 0 {
		return "", nil
	}
	if c != nil && len(c.Egress[i]) > 0 {
		return "", nil
	}
	if dns, _ := splitDNSPorts(r); len(dns) > 0 {
		return "", nil
	}
	found := known.ByCIDR[r.ToCIDR[0]]
	if !found.All {
		return "", nil
	}
	address, _, _ = strings.Cut(r.ToCIDR[0], "/")
	return address, found.Names
}

// OfferNames lists what could take the place of addresses. dns is false when the
// policy has no rule for the cluster's DNS server, and then none can be used.
func OfferNames(p *CiliumNetworkPolicy, c *PolicyComments, known KnownNames) (offers []NameOffer, dns bool) {
	by := map[string]*NameOffer{}
	for i := range p.Spec.Egress {
		address, names := namesOfRule(p, c, i, known)
		for _, n := range names {
			o := by[n]
			if o == nil {
				o = &NameOffer{Name: n, Sole: true}
				by[n] = o
			}
			if !slices.Contains(o.Addresses, address) {
				o.Addresses = append(o.Addresses, address)
			}
			o.Sole = o.Sole && len(names) == 1
		}
	}
	for _, o := range by {
		offers = append(offers, *o)
	}
	sort.Slice(offers, func(i, j int) bool { return offers[i].Name < offers[j].Name })
	return offers, allowsDNS(p)
}

var namesWarning = []string{
	"Cilium allows a name in toFQDNs from the moment it sees the pod look it up.",
	"Restart the pods after you apply this policy, or they cannot reach what they looked up before.",
}

// UseNames puts the chosen names in place of the addresses they led to, and
// returns those it could use. Addresses with none of them stay. The policy is
// not touched when it can use none.
func UseNames(p *CiliumNetworkPolicy, c *PolicyComments, known KnownNames, chosen []string) []string {
	offers, dns := OfferNames(p, c, known)
	want := map[string]bool{}
	for _, o := range offers {
		if slices.ContainsFunc(chosen, func(n string) bool { return NormaliseName(n) == o.Name }) {
			want[o.Name] = true
		}
	}
	if !dns || len(want) == 0 {
		return nil
	}

	type rule struct {
		CiliumEgressRule
		comments []string
		ledTo    map[string][]string
		// left are names of these addresses that were not chosen.
		left []string
	}
	var out []*rule
	// Rules for the same ports become one: many addresses often share a name.
	byPorts := map[string]*rule{}
	for i, r := range p.Spec.Egress {
		address, names := namesOfRule(p, c, i, known)
		var left []string
		for _, n := range names {
			if !want[n] {
				left = append(left, n)
			}
		}
		names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !want[n] })
		if len(names) == 0 {
			next := &rule{CiliumEgressRule: r}
			if c != nil {
				next.comments = c.Egress[i]
			}
			out = append(out, next)
			continue
		}
		key := portRulesKey(r.ToPorts)
		named := byPorts[key]
		if named == nil {
			named = &rule{CiliumEgressRule: CiliumEgressRule{ToPorts: r.ToPorts}, ledTo: map[string][]string{}}
			byPorts[key] = named
			out = append(out, named)
		}
		for _, n := range names {
			named.ledTo[n] = append(named.ledTo[n], address)
		}
		for _, n := range left {
			if !slices.Contains(named.left, n) {
				named.left = append(named.left, n)
			}
		}
	}

	var egress []CiliumEgressRule
	comments := map[int][]string{}
	add := func(r CiliumEgressRule, notes []string) {
		if len(notes) > 0 {
			comments[len(egress)] = notes
		}
		egress = append(egress, r)
	}
	for _, r := range out {
		if r.ledTo != nil {
			names := make([]string, 0, len(r.ledTo))
			for n := range r.ledTo {
				names = append(names, n)
			}
			sort.Strings(names)
			var notes []string
			for _, n := range names {
				r.ToFQDNs = append(r.ToFQDNs, CiliumFQDN{MatchName: n})
				notes = append(notes, ledToComment(n, r.ledTo[n]))
			}
			if len(r.left) > 0 {
				sort.Strings(r.left)
				notes = append(notes, "WARNING: other names led to these addresses too, and a pod that looks up only those is denied: "+firstFew(r.left)+".")
			}
			add(r.CiliumEgressRule, notes)
			continue
		}
		// Cilium reads DNS answers only on ports with a rule for it, and those
		// may have no other traffic.
		dnsPorts, rest := splitDNSPorts(r.CiliumEgressRule)
		if len(dnsPorts) == 0 || !clusterDNS(r.CiliumEgressRule, p.Namespace) {
			add(r.CiliumEgressRule, r.comments)
			continue
		}
		lookups := r.CiliumEgressRule
		lookups.ToPorts = []CiliumPortRule{{Ports: dnsPorts, Rules: &CiliumL7Rules{DNS: []CiliumFQDN{{MatchPattern: "*"}}}}}
		add(lookups, r.comments)
		if len(rest) > 0 {
			other := r.CiliumEgressRule
			other.ToPorts = []CiliumPortRule{{Ports: rest}}
			add(other, r.comments)
		}
	}
	other := otherDNS(p)
	p.Spec.Egress = egress
	if c != nil {
		c.Egress = comments
		c.addHeader(namesWarning...)
		if len(other) > 0 {
			c.addHeader("WARNING: these rules also allow DNS to " + firstFew(other) + ". A name looked up there is denied: Cilium reads only the answers of the cluster's DNS server.")
		}
	}
	used := make([]string, 0, len(want))
	for n := range want {
		used = append(used, n)
	}
	sort.Strings(used)
	return used
}

func ledToComment(name string, addresses []string) string {
	return fmt.Sprintf("%s led to %s.", name, firstFew(addresses))
}

func firstFew(all []string) string {
	if n := len(all); n > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(all[:3], ", "), n-3)
	}
	return strings.Join(all, ", ")
}

// portRulesKey tells port lists apart.
func portRulesKey(rules []CiliumPortRule) string {
	parts := make([]string, 0, len(rules))
	for _, r := range rules {
		for _, p := range r.Ports {
			parts = append(parts, p.Port+"/"+p.Protocol)
		}
	}
	return strings.Join(parts, ",")
}
