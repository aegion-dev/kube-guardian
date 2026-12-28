package netpolicyinventory

import (
	"net/netip"
	"slices"

	corev1 "k8s.io/api/core/v1"
)

// level answers "is all of it allowed?". Maybe becomes "unknown".
type level int

const (
	no level = iota
	maybe
	yes
)

// span is a range of ports of one protocol, TCP or UDP. Others are left out:
// a workload with every TCP and UDP port open counts as open.
type span struct {
	proto    corev1.Protocol
	from, to int
}

const maxPort = 65535

func whole(protos ...corev1.Protocol) []span {
	var out []span
	for _, p := range protos {
		out = append(out, span{p, 1, maxPort})
	}
	return out
}

func everyPort() []span { return whole(corev1.ProtocolTCP, corev1.ProtocolUDP) }

// allow is what one rule lets through: some peers, on some ports. Peers too
// narrow to matter for "is everything allowed?" are left out.
type allow struct {
	ports []span
	// cluster and world: everything inside, and everything outside, the cluster.
	cluster, world level
	// blocks are address ranges outside the cluster and, if podBlocks, those
	// pods can have as well.
	blocks    []netip.Prefix
	podBlocks bool
}

// everything reports whether the rules together let every peer through on
// every port. Rules add up: half of the addresses or ports in one policy and
// the other half in another is everything.
func everything(allows []allow, v4, v6 bool) level {
	result := yes
	for _, proto := range []corev1.Protocol{corev1.ProtocolTCP, corev1.ProtocolUDP} {
		// Between two neighbouring starts the same rules apply to every port.
		starts := []int{1}
		for _, a := range allows {
			for _, s := range a.ports {
				if s.proto == proto {
					starts = append(starts, max(s.from, 1), s.to+1)
				}
			}
		}
		slices.Sort(starts)
		for _, port := range slices.Compact(starts) {
			if port > maxPort {
				continue
			}
			var here []allow
			for _, a := range allows {
				if slices.ContainsFunc(a.ports, func(s span) bool { return s.proto == proto && s.from <= port && port <= s.to }) {
					here = append(here, a)
				}
			}
			if result = min(result, everyone(here, v4, v6)); result == no {
				return no
			}
		}
	}
	return result
}

func everyone(allows []allow, v4, v6 bool) level {
	var cluster, world level
	var all, pods []netip.Prefix
	for _, a := range allows {
		cluster, world = max(cluster, a.cluster), max(world, a.world)
		all = append(all, a.blocks...)
		if a.podBlocks {
			pods = append(pods, a.blocks...)
		}
	}
	return min(max(cluster, everyAddress(pods, v4, v6)), max(world, everyAddress(all, v4, v6)))
}

// everyAddress reports whether the blocks cover every address of the families
// the pod has. Covering only some of them, or not knowing them, is a maybe.
func everyAddress(blocks []netip.Prefix, v4, v6 bool) level {
	if len(blocks) == 0 {
		return no
	}
	in4 := covers(blocks, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	in6 := covers(blocks, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	switch {
	case (v4 || v6) && (in4 || !v4) && (in6 || !v6):
		return yes
	case in4 || in6:
		return maybe
	}
	return no
}

// covers reports whether the prefixes together contain all of p.
func covers(set []netip.Prefix, p netip.Prefix) bool {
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
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	high, _ := netip.AddrFromSlice(b)
	return covers(near, netip.PrefixFrom(p.Addr(), p.Bits()+1)) && covers(near, netip.PrefixFrom(high, p.Bits()+1))
}

// prefix parses a CIDR or a single address. False for anything else.
func prefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	return netip.PrefixFrom(a, a.BitLen()), err == nil
}

// families reports which address families a pod has. Neither before it has
// an address.
func families(pod *corev1.Pod) (v4, v6 bool) {
	for _, ip := range pod.Status.PodIPs {
		if a, err := netip.ParseAddr(ip.IP); err == nil {
			v4, v6 = v4 || a.Is4(), v6 || a.Is6()
		}
	}
	return v4, v6
}
