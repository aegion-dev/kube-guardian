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

// Anyone who can write a policy decides how much work it is, so past these
// bounds the answer is maybe.
const (
	maxExcept = 256
	maxWork   = 1_000_000
)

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
	// named are the protocols of ports given by name: each is some one port.
	named []corev1.Protocol
	// cluster and world: everything inside, and everything outside, the cluster.
	cluster, world level
	// blocks are address ranges outside the cluster and, if podBlocks, those
	// pods can have as well.
	blocks    []netip.Prefix
	podBlocks bool
	// uncut are the blocks that had exceptions, without them.
	uncut []netip.Prefix
}

// block adds an address range less its exceptions. False if it is not one.
func (a *allow) block(cidr string, except []string) bool {
	p, ok := prefix(cidr)
	if !ok {
		return false
	}
	var cut []netip.Prefix
	for _, x := range except {
		if c, ok := prefix(x); ok {
			cut = append(cut, c)
		}
	}
	if len(cut) > maxExcept {
		a.cluster, a.world = max(a.cluster, maybe), max(a.world, maybe)
		return true
	}
	if len(cut) > 0 {
		a.uncut = append(a.uncut, p)
	}
	a.blocks = append(a.blocks, without(p, cut)...)
	return true
}

// without is what remains of p once the cuts are taken out.
func without(p netip.Prefix, cuts []netip.Prefix) []netip.Prefix {
	var near []netip.Prefix
	for _, c := range cuts {
		if c.Bits() <= p.Bits() && c.Contains(p.Addr()) {
			return nil
		}
		if c.Overlaps(p) {
			near = append(near, c)
		}
	}
	if len(near) == 0 {
		return []netip.Prefix{p}
	}
	low, high := halves(p)
	return append(without(low, near), without(high, near)...)
}

func halves(p netip.Prefix) (low, high netip.Prefix) {
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), p.Bits()+1), netip.PrefixFrom(a, p.Bits()+1)
}

// everything reports whether the rules together let every peer through on
// every port. Rules add up: half of the addresses or ports in one policy and
// the other half in another is everything. cilium: it may be Cilium that
// applies them, to which an address range never includes the cluster's pods.
func everything(allows []allow, v4, v6, cilium bool) level {
	size := 0
	for _, a := range allows {
		size += len(a.ports) + len(a.blocks) + len(a.uncut)
	}
	if size*size > maxWork {
		return maybe
	}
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
		starts = slices.Compact(append(starts, maxPort+1))
		for i, port := range starts {
			if port > maxPort {
				break
			}
			var here, named []allow
			for _, a := range allows {
				if slices.ContainsFunc(a.ports, func(s span) bool { return s.proto == proto && s.from <= port && port <= s.to }) {
					here = append(here, a)
				} else if slices.Contains(a.named, proto) {
					named = append(named, a)
				}
			}
			got := everyone(here, v4, v6, cilium)
			if got == no && starts[i+1] == port+1 {
				// A port given by name may be this very one.
				got = min(maybe, everyone(append(here, named...), v4, v6, cilium))
			}
			if result = min(result, got); result == no {
				return no
			}
		}
	}
	return result
}

func everyone(allows []allow, v4, v6, cilium bool) level {
	var cluster, world level
	var all, pods, uncut []netip.Prefix
	for _, a := range allows {
		cluster, world = max(cluster, a.cluster), max(world, a.world)
		all = append(all, a.blocks...)
		uncut = append(append(uncut, a.blocks...), a.uncut...)
		if a.podBlocks {
			pods = append(pods, a.blocks...)
		}
	}
	inPods := everyAddress(pods, v4, v6)
	if cilium {
		inPods = min(inPods, maybe)
	}
	cluster, world = max(cluster, inPods), max(world, everyAddress(all, v4, v6))
	if cluster != no && world == no && everyAddress(uncut, v4, v6) != no {
		// The exceptions may be the cluster's own addresses, allowed anyway.
		world = maybe
	}
	return min(cluster, world)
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
	low, high := halves(p)
	return covers(near, low) && covers(near, high)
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
