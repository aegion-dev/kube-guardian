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

// Anyone who can write a policy decides how much work it is, so past this
// bound of ranges, exceptions and ports in all the answer is maybe.
const maxSize = 1000

// maxWork bounds what is left after that: one exception can split a range
// into 128, and all of them are looked at again for every range of ports.
const maxWork = 100_000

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
	blocks    []block
	podBlocks bool
}

// block is an address range less its exceptions.
type block struct {
	netip.Prefix
	except []netip.Prefix
}

// add adds a block. One that cannot be read may be anything.
func (a *allow) add(cidr string, except []string) {
	p, ok := prefix(cidr)
	b := block{Prefix: p}
	for _, x := range except {
		c, valid := prefix(x)
		ok = ok && valid
		b.except = append(b.except, c)
	}
	if ok {
		a.blocks = append(a.blocks, b)
		return
	}
	a.world = max(a.world, maybe)
	if a.podBlocks {
		a.cluster = max(a.cluster, maybe)
	}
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
	size := len(allows)
	for _, a := range allows {
		size += len(a.ports) + len(a.named) + len(a.blocks)
		for _, b := range a.blocks {
			size += len(b.except)
		}
	}
	if size > maxSize {
		return maybe
	}
	rules := make([]peers, len(allows))
	ports, ranges := 2, 0
	for i, a := range allows {
		rules[i] = peers{cluster: a.cluster, world: a.world, podBlocks: a.podBlocks}
		for _, b := range a.blocks {
			rules[i].blocks = append(rules[i].blocks, without(b.Prefix, b.except)...)
			rules[i].uncut = append(rules[i].uncut, b.Prefix)
		}
		ports += 2 * len(a.ports)
		ranges += len(rules[i].blocks)
	}
	if ports*ranges > maxWork {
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
			var here, named []peers
			names := 0
			for k, a := range allows {
				if slices.ContainsFunc(a.ports, func(s span) bool { return s.proto == proto && s.from <= port && port <= s.to }) {
					here = append(here, rules[k])
				} else if slices.Contains(a.named, proto) {
					named = append(named, rules[k])
				}
				for _, n := range a.named {
					if n == proto {
						names++
					}
				}
			}
			got := everyone(here, v4, v6, cilium)
			if got == no && starts[i+1]-port <= names {
				// The ports given by name may be these very ones.
				got = min(maybe, everyone(append(here, named...), v4, v6, cilium))
			}
			if result = min(result, got); result == no {
				return no
			}
		}
	}
	return result
}

// peers is who a rule lets through, with its blocks worked out.
type peers struct {
	cluster, world level
	podBlocks      bool
	blocks, uncut  []netip.Prefix
}

func everyone(allows []peers, v4, v6, cilium bool) level {
	var cluster, world level
	var all, pods, uncut []netip.Prefix
	for _, a := range allows {
		cluster, world = max(cluster, a.cluster), max(world, a.world)
		all = append(all, a.blocks...)
		uncut = append(uncut, a.uncut...)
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
