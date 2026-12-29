// Connection guard: reports, or refuses, a connection a container starts to an
// address its pod's rules do not have. Userspace turns the egress rules of
// AuditNetworkPolicies into those (controller/src/connection_guard.rs).
//
// Its own object, loaded only when the guard is on. Like the exec guard it can
// change what a container does, so everything uncertain ends in "allow": a pod
// without a mode or without rules, a task whose pod cannot be worked out. The
// links are not pinned: once the Controller is gone nothing is refused.
//
// Judged where a program names an address: connect(), and a send that has one.
// The address is then the kernel's own copy, and still that of a Service. Not
// judged:
//  - connections that were open before the pod had rules;
//  - what comes in, and answers to it. For UDP that is a send to an address
//    the same port of the same network received from;
//  - loopback, the pod's own addresses and those of its node;
//  - ping. A container that writes its own packets is judged by their address
//    alone, or without one (AF_PACKET): then only rules that allow everything
//    let it send.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "pod_cgroup.h"
// Preemptible programs: parse state must be task-local (pod_owner.h).
#define KG_OWNER_TASK_STORAGE 1
#include "pod_owner.h"
#include "container_file.h"
#include "report_once.h"

#define KG_EPERM 1
#define KG_AF_UNSPEC 0
#define KG_AF_INET 2
#define KG_AF_INET6 10
#define KG_AF_PACKET 17
#define KG_AF_SMC 43
#define KG_AF_XDP 44
#define KG_SOCK_STREAM 1
#define KG_SOCK_RAW 3
#define KG_PROTO_ICMP 1
#define KG_PROTO_TCP 6
#define KG_PROTO_UDP 17
#define KG_PROTO_ICMPV6 58
#define KG_PROTO_SCTP 132
#define KG_PROTO_UDPLITE 136
#define KG_PROTO_MPTCP 262
// Not protocols: a rule for one never has them.
#define KG_PROTO_ANY 0
#define KG_PROTO_RAW 255
#define KG_MSG_ERRQUEUE 0x2000
#define KG_MSG_FASTOPEN 0x20000000

// Keep in sync with controller/src/connection_guard.rs.
#define KG_GUARD_BLOCK 2
#define KG_GUARD_MODE 3
#define KG_MAX_PORTS 16
#define KG_MAX_OWN 8

#define KG_STAT_UNKNOWN_OWNER 0
#define KG_STAT_LOST 1
#define KG_STATS 2

// Every address is one of 16 bytes: IPv4 is ::ffff:a.b.c.d.
struct kg_addr
{
    __u8 b[16];
};

// Pod generation -> 1 (audit) or KG_GUARD_BLOCK.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, u32);
} guard_modes SEC(".maps");

struct pod_rules
{
    __u32 set;
    __u32 n_own;
    // The pod's addresses and its node's.
    struct kg_addr own[KG_MAX_OWN];
};

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, struct pod_rules);
} guard_pods SEC(".maps");

struct allowed_key
{
    __u32 prefixlen;
    __u32 set;
    struct kg_addr addr;
};

struct port_range
{
    __u16 lo;
    __u16 hi;
    // KG_PROTO_ANY: with all ports, anything at all.
    __u32 proto;
};

// Of the narrowest prefix an address is in. Userspace has put into it what the
// wider ones allow as well.
struct allowed
{
    __u32 n;
    struct port_range ports[KG_MAX_PORTS];
};

struct
{
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 200000);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct allowed_key);
    __type(value, struct allowed);
} guard_allowed SEC(".maps");

// Who sent something to a UDP port of a guarded pod.
struct heard_key
{
    struct kg_addr from;
    __u32 netns;
    __u16 from_port;
    __u16 port;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct heard_key);
    __type(value, u8);
} guard_heard SEC(".maps");

// Keep in sync with GuardEventData in controller/src/connection_guard.rs.
struct guard_event
{
    __u64 count;
    __u64 cgroup_id;
    struct kg_addr addr;
    __u32 generation;
    __u32 pid;
    __u32 proto;
    __u32 blocked;
    __u16 port;
    __u8 _pad[6];
    char comm[16];
    char container[KG_CONTAINER_NAME];
};

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128 * 1024);
} guard_events SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, KG_STATS);
    __type(key, u32);
    __type(value, u64);
} guard_stats SEC(".maps");

struct guard_seen_key
{
    __u64 cgroup_id;
    struct kg_addr addr;
    __u32 proto;
    __u32 port;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct guard_seen_key);
    __type(value, struct kg_seen);
} guard_seen SEC(".maps");

static __always_inline void count_stat(__u32 i)
{
    __u64 *n = bpf_map_lookup_elem(&guard_stats, &i);
    if (n)
        __sync_fetch_and_add(n, 1);
}

static __always_inline void from_v4(struct kg_addr *out, __u32 be)
{
    __builtin_memset(out, 0, sizeof(*out));
    out->b[10] = 0xff;
    out->b[11] = 0xff;
    __builtin_memcpy(&out->b[12], &be, 4);
}

// The address and port in a sockaddr the kernel holds. `as` is the family to
// take an unspecified one for, or 0.
static __always_inline bool read_addr(const void *sa, int len, __u16 as,
                                      struct kg_addr *addr, __u16 *port)
{
    __u16 family = 0;
    if (!sa || len < 8 || bpf_probe_read_kernel(&family, sizeof(family), sa))
        return false;
    if (family == KG_AF_UNSPEC)
        family = as;
    __u16 be = 0;
    if (bpf_probe_read_kernel(&be, sizeof(be), sa + 2))
        return false;
    *port = bpf_ntohs(be);
    if (family == KG_AF_INET)
    {
        __u32 v4;
        if (bpf_probe_read_kernel(&v4, sizeof(v4), sa + 4))
            return false;
        from_v4(addr, v4);
        return true;
    }
    if (family != KG_AF_INET6 || len < 24)
        return false;
    return bpf_probe_read_kernel(addr, sizeof(*addr), sa + 8) == 0;
}

static __always_inline bool same(const struct kg_addr *a, const struct kg_addr *b)
{
    __u64 x[2], y[2];
    __builtin_memcpy(x, a, 16);
    __builtin_memcpy(y, b, 16);
    return x[0] == y[0] && x[1] == y[1];
}

// ::1, 127.0.0.0/8, and the unspecified addresses, which mean this host.
static __always_inline bool is_local(const struct kg_addr *a)
{
    __u32 w[4];
    __builtin_memcpy(w, a, 16);
    if (w[0] || w[1])
        return false;
    if (w[2] == 0)
        return w[3] == 0 || w[3] == bpf_htonl(1);
    return w[2] == bpf_htonl(0xffff) && (a->b[12] == 127 || w[3] == 0);
}

static __always_inline __u32 netns_of(struct sock *sk)
{
    return BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
}

static __always_inline void report(__u32 gen, const struct kg_addr *addr, __u16 port,
                                   __u32 proto, bool blocked)
{
    struct guard_seen_key key = {
        .cgroup_id = bpf_get_current_cgroup_id(),
        .addr = *addr,
        .proto = proto,
        .port = port,
    };
    struct kg_seen *seen = bpf_map_lookup_elem(&guard_seen, &key);
    if (!seen)
    {
        struct kg_seen first = {};
        bpf_map_update_elem(&guard_seen, &key, &first, BPF_NOEXIST);
        seen = bpf_map_lookup_elem(&guard_seen, &key);
        if (!seen)
        {
            count_stat(KG_STAT_LOST);
            return;
        }
    }
    __u64 before;
    __u64 n = kg_count_and_claim(seen, &before);
    if (!n)
        return;
    struct guard_event ev = {
        .count = n,
        .cgroup_id = key.cgroup_id,
        .addr = *addr,
        .generation = gen,
        .pid = bpf_get_current_pid_tgid() >> 32,
        .proto = proto,
        .blocked = blocked,
        .port = port,
    };
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    // Without a container the event still names the pod.
    if (!container_cgroup_name(ev.container))
        ev.container[0] = 0;
    if (bpf_ringbuf_output(&guard_events, &ev, sizeof(ev), 0) == 0)
        return;
    kg_unclaim(seen, before, n);
    count_stat(KG_STAT_LOST);
}

static __always_inline bool allows(struct allowed *a, __u32 proto, __u16 port)
{
    for (__u32 i = 0; i < KG_MAX_PORTS; i++)
    {
        if (i >= a->n)
            return false;
        struct port_range *r = &a->ports[i];
        if ((r->proto == KG_PROTO_ANY || r->proto == proto) && port >= r->lo && port <= r->hi)
            return true;
    }
    return false;
}

// What a rule calls the protocol of a socket, or 0 for one that is not judged.
static __always_inline __u32 protocol_of(struct sock *sk)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    // TCP underneath, with a number of its own.
    if (family == KG_AF_SMC)
        return KG_PROTO_TCP;
    if (family != KG_AF_INET && family != KG_AF_INET6)
        return 0;
    __u16 proto = BPF_CORE_READ(sk, sk_protocol);
    if (proto == KG_PROTO_ICMP || proto == KG_PROTO_ICMPV6)
        return 0;
    if (BPF_CORE_READ(sk, sk_type) == KG_SOCK_RAW)
        return KG_PROTO_RAW;
    if (proto == KG_PROTO_MPTCP)
        return KG_PROTO_TCP;
    return proto == KG_PROTO_UDPLITE ? KG_PROTO_UDP : proto;
}

// The mode of the calling task's pod and its generation, or 0.
static __always_inline __u32 mode_of_task(__u32 *gen)
{
    __u32 owner = task_pod_generation();
    if (owner == KG_OWNER_UNKNOWN)
    {
        count_stat(KG_STAT_UNKNOWN_OWNER);
        return 0;
    }
    if (!(owner & KG_CG_POD))
        return 0;
    *gen = owner & KG_CG_GEN_MASK;
    __u32 *mode = bpf_map_lookup_elem(&guard_modes, gen);
    return mode ? *mode : 0;
}

// The hook's return value: 0, or -EPERM to refuse it. `sa` may be missing for
// a socket that sends whole packets.
static __always_inline int judge(struct sock *sk, const void *sa, int len, __u16 as, __u32 proto)
{
    __u32 gen;
    __u32 mode = mode_of_task(&gen);
    if (!mode)
        return 0;
    struct pod_rules *rules = bpf_map_lookup_elem(&guard_pods, &gen);
    if (!rules)
        return 0;

    struct allowed_key key = {.prefixlen = 32 + 128, .set = rules->set};
    __u16 port = 0;
    if (sa)
    {
        if (!read_addr(sa, len, as, &key.addr, &port) || is_local(&key.addr))
            return 0;
        for (__u32 i = 0; i < KG_MAX_OWN && i < rules->n_own; i++)
            if (same(&rules->own[i], &key.addr))
                return 0;
    }
    struct allowed *a = bpf_map_lookup_elem(&guard_allowed, &key);
    if (a && allows(a, proto, port))
        return 0;
    if (proto == KG_PROTO_UDP)
    {
        struct heard_key heard = {
            .from = key.addr,
            .netns = netns_of(sk),
            .from_port = port,
            .port = BPF_CORE_READ(sk, __sk_common.skc_num),
        };
        if (heard.port && bpf_map_lookup_elem(&guard_heard, &heard))
            return 0;
    }
    bool block = (mode & KG_GUARD_MODE) == KG_GUARD_BLOCK;
    report(gen, &key.addr, port, proto, block);
    return block ? -KG_EPERM : 0;
}

SEC("fmod_ret/security_socket_connect")
int BPF_PROG(guard_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
    if (ret)
        return ret;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    __u32 proto = sk ? protocol_of(sk) : 0;
    // An unspecified family only ends a connection.
    return proto ? judge(sk, address, addrlen, 0, proto) : 0;
}

SEC("fmod_ret/security_socket_sendmsg")
int BPF_PROG(guard_send, struct socket *sock, struct msghdr *msg, int size, int ret)
{
    if (ret)
        return ret;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family == KG_AF_PACKET || family == KG_AF_XDP)
        return judge(sk, 0, 0, 0, KG_PROTO_RAW);
    void *name = BPF_CORE_READ(msg, msg_name);
    if (!name)
        return 0;
    __u32 proto = protocol_of(sk);
    if (!proto)
        return 0;
    // A stream ignores the address, unless it is to connect as well.
    if (BPF_CORE_READ(sk, sk_type) == KG_SOCK_STREAM && proto == KG_PROTO_TCP &&
        !(BPF_CORE_READ(msg, msg_flags) & KG_MSG_FASTOPEN))
        return 0;
    // IPv4 takes an unspecified family for its own here, and so do raw sockets.
    __u16 as = family == KG_AF_INET || proto == KG_PROTO_RAW ? family : 0;
    return judge(sk, name, BPF_CORE_READ(msg, msg_namelen), as, proto);
}

// After a datagram was received by a program that wanted to know from whom, as
// it must to answer.
static __always_inline int heard(struct sock *sk, struct msghdr *msg, int flags, long ret)
{
    // Of a failed call the address is whatever was there before, and the error
    // queue has the addresses of what was sent.
    if (ret < 0 || (flags & KG_MSG_ERRQUEUE))
        return 0;
    void *name = BPF_CORE_READ(msg, msg_name);
    if (!name)
        return 0;
    __u32 gen;
    if (!mode_of_task(&gen) || !bpf_map_lookup_elem(&guard_pods, &gen))
        return 0;
    struct heard_key key = {
        .netns = netns_of(sk),
        .port = BPF_CORE_READ(sk, __sk_common.skc_num),
    };
    // Its length is only set later, up to 6.12 at least; the buffer has room for
    // any address.
    if (!read_addr(name, sizeof(struct sockaddr_in6), 0, &key.from, &key.from_port))
        return 0;
    __u8 one = 1;
    bpf_map_update_elem(&guard_heard, &key, &one, BPF_ANY);
    return 0;
}

// Kernels disagree on what follows `flags`, so the result is asked for.
SEC("fexit/udp_recvmsg")
int BPF_PROG(guard_heard_v4, struct sock *sk, struct msghdr *msg, size_t len, int flags)
{
    __u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret))
        return 0;
    return heard(sk, msg, flags, (int)ret);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(guard_heard_v6, struct sock *sk, struct msghdr *msg, size_t len, int flags)
{
    __u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret))
        return 0;
    return heard(sk, msg, flags, (int)ret);
}

char LICENSE[] SEC("license") = "GPL";
