// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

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
//    the same port received from, over something else than loopback;
//  - loopback, the pod's own addresses and those of its node;
//  - ping. What a raw socket sends is judged by its address alone. Where the
//    container writes the headers itself no address can be believed, and only
//    rules that allow everything let it send.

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
#define KG_PROTO_PACKET 256
#define KG_INET_FLAGS_HDRINCL 12
#define KG_LOOPBACK_IFINDEX 1
// Of a multicast packet that the sender gets back, on the interface it left by.
#define KG_PACKET_LOOPBACK 5
#define KG_IP_HDRINCL 3
#define KG_IPV6_HDRINCL 36
#define KG_SOL_IP 0
#define KG_SOL_IPV6 41
#define KG_SOL_RAW 255
#define KG_ETH_P_IP 0x0800
#define KG_ETH_P_IPV6 0x86dd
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
    __u16 n_own;
    // The set allows everything to everywhere.
    __u16 open;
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
    // The program's name, not the thread's: a pool numbers its threads.
    struct task_struct *task = (void *)bpf_get_current_task();
    BPF_CORE_READ_INTO(&ev.comm, task, group_leader, comm);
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

// Since 6.6 a bit of inet_flags, before that one of its own.
struct inet_sock___flags
{
    unsigned long inet_flags;
} __attribute__((preserve_access_index));

struct inet_sock___bits
{
    __u8 hdrincl : 1;
} __attribute__((preserve_access_index));

// Whether a raw socket's packets come with their IP header (IP_HDRINCL). The
// address they are sent to is then only the way they take.
static __always_inline bool writes_headers(struct sock *sk)
{
    struct inet_sock___flags *f = (void *)sk;
    if (bpf_core_field_exists(f->inet_flags))
        return BPF_CORE_READ(f, inet_flags) & (1UL << KG_INET_FLAGS_HDRINCL);
    struct inet_sock___bits *b = (void *)sk;
    return BPF_CORE_READ_BITFIELD_PROBED(b, hdrincl);
}

// What a rule calls the protocol of a socket, or 0 for one that is not judged.
static __always_inline __u32 protocol_of(struct sock *sk)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    // TCP underneath, with a number of its own.
    if (family == KG_AF_SMC)
        return KG_PROTO_TCP;
    if (family == KG_AF_PACKET || family == KG_AF_XDP)
        return KG_PROTO_PACKET;
    if (family != KG_AF_INET && family != KG_AF_INET6)
        return 0;
    __u16 proto = BPF_CORE_READ(sk, sk_protocol);
    if (BPF_CORE_READ(sk, sk_type) == KG_SOCK_RAW && writes_headers(sk))
        return KG_PROTO_PACKET;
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

// The hook's return value: 0, or -EPERM to refuse it. `sa` is not looked at for
// KG_PROTO_PACKET.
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
    if (proto == KG_PROTO_PACKET)
    {
        if (rules->open)
            return 0;
        proto = KG_PROTO_RAW;
    }
    else
    {
        if (!read_addr(sa, len, as, &key.addr, &port) || is_local(&key.addr))
            return 0;
        for (__u32 i = 0; i < KG_MAX_OWN && i < rules->n_own; i++)
            if (same(&rules->own[i], &key.addr))
                return 0;
        struct allowed *a = bpf_map_lookup_elem(&guard_allowed, &key);
        if (a && allows(a, proto, port))
            return 0;
    }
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
    __u32 proto = protocol_of(sk);
    if (proto == KG_PROTO_PACKET)
        return judge(sk, 0, 0, 0, proto);
    void *name = BPF_CORE_READ(msg, msg_name);
    if (!name || !proto)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    // A stream ignores the address, unless it is to connect as well.
    if (BPF_CORE_READ(sk, sk_type) == KG_SOCK_STREAM && proto == KG_PROTO_TCP &&
        !(BPF_CORE_READ(msg, msg_flags) & KG_MSG_FASTOPEN))
        return 0;
    // IPv4 takes an unspecified family for its own here, and so do raw sockets.
    __u16 as = family == KG_AF_INET || proto == KG_PROTO_RAW ? family : 0;
    return judge(sk, name, BPF_CORE_READ(msg, msg_namelen), as, proto);
}

// AF_XDP sends without a system call that is judged above.
SEC("fmod_ret/security_socket_bind")
int BPF_PROG(guard_bind, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
    if (ret)
        return ret;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk || BPF_CORE_READ(sk, __sk_common.skc_family) != KG_AF_XDP)
        return 0;
    return judge(sk, 0, 0, 0, KG_PROTO_PACKET);
}

// The check at a send comes before the kernel looks at the option for itself: a
// program could turn it on in between. The value is not known here, so turning
// it off is refused too.
SEC("fmod_ret/security_socket_setsockopt")
int BPF_PROG(guard_setsockopt, struct socket *sock, int level, int optname, int ret)
{
    if (ret)
        return ret;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk || BPF_CORE_READ(sk, sk_type) != KG_SOCK_RAW)
        return 0;
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    // IPv6 takes its own under the level of raw sockets as well. Under others
    // the number means something else: SO_MARK is one.
    if (!(family == KG_AF_INET && level == KG_SOL_IP && optname == KG_IP_HDRINCL) &&
        !(family == KG_AF_INET6 && (level == KG_SOL_IPV6 || level == KG_SOL_RAW) &&
          optname == KG_IPV6_HDRINCL))
        return 0;
    return judge(sk, 0, 0, 0, KG_PROTO_PACKET);
}

// A datagram is handed to the program that receives. Not one that came over
// loopback, or back from a multicast group: the pod sent it itself, and can
// have written any sender on it.
// Kernels disagree on the arguments after `sk`, so the result is asked for.
SEC("fexit/__skb_recv_udp")
int BPF_PROG(guard_heard_udp, struct sock *sk)
{
    __u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret) || !ret)
        return 0;
    __u32 gen;
    if (!mode_of_task(&gen) || !bpf_map_lookup_elem(&guard_pods, &gen))
        return 0;
    struct sk_buff *skb = (struct sk_buff *)ret;
    if (BPF_CORE_READ(skb, skb_iif) == KG_LOOPBACK_IFINDEX ||
        BPF_CORE_READ_BITFIELD_PROBED(skb, pkt_type) == KG_PACKET_LOOPBACK)
        return 0;
    struct heard_key key = {
        .netns = netns_of(sk),
        .port = BPF_CORE_READ(sk, __sk_common.skc_num),
    };
    unsigned char *head = BPF_CORE_READ(skb, head);
    unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
    unsigned char *udp = head + BPF_CORE_READ(skb, transport_header);
    __u16 protocol = bpf_ntohs(BPF_CORE_READ(skb, protocol));
    __u32 v4;
    __u16 port;
    if (protocol == KG_ETH_P_IP)
    {
        if (bpf_probe_read_kernel(&v4, sizeof(v4), ip + 12))
            return 0;
        from_v4(&key.from, v4);
    }
    else if (protocol != KG_ETH_P_IPV6 || bpf_probe_read_kernel(&key.from, sizeof(key.from), ip + 8))
        return 0;
    if (bpf_probe_read_kernel(&port, sizeof(port), udp))
        return 0;
    key.from_port = bpf_ntohs(port);
    __u8 one = 1;
    bpf_map_update_elem(&guard_heard, &key, &one, BPF_ANY);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
