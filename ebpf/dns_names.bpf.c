// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

// DNS names: the answers containers get to their lookups, so that an address
// outside the cluster can be shown with the name it was looked up as.
//
// Its own object, loaded only when the feature is on. It only reads: nothing a
// container does is held up or changed.
//
// An answer counts only for a question the same socket has just asked, with the
// same number and name: anyone can send a datagram that looks like an answer. Both are
// read out of the program's own buffer. In the kernel's, a network card may have
// left an answer in fragments that a probe cannot read. Not seen:
//  - DNS over TCP, TLS, HTTPS or QUIC;
//  - questions to a port that is not in is_dns_port();
//  - programs in a sandbox with a kernel of its own (gVisor, Kata).
// What does not fit in KG_DNS_LEN is cut short, and userspace says so.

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

#define KG_MSG_TRUNC 0x20
#define KG_DNS_HEADER 12
// Resolvers ask for at most 1232 bytes (DNS flag day 2020); some for more.
#define KG_DNS_LEN 1536
#define KG_DNS_QR 0x80
#define KG_DNS_OPCODE 0x78
#define KG_DNS_RCODE 0x0f
// How long an answer may take. Resolvers give up long before.
#define KG_DNS_WAIT_NS (30ULL * 1000 * 1000 * 1000)
// Of one pod in KG_DNS_WINDOW_NS, so that it does not push out those of the
// others.
#define KG_DNS_ANSWERS 1000
#define KG_DNS_QUESTIONS 10000
#define KG_DNS_WINDOW_NS (10ULL * 1000 * 1000 * 1000)

#define KG_STAT_UNKNOWN_OWNER 0
// Always 0: what is lost is noted by pod, in dns_lost.
#define KG_STATS 2

// Not in the bundled vmlinux.h under every name: struct iov_iter had `iov`
// until Linux 6.4 (include/linux/uio.h) and has `__iov` since.
struct iov_iter___old
{
    const struct iovec *iov;
} __attribute__((preserve_access_index));

struct iov_iter___new
{
    __u8 iter_type;
    size_t iov_offset;
    const struct iovec *__iov;
    void *ubuf;
} __attribute__((preserve_access_index));

enum iter_type___any
{
    ITER_IOVEC___any,
    ITER_UBUF___any,
};

// Pod generation -> 1.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, u32);
} dns_pods SEC(".maps");

// Keep in sync with AnswerEventData in controller/src/dns_names.rs.
struct dns_event
{
    __u64 cgroup_id;
    __u32 generation;
    // Bytes in `data`, and of the whole message.
    __u32 len;
    __u32 whole;
    __u32 _pad;
    char container[KG_CONTAINER_NAME];
    __u8 data[KG_DNS_LEN];
};

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} dns_events SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, KG_STATS);
    __type(key, u32);
    __type(value, u64);
} dns_stats SEC(".maps");

static __always_inline void count_stat(__u32 i)
{
    __u64 *n = bpf_map_lookup_elem(&dns_stats, &i);
    if (n)
        __sync_fetch_and_add(n, 1);
}

// Pods of which an answer was lost. Emptied by userspace.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, u8);
} dns_lost SEC(".maps");

static __always_inline void lost(__u32 gen)
{
    __u8 one = 1;
    bpf_map_update_elem(&dns_lost, &gen, &one, BPF_ANY);
}

struct window_key
{
    __u32 gen;
    // What is counted: KG_DNS_ANSWERS or KG_DNS_QUESTIONS.
    __u32 most;
};

struct window
{
    __u64 since_ns;
    __u64 count;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct window_key);
    __type(value, struct window);
} dns_rate SEC(".maps");

static __always_inline bool too_many(__u32 gen, __u32 most)
{
    struct window_key key = {.gen = gen, .most = most};
    __u64 now = bpf_ktime_get_ns();
    struct window *w = bpf_map_lookup_elem(&dns_rate, &key);
    if (!w)
    {
        struct window first = {.since_ns = now, .count = 1};
        bpf_map_update_elem(&dns_rate, &key, &first, BPF_ANY);
        return false;
    }
    if (now - w->since_ns >= KG_DNS_WINDOW_NS)
    {
        w->since_ns = now;
        w->count = 0;
    }
    return __sync_fetch_and_add(&w->count, 1) >= most;
}

// Sockets that asked something: the pod. Most are of no interest, and this
// tells without reading what they received.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, u64);
    __type(value, u32);
} dns_sockets SEC(".maps");

struct question
{
    __u64 sk;
    __u32 id;
    __u32 _pad;
};

struct asked
{
    __u64 at_ns;
    __u64 name;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct question);
    __type(value, struct asked);
} dns_asked SEC(".maps");

struct answer
{
    __u64 hash;
    __u32 gen;
    __u32 _pad;
};

// Answers a pod had in this window, and when: programs that do not remember
// them ask all the time.
struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct answer);
    __type(value, u64);
} dns_seen SEC(".maps");

#define KG_HASH_START 0xcbf29ce484222325ULL
#define KG_HASH(h, b) (((h) ^ (b)) * 0x100000001b3ULL)
// Enough of a name to tell it from others.
#define KG_NAME_LEN 64
// Longer answers are rare, and always reported.
#define KG_SAME_LEN 512

// What tells the name in a message of `len` bytes from others. 0 when it cannot
// be read.
static __always_inline __u64 name_of(const void *data, __u32 len)
{
    __u8 name[KG_NAME_LEN] = {};
    __u32 n = len - KG_DNS_HEADER;
    if (n > KG_NAME_LEN)
        n = KG_NAME_LEN;
    KG_OPAQUE(n);
    if (n > KG_NAME_LEN || bpf_probe_read_user(name, n, data + KG_DNS_HEADER))
        return 0;
    __u64 h = KG_HASH_START;
    for (int i = 0; i < KG_NAME_LEN && name[i]; i++)
    {
        __u8 c = name[i];
        if (c >= 'A' && c <= 'Z')
            c |= 0x20;
        h = KG_HASH(h, c);
    }
    return h | 1;
}

// The ports DNS servers of a cluster listen on. Where connect() is already
// translated from a Service to a pod, as Cilium can, it is the pod's port:
// 5353 on OpenShift, 1053 where CoreDNS may not use 53.
static __always_inline bool is_dns_port(__be16 port)
{
    return port == bpf_htons(53) || port == bpf_htons(1053) || port == bpf_htons(5353);
}

// The program's buffer, after `len` bytes were written to it or before anything
// was read from it. NULL when it is in several pieces and `len` went over more
// than one.
static __always_inline const void *buffer_of(struct msghdr *msg, __u32 len)
{
    struct iov_iter___new *it = (void *)__builtin_preserve_access_index(&msg->msg_iter);
    __u8 type = BPF_CORE_READ(it, iter_type);
    if (bpf_core_enum_value_exists(enum iter_type___any, ITER_UBUF___any) &&
        type == bpf_core_enum_value(enum iter_type___any, ITER_UBUF___any))
        return BPF_CORE_READ(it, ubuf);
    if (type != bpf_core_enum_value(enum iter_type___any, ITER_IOVEC___any))
        return 0;
    const struct iovec *iov;
    if (bpf_core_field_exists(struct iov_iter___new, __iov))
        iov = BPF_CORE_READ(it, __iov);
    else
        iov = BPF_CORE_READ((struct iov_iter___old *)it, iov);
    __u64 offset = BPF_CORE_READ(it, iov_offset);
    if (offset < len)
    {
        // It moved on to the next piece when this one was full.
        iov--;
        if (offset || BPF_CORE_READ(iov, iov_len) != len)
            return 0;
    }
    return BPF_CORE_READ(iov, iov_base);
}

static __always_inline int asks(struct sock *sk, struct msghdr *msg, __u64 len)
{
    __be16 port = BPF_CORE_READ(sk, __sk_common.skc_dport);
    void *to = BPF_CORE_READ(msg, msg_name);
    // In the same place for IPv4 and IPv6.
    if (to && bpf_probe_read_kernel(&port, sizeof(port), &((struct sockaddr_in *)to)->sin_port))
        return 0;
    if (!is_dns_port(port) || len < KG_DNS_HEADER)
        return 0;
    __u32 owner = task_pod_generation();
    if (owner == KG_OWNER_UNKNOWN)
    {
        count_stat(KG_STAT_UNKNOWN_OWNER);
        return 0;
    }
    __u32 gen = owner & KG_CG_GEN_MASK;
    if (!(owner & KG_CG_POD) || !bpf_map_lookup_elem(&dns_pods, &gen))
        return 0;
    const void *data = buffer_of(msg, 0);
    __u8 head[KG_DNS_HEADER];
    if (!data || bpf_probe_read_user(head, sizeof(head), data))
    {
        lost(gen);
        return 0;
    }
    if (head[2] & (KG_DNS_QR | KG_DNS_OPCODE))
        return 0;
    struct question q = {.sk = (__u64)sk, .id = head[0] << 8 | head[1]};
    struct asked a = {.at_ns = bpf_ktime_get_ns(), .name = name_of(data, len > KG_DNS_LEN ? KG_DNS_LEN : len)};
    if (!a.name || too_many(gen, KG_DNS_QUESTIONS))
    {
        lost(gen);
        return 0;
    }
    if (bpf_map_update_elem(&dns_asked, &q, &a, BPF_ANY) ||
        bpf_map_update_elem(&dns_sockets, &q.sk, &gen, BPF_ANY))
        lost(gen);
    return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(dns_asks, struct sock *sk, struct msghdr *msg, size_t len)
{
    return asks(sk, msg, len);
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(dns_asks_v6, struct sock *sk, struct msghdr *msg, size_t len)
{
    return asks(sk, msg, len);
}

// Kernels disagree on the arguments after `len`, so the result is asked for.
static __always_inline int received(void *ctx, struct sock *sk, struct msghdr *msg, __u64 room)
{
    struct question q = {.sk = (__u64)sk};
    __u32 *asked_by = bpf_map_lookup_elem(&dns_sockets, &q.sk);
    if (!asked_by)
        return 0;
    __u32 gen = *asked_by;
    __u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret) || (__s32)ret < KG_DNS_HEADER)
        return 0;
    __u32 len = (__u32)ret;
    // Not all of it: it only looks how long the answer is, or cannot use it.
    if (len > room || (BPF_CORE_READ(msg, msg_flags) & KG_MSG_TRUNC))
        return 0;
    const void *data = buffer_of(msg, len);
    __u8 head[KG_DNS_HEADER];
    if (!data || bpf_probe_read_user(head, sizeof(head), data))
    {
        lost(gen);
        return 0;
    }
    q.id = head[0] << 8 | head[1];
    struct asked *a = bpf_map_lookup_elem(&dns_asked, &q);
    if (!a || !(head[2] & KG_DNS_QR))
        return 0;
    __u64 now = bpf_ktime_get_ns();
    if (now - a->at_ns > KG_DNS_WAIT_NS || a->name != name_of(data, len))
        return 0;
    // An answer, without an error, with something in it. After another one the
    // program can still get this from the next server.
    if ((head[3] & KG_DNS_RCODE) || !(head[6] | head[7]))
        return 0;
    __u32 whole = len;
    struct dns_event *ev = bpf_ringbuf_reserve(&dns_events, sizeof(*ev), 0);
    if (!ev)
    {
        lost(gen);
        return 0;
    }
    bool named = container_cgroup_name(ev->container);
    if (len > KG_DNS_LEN)
        len = KG_DNS_LEN;
    // Right before its use, or Linux 6.1 forgets the limit.
    KG_OPAQUE(len);
    if (!named || len > KG_DNS_LEN || bpf_probe_read_user(ev->data, len, data))
    {
        bpf_ringbuf_discard(ev, 0);
        lost(gen);
        return 0;
    }
    bpf_map_delete_elem(&dns_asked, &q);
    if (whole <= KG_SAME_LEN)
    {
        struct answer same = {.hash = KG_HASH_START, .gen = gen};
        // All but its number.
        for (__u32 i = 2; i < KG_SAME_LEN && i < whole; i++)
            same.hash = KG_HASH(same.hash, ev->data[i]);
        __u64 *last = bpf_map_lookup_elem(&dns_seen, &same);
        if (last && now - *last < KG_DNS_WINDOW_NS)
        {
            bpf_ringbuf_discard(ev, 0);
            return 0;
        }
        bpf_map_update_elem(&dns_seen, &same, &now, BPF_ANY);
    }
    if (too_many(gen, KG_DNS_ANSWERS))
    {
        bpf_ringbuf_discard(ev, 0);
        lost(gen);
        return 0;
    }
    ev->cgroup_id = bpf_get_current_cgroup_id();
    ev->generation = gen;
    ev->len = len;
    ev->whole = whole;
    ev->_pad = 0;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(dns_received, struct sock *sk, struct msghdr *msg, size_t len)
{
    return received(ctx, sk, msg, len);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(dns_received_v6, struct sock *sk, struct msghdr *msg, size_t len)
{
    return received(ctx, sk, msg, len);
}

char LICENSE[] SEC("license") = "GPL";
