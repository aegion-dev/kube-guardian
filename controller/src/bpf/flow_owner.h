// Which pod a socket on the node's own network belongs to (shared by the
// network and the netpolicy objects; each has its own copy of the variable).
//
// Every hostNetwork pod shares that network with the kubelet, etcd and all
// else that runs on the node, so its inode names nobody. The socket does: the
// kernel notes the cgroup of the program that made it, and a connection that is
// accepted takes that of the socket it came in on. Userspace knows the pods'
// cgroups (network_owner.rs). The name of the cgroup is not read here, as
// pod_owner.h does: these programs also run in softirq, in the middle of
// another one that is reading a name.
//
// Include after vmlinux.h, bpf_helpers.h and bpf_core_read.h.

#ifndef KG_FLOW_OWNER_H
#define KG_FLOW_OWNER_H

// The inode of the node's network once a hostNetwork pod is registered.
// Written by userspace.
__u64 node_netns = 0;

// Linux 5.15 made it a plain pointer; the bundled vmlinux.h is older.
struct sock_cgroup_data___515
{
    struct cgroup *cgroup;
} __attribute__((preserve_access_index));

// The id of the cgroup that made `sk`, or 0. Never used again for another.
static __always_inline __u64 sock_cgroup_id(struct sock *sk)
{
    if (!bpf_core_field_exists(struct sock_cgroup_data___515, cgroup) ||
        !bpf_core_field_exists(sk->sk_cgrp_data))
        return 0;
    struct sock_cgroup_data___515 *of =
        (void *)__builtin_preserve_access_index(&sk->sk_cgrp_data);
    return BPF_CORE_READ(of, cgroup, kn, id);
}

// get_and_validate_inum, and who made the socket. On the node's network the
// latter takes the place of the generation: a flow is reported once for each
// pod that has it, not once for whichever comes first.
static __always_inline bool flow_owner(struct sock *sk, __u64 *inum, __u32 *generation,
                                       __u64 *cgroup)
{
    *cgroup = 0;
    if (!get_and_validate_inum(sk, inum, generation))
        return false;
    if (*inum == node_netns)
    {
        *cgroup = sock_cgroup_id(sk);
        *generation = (__u32)*cgroup;
    }
    return true;
}

#endif
