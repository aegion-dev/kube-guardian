// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

// Containers whose pod userspace has not registered yet, by cgroup.
//
// The cgroup_mkdir program in syscall.bpf.c marks a container's cgroup before
// anything can run in it, and userspace takes the mark away once the pod is
// registered and its first syscalls are attributed. The network and netpolicy
// objects read the same two maps: bpf.rs hands them those of the syscall object.
//
// Include after vmlinux.h and bpf_helpers.h.

#ifndef KG_PENDING_H
#define KG_PENDING_H

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, u64);   // cgroup id
    __type(value, u64); // bpf_ktime_get_ns() at mkdir
} pending_cgroups SEC(".maps");

// Hot-path gate for the pending path. Every syscall from a task whose
// netns is not registered (host daemons, excluded namespaces) reaches
// capture_pending; without this gate each one paid a helper call and an
// LRU miss even when nothing was pending, which is the steady state.
//
//   [KG_GATE_CREATED]  pending marks set, incremented here by the mkdir
//                      program (atomically; mkdirs can race on CPUs)
//   [KG_GATE_RETIRED]  pending marks deleted, written only by userspace
//                      (controller/src/bpf.rs) after a successful delete
//
// created == retired means nothing is pending and the pending path is two
// array reads. A mark lost to LRU eviction is never counted as retired,
// which leaves the gate open: the old per-syscall cost, never lost data.
#define KG_GATE_CREATED 0
#define KG_GATE_RETIRED 1
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, u32);
    __type(value, u64);
} pending_gate SEC(".maps");

static __always_inline bool is_pending(__u64 cgroup)
{
    return cgroup && bpf_map_lookup_elem(&pending_cgroups, &cgroup);
}

static __always_inline bool anything_pending(void)
{
    u32 created_key = KG_GATE_CREATED, retired_key = KG_GATE_RETIRED;
    __u64 *created = bpf_map_lookup_elem(&pending_gate, &created_key);
    __u64 *retired = bpf_map_lookup_elem(&pending_gate, &retired_key);
    return created && retired && *created != *retired;
}

#endif
