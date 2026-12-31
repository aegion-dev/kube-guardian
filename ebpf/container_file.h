// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

// Where a file a container uses lives, and which container that is (shared by
// the runtime-inventory and exec-guard objects).
//
// Include after pod_owner.h.

#ifndef KG_CONTAINER_FILE_H
#define KG_CONTAINER_FILE_H

#define KG_OVERLAYFS_MAGIC 0x794c7630
#define KG_UPPER_UNKNOWN 0
#define KG_UPPER_NO 1
#define KG_UPPER_YES 2

// Path buffer: components are written leaf first, each NUL-terminated,
// starting at offsets below KG_PATH_OFF_MAX; a name is read with at most
// KG_PATH_NAME_MAX bytes, so every write stays inside the buffer.
#define KG_PATH_OFF_MAX 1024
#define KG_PATH_NAME_MAX 256
#define KG_PATH_BUF (KG_PATH_OFF_MAX + KG_PATH_NAME_MAX)
#define KG_PATH_DEPTH 48
#define KG_CONTAINER_NAME 128

// What a file is used for.
#define KG_RT_EXEC 1
#define KG_RT_LIB 2

#define KG_PROT_EXEC 0x4

// Keep in sync with RuntimeEventData in controller/src/runtime_inventory.rs.
struct runtime_event
{
    __u64 cgroup_id;
    __u64 ino;
    __u32 dev;
    __u32 generation;
    __u32 kind;
    __u32 ncomp;
    __u32 complete;
    __u32 pid;
    // Where the file lives, for drift (a binary the image did not ship):
    // the superblock magic, the link count (0 = deleted, or a memfd) and,
    // on overlayfs, whether the file is in the container's writable upper
    // layer (KG_UPPER_*).
    __u32 fs_magic;
    __u32 nlink;
    __u32 upper;
    // Bytes of `path` in use.
    __u32 path_len;
    // kernfs name of the cgroup directly below the pod-level one: the
    // container's (cri-containerd-<id>.scope, or the bare id).
    char container[KG_CONTAINER_NAME];
    char path[KG_PATH_BUF];
};

// struct mount is internal to fs/, but in BTF on every supported kernel.
// Only the fields read here.
struct mount___kg
{
    struct mount___kg *mnt_parent;
    struct dentry *mnt_mountpoint;
    struct mnt_namespace *mnt_ns;
    struct vfsmount mnt;
} __attribute__((preserve_access_index));

static __always_inline struct mount___kg *real_mount(struct vfsmount *vfsmnt)
{
    return (struct mount___kg *)((void *)vfsmnt -
                                 bpf_core_field_offset(struct mount___kg, mnt));
}

// overlayfs's inode (fs/overlayfs/ovl_entry.h). overlay is usually a
// module, so the type may only be in module BTF, or absent when overlay is
// not loaded; bpf_core_type_exists keeps the read dead code then.
// __upperdentry is set once the file exists in the upper (writable) layer:
// created there, or copied up by a write or metadata change.
struct ovl_inode___kg
{
    struct inode vfs_inode;
    struct dentry *__upperdentry;
} __attribute__((preserve_access_index));

static __always_inline __u32 overlay_upper(struct inode *inode)
{
    if (!bpf_core_type_exists(struct ovl_inode___kg))
        return KG_UPPER_UNKNOWN;
    struct ovl_inode___kg *oi = (struct ovl_inode___kg *)((void *)inode -
        bpf_core_field_offset(struct ovl_inode___kg, vfs_inode));
    struct dentry *upper = BPF_CORE_READ(oi, __upperdentry);
    return upper ? KG_UPPER_YES : KG_UPPER_NO;
}

// Test hook (VM tests only; never set in production): make the container
// lookup fail as an "unknown" parse would, to exercise the lost-event path.
volatile bool kg_test_container_unknown = false;

// Fill `out` with the kernfs name of the cgroup below the pod's.
// False when it could not be worked out (a parse that could not run, or
// no container cgroup under the pod): the caller must treat the event as
// lost, not send it without a container.
static __always_inline bool container_cgroup_name(char *out)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct kernfs_node *kn = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn);
    struct kernfs_node *below = 0;
    out[0] = 0;
    if (kg_test_container_unknown)
        return false;
    for (int lvl = 0; lvl < KG_CG_LEVELS; lvl++)
    {
        if (!kn)
            return false;
        __u32 g = kg_name_generation((__u64)BPF_CORE_READ(kn, name));
        if (g == KG_OWNER_UNKNOWN)
            return false;
        if (g & KG_CG_POD)
        {
            if (!below)
                return false;
            return bpf_probe_read_kernel_str(out, KG_CONTAINER_NAME,
                                             BPF_CORE_READ(below, name)) > 1;
        }
        below = kn;
        kn = kn_parent(kn);
    }
    return false;
}

#endif
