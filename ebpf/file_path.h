// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

// Rebuilds the path of a file into an event, leaf first (shared by the
// runtime-inventory and exec-guard objects).
//
// The includer defines KG_FILE_EVENT, a struct with `path_len`, `ncomp`,
// `complete` and `path[KG_PATH_BUF]`, and KG_FILE_SCRATCH, the task storage
// map the event is built in. Include after container_file.h and both.

// The walk's position. Its counters (bytes used, components, done) live
// in the event, a map value, not here: a pre-6.7 verifier checks the
// callback as if it ran once, and would treat stack-held counters as the
// constants of that iteration and drop the bounds check on them as dead
// code (see pod_owner.h).
struct kg_path_ctx
{
    struct dentry *d;
    struct mount___kg *mnt;
};

// One path component per call: append d's name, or cross to the parent
// mount at a mount root, or stop at the mount namespace root (a mount
// that is its own parent: the container's rootfs after pivot_root).
static long kg_path_step(__u64 i, void *vctx)
{
    struct kg_path_ctx *c = vctx;
    __u32 key = 0;
    struct KG_FILE_EVENT *ev =
        bpf_task_storage_get(&KG_FILE_SCRATCH, bpf_get_current_task_btf(), 0, 0);
    if (!ev)
        return 1;
    // Copy out of the (local, non-kernel) context struct before any CO-RE
    // read: BPF_CORE_READ(c->mnt, ...) would record a relocation against
    // kg_path_ctx itself, which no kernel BTF has.
    struct dentry *d = c->d;
    struct mount___kg *m = c->mnt;
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
    struct dentry *mnt_root = BPF_CORE_READ(m, mnt.mnt_root);

    if (d == mnt_root)
    {
        struct mount___kg *up = BPF_CORE_READ(m, mnt_parent);
        if (up == m || !up)
        {
            ev->complete = 1;
            return 1;
        }
        c->d = BPF_CORE_READ(m, mnt_mountpoint);
        c->mnt = up;
        return 0;
    }
    // A dentry that is its own parent and not a mount root: a filesystem
    // root with nothing above it ("/"), or a pseudo file such as a memfd
    // ("memfd:<name>" on the kernel's internal shmem mount). The pseudo
    // file's name is the whole path; a real root adds nothing.
    bool top = d == parent;

    __u32 off = ev->path_len;
    if (off >= KG_PATH_OFF_MAX)
        return 1;
    off &= KG_PATH_OFF_MAX - 1;
    const unsigned char *name = BPF_CORE_READ(d, d_name.name);
    long n = bpf_probe_read_kernel_str(&ev->path[off], KG_PATH_NAME_MAX, name);
    if (n <= 0)
        return 1;
    if (top)
    {
        if (ev->path[off] != '/')
        {
            ev->path_len = off + (__u32)n;
            ev->ncomp++;
        }
        ev->complete = 1;
        return 1;
    }
    ev->path_len = off + (__u32)n;
    ev->ncomp++;
    c->d = parent;
    return 0;
}

static __always_inline void kg_file_path(struct KG_FILE_EVENT *ev, struct file *file)
{
    struct kg_path_ctx c = {
        .d = BPF_CORE_READ(file, f_path.dentry),
        .mnt = real_mount(BPF_CORE_READ(file, f_path.mnt)),
    };
    ev->path_len = 0;
    ev->ncomp = 0;
    ev->complete = 0;
    bpf_loop(KG_PATH_DEPTH, kg_path_step, &c, 0);
}
