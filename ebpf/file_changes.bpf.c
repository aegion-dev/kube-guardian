// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

// File changes: a container that writes, replaces, removes or links one of the
// files listed in controller/src/file_changes.rs (programs, libraries, logins,
// certificates and the like), or changes who may use it.
//
// Its own object, loaded only when the feature is on. It only looks: every
// hook here is fexit.
//
// An open for writing is seen when it has been allowed. Most others are noted
// in security_path_*(), the only place that has the path, and sent when the
// function that does it has returned 0 as well: a refused `rm /etc/passwd`
// changed nothing.
//
// Which file it is: for the container's own root filesystem its place in that,
// so neither a chroot nor a bind mount under another name hides it. For a
// volume the path it is mounted at.
//
// What is not seen is listed in docs/concepts/file-changes.mdx.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "pod_cgroup.h"
// Preemptible programs: parse state must be task-local (pod_owner.h).
#define KG_OWNER_TASK_STORAGE 1
#include "pod_owner.h"
#include "container_file.h"
#include "report_once.h"

#define KG_FMODE_WRITE 0x2
#define KG_FMODE_CREATED 0x100000
#define KG_O_TRUNC 01000
#define KG_RENAME_EXCHANGE 2
// mnt_ns of a mount only the kernel uses (MNT_NS_INTERNAL).
#define KG_NS_INTERNAL -22

// Keep in sync with controller/src/file_changes.rs.
#define KG_OP_WRITE 1
#define KG_OP_CREATE 2
#define KG_OP_DELETE 3
#define KG_OP_RENAME 4
#define KG_OP_REPLACE 5
#define KG_OP_PERMISSIONS 6
#define KG_OP_LINK 7

#define KG_STAT_UNKNOWN_OWNER 0
#define KG_STAT_LOST 1
#define KG_STATS 2

// Different changes a container may report in KG_REPORT_NS, of each kind of
// file. The buffer is one for the whole node.
#define KG_BUDGET 50

// Power of two, for the mask.
#define KG_MAX_DEPTH 64
#define KG_NAME 32
#define KG_ROOT 1
#define KG_WATCHED (1U << 31)
#define KG_KIND_SHIFT 24
// Not a kind: what cannot be told about a pod has a budget of its own.
#define KG_KIND_MORE 0xff
#define KG_NODE_MASK 0xffffff

// Pods to watch, by generation.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, u32);
} change_pods SEC(".maps");

// The watched paths as a tree: (directory, name) -> the number of what is
// there. With KG_WATCHED it and everything below it is watched, as the kind of
// file in the bits below that. The name "*" stands for any that is not listed.
// The root is KG_ROOT.
struct tree_key
{
    __u32 node;
    char name[KG_NAME];
};

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct tree_key);
    __type(value, u32);
} change_tree SEC(".maps");

// Keep in sync with ChangeEventData in controller/src/file_changes.rs.
struct change_event
{
    __u64 cgroup_id;
    // Times since this was last reported, this one included.
    __u64 count;
    __u32 generation;
    __u32 op;
    __u32 pid;
    __u32 ncomp;
    __u32 complete;
    __u32 path_len;
    __u32 kind;
    // Not a change: the container made more than are reported.
    __u32 more;
    char comm[16];
    char container[KG_CONTAINER_NAME];
    char path[KG_PATH_BUF];
};

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} change_events SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, KG_STATS);
    __type(key, u32);
    __type(value, u64);
} change_stats SEC(".maps");

// By the directory and the name, not the file: a program that writes a new
// file and moves it into place has a new one every time.
struct change_seen_key
{
    __u64 cgroup_id;
    __u64 dir;
    __u32 dev;
    __u32 name;
    __u32 op;
    __u32 pad;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct change_seen_key);
    __type(value, struct kg_seen);
} change_seen SEC(".maps");

struct change_budget_key
{
    __u64 cgroup_id;
    __u32 kind;
    __u32 pad;
};

struct change_budget
{
    __u64 since_ns;
    __u64 used;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct change_budget_key);
    __type(value, struct change_budget);
} change_budgets SEC(".maps");

// What a task is doing. A rename can be two changes: what is at the new name,
// and what is no longer at the old one. Kept until the task ends, as making it
// for each open would cost more.
struct change_task
{
    // The file security_path_*() was asked about; the call that then succeeds
    // for the same one sends `ev`.
    __u64 pending;
    struct change_seen_key key[2];
    struct change_event ev[2];
    // Walking a path: the names from the file up, and how many.
    __u32 n;
    __u32 whole;
    __u32 node;
    __u32 watched;
    __u32 skipped;
    __u32 kind;
    __u64 up[KG_MAX_DEPTH];
    struct tree_key tree;
};

struct
{
    __uint(type, KG_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct change_task);
} change_scratch SEC(".maps");

static __always_inline struct change_task *task_change(__u64 flags)
{
    // NULL is also "busy", before 6.6.
    return bpf_task_storage_get(&change_scratch, bpf_get_current_task_btf(), 0, flags);
}

static __always_inline void count_stat(__u32 i)
{
    __u64 *n = bpf_map_lookup_elem(&change_stats, &i);
    if (n)
        __sync_fetch_and_add(n, 1);
}

// ---- Which file ----------------------------------------------------------

struct change_walk
{
    struct dentry *d;
    // NULL: stay in the file's own filesystem, up to `top` or its root.
    struct mount___kg *mnt;
    struct dentry *top;
};

// One step up. As in file_path.h, what is counted lives in the task's storage
// and not here, for verifiers before 6.7.
static long walk_up(__u64 i, void *vctx)
{
    struct change_walk *c = vctx;
    struct change_task *t = task_change(0);
    if (!t)
        return 1;
    struct dentry *d = c->d;
    struct mount___kg *m = c->mnt;
    struct dentry *parent = BPF_CORE_READ(d, d_parent);

    if (m && d == BPF_CORE_READ(m, mnt.mnt_root))
    {
        struct mount___kg *up = BPF_CORE_READ(m, mnt_parent);
        if (up == m || !up)
        {
            t->whole = 1;
            return 1;
        }
        c->d = BPF_CORE_READ(m, mnt_mountpoint);
        c->mnt = up;
        return 0;
    }
    if (d == c->top || d == parent)
    {
        // Past `top`: it is not below it, and has to be found by its mounts.
        t->whole = m || !c->top || d == c->top;
        return 1;
    }
    __u32 n = t->n;
    if (n >= KG_MAX_DEPTH)
        return 1;
    t->up[n & (KG_MAX_DEPTH - 1)] = (__u64)d;
    t->n = n + 1;
    c->d = parent;
    return 0;
}

// Python writes these next to every library it loads.
static __always_inline bool is_pycache(const char *n)
{
    return n[0] == '_' && n[1] == '_' && n[2] == 'p' && n[3] == 'y' && n[4] == 'c' &&
           n[5] == 'a' && n[6] == 'c' && n[7] == 'h' && n[8] == 'e' && n[9] == '_' &&
           n[10] == '_' && n[11] == 0;
}

// One step down the tree of watched paths.
static long walk_down(__u64 i, void *vctx)
{
    struct change_task *t = task_change(0);
    if (!t)
        return 1;
    __u32 n = t->n;
    if (i >= n)
        return 1;
    struct dentry *d = (struct dentry *)t->up[(n - 1 - (__u32)i) & (KG_MAX_DEPTH - 1)];
    __builtin_memset(t->tree.name, 0, KG_NAME);
    if (bpf_probe_read_kernel_str(t->tree.name, KG_NAME, BPF_CORE_READ(d, d_name.name)) <= 0)
    {
        t->node = 0;
        return 1;
    }
    // Directly in it: in a directory below it Python looks for nothing.
    if (i + 2 == n && is_pycache(t->tree.name))
        t->skipped = 1;
    // Below a watched directory only for a closer kind of file.
    if (t->watched && !t->node)
        return 0;
    t->tree.node = t->node;
    __u32 *at = 0;
    if (BPF_CORE_READ(d, d_name.len) < KG_NAME)
        at = bpf_map_lookup_elem(&change_tree, &t->tree);
    if (!at)
    {
        __builtin_memset(t->tree.name, 0, KG_NAME);
        t->tree.name[0] = '*';
        at = bpf_map_lookup_elem(&change_tree, &t->tree);
    }
    if (!at)
    {
        t->node = 0;
        return t->watched ? 0 : 1;
    }
    t->node = *at & KG_NODE_MASK;
    if (*at & KG_WATCHED)
    {
        __u32 kind = (*at & ~KG_WATCHED) >> KG_KIND_SHIFT;
        t->watched = 1;
        if (kind)
            t->kind = kind;
    }
    return 0;
}

// The names into event *vctx, the file's own first, as decode_path() in
// runtime_inventory.rs reads them.
static long write_path(__u64 i, void *vctx)
{
    __u32 *second = vctx;
    struct change_task *t = task_change(0);
    if (!t)
        return 1;
    struct change_event *ev = *second ? &t->ev[1] : &t->ev[0];
    if (i >= t->n)
    {
        ev->complete = 1;
        return 1;
    }
    __u32 off = ev->path_len;
    if (off >= KG_PATH_OFF_MAX)
        return 1;
    off &= KG_PATH_OFF_MAX - 1;
    struct dentry *d = (struct dentry *)t->up[i & (KG_MAX_DEPTH - 1)];
    long n = bpf_probe_read_kernel_str(&ev->path[off], KG_PATH_NAME_MAX,
                                       BPF_CORE_READ(d, d_name.name));
    if (n <= 0)
        return 1;
    ev->path_len = off + (__u32)n;
    ev->ncomp++;
    return 0;
}

struct change_climb
{
    struct mount___kg *at;
    // The last one below the top: the mount namespace starts with an empty
    // filesystem that `/` is mounted on.
    struct mount___kg *root;
};

static long climb(__u64 i, void *vctx)
{
    struct change_climb *c = vctx;
    struct mount___kg *m = c->at;
    struct mount___kg *up = BPF_CORE_READ(m, mnt_parent);
    if (up == m || !up)
        return 1;
    c->root = m;
    c->at = up;
    return 0;
}

static __always_inline struct mount___kg *root_mount(struct vfsmount *mnt)
{
    struct change_climb c = { .at = real_mount(mnt), .root = real_mount(mnt) };
    bpf_loop(KG_MAX_DEPTH, climb, &c, 0);
    return c.root;
}

// True while the runtime prepares the container: `/` is still the node's, that
// of the task's parent, which is outside every pod. (is_runtime_setup() does
// not know runc 1.1.)
static __always_inline bool root_is_the_nodes(struct super_block *root)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (root != BPF_CORE_READ(parent, fs, root.mnt, mnt_sb))
        return false;
    return !(task_pod_generation_of(parent) & KG_CG_POD);
}

// Where to look for `d`: on the filesystem of the container's root, whatever it
// is mounted as, or by its mounts. A process that may mount can have another
// root and the container's as a mount, so any overlay counts as it. True for
// such a one: it can also be one that the container put over a watched
// directory, which only its mounts show.
static __always_inline bool find_root(struct change_walk *c, struct vfsmount *mnt)
{
    // Out of the local struct first, see file_path.h.
    struct dentry *d = c->d;
    struct super_block *sb = BPF_CORE_READ(d, d_sb);
    struct mount___kg *root = root_mount(mnt);
    struct super_block *root_sb = BPF_CORE_READ(root, mnt.mnt_sb);
    c->top = 0;
    c->mnt = 0;
    bool overlay = (__u32)BPF_CORE_READ(sb, s_magic) == KG_OVERLAYFS_MAGIC;
    if (sb == root_sb)
        // An overlay is the container's alone, and `/` only a part of it when
        // the container made it so.
        c->top = overlay ? 0 : BPF_CORE_READ(root, mnt.mnt_root);
    else if (!overlay || root_is_the_nodes(root_sb))
        c->mnt = real_mount(mnt);
    else
        return true;
    return false;
}

// 1: there is room. 0: the container has used up its budget. 2: it has now.
static __always_inline __u32 budget(__u64 cgroup_id, __u32 kind)
{
    struct change_budget_key key = { .cgroup_id = cgroup_id, .kind = kind };
    __u64 now = bpf_ktime_get_ns();
    struct change_budget *b = bpf_map_lookup_elem(&change_budgets, &key);
    if (!b)
    {
        struct change_budget first = { .since_ns = now };
        bpf_map_update_elem(&change_budgets, &key, &first, BPF_NOEXIST);
        b = bpf_map_lookup_elem(&change_budgets, &key);
        if (!b)
            return 1;
    }
    __u64 since = b->since_ns;
    if (now - since >= KG_REPORT_NS &&
        __sync_val_compare_and_swap(&b->since_ns, since, now) == since)
        b->used = 0;
    __u64 used = __sync_fetch_and_add(&b->used, 1) + 1;
    return used <= KG_BUDGET ? 1 : used == KG_BUDGET + 1 ? 2 : 0;
}

// The pod did something that is not reported: here a path with too many names.
static __always_inline void say_more(struct change_event *ev, __u32 gen)
{
    if (budget(bpf_get_current_cgroup_id(), KG_KIND_MORE) != 1)
        return;
    ev->generation = gen;
    ev->more = 1;
    ev->ncomp = 0;
    ev->path_len = 0;
    ev->container[0] = 0;
    if (bpf_ringbuf_output(&change_events, ev, sizeof(*ev), 0))
        count_stat(KG_STAT_LOST);
}

// Looks for `d` among the watched files, by its mounts from `m` on when that is
// not NULL. False when its path is too deep.
static __always_inline bool find(struct change_task *t, struct change_walk *c, struct dentry *d,
                                 struct mount___kg *m, struct dentry *top)
{
    c->d = d;
    c->mnt = m;
    c->top = top;
    t->n = 0;
    t->whole = 0;
    t->node = KG_ROOT;
    t->watched = 0;
    t->skipped = 0;
    t->kind = 0;
    bpf_loop(KG_MAX_DEPTH * 2, walk_up, c, 0);
    if (!t->whole)
        return false;
    if (t->n)
        bpf_loop(KG_MAX_DEPTH, walk_down, c, 0);
    else
        t->node = 0;
    return true;
}

// Fills event `slot` when `d` is watched. `dir_moves`: a directory is moved,
// which moves what is watched below it.
static __always_inline bool look(struct change_task *t, struct dentry *d, struct vfsmount *mnt,
                                 __u32 gen, __u32 op, __u32 slot, bool dir_moves)
{
    struct change_walk c = { .d = d };
    bool foreign = find_root(&c, mnt);
    struct mount___kg *m = c.mnt;
    struct dentry *top = c.top;
    bool whole = find(t, &c, d, m, top);
    // The first when it is a volume from the filesystem the root is a directory
    // of, the second when it is an overlay on another place.
    if (!whole || (foreign && !(t->watched || (dir_moves && t->node))))
        whole = find(t, &c, d, real_mount(mnt), 0);
    if (!whole)
    {
        say_more(slot ? &t->ev[1] : &t->ev[0], gen);
        return false;
    }
    if (!(t->watched || (dir_moves && t->node)))
        return false;
    // Python makes a file under another name and then moves it.
    if (t->skipped && (op == KG_OP_CREATE || op == KG_OP_RENAME))
        return false;

    struct change_event *ev = slot ? &t->ev[1] : &t->ev[0];
    struct change_seen_key *key = slot ? &t->key[1] : &t->key[0];
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
    key->cgroup_id = bpf_get_current_cgroup_id();
    key->dir = BPF_CORE_READ(parent, d_inode, i_ino);
    key->dev = BPF_CORE_READ(d, d_sb, s_dev);
    key->name = BPF_CORE_READ(d, d_name.hash);
    key->op = op;
    key->pad = 0;
    ev->cgroup_id = key->cgroup_id;
    ev->generation = gen;
    ev->op = op;
    ev->pid = bpf_get_current_pid_tgid() >> 32;
    ev->ncomp = 0;
    ev->complete = 0;
    ev->path_len = 0;
    ev->kind = t->kind;
    bpf_loop(KG_MAX_DEPTH + 1, write_path, &slot, 0);
    return true;
}

// ---- Reports -------------------------------------------------------------

static __always_inline void send(struct change_event *ev, struct change_seen_key *key)
{
    struct kg_seen *seen = bpf_map_lookup_elem(&change_seen, key);
    if (!seen)
    {
        struct kg_seen first = {};
        bpf_map_update_elem(&change_seen, key, &first, BPF_NOEXIST);
        seen = bpf_map_lookup_elem(&change_seen, key);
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
    __u32 room = budget(ev->cgroup_id, ev->kind);
    if (room != 1)
        kg_unclaim(seen, before, n);
    if (!room)
        return;
    ev->more = room == 2;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    // Without a container the event still names the pod.
    if (!container_cgroup_name(ev->container))
        ev->container[0] = 0;
    ev->count = n;
    if (bpf_ringbuf_output(&change_events, ev, sizeof(*ev), 0))
    {
        if (room == 1)
            kg_unclaim(seen, before, n);
        count_stat(KG_STAT_LOST);
        return;
    }
    // It was said to be gone. When it is made again, that has to be said too,
    // however soon.
    if (ev->op == KG_OP_DELETE || ev->op == KG_OP_RENAME)
    {
        key->op = KG_OP_CREATE;
        bpf_map_delete_elem(&change_seen, key);
    }
}

// The generation of the pod the task is in, or 0 when there is nothing to
// watch: no pod, one that is not listed, or the runtime preparing a container.
static __always_inline __u32 watched_pod(void)
{
    __u32 owner = task_pod_generation();
    if (owner == KG_OWNER_UNKNOWN)
    {
        count_stat(KG_STAT_UNKNOWN_OWNER);
        return 0;
    }
    if (!(owner & KG_CG_POD))
        return 0;
    __u32 gen = owner & KG_CG_GEN_MASK;
    if (!bpf_map_lookup_elem(&change_pods, &gen) || is_runtime_setup())
        return 0;
    return gen;
}

// The task's storage with nothing noted, or NULL when there is nothing to
// watch.
static __always_inline struct change_task *begin(__u32 *gen)
{
    *gen = watched_pod();
    if (!*gen)
        return 0;
    struct change_task *t = task_change(KG_LOCAL_STORAGE_GET_F_CREATE);
    if (!t)
    {
        count_stat(KG_STAT_LOST);
        return 0;
    }
    t->pending = 0;
    t->ev[0].op = 0;
    t->ev[1].op = 0;
    return t;
}

static __always_inline bool failed(void *ctx)
{
    __u64 ret = 0;
    return bpf_get_func_ret(ctx, &ret) || (int)ret;
}

// A change that is done, with the path at hand.
static __always_inline void changed(struct path *path, __u32 op)
{
    __u32 gen;
    struct change_task *t = begin(&gen);
    if (t && look(t, BPF_CORE_READ(path, dentry), BPF_CORE_READ(path, mnt), gen, op, 0, false))
        send(&t->ev[0], &t->key[0]);
}

// ---- Opened for writing --------------------------------------------------

// True for the second open that overlayfs does on the filesystem below it.
static __always_inline bool is_inner_open(struct file *file, struct inode *inode)
{
    if (inode != BPF_CORE_READ(file, f_path.dentry, d_inode))
        return true;
    struct mount___kg *m = real_mount(BPF_CORE_READ(file, f_path.mnt));
    return (long)BPF_CORE_READ(m, mnt_ns) == KG_NS_INTERNAL;
}

SEC("fexit/security_file_open")
int BPF_PROG(change_open, struct file *file)
{
    __u32 mode = (__u32)BPF_CORE_READ(file, f_mode);
    // A file opened for reading only can be made or emptied as well.
    if (!(mode & (KG_FMODE_WRITE | KG_FMODE_CREATED)) &&
        !(BPF_CORE_READ(file, f_flags) & KG_O_TRUNC))
        return 0;
    if (failed(ctx))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    // Without a name (O_TMPFILE): seen when it gets one.
    if (!inode || !BPF_CORE_READ(inode, i_nlink) || is_inner_open(file, inode))
        return 0;
    __u32 gen;
    struct change_task *t = begin(&gen);
    __u32 op = mode & KG_FMODE_CREATED ? KG_OP_CREATE : KG_OP_WRITE;
    if (t && look(t, BPF_CORE_READ(file, f_path.dentry), BPF_CORE_READ(file, f_path.mnt), gen, op,
                  0, false))
        send(&t->ev[0], &t->key[0]);
    return 0;
}

SEC("fexit/vfs_truncate")
int BPF_PROG(change_truncate, struct path *path)
{
    if (!failed(ctx))
        changed(path, KG_OP_WRITE);
    return 0;
}

// Not security_path_chown(): it is given structs, and a function with those
// cannot be traced on arm64 before 6.5.
SEC("fexit/chown_common")
int BPF_PROG(change_chown, struct path *path)
{
    if (!failed(ctx))
        changed(path, KG_OP_PERMISSIONS);
    return 0;
}

// ---- The others: asked, then done ----------------------------------------

// `what` is the file finish() is called with.
static __always_inline void note(struct change_task *t, bool watched, struct dentry *what)
{
    if (watched)
        t->pending = (__u64)what;
}

// Overlayfs calls the same functions for the filesystem below it, in between.
static __always_inline void finish(void *ctx, struct dentry *what)
{
    struct change_task *t = task_change(0);
    if (!t || !t->pending || t->pending != (__u64)what)
        return;
    t->pending = 0;
    if (failed(ctx))
        return;
    if (t->ev[0].op)
        send(&t->ev[0], &t->key[0]);
    if (t->ev[1].op)
        send(&t->ev[1], &t->key[1]);
}

SEC("fexit/security_path_unlink")
int BPF_PROG(change_unlink, struct path *dir, struct dentry *dentry)
{
    __u32 gen;
    struct change_task *t = failed(ctx) ? 0 : begin(&gen);
    if (t)
        note(t, look(t, dentry, BPF_CORE_READ(dir, mnt), gen, KG_OP_DELETE, 0, false), dentry);
    return 0;
}

static __always_inline bool is_dir(struct inode *inode)
{
    // S_IFMT, S_IFDIR
    return inode && (BPF_CORE_READ(inode, i_mode) & 0170000) == 0040000;
}

SEC("fexit/security_path_rename")
int BPF_PROG(change_rename, struct path *old_dir, struct dentry *old_dentry, struct path *new_dir,
             struct dentry *new_dentry, unsigned int flags)
{
    __u32 gen;
    struct change_task *t = failed(ctx) ? 0 : begin(&gen);
    if (!t)
        return 0;
    struct vfsmount *mnt = BPF_CORE_READ(new_dir, mnt);
    struct inode *old = BPF_CORE_READ(old_dentry, d_inode);
    struct inode *there = BPF_CORE_READ(new_dentry, d_inode);
    // Two names of one file: rename() then does nothing.
    if (old == there)
        return 0;
    bool dirs = is_dir(old) || is_dir(there);
    __u32 to_op = there ? KG_OP_REPLACE : KG_OP_CREATE;
    __u32 from_op = flags & KG_RENAME_EXCHANGE ? KG_OP_REPLACE : KG_OP_RENAME;
    bool to = look(t, new_dentry, mnt, gen, to_op, 0, dirs);
    bool from = look(t, old_dentry, mnt, gen, from_op, 1, dirs);
    note(t, to || from, old_dentry);
    return 0;
}

// A second name for a watched file is a way to write to it unseen.
SEC("fexit/security_path_link")
int BPF_PROG(change_link, struct dentry *old_dentry, struct path *new_dir,
             struct dentry *new_dentry)
{
    __u32 gen;
    struct change_task *t = failed(ctx) ? 0 : begin(&gen);
    if (!t)
        return 0;
    struct vfsmount *mnt = BPF_CORE_READ(new_dir, mnt);
    bool to = look(t, new_dentry, mnt, gen, KG_OP_CREATE, 0, false);
    bool from = look(t, old_dentry, mnt, gen, KG_OP_LINK, 1, false);
    note(t, to || from, new_dentry);
    return 0;
}

// It can stand for a directory that watched files are looked for in.
SEC("fexit/security_path_symlink")
int BPF_PROG(change_symlink, struct path *dir, struct dentry *dentry)
{
    __u32 gen;
    struct change_task *t = failed(ctx) ? 0 : begin(&gen);
    if (t)
        note(t, look(t, dentry, BPF_CORE_READ(dir, mnt), gen, KG_OP_CREATE, 0, true), dentry);
    return 0;
}

SEC("fexit/security_path_chmod")
int BPF_PROG(change_chmod, struct path *path)
{
    __u32 gen;
    struct change_task *t = failed(ctx) ? 0 : begin(&gen);
    if (!t)
        return 0;
    struct dentry *d = BPF_CORE_READ(path, dentry);
    note(t, look(t, d, BPF_CORE_READ(path, mnt), gen, KG_OP_PERMISSIONS, 0, false), d);
    return 0;
}

SEC("fexit/vfs_unlink")
int BPF_PROG(changed_unlink, void *idmap, struct inode *dir, struct dentry *dentry)
{
    finish(ctx, dentry);
    return 0;
}

// Not in every bundled vmlinux.h.
struct renamedata___kg
{
    struct dentry *old_dentry;
} __attribute__((preserve_access_index));

SEC("fexit/vfs_rename")
int BPF_PROG(changed_rename, struct renamedata___kg *rd)
{
    finish(ctx, BPF_CORE_READ(rd, old_dentry));
    return 0;
}

SEC("fexit/vfs_link")
int BPF_PROG(changed_link, struct dentry *old_dentry, void *idmap, struct inode *dir,
             struct dentry *new_dentry)
{
    finish(ctx, new_dentry);
    return 0;
}

SEC("fexit/vfs_symlink")
int BPF_PROG(changed_symlink, void *idmap, struct inode *dir, struct dentry *dentry)
{
    finish(ctx, dentry);
    return 0;
}

SEC("fexit/notify_change")
int BPF_PROG(changed_permissions, void *idmap, struct dentry *dentry)
{
    finish(ctx, dentry);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
