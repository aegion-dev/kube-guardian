// File changes: a container that writes, replaces, removes or links one of the
// files listed in controller/src/file_changes.rs (programs, libraries, logins,
// certificates and the like), or changes who may use it.
//
// Its own object, loaded only when the feature is on. It only looks: every
// hook here is fentry or fexit.
//
// An open for writing is seen when it has been allowed. The others are noted in
// security_path_*(), the only place that has the path, and sent when the
// function that does it has returned 0: a refused `rm /etc/passwd` changed
// nothing.
//
// Which file it is: for the container's own root filesystem its place in that,
// so neither a chroot nor a bind mount under another name hides it. For a
// volume the path it is mounted at.
//
// Not seen: what is written through a file descriptor opened before the pod was
// listed, through a hard link made before that, changed on the node, or hidden
// by a mount on top. Extended attributes are not looked at.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "pod_cgroup.h"
// Preemptible programs: parse state must be task-local (pod_owner.h).
#define KG_OWNER_TASK_STORAGE 1
#include "pod_owner.h"
#include "container_file.h"

#define KG_FMODE_WRITE 0x2
#define KG_FMODE_CREATED 0x100000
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

// One file is reported at once and then at most this often.
#define KG_REPORT_NS (10ULL * 1000 * 1000 * 1000)

// Power of two, for the mask.
#define KG_MAX_DEPTH 64
#define KG_NAME 32
#define KG_ROOT 1
#define KG_WATCHED (1U << 31)

// Pods to watch, by generation.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, u32);
} change_pods SEC(".maps");

// The watched paths as a tree: (directory, name) -> the number of what is
// there, with KG_WATCHED when it and everything below it is watched. The name
// "*" stands for any that is not listed. The root is KG_ROOT.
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
    char comm[16];
    char container[KG_CONTAINER_NAME];
    char path[KG_PATH_BUF];
};

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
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

struct change_seen
{
    __u64 reported_ns;
    __u64 count;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct change_seen_key);
    __type(value, struct change_seen);
} change_seen SEC(".maps");

// What a task is doing. A rename can be two changes: what is at the new name,
// and what is no longer at the old one.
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
    __u32 pad;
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
    // NULL: stay in the file's own filesystem.
    struct mount___kg *mnt;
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
    if (d == parent)
    {
        t->whole = 1;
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
    if (is_pycache(t->tree.name))
    {
        t->skipped = 1;
        return 1;
    }
    if (t->watched)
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
        return 1;
    }
    t->node = *at & ~KG_WATCHED;
    if (*at & KG_WATCHED)
        t->watched = 1;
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

// True for a file on the filesystem that is mounted at `/` where `mnt` is: the
// container's own. A process in a user namespace of its own can have another
// root and the container's as a mount, so there any overlay counts as it.
// While the runtime prepares a container the root is still the node's.
static __always_inline bool on_root_fs(struct dentry *d, struct vfsmount *mnt)
{
    struct change_climb c = { .at = real_mount(mnt), .root = real_mount(mnt) };
    bpf_loop(KG_MAX_DEPTH, climb, &c, 0);
    struct super_block *sb = BPF_CORE_READ(d, d_sb);
    // Out of the local struct first, see file_path.h.
    struct mount___kg *root = c.root;
    if (sb == BPF_CORE_READ(root, mnt.mnt_sb))
        return true;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    return BPF_CORE_READ(task, nsproxy, mnt_ns, user_ns, level) > 0 &&
           (__u32)BPF_CORE_READ(sb, s_magic) == KG_OVERLAYFS_MAGIC;
}

// Fills event `slot` when `d` is watched. `dir_moves`: a directory is moved,
// which moves what is watched below it.
static __always_inline bool look(struct change_task *t, struct dentry *d, struct vfsmount *mnt,
                                 __u32 gen, __u32 op, __u32 slot, bool dir_moves)
{
    struct change_walk c = {
        .d = d,
        .mnt = on_root_fs(d, mnt) ? 0 : real_mount(mnt),
    };
    t->n = 0;
    t->whole = 0;
    t->node = KG_ROOT;
    t->watched = 0;
    t->skipped = 0;
    bpf_loop(KG_MAX_DEPTH * 2, walk_up, &c, 0);
    if (!t->whole || !t->n)
        return false;
    bpf_loop(KG_MAX_DEPTH, walk_down, &c, 0);
    if (t->skipped || !(t->watched || (dir_moves && t->node)))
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
    bpf_loop(KG_MAX_DEPTH + 1, write_path, &slot, 0);
    return true;
}

// ---- Reports -------------------------------------------------------------

static __always_inline void send(struct change_event *ev, struct change_seen_key *key)
{
    __u64 now = bpf_ktime_get_ns();
    struct change_seen *seen = bpf_map_lookup_elem(&change_seen, key);
    if (!seen)
    {
        struct change_seen first = {};
        bpf_map_update_elem(&change_seen, key, &first, BPF_NOEXIST);
        seen = bpf_map_lookup_elem(&change_seen, key);
        if (!seen)
        {
            count_stat(KG_STAT_LOST);
            return;
        }
    }
    __sync_fetch_and_add(&seen->count, 1);
    __u64 before = seen->reported_ns;
    if (before && now - before < KG_REPORT_NS)
        return;
    seen->reported_ns = now;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    // Without a container the event still names the pod.
    if (!container_cgroup_name(ev->container))
        ev->container[0] = 0;
    __u64 n = seen->count;
    ev->count = n;
    if (bpf_ringbuf_output(&change_events, ev, sizeof(*ev), 0))
    {
        // Report it the next time instead.
        seen->reported_ns = before;
        count_stat(KG_STAT_LOST);
        return;
    }
    __sync_fetch_and_add(&seen->count, -n);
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

static __always_inline void done(void)
{
    bpf_task_storage_delete(&change_scratch, bpf_get_current_task_btf());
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
    if (!(mode & KG_FMODE_WRITE))
        return 0;
    __u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret) || (int)ret)
        return 0;
    __u32 gen = watched_pod();
    if (!gen)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    // Without a name (O_TMPFILE): seen when it gets one.
    if (!inode || !BPF_CORE_READ(inode, i_nlink) || is_inner_open(file, inode))
        return 0;
    struct change_task *t = task_change(KG_LOCAL_STORAGE_GET_F_CREATE);
    if (!t)
    {
        count_stat(KG_STAT_LOST);
        return 0;
    }
    __u32 op = mode & KG_FMODE_CREATED ? KG_OP_CREATE : KG_OP_WRITE;
    if (look(t, BPF_CORE_READ(file, f_path.dentry), BPF_CORE_READ(file, f_path.mnt), gen, op, 0,
             false))
        send(&t->ev[0], &t->key[0]);
    done();
    return 0;
}

SEC("fexit/vfs_truncate")
int BPF_PROG(change_truncate, struct path *path)
{
    __u64 ret = 0;
    if (bpf_get_func_ret(ctx, &ret) || ret)
        return 0;
    __u32 gen = watched_pod();
    if (!gen)
        return 0;
    struct change_task *t = task_change(KG_LOCAL_STORAGE_GET_F_CREATE);
    if (!t)
    {
        count_stat(KG_STAT_LOST);
        return 0;
    }
    if (look(t, BPF_CORE_READ(path, dentry), BPF_CORE_READ(path, mnt), gen, KG_OP_WRITE, 0, false))
        send(&t->ev[0], &t->key[0]);
    done();
    return 0;
}

// ---- The others: asked, then done ----------------------------------------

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

// `what` is the file finish() is called with.
static __always_inline void note(struct change_task *t, bool watched, struct dentry *what)
{
    if (watched)
        t->pending = (__u64)what;
    else
        done();
}

// Overlayfs calls the same functions for the filesystem below it, in between.
static __always_inline void finish(void *ctx, struct dentry *what)
{
    struct change_task *t = task_change(0);
    if (!t || !t->pending || t->pending != (__u64)what)
        return;
    __u64 ret = 0;
    if (!bpf_get_func_ret(ctx, &ret) && !(int)ret)
    {
        if (t->ev[0].op)
            send(&t->ev[0], &t->key[0]);
        if (t->ev[1].op)
            send(&t->ev[1], &t->key[1]);
    }
    done();
}

SEC("fentry/security_path_unlink")
int BPF_PROG(change_unlink, struct path *dir, struct dentry *dentry)
{
    __u32 gen;
    struct change_task *t = begin(&gen);
    if (t)
        note(t, look(t, dentry, BPF_CORE_READ(dir, mnt), gen, KG_OP_DELETE, 0, false), dentry);
    return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(change_rename, struct path *old_dir, struct dentry *old_dentry, struct path *new_dir,
             struct dentry *new_dentry)
{
    __u32 gen;
    struct change_task *t = begin(&gen);
    if (!t)
        return 0;
    struct vfsmount *mnt = BPF_CORE_READ(new_dir, mnt);
    // S_IFDIR
    bool is_dir = (BPF_CORE_READ(old_dentry, d_inode, i_mode) & 0170000) == 0040000;
    __u32 op = BPF_CORE_READ(new_dentry, d_inode) ? KG_OP_REPLACE : KG_OP_CREATE;
    bool to = look(t, new_dentry, mnt, gen, op, 0, is_dir);
    bool from = look(t, old_dentry, mnt, gen, KG_OP_RENAME, 1, is_dir);
    note(t, to || from, old_dentry);
    return 0;
}

// A second name for a watched file is a way to write to it unseen.
SEC("fentry/security_path_link")
int BPF_PROG(change_link, struct dentry *old_dentry, struct path *new_dir,
             struct dentry *new_dentry)
{
    __u32 gen;
    struct change_task *t = begin(&gen);
    if (!t)
        return 0;
    struct vfsmount *mnt = BPF_CORE_READ(new_dir, mnt);
    bool to = look(t, new_dentry, mnt, gen, KG_OP_CREATE, 0, false);
    bool from = look(t, old_dentry, mnt, gen, KG_OP_LINK, 1, false);
    note(t, to || from, new_dentry);
    return 0;
}

SEC("fentry/security_path_symlink")
int BPF_PROG(change_symlink, struct path *dir, struct dentry *dentry)
{
    __u32 gen;
    struct change_task *t = begin(&gen);
    if (t)
        note(t, look(t, dentry, BPF_CORE_READ(dir, mnt), gen, KG_OP_CREATE, 0, false), dentry);
    return 0;
}

static __always_inline void permissions(struct path *path)
{
    __u32 gen;
    struct change_task *t = begin(&gen);
    if (!t)
        return;
    struct dentry *d = BPF_CORE_READ(path, dentry);
    note(t, look(t, d, BPF_CORE_READ(path, mnt), gen, KG_OP_PERMISSIONS, 0, false), d);
}

SEC("fentry/security_path_chmod")
int BPF_PROG(change_chmod, struct path *path)
{
    permissions(path);
    return 0;
}

SEC("fentry/security_path_chown")
int BPF_PROG(change_chown, struct path *path)
{
    permissions(path);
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
