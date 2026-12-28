// Exec guard: reports, or refuses, a program that the container's image did
// not ship.
//
// Its own object, loaded only when the guard is on. It is the one probe here
// that can change what a container does, so everything uncertain ends in
// "allow": a pod without a mode, a task whose pod cannot be worked out, a
// file whose layer cannot be read. The links are not pinned: once the
// Controller is gone nothing is refused any more.
//
// fmod_ret and not a BPF LSM program, because that works without "bpf" in the
// kernel's lsm= list. Both hooks are security_*() functions, where a kernel
// allows it.
//
// A file counts as not shipped when it
//  - is in the container's writable layer: written, or changed in any way
//    (a chown too), after the container was created;
//  - has no name any more: a memfd, or deleted;
//  - is in /dev or /dev/shm, or is /etc/hosts, the termination log or the
//    like, which every container is given;
//  - is on a filesystem the container mounted itself, in a user namespace of
//    its own, or on a tmpfs that it mounted a second time there.
// Volumes are not judged: init containers often put programs there. Nor can
// a script be recognised that is passed to an interpreter (`sh x.sh`), and a
// privileged container can remove this program altogether.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "pod_cgroup.h"
// Preemptible programs: parse state must be task-local (pod_owner.h).
#define KG_OWNER_TASK_STORAGE 1
#include "pod_owner.h"
#include "container_file.h"

#define KG_EPERM 1
#define KG_TMPFS_MAGIC 0x01021994

// Keep in sync with controller/src/exec_guard.rs.
#define KG_GUARD_BLOCK 2
#define KG_GUARD_MODE 3
// The pod is in a user namespace from the start (hostUsers: false).
#define KG_GUARD_USERNS 4

#define KG_WHY_WRITABLE 1
#define KG_WHY_UNLINKED 2
#define KG_WHY_DEV 3
#define KG_WHY_OWN_MOUNT 4

#define KG_STAT_UNKNOWN_OWNER 0
#define KG_STAT_LOST 1
#define KG_STATS 2

// One file is reported at once and then at most this often.
#define KG_REPORT_NS (10ULL * 1000 * 1000 * 1000)

// Pod generation -> 1 (audit) or KG_GUARD_BLOCK, and KG_GUARD_USERNS. A pod that is not in here is
// left alone.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, u32);
    __type(value, u32);
} guard_modes SEC(".maps");

// Keep in sync with GuardEventData in controller/src/exec_guard.rs.
struct guard_event
{
    struct runtime_event file;
    // Times this file was judged since it was last reported, this one
    // included.
    __u64 count;
    __u32 blocked;
    __u32 why;
    char comm[16];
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

struct
{
    __uint(type, KG_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct guard_event);
} guard_scratch SEC(".maps");

// guard_event starts with its runtime_event.
#define KG_FILE_EVENT runtime_event
#define KG_FILE_SCRATCH guard_scratch
#include "file_path.h"

struct guard_seen_key
{
    __u64 cgroup_id;
    __u64 ino;
    __u32 dev;
    // Of the file's name: a deleted file's inode number is used again.
    __u32 name;
};

struct guard_seen
{
    __u64 reported_ns;
    __u64 count;
};

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct guard_seen_key);
    __type(value, struct guard_seen);
} guard_seen SEC(".maps");

static __always_inline void count_stat(__u32 i)
{
    __u64 *n = bpf_map_lookup_elem(&guard_stats, &i);
    if (n)
        __sync_fetch_and_add(n, 1);
}

// True for a mount on a directory named "dev" or "shm".
static __always_inline bool is_dev(struct mount___kg *m)
{
    struct dentry *at = BPF_CORE_READ(m, mnt_mountpoint);
    char n[4] = {};
    if (BPF_CORE_READ(at, d_name.len) != 3 ||
        bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(at, d_name.name)) < 0)
        return false;
    return (n[0] == 'd' && n[1] == 'e' && n[2] == 'v') ||
           (n[0] == 's' && n[1] == 'h' && n[2] == 'm');
}

static __always_inline bool named(struct dentry *d, const char *want, __u32 len)
{
    char n[16] = {};
    if (BPF_CORE_READ(d, d_name.len) != len ||
        bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(d, d_name.name)) < 0)
        return false;
    for (__u32 i = 0; i < len && i < sizeof(n); i++)
        if (n[i] != want[i])
            return false;
    return true;
}

// True for a single file that the kubelet or the runtime mounts into every
// container, to be written to. Told by its place on the host, which a mount
// under another name does not change: the termination log is
// <pod>/containers/<name>/<8 characters>. A volume's file mounted by subPath
// is a volume.
static __always_inline bool is_given_file(struct file *file, struct mount___kg *m)
{
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    if (!d || d != BPF_CORE_READ(m, mnt.mnt_root))
        return false;
    if (named(d, "etc-hosts", 9) || named(d, "hosts", 5) || named(d, "hostname", 8) ||
        named(d, "resolv.conf", 11))
        return true;
    return BPF_CORE_READ(d, d_name.len) == 8 &&
           named(BPF_CORE_READ(d, d_parent, d_parent), "containers", 10);
}

// True for a mount the container made, in a user namespace below the pod's: a
// bind mount gives /dev/shm any name. Also for one that is no longer mounted
// anywhere, and has no name to go by.
static __always_inline bool is_own_mount(struct mount___kg *m, __u32 mode)
{
    struct mnt_namespace *ns;
    if (bpf_core_read(&ns, sizeof(ns), &m->mnt_ns) != 0)
        return false;
    if (!ns)
        return true;
    return BPF_CORE_READ(ns, user_ns, level) > (mode & KG_GUARD_USERNS ? 1 : 0);
}

// KG_WHY_* when the image did not ship the file, else 0.
static __always_inline __u32 not_shipped(struct file *file, struct inode *inode, __u32 mode)
{
    // A failed read is not "no links".
    unsigned int nlink;
    if (bpf_core_read(&nlink, sizeof(nlink), &inode->i_nlink) != 0)
        return 0;
    if (nlink == 0)
        return KG_WHY_UNLINKED;
    // Before the layers: on an overlay of its own the container picks them.
    if (BPF_CORE_READ(inode, i_sb, s_user_ns, level) > 0)
        return KG_WHY_OWN_MOUNT;
    __u32 magic = (__u32)BPF_CORE_READ(inode, i_sb, s_magic);
    if (magic == KG_OVERLAYFS_MAGIC)
        return overlay_upper(inode) == KG_UPPER_YES ? KG_WHY_WRITABLE : 0;
    struct mount___kg *m = real_mount(BPF_CORE_READ(file, f_path.mnt));
    if (is_given_file(file, m))
        return KG_WHY_DEV;
    if (magic != KG_TMPFS_MAGIC)
        return 0;
    if (is_dev(m))
        return KG_WHY_DEV;
    // Any other tmpfs is a volume.
    return is_own_mount(m, mode) ? KG_WHY_OWN_MOUNT : 0;
}

// True when the container runtime starts its own sealed copy, a file without
// a name, inside the pod's cgroup. That is before the container's command, so
// its parent is outside every pod and it has not exec'd anything yet, or only
// its parent's own executable (runc 1.1 starts itself again from a memfd).
//
// Never with a parent that orphans are given to: a container's process can
// outlive its own parent and then have one outside the pod as well, in the
// host's pid namespace or as the first of a pid namespace it made. That is
// also true of a runtime in the foreground (`runc run`), which no kubelet uses.
// Only asked for files without a name: with crun the exec of the container's
// command is also the first one.
static __always_inline bool runtime_starts_itself(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (!parent)
        return false;
    __u64 execs = BPF_CORE_READ(task, self_exec_id) - BPF_CORE_READ(task, parent_exec_id);
    if (execs > 1)
        return false;
    __u32 owner = task_pod_generation_of(parent);
    // Unsure: allow.
    if (owner == KG_OWNER_UNKNOWN)
        return true;
    if ((owner & KG_CG_POD) || parent_is_a_reaper(parent))
        return false;
    if (execs == 0)
        return true;
    struct inode *exe = BPF_CORE_READ(task, mm, exe_file, f_inode);
    return exe && exe == BPF_CORE_READ(parent, mm, exe_file, f_inode);
}

static __always_inline void report(struct file *file, struct inode *inode, __u32 gen,
                                   __u32 kind, __u32 why, bool blocked)
{
    struct guard_seen_key key = {
        .cgroup_id = bpf_get_current_cgroup_id(),
        .ino = BPF_CORE_READ(inode, i_ino),
        .dev = BPF_CORE_READ(inode, i_sb, s_dev),
        .name = BPF_CORE_READ(file, f_path.dentry, d_name.hash),
    };
    __u64 now = bpf_ktime_get_ns();
    struct guard_seen *seen = bpf_map_lookup_elem(&guard_seen, &key);
    if (!seen)
    {
        struct guard_seen first = {};
        bpf_map_update_elem(&guard_seen, &key, &first, BPF_NOEXIST);
        seen = bpf_map_lookup_elem(&guard_seen, &key);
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

    struct task_struct *task = bpf_get_current_task_btf();
    struct guard_event *ev =
        bpf_task_storage_get(&guard_scratch, task, 0, KG_LOCAL_STORAGE_GET_F_CREATE);
    if (!ev)
        goto lost;
    ev->file.cgroup_id = key.cgroup_id;
    ev->file.ino = key.ino;
    ev->file.dev = key.dev;
    ev->file.generation = gen;
    ev->file.kind = kind;
    ev->file.pid = bpf_get_current_pid_tgid() >> 32;
    ev->file.fs_magic = (__u32)BPF_CORE_READ(inode, i_sb, s_magic);
    ev->file.nlink = BPF_CORE_READ(inode, i_nlink);
    ev->file.upper = why == KG_WHY_WRITABLE ? KG_UPPER_YES : KG_UPPER_UNKNOWN;
    ev->blocked = blocked;
    ev->why = why;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    // Without a container the event still names the pod.
    if (!container_cgroup_name(ev->file.container))
        ev->file.container[0] = 0;
    kg_file_path(&ev->file, file);
    __u64 n = seen->count;
    ev->count = n;
    long err = bpf_ringbuf_output(&guard_events, ev, sizeof(*ev), 0);
    bpf_task_storage_delete(&guard_scratch, task);
    if (err)
        goto lost;
    __sync_fetch_and_add(&seen->count, -n);
    return;
lost:
    // Report it on its next use instead.
    seen->reported_ns = before;
    count_stat(KG_STAT_LOST);
}

// The hook's return value for `file`: 0, or -EPERM to refuse it.
static __always_inline int judge(struct file *file, __u32 kind)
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
    __u32 *mode = bpf_map_lookup_elem(&guard_modes, &gen);
    if (!mode)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    __u32 why = not_shipped(file, inode, *mode);
    if (!why || (why == KG_WHY_UNLINKED && runtime_starts_itself()))
        return 0;
    bool block = (*mode & KG_GUARD_MODE) == KG_GUARD_BLOCK;
    report(file, inode, gen, kind, why, block);
    return block ? -KG_EPERM : 0;
}

// Called for the file given to execve(), and again for each interpreter a
// script names, so a script run by its own path is judged too.
SEC("fmod_ret/security_bprm_check")
int BPF_PROG(guard_exec, struct linux_binprm *bprm, int ret)
{
    if (ret)
        return ret;
    struct file *file = BPF_CORE_READ(bprm, file);
    return file ? judge(file, KG_RT_EXEC) : 0;
}

// True when the process is the dynamic loader itself, started as a program.
// The name can be trusted: a loader that is not the image's own is refused as
// a program already. Some musl images link the loader to libc.so.
static __always_inline bool is_the_loader(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    char n[6] = {};
    if (bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name)) < 0)
        return false;
    if (n[0] != 'l')
        return false;
    if (n[1] == 'd')
        return n[2] == '-' || n[2] == '.';
    return n[1] == 'i' && n[2] == 'b' && n[3] == 'c' && n[4] == '.';
}

// `ld.so /tmp/x` runs /tmp/x without an exec of it. Only the loader's own
// mappings are judged: programs that unpack a library and load it (Java), or
// map a memfd to run code they compiled (.NET), are common.
SEC("fmod_ret/security_mmap_file")
int BPF_PROG(guard_mmap, struct file *file, unsigned long prot, unsigned long flags, int ret)
{
    if (ret)
        return ret;
    if (!file || !(prot & KG_PROT_EXEC) || !is_the_loader())
        return 0;
    return judge(file, KG_RT_LIB);
}

char LICENSE[] SEC("license") = "GPL";
