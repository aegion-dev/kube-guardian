# kguardian's eBPF programs

The programs the kguardian Controller loads into the Linux kernel: what they read, and what the two guards can refuse.
`VERSION` names the Controller release they belong to. The source for any other release is attached to it as
`ebpf-source.tar.gz`.

They are licensed under the GNU General Public License, version 2 (see [LICENSE](LICENSE)). `vmlinux.h`, generated from
the kernel's type information, is LGPL-2.1 or BSD-2-Clause.

| File | Records |
|---|---|
| `network_probe.bpf.c` | TCP and UDP connections of pods |
| `netpolicy_drop.bpf.c` | connections that got no answer |
| `syscall.bpf.c` | which system calls a container makes |
| `seccomp_denial.bpf.c` | system calls a seccomp profile refused |
| `runtime_inventory.bpf.c` | programs run, libraries loaded, capabilities used |
| `file_changes.bpf.c` | changes to programs, logins and other listed files |
| `dns_names.bpf.c` | answers to DNS lookups |
| `sched_contention.bpf.c` | how long containers wait for a CPU |
| `exec_guard.bpf.c` | reports or refuses programs the image did not ship |
| `connection_guard.bpf.c` | reports or refuses connections no policy allows |

To compile one, with clang and the libbpf headers installed:

```bash
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -c network_probe.bpf.c -o network_probe.bpf.o
```
