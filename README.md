<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/dark.svg">
  <img alt="kguardian" src="docs/logo/light.svg" width="360">
</picture>

_Least-privilege Kubernetes security policies, generated from what your pods actually do_

</div>

<div align="center">

[![Docs](https://img.shields.io/badge/docs-docs.kguardian.dev-4E3AD9?style=for-the-badge&logo=gitbook&logoColor=white)](https://docs.kguardian.dev)&nbsp;&nbsp;
[![Kubernetes](https://img.shields.io/badge/kubernetes-v1.19%2B-4E3AD9?style=for-the-badge&logo=kubernetes&logoColor=white)](https://kubernetes.io/)&nbsp;&nbsp;
[![License](https://img.shields.io/badge/license-BSL%201.1-3B2BA8?style=for-the-badge)](LICENSE)&nbsp;&nbsp;

</div>

<div align="center">

[![Chart](https://img.shields.io/github/v/release/kguardian-dev/kguardian?filter=chart%2F*&style=flat-square&label=chart&logo=helm&logoColor=white)](https://github.com/kguardian-dev/kguardian/releases)&nbsp;&nbsp;
[![Security Scan](https://img.shields.io/github/actions/workflow/status/kguardian-dev/kguardian/security-scan.yaml?branch=main&style=flat-square&label=security%20scan)](https://github.com/kguardian-dev/kguardian/actions/workflows/security-scan.yaml)&nbsp;&nbsp;
[![Stars](https://img.shields.io/github/stars/kguardian-dev/kguardian?style=flat-square&logo=github)](https://github.com/kguardian-dev/kguardian/stargazers)&nbsp;&nbsp;
[![Last Commit](https://img.shields.io/github/last-commit/kguardian-dev/kguardian?style=flat-square)](https://github.com/kguardian-dev/kguardian/commits/main)&nbsp;&nbsp;

</div>

<div align="center">

[Overview](#-overview) · [In action](#-in-action) · [Features](#-features) · [Architecture](#️-architecture) · [Quick Start](#-quick-start) · [Usage](#️-usage) · [AI Assistant](#-ai-assistant) · [Compatibility](#-compatibility) · [Performance](#-performance) · [Telemetry](#-telemetry) · [Contributing](#-contributing) · [License](#-license)

</div>

# 🔭 Overview

kguardian watches pod traffic and syscalls with eBPF, then writes Kubernetes `NetworkPolicy`, `CiliumNetworkPolicy`, and seccomp profiles from what it sees — no hand-authored rules.

The Controller, an eBPF DaemonSet, records the TCP and UDP connections and the syscalls of the pods on each node. The Broker keeps them in PostgreSQL, per pod and workload. DaemonSet pods and the namespaces `kube-system` and `kguardian` are left out by default. From that baseline the UI and the `kubectl kguardian` plugin write policies you review and apply yourself.

The same baseline gives you findings per workload and a compliance report. If you turn it on, kguardian also tells you which vulnerable packages a container really uses, reports what a container did that its image or your policies did not foresee, and can refuse some of it. [Features](#-features) says what is on and what is off.

## 📸 In action

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/images/readme/network-map.png"><img src="docs/images/readme/network-map.png" alt="Network Map: every observed flow in a namespace, with trusted, egress, and denied edges" /></a>
      <br /><sub><b>Network Map</b>: the observed flows of one namespace (here, Flux), with trusted, egress and would-deny edges.</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/images/readme/policy-builder.png"><img src="docs/images/readme/policy-builder.png" alt="Policy Builder: a least-privilege NetworkPolicy generated from observed traffic" /></a>
      <br /><sub><b>Policy Builder</b>: a <code>NetworkPolicy</code> or <code>CiliumNetworkPolicy</code> written from what the workload did.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="docs/images/readme/seccomp-profiles.png"><img src="docs/images/readme/seccomp-profiles.png" alt="Workloads, seccomp columns: an enforcing SeccompProfile CR with node readiness and drift" /></a>
      <br /><sub><b>Workloads, seccomp columns</b>: the syscall allow-list of each workload, with node readiness and drift against the deployed <code>SeccompProfile</code>.</sub>
    </td>
    <td width="50%" align="center">
      <a href="docs/images/readme/seccomp-export.png"><img src="docs/images/readme/seccomp-export.png" alt="Export a SeccompProfile CR: diff against the deployed CR and the manifest to commit" /></a>
      <br /><sub><b>Export</b>: the <code>SeccompProfile</code> CR and its diff against the deployed one. You commit and apply it; kguardian does not.</sub>
    </td>
  </tr>
</table>

## ✨ Features

### On after `helm install`

- **Network policies.** A Kubernetes `NetworkPolicy` or a `CiliumNetworkPolicy` per pod, namespace or cluster, from the connections that were seen. The other end of a connection is identified when it is recorded, so a pod that later gets the same IP is not mistaken for it ([how](https://docs.kguardian.dev/concepts/peer-attribution)). A direction in which nothing was seen is left out of the policy and stays open; add a default-deny policy for the namespace.
- **Audit before you enforce.** An `AuditNetworkPolicy` takes the same spec as a `NetworkPolicy`. The Evaluator reports the flows it would deny and drops nothing ([how](https://docs.kguardian.dev/concepts/audit-network-policy)).
- **Seccomp profiles.** The syscalls of each workload as seccomp JSON or as a `SeccompProfile` CR. Every syscall is captured by default, which a profile you want to enforce needs. With `seccomp.distribute` the Controller also puts the profiles you apply on every node ([how](https://docs.kguardian.dev/guides/distributing-seccomp-profiles)).
- **Findings per workload.** Pod Security Standards checks, network peers, syscalls, images and compute on one page, in the UI or with [`kubectl kguardian profile`](https://docs.kguardian.dev/cli/profile). What kguardian could not see is shown as `unknown`, not as a pass.
- **Compliance report.** The same checks grouped by the controls of CIS, NSA/CISA, MITRE ATT&CK, PCI DSS, SOC 2, ISO 27001 and NIST. It is evidence for an assessment, not a certification, and several controls stay `unknown` until their source is on ([details](https://docs.kguardian.dev/cli/compliance)).
- **CPU and memory.** Live gauges, findings for throttled and starved pods, and suggested requests from what containers used ([gauges](https://docs.kguardian.dev/guides/compute-gauges), [requests](https://docs.kguardian.dev/guides/resource-requests)). Naming the neighbour that took the CPU needs `compute.contention.enabled`.

### Off until you turn it on

| What it does | Where to start |
| --- | --- |
| Vulnerabilities and SBOMs of running images, from Trivy Operator or kguardian's own Grype matcher, ranked by whether the package is in use and the workload exposed | [vulns](https://docs.kguardian.dev/cli/vulns), [node catalog](https://docs.kguardian.dev/reference/node-catalog) |
| Who signed the running images, and which of them an `ImageTrustPolicy` would deny | [ImageTrustPolicy](https://docs.kguardian.dev/concepts/image-trust-policy) |
| Ways into a workload from outside the cluster, and what an attacker would gain there | [Outside access](https://docs.kguardian.dev/guides/outside-access), [attack paths](https://docs.kguardian.dev/concepts/attack-paths) |
| Reports of changed programs, logins and certificates, of known malware, and of the DNS names behind addresses | [File changes](https://docs.kguardian.dev/concepts/file-changes), [malware](https://docs.kguardian.dev/concepts/malware), [DNS names](https://docs.kguardian.dev/concepts/dns-names) |
| Guards that report, or with `block` refuse, programs the image did not ship and connections your audit policies do not allow | [Exec guard](https://docs.kguardian.dev/concepts/exec-guard), [connection guard](https://docs.kguardian.dev/concepts/connection-guard) |
| A warning, or with `Deny` a refusal, when someone applies a workload with unsafe settings or a known bad image | [Admission policies](https://docs.kguardian.dev/concepts/admission-policies) |
| How kubelets and the control plane are configured, on your own nodes or on EKS, GKE and AKS, and the vulnerable packages of the nodes | [nodes](https://docs.kguardian.dev/cli/nodes), [managed clusters](https://docs.kguardian.dev/guides/managed-clusters) |
| Alerts to Slack, Teams, PagerDuty, a webhook or mail, and reports by mail | [Alerts](https://docs.kguardian.dev/guides/alerts), [reports](https://docs.kguardian.dev/guides/reports) |
| Owners, due dates and comments on findings, and Jira tickets for them | [Follow-ups](https://docs.kguardian.dev/guides/follow-ups) |
| Roles by group and namespace, SCIM, read-only API keys, an access log and its export to a SIEM | [Roles](https://docs.kguardian.dev/guides/roles), [SCIM](https://docs.kguardian.dev/guides/scim), [API keys](https://docs.kguardian.dev/guides/api-keys), [SIEM](https://docs.kguardian.dev/guides/siem) |
| Several clusters in one UI, each with its own Broker and data | [Several clusters](https://docs.kguardian.dev/guides/several-clusters) |
| An assistant that answers from this data, in the UI or through your own MCP client | [AI Assistant](#-ai-assistant) |

Nothing is refused unless you turn on one of three things: the exec guard or the connection guard in `block`, or admission policies with `Deny`. Many of the opt-in features need [Broker authentication](https://docs.kguardian.dev/api-reference/introduction#authentication) first; each page says what it needs and what it misses.

Example policies for common workloads (nginx, Postgres, kube-dns, Prometheus, Istio sidecar, a Go microservice) live in the [Policy Gallery](docs/policy-gallery/). For a comparison with Inspektor Gadget and Security Profiles Operator, see the [docs site](https://docs.kguardian.dev/#comparison-with-other-tools).

## 🏗️ Architecture

```mermaid
graph LR
    subgraph "Each Node"
        C[Controller<br/>Rust + eBPF]
    end
    B[Broker<br/>Rust + Actix]
    DB[(PostgreSQL)]
    E[Evaluator<br/>Go]
    UI[Web UI<br/>React]
    CLI[kubectl kguardian<br/>Go]
    S[Supplychain, optional<br/>Go]

    C -->|traffic + syscalls| B
    B --> DB
    B -->|flows| E
    E -->|would-deny verdicts| B
    UI --> B
    CLI -->|generate policies| B
    S -.->|vulnerabilities, SBOMs, signatures| B

    style C fill:#4E3AD9,color:#fff
    style B fill:#6D5CE6,color:#fff
    style E fill:#6D5CE6,color:#fff
    style UI fill:#6D5CE6,color:#fff
    style CLI fill:#3B2BA8,color:#fff
    style S fill:#6D5CE6,color:#fff
```

| Component | Language | Runs as | Purpose |
| --- | --- | --- | --- |
| **Controller** | Rust + eBPF (C) | DaemonSet | Records connections and syscalls on each node. Also holds the opt-in guards, file, DNS and node checks |
| **Broker** | Rust (Actix) | Deployment + PostgreSQL | Stores what was observed, works out findings and serves the API |
| **Evaluator** | Go | Deployment | Checks live flows against `AuditNetworkPolicy` CRDs and reports would-deny verdicts. The opt-in inventories (RBAC, network policies, outside access, cloud provider) run here too |
| **CLI** (`kubectl kguardian`) | Go | kubectl plugin | Writes network policies and seccomp profiles to files, and reads findings, compliance, images and vulnerabilities |
| **Web UI** | React + TypeScript | Deployment | Network map, findings, workload pages, images, compliance and the Policy Builder |
| **LLM Bridge** | TypeScript | Optional Deployment | The assistant. Runs its tools in-process and can serve them to external MCP clients ([llm-bridge/README.md](llm-bridge/README.md)) |
| **Supplychain** | Go | Optional Deployment | Reads Trivy Operator reports and image signatures. With `supplychain.grype.enabled` a second container matches SBOMs against the Grype database ([supplychain/README.md](supplychain/README.md)) |
| **Cataloger** | Go | Optional sidecar of the Controller | Lists the packages of running containers on the node ([cataloger/README.md](cataloger/README.md)) |

## 🚀 Quick Start

**Prerequisites:** Kubernetes v1.19+, `kubectl` v1.19+, containerd as the container runtime, and Linux kernel **6.2+** on every node that runs the Controller DaemonSet (see [Compatibility](#-compatibility)).

**Before you install:** the Controller runs privileged on the host network and mounts the containerd socket. The Broker API and the UI need no login by default, and any pod in the cluster can reach them; see `broker.auth` and `broker.networkPolicy`. Once a day the Broker contacts version.kguardian.dev ([Telemetry](#-telemetry)).

Install the in-cluster components with Helm, then the `kubectl` plugin:

```bash
helm install kguardian oci://ghcr.io/kguardian-dev/charts/kguardian \
  --namespace kguardian --create-namespace
sh -c "$(curl -fsSL https://raw.githubusercontent.com/kguardian-dev/kguardian/main/scripts/quick-install.sh)"
```

Open the UI at http://localhost:5173:

```bash
kubectl -n kguardian port-forward svc/kguardian-frontend 5173:5173
```

Give the Controller some time to observe real traffic, then generate policies:

```bash
# NetworkPolicy for one pod, saved to ./policies
kubectl kguardian gen networkpolicy my-pod -n default --output-dir ./policies

# Cilium policies for every pod in a namespace
kubectl kguardian gen netpol --all -n staging --type cilium --output-dir ./policies

# Seccomp profiles for all pods in all namespaces
kubectl kguardian gen seccomp -A --output-dir ./seccomp
```

Review the generated YAML, then apply it yourself (`kubectl apply -f ./policies`). For what the output looks like and how to wire it up, see the samples in [`examples/`](examples/): [`seccomp-profiles/`](examples/seccomp-profiles/) (`SeccompProfile` CRs, from audit mode to enforcing, and the pod `Localhost` reference) and [`audit-network-policy/`](examples/audit-network-policy/). Manual download, custom Helm values, Kind setup, verification, upgrades, and uninstall are covered in the [Installation Guide](https://docs.kguardian.dev/installation).

## 🛠️ Usage

The plugin follows the standard `kubectl` command structure:

```bash
kubectl kguardian gen <networkpolicy|seccomp> [pod-name] [flags]
```

| Flag | Applies to | Description |
| --- | --- | --- |
| `-n, --namespace` | both | Namespace scope (defaults to current context namespace) |
| `--all` | both | All pods in the selected namespace (`-a` shorthand: networkpolicy only) |
| `-A, --all-namespaces` | both | All pods in all namespaces |
| `--output-dir` | both | Directory for generated files (`network-policies` / `seccomp-profiles`) |
| `-t, --type` | networkpolicy | `kubernetes` (default) or `cilium` |
| `--dry-run` | networkpolicy | `true` (default). Applying from the CLI is not implemented: it only writes files, whatever you set |
| `--default-action` | seccomp | Action for unlisted syscalls: `SCMP_ACT_ERRNO` (default), `SCMP_ACT_LOG`, `SCMP_ACT_KILL` |

The plugin also reads what the Broker knows: `profile`, `compliance`, `images`, `vulns`, `nodes`, `compute findings` and `access-log`. All commands are in the [CLI docs](https://docs.kguardian.dev/cli/overview).

## 🤖 AI Assistant

kguardian ships an optional natural-language assistant: ask questions like *"what has this pod talked to in the last hour?"* or *"generate a seccomp profile for the payments namespace"* from the Web UI. It's a single service, the LLM Bridge (SSE streaming), that reads the broker's data directly and generates policies and seccomp profiles in-process. You bring an API key for OpenAI, Anthropic, Gemini, or GitHub Copilot.

```yaml
ai:
  enabled: true
  provider: anthropic          # openai | anthropic | gemini | copilot
  secret: kguardian-anthropic  # Secret holding the key under `api-key`
```

Running an OpenAI-compatible gateway (LiteLLM, vLLM, a proxy)? Add `ai.baseUrl` and `ai.model`. Two things to know: the API key is still required — provider availability is gated on the key alone, so point `ai.secret` at your gateway's virtual key (or a dummy value if it's unauthenticated) — and kguardian appends the request path to your base URL **verbatim**, never adding or stripping `/v1`. See the [AI assistant setup](https://docs.kguardian.dev/installation#ai-assistant).

### 🔌 Connect your own MCP client

The assistant's tools can also be served over MCP at `POST /mcp` on the LLM Bridge, so Claude Code — or any MCP client — can read your cluster's observed telemetry and write policies from it. Off by default; enable with `ai.mcp.*`, port-forward, and add one server entry:

```bash
kubectl -n kguardian port-forward svc/kguardian-llm-bridge 8080:8080
claude mcp add --transport http kguardian http://localhost:8080/mcp \
  --header "Authorization: Bearer $KGUARDIAN_MCP_TOKEN"
```

Full walkthrough: [Connect an MCP Client](https://docs.kguardian.dev/guides/mcp-endpoint). Env vars, routes, and local development: [llm-bridge/README.md](llm-bridge/README.md).

## 🧩 Compatibility

The eBPF Controller requires Linux kernel **6.2 or newer** on every node in the DaemonSet. Verify with `uname -r` before installing.

| Distro | Default kernel | Compatible? |
| --- | --- | --- |
| Ubuntu 24.04 | 6.8 | ✅ |
| Ubuntu 22.04 | 5.15 | ❌ (needs HWE 6.2+) |
| RHEL 9 | 5.14 | ❌ |
| Amazon Linux 2023 | 6.1 | ❌ (needs kernel-6.12+ AMI) |
| Debian 12 | 6.1 | ❌ (needs backports) |
| Talos / Bottlerocket | usually 6.1+ | check distro version |

Kernel versions reflect the GA/server defaults shipped by each distro as of May 2026; newer kernels are typically available via each distro's opt-in channels.

### IP families

IPv4, IPv6, and dual-stack clusters are all supported. The Controller reads both `AF_INET` and `AF_INET6` sockets, and policy generation emits `/32` or `/128` ipBlocks per peer — a dual-stack pod gets both families in one policy.

Things to know:

- **Dual-stack pods and Services are tracked on every address**, not just the primary one in `.status.podIP` / `.spec.clusterIP`. A peer is therefore resolved to a `podSelector` regardless of which family the traffic used.
- **Nodes built with `CONFIG_IPV6=n`** are handled: the IPv6 socket fields are read behind a CO-RE existence guard, so the Controller loads and runs normally on such kernels — it simply never sees v6 flows there.
- **Every service listener is dual-stack.** The broker, frontend, llm-bridge and evaluator bind the IPv6 unspecified address (accepting IPv4 as v4-mapped) and fall back to IPv4-only on kernels without IPv6 — so the stack serves IPv4-only, dual-stack, and IPv6-only clusters alike. The broker's `LISTEN_ADDR` env still binds verbatim when set.
- **Kernels with IPv6 as a module but no module BTF** (kernels older than 5.11, or built with `CONFIG_DEBUG_INFO_BTF_MODULES=n` — Debian 11's 5.10 is the common case) can't attach the IPv6 UDP probes. The Controller detects this at startup, logs a warning, and runs with those probes disabled rather than failing; IPv6 TCP capture is unaffected.
- **UDP flows are captured from connected sockets** (glibc's DNS resolver connects, so pod DNS is covered on both families). Unconnected `sendto()` datagrams carry no destination on the socket at the probe point and are not captured — the same behaviour IPv4 has always had, notable mainly for musl-based (Alpine) resolvers.

A generated policy is only as complete as what was observed. If a workload speaks both families but was only exercised over one during the observation window, the policy will reflect that — review before enforcing, as always.

## 📊 Performance

Reference figures from a real-world deployment — a 3-node cluster (18 vCPU / 47 GiB RAM per node, Cilium CNI) observing 234 pods across 26 namespaces of mixed traffic:

- **Controller (eBPF DaemonSet):** ~60 MiB memory and ~0.1–0.6 vCPU per node, tracking the node's connection/syscall rate.
- **Broker + evaluator:** evaluator ~26 MiB / <0.01 vCPU idle; broker sized at 512 MiB request / 2 GiB limit with plenty of headroom at this scale.
- **PostgreSQL** is the dominant consumer (~0.4–2 GiB RAM here, CPU spiking under ingest + autovacuum) — size it generously.
- **Storage growth is dedup-bounded:** once a workload's flow set is learned, new rows drop to ~0/min in steady state. The database grows with *new* behavior, not with time or traffic volume; `broker.audit.retention.days` caps the audit-verdict history.

This is one measured data point, not a synthetic sweep — treat it as an order-of-magnitude envelope. Expect numbers to scale with flow cardinality, not raw pod count.

## 📡 Telemetry

Once a day the Broker asks version.kguardian.dev for the latest versions. That powers the UI's update notice and is the project's only usage signal. It is on by default.

It sends 13 fields: a random install UUID; the Broker, chart and Kubernetes versions; node count and CPU architecture; cloud provider, distribution, CNI, IP family and node OS, each from a fixed list; a size bucket for the number of pods; and which optional features are on. No names, addresses or workload data. Turn it off with `--set telemetry.enabled=false`.

The [telemetry docs](https://docs.kguardian.dev/telemetry) describe each field.

## 🤝 Contributing

Contributions are welcome — read the [contributing guide](CONTRIBUTING.md) to get started. The release process and versioning strategy are documented in [RELEASES.md](RELEASES.md), and security reports go through [SECURITY.md](SECURITY.md).

## 📄 License

Licensed under the [Business Source License 1.1](LICENSE):

- **Free for** development, testing, evaluation, and non-production/non-commercial use
- **Commercial use** requires a commercial license (contact the licensors)
- **Converts to** Apache License 2.0 on January 1, 2029
