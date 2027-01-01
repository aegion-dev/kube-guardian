<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/dark.svg">
  <img alt="kguardian" src="docs/logo/light.svg" width="320">
</picture>
</h1>

**Least-privilege security for Kubernetes workloads and AI agents, built from what they actually do**

[![Chart](https://img.shields.io/github/v/release/kguardian-dev/kguardian?filter=chart%2F*&style=flat-square&label=chart&color=4E3AD9)](https://github.com/kguardian-dev/kguardian/releases) [![Docs](https://img.shields.io/badge/docs-docs.kguardian.dev-4E3AD9?style=flat-square)](https://docs.kguardian.dev) [![License](https://img.shields.io/badge/license-Elastic%202.0-4E3AD9?style=flat-square)](LICENSE)

[Install](#quick-install) | [Features](#features) | [AI](#for-ai-agents-and-with-them) | [Compare](#how-it-compares) | [Docs](https://docs.kguardian.dev) | [Help](#help)

</div>

kguardian shows you what your applications and AI agents really do in Kubernetes, finds what puts them at risk, and helps you limit them to what they need. It learns from your running workloads, so you start from evidence instead of a blank rule file.

![A tour of the UI with a sample AI agent: what it connects to, a policy for it, attack paths, what to fix first, and compliance](docs/images/readme/tour.gif)

- **See value in minutes.** One Helm command, no code changes, no sidecars.
- **Safe on a live cluster.** It watches and reports. Nothing is blocked until you decide so.
- **Your data stays yours.** It runs in your cluster, and what it records stays there unless you connect a model or an alert channel.
- **Free,** for companies too. No sign-up, and everything on this page works without a license key.

## Quick install

```bash
helm install kguardian oci://ghcr.io/kguardian-dev/charts/kguardian \
  --namespace kguardian --create-namespace --wait

kubectl -n kguardian port-forward svc/kguardian-frontend 5173:5173
```

Open <http://localhost:5173>, pick a namespace and watch your workloads appear. Click one to see what it does and to get a policy for it.

No workload to look at? The [quickstart](https://docs.kguardian.dev/quickstart) brings one. For requirements, k3s, Argo CD and storage, see the [install guide](https://docs.kguardian.dev/installation).

> [!IMPORTANT]
> kguardian runs privileged on every node to see what happens there. Its UI has no login of its own, so [add SSO](https://docs.kguardian.dev/installation#gate-the-ui-behind-sso) before you expose it.

Changed your mind? `helm uninstall kguardian -n kguardian`, and [what else to remove](https://docs.kguardian.dev/installation#uninstall).

## Features

| Feature | What you get |
| :--- | :--- |
| **Live map** | Who talks to whom, inside the cluster and out |
| **[Least privilege](https://docs.kguardian.dev/guides/generating-network-policies)** | Policies for network and system calls, written from what each workload really does |
| **[Safe rollout](https://docs.kguardian.dev/concepts/audit-network-policy)** | See what a policy would block before it blocks anything |
| **[Risks per workload](https://docs.kguardian.dev/concepts/workload-profile)** | Unsafe settings, connections, images and resources on one page |
| **[Compliance](https://docs.kguardian.dev/concepts/compliance)** | Evidence for CIS, NSA/CISA, MITRE ATT&CK, PCI DSS, SOC 2, ISO 27001 and NIST |
| **[Right-sizing](https://docs.kguardian.dev/guides/resource-requests)** | CPU and memory requests from real use |
| **[Vulnerabilities](https://docs.kguardian.dev/concepts/vulnerabilities)** | The ones in code that runs and can be reached come first |
| **[Attack paths](https://docs.kguardian.dev/concepts/attack-paths)** | Where someone could get in, and what they would gain |
| **Runtime protection** | Report or block [unknown programs](https://docs.kguardian.dev/concepts/exec-guard) and [connections](https://docs.kguardian.dev/concepts/connection-guard); find [malware](https://docs.kguardian.dev/concepts/malware) and [changed files](https://docs.kguardian.dev/concepts/file-changes) |
| **Supply chain** | [Who signed your images](https://docs.kguardian.dev/concepts/image-trust-policy), and [scans in CI](https://docs.kguardian.dev/guides/scan-images-in-ci) |
| **[AI assistant and MCP](https://docs.kguardian.dev/guides/mcp-endpoint)** | Ask about your cluster in the UI or from your own agent |
| **[Alerts](https://docs.kguardian.dev/guides/alerts)** | Slack, Teams, PagerDuty, webhook and mail |

## For AI agents, and with them

**Secure the AI you run.** An agent picks its tools and destinations while it runs, and one poisoned prompt can send it somewhere else. kguardian shows what each agent, MCP server and model server really does, and holds it to that. No SDK and no proxy. It limits what an agent can do; it does not read prompts. [Secure an AI agent](https://docs.kguardian.dev/guides/ai-agents)

**Put AI to work on your security.** Connect your own agent over MCP and ask:

> Which pods in `payments` are seeing dropped traffic, and what were they trying to reach?

It answers from what was recorded and drafts the fix. It cannot change your cluster: you review and apply. [Connect an agent](https://docs.kguardian.dev/guides/mcp-endpoint)

## How it compares

| | kguardian | [Kubescape](https://kubescape.io/docs/operator/) | [NeuVector](https://open-docs.neuvector.com/) | [Inspektor Gadget](https://inspektor-gadget.io/docs/latest/gadgets/) | [Security Profiles Operator](https://github.com/kubernetes-sigs/security-profiles-operator) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Live map of connections | ✅ | Headlamp plugin | ✅ | – | – |
| Writes network policies | ✅ | ✅ | Own format | ✅ | – |
| Tests them on live traffic first | ✅ | – | ✅ | – | – |
| Writes seccomp profiles | ✅ | ✅ | – | ✅ | ✅ |
| Compliance reports | ✅ | ✅ | ✅ | – | – |
| Vulnerabilities by what is in use | ✅ | ✅ | – | – | – |
| Attack paths | ✅ | ✅ | – | – | – |
| Malware detection | ✅ | ✅ | – | – | – |
| Blocks at run time | ✅ | Experimental | ✅ | – | ✅ |
| Image signatures | ✅ | ✅ | ✅ | – | – |
| Right-sizing | ✅ | – | – | – | – |
| MCP server for AI agents | ✅ | ✅ | – | ✅ | – |

– means not found in its documentation as of January 2027. [Full comparison](https://docs.kguardian.dev/#comparison-with-other-tools)

## Help

- **Something does not work:** [Troubleshooting](https://docs.kguardian.dev/advanced/troubleshooting), then [open an issue](https://github.com/kguardian-dev/kguardian/issues)
- **A question or an idea:** [Discussions](https://github.com/kguardian-dev/kguardian/discussions)
- **A security problem:** report it privately, see [SECURITY.md](SECURITY.md)
- **You want to contribute:** [CONTRIBUTING.md](CONTRIBUTING.md)

Maintained by [@xUnholy](https://github.com/xUnholy) and [@maheshrayas](https://github.com/maheshrayas).

## License

Free to use under the [Elastic License 2.0](LICENSE). It is not open source: you may not offer kguardian to others as a hosted service or get around its license key, which some [features for larger organisations](https://docs.kguardian.dev/license) need. The [eBPF programs](ebpf) are GPL-2.0.

Once a day kguardian checks for updates and sends [anonymous version and cluster-size facts](https://docs.kguardian.dev/telemetry). Turn it off with `--set telemetry.enabled=false`.
