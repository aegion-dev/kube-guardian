//! What each compliance framework asks for, and which kguardian checks are
//! evidence for it ([`crate::compliance`]).
//!
//! Control numbers are the frameworks' own; every title is kguardian's own
//! wording, not the framework's text. The CIS Benchmarks are licensed
//! non-commercially and their terms forbid derivative works and claims of a
//! compliance level, so CIS is referenced by number only and nothing here is
//! ever reported as a score or as "compliant".
//!
//! Numbers were checked against: CIS Kubernetes Benchmark v1.12 section 5
//! (kube-bench `cfg/cis-1.12` and Kubescape's regolibrary agree), the ATT&CK
//! for Containers matrix, and Microsoft's published PCI DSS v4.0 and SOC 2
//! control lists.
//!
//! `gaps` name what kguardian has no evidence for. They are part of the
//! report: a control that is left out would read as covered.

use crate::pss_frameworks::{MITRE_ATTACK_NAME, MITRE_ATTACK_REF, NSA_CISA_NAME, NSA_CISA_REF};

pub struct Control {
    pub id: &'static str,
    pub title: &'static str,
    pub checks: &'static [&'static str],
    /// What the checks do not show.
    pub note: Option<&'static str>,
}

pub struct Gap {
    pub id: &'static str,
    pub title: &'static str,
    pub reason: &'static str,
}

pub struct Framework {
    pub id: &'static str,
    pub name: &'static str,
    pub reference: &'static str,
    pub controls: &'static [Control],
    pub gaps: &'static [Gap],
}

const fn c(id: &'static str, title: &'static str, checks: &'static [&'static str]) -> Control {
    Control {
        id,
        title,
        checks,
        note: None,
    }
}

const fn cn(
    id: &'static str,
    title: &'static str,
    checks: &'static [&'static str],
    note: &'static str,
) -> Control {
    Control {
        id,
        title,
        checks,
        note: Some(note),
    }
}

const fn g(id: &'static str, title: &'static str, reason: &'static str) -> Gap {
    Gap { id, title, reason }
}

const OWN_SA: &str = "Covers the ServiceAccounts of running workloads, not users, groups or roles nothing runs with.";
const NAMES_ONLY: &str = "Recognises known program names. It does not scan files.";
const POLICY_NOTE: &str =
    "Shows that a policy restricts each workload, not that its rules are the right ones.";
const NOT_READ: &str = "Not read by kguardian.";
const NODE_CONFIG: &str = "Control plane and node configuration is not read by kguardian.";
const PROCESS: &str = "An organisational process, not visible from the cluster.";

const NSA: Framework = Framework {
    id: "nsa-cisa",
    name: NSA_CISA_NAME,
    reference: NSA_CISA_REF,
    controls: &[
        c(
            "pod-non-root",
            "Pod security: containers do not run as root",
            &["runAsNonRoot", "runAsUser"],
        ),
        c(
            "pod-immutable-fs",
            "Pod security: container file systems are read-only",
            &["readOnlyRootFilesystem"],
        ),
        c(
            "pod-images",
            "Pod security: images are scanned and their origin is known",
            &["urgentVulnerabilities", "imageSignatures"],
        ),
        c(
            "pod-privileges",
            "Pod security: no privileged containers, host access or extra capabilities",
            &[
                "privileged",
                "hostProcess",
                "hostNamespaces",
                "hostPathVolumes",
                "capabilitiesBaseline",
                "capabilitiesRestricted",
                "privilegeEscalation",
                "procMount",
                "sysctls",
                "volumeTypes",
            ],
        ),
        c(
            "pod-tokens",
            "Pod security: ServiceAccount tokens are mounted only where needed",
            &["tokenAutomount"],
        ),
        c(
            "pod-hardening",
            "Pod security: seccomp, AppArmor and SELinux limit containers",
            &[
                "seccompBaseline",
                "seccompRestricted",
                "appArmor",
                "seLinux",
            ],
        ),
        c(
            "network-separation",
            "Network: pods stay off the node's network",
            &["hostNetwork", "hostPorts", "hostProbesLifecycle"],
        ),
        cn(
            "network-policies",
            "Network: policies limit traffic to and from workloads",
            &["networkIngress", "networkEgress"],
            POLICY_NOTE,
        ),
        cn(
            "network-resources",
            "Network: resource limits are set",
            &["memoryLimit"],
            "Checks memory limits only. ResourceQuota and LimitRange are not read.",
        ),
        cn(
            "authorization",
            "Authorization: workloads have only the permissions they need",
            &[
                "rbacClusterAdmin",
                "rbacWildcards",
                "rbacSecrets",
                "rbacCreatePods",
                "rbacEscalate",
                "rbacExec",
                "rbacNodeProxy",
                "rbacCertificates",
                "rbacTokens",
            ],
            OWN_SA,
        ),
        cn(
            "threat-detection",
            "Threat detection: suspicious activity is noticed",
            &["runtimeThreats", "unshippedPrograms"],
            NAMES_ONLY,
        ),
    ],
    gaps: &[
        g(
            "control-plane",
            "Control plane, etcd and kubeconfig protection",
            NODE_CONFIG,
        ),
        g(
            "secrets",
            "Encryption of Secrets and data in transit",
            NOT_READ,
        ),
        g(
            "authentication",
            "User authentication and anonymous access",
            NOT_READ,
        ),
        g("audit-logging", "API server audit logging", NODE_CONFIG),
        g("upgrades", "Upgrades and unused components", NOT_READ),
    ],
};

const MITRE: Framework = Framework {
    id: "mitre-attack",
    name: MITRE_ATTACK_NAME,
    reference: MITRE_ATTACK_REF,
    controls: &[
        c(
            "T1611",
            "Escape to Host",
            &[
                "privileged",
                "hostProcess",
                "hostNamespaces",
                "hostPathVolumes",
                "capabilitiesBaseline",
                "capabilitiesRestricted",
                "appArmor",
                "seLinux",
                "procMount",
                "seccompBaseline",
                "seccompRestricted",
                "sysctls",
                "volumeTypes",
            ],
        ),
        c(
            "T1068",
            "Exploitation for Privilege Escalation",
            &[
                "privilegeEscalation",
                "runAsNonRoot",
                "runAsUser",
                "capabilitiesRestricted",
            ],
        ),
        cn(
            "T1190",
            "Exploit Public-Facing Application",
            &["urgentVulnerabilities"],
            "Counts every workload, exposed or not.",
        ),
        c("T1204.003", "Malicious Image", &["imageSignatures"]),
        c(
            "T1528",
            "Steal Application Access Token",
            &["tokenAutomount", "rbacTokens"],
        ),
        c(
            "T1552.007",
            "Unsecured Credentials: Container API",
            &["rbacSecrets"],
        ),
        c("T1078.001", "Default Accounts", &["defaultServiceAccount"]),
        cn(
            "T1078",
            "Valid Accounts",
            &["rbacClusterAdmin", "rbacWildcards"],
            OWN_SA,
        ),
        c(
            "T1098.006",
            "Additional Container Cluster Roles",
            &["rbacEscalate"],
        ),
        c(
            "T1609",
            "Container Administration Command",
            &["rbacExec", "rbacNodeProxy"],
        ),
        c("T1610", "Deploy Container", &["rbacCreatePods"]),
        cn(
            "T1059",
            "Command and Scripting Interpreter",
            &["runtimeThreats", "unshippedPrograms"],
            NAMES_ONLY,
        ),
        cn(
            "T1496",
            "Resource Hijacking",
            &["runtimeThreats", "memoryLimit"],
            NAMES_ONLY,
        ),
    ],
    gaps: &[
        g("T1133", "External Remote Services", NOT_READ),
        g(
            "T1525",
            "Implant Internal Image",
            "Registries are not watched for changed images.",
        ),
        g(
            "T1612",
            "Build Image on Host",
            "Image builds on nodes are not detected.",
        ),
        g(
            "T1613",
            "Container and Resource Discovery",
            "API server audit logs are not read.",
        ),
        g(
            "T1110",
            "Brute Force",
            "API server audit logs are not read.",
        ),
        g(
            "T1046",
            "Network Service Discovery",
            "Port scans are not detected from traffic.",
        ),
        g("T1498", "Network Denial of Service", "Not detected."),
        g("T1485", "Data Destruction", "Not detected."),
    ],
};

const CIS: Framework = Framework {
    id: "cis",
    name: "CIS Kubernetes Benchmark v1.12, section 5",
    reference: "https://www.cisecurity.org/benchmark/kubernetes",
    controls: &[
        cn(
            "5.1.1",
            "No running workload has cluster-admin",
            &["rbacClusterAdmin"],
            OWN_SA,
        ),
        cn(
            "5.1.2",
            "Workloads cannot read every Secret",
            &["rbacSecrets"],
            OWN_SA,
        ),
        cn(
            "5.1.3",
            "Workload roles use no wildcards",
            &["rbacWildcards"],
            OWN_SA,
        ),
        cn(
            "5.1.4",
            "Workloads cannot create pods",
            &["rbacCreatePods"],
            OWN_SA,
        ),
        c(
            "5.1.5",
            "Workloads do not use the default ServiceAccount",
            &["defaultServiceAccount"],
        ),
        c(
            "5.1.6",
            "Tokens are not mounted automatically",
            &["tokenAutomount"],
        ),
        cn(
            "5.1.8",
            "Workloads cannot bind, escalate or impersonate",
            &["rbacEscalate"],
            OWN_SA,
        ),
        cn(
            "5.1.10",
            "Workloads cannot use the node proxy",
            &["rbacNodeProxy"],
            OWN_SA,
        ),
        cn(
            "5.1.11",
            "Workloads cannot approve certificates",
            &["rbacCertificates"],
            OWN_SA,
        ),
        cn(
            "5.1.13",
            "Workloads cannot create ServiceAccount tokens",
            &["rbacTokens"],
            OWN_SA,
        ),
        c("5.2.2", "No privileged containers", &["privileged"]),
        c(
            "5.2.3",
            "Pods do not share the node's process namespace",
            &["hostPID"],
        ),
        c(
            "5.2.4",
            "Pods do not share the node's IPC namespace",
            &["hostIPC"],
        ),
        c(
            "5.2.5",
            "Pods do not share the node's network",
            &["hostNetwork"],
        ),
        c(
            "5.2.6",
            "Containers cannot gain more privileges",
            &["privilegeEscalation"],
        ),
        c(
            "5.2.7",
            "Containers do not run as root",
            &["runAsNonRoot", "runAsUser"],
        ),
        c("5.2.8", "Containers drop NET_RAW", &["netRaw"]),
        c(
            "5.2.9",
            "Containers drop all capabilities",
            &["capabilitiesRestricted"],
        ),
        c(
            "5.2.10",
            "No Windows HostProcess containers",
            &["hostProcess"],
        ),
        c("5.2.11", "No hostPath volumes", &["hostPathVolumes"]),
        c("5.2.12", "No host ports", &["hostPorts"]),
        cn(
            "5.3.2",
            "A network policy covers every workload",
            &["networkIngress"],
            POLICY_NOTE,
        ),
        c("5.6.2", "A seccomp profile is set", &["seccompRestricted"]),
        c(
            "5.6.3",
            "Security contexts are set",
            &[
                "privilegeEscalation",
                "runAsNonRoot",
                "capabilitiesRestricted",
                "readOnlyRootFilesystem",
            ],
        ),
        c(
            "5.6.4",
            "Nothing runs in the default namespace",
            &["defaultNamespace"],
        ),
    ],
    gaps: &[
        g(
            "1-4",
            "Control plane, etcd, authentication, logging and worker nodes",
            NODE_CONFIG,
        ),
        g("5.1.7", "Members of system:masters", NOT_READ),
        g("5.1.9", "Permission to create PersistentVolumes", NOT_READ),
        g(
            "5.1.12",
            "Permission to change webhook configurations",
            NOT_READ,
        ),
        g(
            "5.2.1",
            "An active policy control mechanism",
            "Admission policies are not read.",
        ),
        g("5.3.1", "A CNI that supports NetworkPolicies", "Not a check on a workload. A policy the CNI does not enforce never counts as passing 5.3.2."),
        g(
            "5.4.1",
            "Secrets as files instead of environment variables",
            NOT_READ,
        ),
        g("5.4.2", "External secret storage", NOT_READ),
        g(
            "5.5.1",
            "Image provenance enforced at admission",
            "Signatures are read, but admission is not.",
        ),
        g("5.6.1", "Namespaces as administrative boundaries", PROCESS),
    ],
};

const PCI: Framework = Framework {
    id: "pci-dss",
    name: "PCI DSS v4.0",
    reference: "https://www.pcisecuritystandards.org/document_library/",
    controls: &[
        cn(
            "1",
            "Traffic to and from workloads is limited",
            &["networkIngress", "networkEgress"],
            "Shows that a policy restricts each workload. It does not know which workloads hold cardholder data, or whether the rules are the right ones.",
        ),
        c(
            "2.2.1",
            "Workloads follow a hardening standard (Pod Security Standards)",
            &[
                "privileged",
                "hostProcess",
                "hostNamespaces",
                "hostPathVolumes",
                "hostPorts",
                "hostProbesLifecycle",
                "capabilitiesBaseline",
                "capabilitiesRestricted",
                "privilegeEscalation",
                "runAsNonRoot",
                "runAsUser",
                "seccompBaseline",
                "seccompRestricted",
                "appArmor",
                "seLinux",
                "procMount",
                "sysctls",
                "volumeTypes",
            ],
        ),
        c(
            "6.3.3",
            "No image has an urgent known vulnerability",
            &["urgentVulnerabilities"],
        ),
        cn(
            "7.2.2",
            "Access is given by least privilege",
            &[
                "rbacClusterAdmin",
                "rbacWildcards",
                "rbacSecrets",
                "rbacEscalate",
            ],
            OWN_SA,
        ),
        cn(
            "7.2.5",
            "Application accounts have only the access they need",
            &[
                "rbacClusterAdmin",
                "rbacWildcards",
                "rbacSecrets",
                "rbacCreatePods",
                "rbacEscalate",
                "rbacExec",
                "rbacNodeProxy",
                "rbacCertificates",
                "rbacTokens",
                "defaultServiceAccount",
                "tokenAutomount",
            ],
            OWN_SA,
        ),
        cn(
            "11.3.1",
            "Internal scans find no high-risk vulnerabilities",
            &["urgentVulnerabilities"],
            "Container images only, and not a record of quarterly scans.",
        ),
        cn(
            "11.5.1",
            "Intrusions are detected",
            &["runtimeThreats", "unshippedPrograms"],
            NAMES_ONLY,
        ),
    ],
    gaps: &[
        g("3", "Protection of stored account data", NOT_READ),
        g("4", "Encryption in transit", NOT_READ),
        g(
            "5",
            "Anti-malware",
            "kguardian recognises known program names but is not an anti-malware tool.",
        ),
        g("8", "User identification and authentication", NOT_READ),
        g("9", "Physical access", PROCESS),
        g(
            "10",
            "Audit logs",
            "API server and application logs are not read.",
        ),
        g(
            "11.5.2",
            "Change detection on critical files",
            "File integrity is not monitored.",
        ),
        g("12", "Security policies and programme", PROCESS),
    ],
};

const SOC2: Framework = Framework {
    id: "soc2",
    name: "SOC 2 Trust Services Criteria (security)",
    reference: "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services",
    controls: &[
        cn("CC6.1", "Logical access to workloads and Secrets is limited", &["rbacSecrets", "rbacClusterAdmin", "rbacTokens", "tokenAutomount", "defaultServiceAccount"], OWN_SA),
        cn("CC6.3", "Workloads run with least privilege", &[
            "rbacClusterAdmin", "rbacWildcards", "rbacCreatePods", "rbacEscalate", "rbacExec", "rbacNodeProxy",
            "rbacCertificates", "privileged", "privilegeEscalation", "runAsNonRoot", "runAsUser",
        ], OWN_SA),
        cn("CC6.6", "Connections to workloads are limited", &["networkIngress", "hostNetwork", "hostPorts"], POLICY_NOTE),
        cn("CC6.8", "Unauthorised software is prevented or detected", &["imageSignatures", "readOnlyRootFilesystem", "runtimeThreats", "unshippedPrograms"], NAMES_ONLY),
        c("CC7.1", "New vulnerabilities are found and handled", &["urgentVulnerabilities"]),
        cn("CC7.2", "Running workloads are watched for anomalies", &["runtimeThreats", "unshippedPrograms"], NAMES_ONLY),
    ],
    gaps: &[
        g("CC1-CC5", "Governance, communication, risk and control activities", PROCESS),
        g("CC6.2", "Adding and removing user access", NOT_READ),
        g("CC6.4-CC6.5", "Physical access and disposal of assets", PROCESS),
        g("CC6.7", "Protection of data in transit", NOT_READ),
        g("CC7.3-CC7.5", "Incident evaluation, response and recovery", PROCESS),
        g("CC8.1", "Change management", PROCESS),
        g("CC9", "Risk mitigation and vendors", PROCESS),
    ],
};

pub static FRAMEWORKS: [Framework; 5] = [NSA, MITRE, CIS, PCI, SOC2];

pub fn framework(id: &str) -> Option<&'static Framework> {
    FRAMEWORKS.iter().find(|f| f.id == id)
}
