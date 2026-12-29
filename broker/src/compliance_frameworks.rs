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
//! control lists. The NIST ones come from NIST's own publications: the OSCAL
//! catalogues of SP 800-53 Rev. 5 and CSF 2.0, and the text of SP 800-190 and
//! SP 800-171 Rev. 2 (the revision CMMC names in 32 CFR 170.14). ISO's text is
//! not free, so the Annex A numbers were checked against two published lists
//! (Prowler's and CISO Assistant's).
//!
//! A framework is only here if the checks are real evidence for its controls.
//! Left out: HIPAA (which workloads hold health data is not known), the DISA
//! Kubernetes STIG (most of its control plane and node settings are not read
//! yet), and NIS2, DORA and GDPR (mostly governance). A control that asks for scanning alone is a
//! gap: a vulnerability found does not show how often anyone looks.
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

impl Control {
    /// Whether it is about the nodes and the control plane instead of the
    /// workloads. One control never mixes the two.
    pub fn nodes(&self) -> bool {
        self.checks
            .iter()
            .any(|c| crate::compliance_nodes::find(c).is_some())
    }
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
const NAMES_ONLY: &str = "Recognises known program names only.";
const MALWARE_REST: &str =
    "How systems are chosen, how often they are looked at and what is logged are yours to show. kguardian looks at containers only.";
const POLICY_NOTE: &str =
    "Shows that a policy restricts each workload, not that its rules are the right ones.";
const NOT_READ: &str = "Not read by kguardian.";
const NODE_CONFIG: &str = "This part of the node's configuration is not read by kguardian.";
const AUDIT_NOTE: &str =
    "Shows that an audit policy and somewhere to send the log are set, or that a cloud provider keeps the log. Not what is recorded, or for how long.";
const ENCRYPTION_NOTE: &str =
    "Fails when no encryption is set up in Kubernetes. On your own control plane it never passes: the config holds the keys, so kguardian does not open it. A cloud provider can say. Encrypted disks and etcd's own files are not read.";
/// Certificates between the API server, kubelets and etcd.
const IDENTITIES: &[&str] = &[
    "kubeletClientCA",
    "apiServerKubeletCA",
    "etcdClientAuth",
    "etcdPeerAuth",
];
const IDENTITIES_NOTE: &str =
    "Certificates between the API server, kubelets and etcd. Users and workloads are not covered.";
const CLOUD_NOTE: &str =
    "What the provider of a managed cluster says about it. The rest of the cloud account is not read.";
const ENDPOINT_NOTE: &str =
    "Fails when the endpoint is open to every address. Whether the allowed ones are the right ones is not known.";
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
        c(
            "control-plane",
            "Control plane and kubelets check who may do what",
            &[
                "apiServerAuthorization",
                "apiServerNodeRestriction",
                "kubeletAuthorization",
                "kubeletFiles",
            ],
        ),
        c(
            "etcd",
            "etcd accepts only clients and members with a certificate",
            &["etcdClientAuth", "etcdPeerAuth"],
        ),
        c(
            "authentication",
            "Anonymous access is off",
            &[
                "apiServerAnonymousAuth",
                "kubeletAnonymousAuth",
                "kubeletReadOnlyPort",
            ],
        ),
        cn(
            "audit-logging",
            "API server requests are recorded",
            &["apiServerAuditLog"],
            AUDIT_NOTE,
        ),
        cn(
            "secrets",
            "Secrets are encrypted at rest",
            &["apiServerEncryption"],
            ENCRYPTION_NOTE,
        ),
        cn(
            "api-endpoint",
            "The API server is not open to the internet",
            &["cloudApiEndpoint"],
            ENDPOINT_NOTE,
        ),
        c(
            "network-plugin",
            "The cluster's network enforces network policies",
            &["cloudNetworkPolicies"],
        ),
        c(
            "shared-credentials",
            "No shared credential opens the API",
            &["cloudSharedCredentials"],
        ),
    ],
    gaps: &[
        g("users", "How users sign in", NOT_READ),
        g("transit", "Encryption between workloads", NOT_READ),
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
        c(
            "T1133",
            "External Remote Services",
            &[
                "apiServerAnonymousAuth",
                "kubeletAnonymousAuth",
                "kubeletReadOnlyPort",
            ],
        ),
        cn(
            "T1552.005",
            "Unsecured Credentials: Cloud Instance Metadata API",
            &["cloudNodeIdentity"],
            "Read from GKE only. Pods on the node's own network can still use the node's identity.",
        ),
    ],
    gaps: &[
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
    name: "CIS Kubernetes Benchmark v1.12",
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
        c("1.2.1", "The API server refuses anonymous requests", &["apiServerAnonymousAuth"]),
        c("1.2.5", "The API server checks kubelet certificates", &["apiServerKubeletCA"]),
        c("1.2.6-1.2.8", "The API server uses Node and RBAC authorization", &["apiServerAuthorization"]),
        c("1.2.14", "A kubelet can change only its own node and pods", &["apiServerNodeRestriction"]),
        c("5.4.1", "Secrets are given as files, not as environment variables", &["secretsInEnv"]),
        cn("1.2.27", "Secrets are encrypted at rest", &["apiServerEncryption"], ENCRYPTION_NOTE),
        c("1.3.3", "Each controller has its own identity", &["controllerManagerServiceAccounts"]),
        c("1.3.7", "The controller manager listens locally only", &["controllerManagerBindAddress"]),
        c("1.4.2", "The scheduler listens locally only", &["schedulerBindAddress"]),
        c("2.2", "etcd clients need a certificate", &["etcdClientAuth"]),
        c("2.5", "etcd members need a certificate", &["etcdPeerAuth"]),
        cn("3.2.1", "The API server has an audit policy", &["apiServerAuditLog"], AUDIT_NOTE),
        cn("4.1.5-4.1.6", "Only root can use the kubelet's kubeconfig", &["kubeletFiles"], "Also fails when users other than root can change the kubelet's config files."),
        c("4.2.1", "The kubelet refuses anonymous requests", &["kubeletAnonymousAuth"]),
        c("4.2.2", "The kubelet checks what a caller may do", &["kubeletAuthorization"]),
        c("4.2.3", "The kubelet checks client certificates", &["kubeletClientCA"]),
        c("4.2.4", "The kubelet's unauthenticated port is off", &["kubeletReadOnlyPort"]),
    ],
    gaps: &[
        g("1-4", "Every other setting in sections 1 to 4", "Only the most important control plane and kubelet settings are read."),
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
            "6.3.3 (nodes)",
            "No node has an urgent known vulnerability",
            NODE_VULNS,
            NODE_SOFTWARE,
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
        cn("5.3.2", "Files are compared with known malware", MALWARE, MALWARE_NOTE),
        cn("8.6.2", "Application passwords are not written in configuration", PLAIN, PLAIN_NOTE),
        cn("8.2.2", "Nobody signs in to the API with a shared credential", &["cloudSharedCredentials"], CLOUD_NOTE),
        cn("10.2.1", "Access through the API server is recorded", &["apiServerAuditLog"], AUDIT_NOTE),
    ],
    gaps: &[
        g("3", "Protection of stored account data", NOT_READ),
        g("4", "Encryption in transit", NOT_READ),
        g("5", "Every other anti-malware requirement", MALWARE_REST),
        g("8", "Every other requirement for identification and authentication", NOT_READ),
        g("9", "Physical access", PROCESS),
        g("10", "Every other requirement for audit logs", LOGS),
        g(
            "11.5.2",
            "Change detection on critical files",
            "File changes in containers can be reported per workload (off by default), but are not judged here. Files on the nodes are not watched.",
        ),
        g("12", "Security policies and programme", PROCESS),
    ],
};

const SOC2: Framework = Framework {
    id: "soc2",
    name: "SOC 2 Trust Services Criteria (security)",
    reference: "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services",
    controls: &[
        cn("CC6.1", "Logical access to workloads and Secrets is limited", &["plainTextSecrets", "configMapSecrets", "imageSecrets", "rbacSecrets", "rbacClusterAdmin", "rbacTokens", "tokenAutomount", "defaultServiceAccount"], OWN_SA),
        cn("CC6.3", "Workloads run with least privilege", &[
            "rbacClusterAdmin", "rbacWildcards", "rbacCreatePods", "rbacEscalate", "rbacExec", "rbacNodeProxy",
            "rbacCertificates", "privileged", "privilegeEscalation", "runAsNonRoot", "runAsUser",
        ], OWN_SA),
        cn("CC6.6", "Connections to workloads are limited", &["networkIngress", "hostNetwork", "hostPorts"], POLICY_NOTE),
        cn("CC6.8", "Unauthorised software is prevented or detected", &["imageSignatures", "readOnlyRootFilesystem", "malwareFiles", "runtimeThreats", "unshippedPrograms"], MALWARE_NOTE),
        c("CC7.1", "New vulnerabilities are found and handled", &["urgentVulnerabilities"]),
        cn("CC7.1 (nodes)", "New vulnerabilities in the nodes are found and handled", NODE_VULNS, NODE_SOFTWARE),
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

/// The Pod Security Standards checks: the hardening baseline for a workload.
const POD_STANDARDS: &[&str] = &[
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
];
const PERMISSIONS: &[&str] = &[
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
];
/// What lets a process in a container act with the node's privileges.
const PRIVILEGED_FUNCTIONS: &[&str] = &[
    "privileged",
    "hostProcess",
    "privilegeEscalation",
    "capabilitiesBaseline",
    "capabilitiesRestricted",
    "runAsNonRoot",
    "runAsUser",
];
const ISOLATION: &[&str] = &[
    "privileged",
    "hostProcess",
    "hostNamespaces",
    "hostPID",
    "hostIPC",
    "hostPathVolumes",
    "procMount",
    "seccompBaseline",
    "appArmor",
    "seLinux",
];
const BOUNDARY: &[&str] = &[
    "networkIngress",
    "networkEgress",
    "hostNetwork",
    "hostPorts",
];
const FLOWS: &[&str] = &["networkIngress", "networkEgress"];
const RUNTIME: &[&str] = &["runtimeThreats", "unshippedPrograms"];
const IMAGES_ONLY: &str =
    "Urgent known vulnerabilities in running container images. Nodes are a control of their own, other systems are not scanned, and deadlines are not tracked.";
const PLAIN: &[&str] = &["plainTextSecrets", "configMapSecrets", "imageSecrets"];
const PLAIN_NOTE: &str =
    "Environment variables, commands, arguments, ConfigMaps and image files of running workloads. Source code is not searched.";
const NODE_VULNS: &[&str] = &["nodeVulnerabilities"];
const NODE_SOFTWARE: &str =
    "The operating system, container runtime and kubelet of each node. Deadlines are not tracked.";
const HARDENING_NOTE: &str =
    "Uses the Pod Security Standards as the baseline. Your own may differ.";
const PROVENANCE_NOTE: &str =
    "Images only. Shows that whoever signed the build record can be named, not that they are to be trusted. The record names the builder and the source.";
const SIGNED_NOTE: &str =
    "Shows that running images have a valid signature, not that the signer is one you approve or that unsigned images are blocked.";
const DETECT_ONLY: &str =
    "Detects programs that were not in the image after they ran. It does not prevent them.";
const MALWARE: &[&str] = &["malwareFiles", "runtimeThreats"];
const MALWARE_NOTE: &str =
    "Compares the files of running containers with ClamAV's signatures for Linux, at least once a day. It does not stop a program from running. Volumes, archives, nodes and other systems are not looked at.";
const LOGS: &str = "API server and application logs are not read.";
const OTHER: &str = "kguardian has no evidence for them.";

const NIST_800_53: Framework = Framework {
    id: "nist-800-53",
    name: "NIST SP 800-53 Rev. 5",
    reference: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
    controls: &[
        cn("AC-4", "Traffic between workloads is restricted", FLOWS, POLICY_NOTE),
        cn("AC-6", "Workloads have only the permissions they need", PERMISSIONS, OWN_SA),
        c("AC-6(10)", "Containers cannot use privileged functions", PRIVILEGED_FUNCTIONS),
        cn("CM-6", "Workloads use hardened settings", POD_STANDARDS, HARDENING_NOTE),
        cn("CM-7", "Containers have only the functions they need", &["capabilitiesRestricted", "netRaw", "seccompRestricted", "hostNetwork", "hostPorts"], "Host ports, capabilities and system calls. Which programs an image contains is not judged."),
        cn("CM-11", "Software is not added to running containers", &["unshippedPrograms"], DETECT_ONLY),
        cn("CM-14", "Images are signed", &["imageSignatures"], SIGNED_NOTE),
        cn("RA-5", "Vulnerabilities found by scanning are fixed", &["urgentVulnerabilities"], IMAGES_ONLY),
        cn("SR-4", "It is known where images come from", &["imageProvenance"], PROVENANCE_NOTE),
        cn("SC-6", "Workloads have a memory limit", &["memoryLimit"], "Memory limits only."),
        cn("SC-7", "Connections to and from workloads are controlled", BOUNDARY, POLICY_NOTE),
        cn("SC-7(5)", "Traffic is denied unless a policy allows it", FLOWS, POLICY_NOTE),
        c("SC-39", "Containers are isolated from each other and the node", ISOLATION),
        cn("SI-2", "Known flaws are corrected", &["urgentVulnerabilities"], IMAGES_ONLY),
        cn("SI-2 (nodes)", "Known flaws in the nodes are corrected", NODE_VULNS, NODE_SOFTWARE),
        cn("SI-3", "Known malware is found", MALWARE, MALWARE_NOTE),
        cn("SI-4", "Running workloads are watched for attacks", RUNTIME, NAMES_ONLY),
        cn("SI-7", "Changes to the software in a container are detected", &["unshippedPrograms"], "Sees programs that ran and were not in the image. Other file changes can be reported per workload (off by default), but are not judged here."),
        c("AC-3", "The API server and kubelets check what a caller may do", &["apiServerAuthorization", "kubeletAuthorization"]),
        c("AC-14", "Little can be done without signing in", &["apiServerAnonymousAuth", "kubeletAnonymousAuth", "kubeletReadOnlyPort"]),
        cn("AC-17", "The API server is not open to every address", &["cloudApiEndpoint"], ENDPOINT_NOTE),
        cn("IA-2", "Nobody signs in with a shared credential", &["cloudSharedCredentials"], CLOUD_NOTE),
        cn("AU-12", "Requests to the API server are recorded", &["apiServerAuditLog"], AUDIT_NOTE),
        cn("IA-5(7)", "Passwords and keys are not written in plain text", PLAIN, PLAIN_NOTE),
        cn("IA-9", "Cluster components prove who they are", IDENTITIES, IDENTITIES_NOTE),
        cn("SC-28", "Secrets are encrypted at rest", &["apiServerEncryption"], ENCRYPTION_NOTE),
    ],
    gaps: &[
        g("AC-2", "Account management", NOT_READ),
        g("AU", "Every other audit control", LOGS),
        g("CM-3, CM-5", "Change control", PROCESS),
        g("CP", "Contingency planning and backups", NOT_READ),
        g("IA", "Every other identification control", NOT_READ),
        g("SC-8", "Encryption in transit", NOT_READ),
        g("SC-12, SC-13", "Cryptography and key management", NOT_READ),
        g("AT, CA, IR, MA, MP, PE, PL, PM, PS, PT, SA", "Organisational and physical control families", PROCESS),
        g("other", "Every other control in the catalogue", OTHER),
    ],
};

const NIST_800_190: Framework = Framework {
    id: "nist-800-190",
    name: "NIST SP 800-190 Application Container Security Guide",
    reference: "https://csrc.nist.gov/pubs/sp/800/190/final",
    controls: &[
        cn(
            "4.1.1",
            "Images have no urgent known vulnerability",
            &["urgentVulnerabilities"],
            "Running images. Build and registry gates are not seen.",
        ),
        c(
            "4.1.2",
            "Containers run as a non-privileged user",
            &["runAsNonRoot", "runAsUser"],
        ),
        cn(
            "4.1.5",
            "Images come from a verified source",
            &["imageSignatures"],
            SIGNED_NOTE,
        ),
        cn(
            "4.3.1",
            "Access to the orchestrator follows least privilege",
            PERMISSIONS,
            OWN_SA,
        ),
        cn(
            "4.3.3",
            "Traffic between containers is separated",
            &["networkIngress", "networkEgress", "hostNetwork"],
            "Shows that a policy restricts each workload. Sensitivity levels are not known.",
        ),
        cn(
            "4.4.2",
            "Outgoing traffic from containers is controlled",
            &["networkEgress"],
            POLICY_NOTE,
        ),
        cn(
            "4.4.3",
            "Containers run with a secure configuration",
            POD_STANDARDS,
            HARDENING_NOTE,
        ),
        cn(
            "4.4.4",
            "Compromised applications are contained and noticed",
            &[
                "readOnlyRootFilesystem",
                "runtimeThreats",
                "unshippedPrograms",
            ],
            NAMES_ONLY,
        ),
        cn(
            "4.1.3",
            "Images contain no known malware",
            &["malwareFiles"],
            MALWARE_NOTE,
        ),
        cn(
            "4.1.4",
            "Images contain no secrets",
            &["imageSecrets"],
            "Files of running container images. Images in a registry are not searched.",
        ),
        c(
            "4.5.5",
            "Containers do not mount the node's file system",
            &["hostPathVolumes"],
        ),
        cn(
            "4.3.5",
            "Nodes and cluster components prove who they are",
            IDENTITIES,
            IDENTITIES_NOTE,
        ),
        cn(
            "4.5.3",
            "Nodes have no urgent known vulnerability",
            NODE_VULNS,
            NODE_SOFTWARE,
        ),
    ],
    gaps: &[
        g("4.2", "Registry security", NOT_READ),
        g("4.3.2", "Administrator authentication", NOT_READ),
        g(
            "4.3.4",
            "Separate nodes for each sensitivity level",
            "Sensitivity levels are not known.",
        ),
        g(
            "4.4.1",
            "Vulnerabilities in the container runtime",
            "Counted with the rest of the node in 4.5.3, not on its own.",
        ),
        g(
            "4.4.5",
            "Separate environments and a record of who deployed",
            PROCESS,
        ),
        g(
            "4.5.1-4.5.2, 4.5.4",
            "How the node's operating system is set up",
            NODE_CONFIG,
        ),
        g("4.6", "Hardware root of trust", NOT_READ),
    ],
};

const NIST_800_171: Framework = Framework {
    id: "nist-800-171",
    name: "NIST SP 800-171 Rev. 2 (CMMC Level 2)",
    reference: "https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final",
    controls: &[
        cn("3.1.3", "Traffic between workloads is restricted", FLOWS, "Shows that a policy restricts each workload. It does not know which workloads handle controlled unclassified information."),
        cn("3.1.5", "Workloads have only the permissions they need", PERMISSIONS, OWN_SA),
        cn("3.1.7", "Containers cannot use privileged functions", PRIVILEGED_FUNCTIONS, "Whether their use is written to an audit log is not read."),
        cn("3.4.2", "Workloads use hardened settings", POD_STANDARDS, HARDENING_NOTE),
        cn("3.4.6", "Containers have only the capabilities they need", &["capabilitiesRestricted", "netRaw", "seccompRestricted"], "Capabilities and system calls. Which programs an image contains is not judged."),
        c("3.4.7", "Workloads open no ports on the node", &["hostNetwork", "hostPorts"]),
        cn("3.4.9", "Software is not added to running containers", &["unshippedPrograms"], DETECT_ONLY),
        cn("3.11.3", "Vulnerabilities are fixed by risk", &["urgentVulnerabilities"], IMAGES_ONLY),
        cn("3.13.1", "Connections to and from workloads are controlled", BOUNDARY, POLICY_NOTE),
        c("3.13.4", "Containers do not share the node's resources", ISOLATION),
        cn("3.13.6", "Traffic is denied unless a policy allows it", FLOWS, POLICY_NOTE),
        cn("3.14.1", "Known flaws are corrected", &["urgentVulnerabilities"], IMAGES_ONLY),
        cn("3.14.1 (nodes)", "Known flaws in the nodes are corrected", NODE_VULNS, NODE_SOFTWARE),
        cn("3.14.2", "Known malware is found", MALWARE, MALWARE_NOTE),
        cn("3.14.6", "Running workloads are watched for attacks", RUNTIME, NAMES_ONLY),
        cn("3.1.1", "The API server and kubelets refuse unknown callers", &["apiServerAnonymousAuth", "apiServerAuthorization", "kubeletAnonymousAuth", "kubeletAuthorization", "kubeletReadOnlyPort"], "Which users have access is not read."),
        cn("3.3.1", "Requests to the API server are recorded", &["apiServerAuditLog"], AUDIT_NOTE),
        cn("3.5.10", "Passwords are not stored in plain text", PLAIN, PLAIN_NOTE),
        cn("3.5.2", "Cluster components prove who they are", IDENTITIES, IDENTITIES_NOTE),
        cn("3.13.16", "Secrets are encrypted at rest", &["apiServerEncryption"], ENCRYPTION_NOTE),
    ],
    gaps: &[
        g("3.2", "Awareness and training", PROCESS),
        g("3.3", "Every other audit requirement", LOGS),
        g("3.5", "Every other identification requirement", NOT_READ),
        g("3.6-3.10", "Incident response, maintenance, media, personnel and physical protection", PROCESS),
        g("3.11.2", "Regular vulnerability scans", "Whether scans are run on your schedule is not recorded."),
        g("3.12", "Security assessment", PROCESS),
        g("3.13.8", "Encryption in transit", NOT_READ),
        g("other", "Every other requirement", OTHER),
    ],
};

const NIST_CSF: Framework = Framework {
    id: "nist-csf",
    name: "NIST Cybersecurity Framework 2.0",
    reference: "https://www.nist.gov/cyberframework",
    controls: &[
        cn(
            "ID.RA-09",
            "Images are verified as authentic",
            &["imageSignatures"],
            SIGNED_NOTE,
        ),
        cn(
            "PR.AA-05",
            "Permissions follow least privilege",
            PERMISSIONS,
            OWN_SA,
        ),
        cn(
            "PR.IR-01",
            "Networks are protected from unauthorised access",
            BOUNDARY,
            POLICY_NOTE,
        ),
        cn(
            "PR.PS-01",
            "Workloads use hardened settings",
            POD_STANDARDS,
            HARDENING_NOTE,
        ),
        cn(
            "PR.PS-02",
            "Software is kept up to date by risk",
            &["urgentVulnerabilities"],
            IMAGES_ONLY,
        ),
        cn(
            "PR.PS-02 (nodes)",
            "The nodes' software is kept up to date by risk",
            NODE_VULNS,
            NODE_SOFTWARE,
        ),
        cn(
            "PR.PS-05",
            "Unauthorised software is kept out",
            &[
                "imageSignatures",
                "readOnlyRootFilesystem",
                "unshippedPrograms",
            ],
            DETECT_ONLY,
        ),
        cn(
            "DE.CM-09",
            "Running workloads are watched for attacks",
            RUNTIME,
            NAMES_ONLY,
        ),
        cn(
            "PR.AA-03",
            "Cluster components prove who they are",
            IDENTITIES,
            IDENTITIES_NOTE,
        ),
        cn(
            "PR.DS-01",
            "Secrets are encrypted at rest",
            &["apiServerEncryption"],
            ENCRYPTION_NOTE,
        ),
        cn(
            "PR.PS-04",
            "Requests to the API server are recorded",
            &["apiServerAuditLog"],
            AUDIT_NOTE,
        ),
    ],
    gaps: &[
        g("GV", "Governance", PROCESS),
        g(
            "ID.AM",
            "Asset management",
            "kguardian lists running workloads and images, but does not judge the inventory.",
        ),
        g(
            "PR.AA-01, PR.AA-02, PR.AA-04",
            "Identities and authentication",
            NOT_READ,
        ),
        g("PR.AT", "Awareness and training", PROCESS),
        g("PR.DS", "Every other data security outcome", NOT_READ),
        g(
            "DE.CM-01",
            "Network monitoring",
            "Connections are recorded, but not judged.",
        ),
        g("RS, RC", "Incident response and recovery", PROCESS),
        g("other", "Every other outcome", OTHER),
    ],
};

const ISO_27001: Framework = Framework {
    id: "iso-27001",
    name: "ISO/IEC 27001:2022 Annex A",
    reference: "https://www.iso.org/standard/27001",
    controls: &[
        cn("A.5.23", "The managed cluster is set up safely", &["cloudApiEndpoint", "cloudSharedCredentials", "cloudNetworkPolicies", "cloudNodeIdentity", "cloudPrivateNodes"], CLOUD_NOTE),
        cn("A.8.2", "Privileged access is restricted", &["rbacClusterAdmin", "rbacWildcards", "rbacEscalate", "rbacCreatePods", "rbacNodeProxy", "rbacCertificates"], OWN_SA),
        cn("A.8.3", "Access to Secrets and workloads is restricted", &["rbacSecrets", "rbacTokens", "rbacExec", "tokenAutomount", "defaultServiceAccount"], OWN_SA),
        cn("A.8.8", "Known vulnerabilities are handled", &["urgentVulnerabilities"], IMAGES_ONLY),
        cn("A.8.8 (nodes)", "Known vulnerabilities in the nodes are handled", NODE_VULNS, NODE_SOFTWARE),
        cn("A.8.9", "Workloads are configured securely", POD_STANDARDS, HARDENING_NOTE),
        cn("A.8.7", "Known malware is found", MALWARE, MALWARE_NOTE),
        cn("A.8.16", "Running workloads are watched for anomalies", RUNTIME, NAMES_ONLY),
        cn("A.8.19", "Only approved software is installed", &["imageSignatures", "readOnlyRootFilesystem", "unshippedPrograms"], DETECT_ONLY),
        cn("A.8.20", "Networks are secured", BOUNDARY, POLICY_NOTE),
        cn("A.8.22", "Networks are separated", FLOWS, "Shows that a policy restricts each workload. Which groups should be kept apart is not known."),
        cn("A.8.5", "The API server and kubelets refuse anonymous callers", &["apiServerAnonymousAuth", "kubeletAnonymousAuth", "kubeletReadOnlyPort"], "How users sign in is not read."),
        cn("A.8.15", "Requests to the API server are recorded", &["apiServerAuditLog"], AUDIT_NOTE),
        cn("A.8.24", "Secrets are encrypted at rest", &["apiServerEncryption"], ENCRYPTION_NOTE),
    ],
    gaps: &[
        g("4-10", "The management system itself", PROCESS),
        g("A.5", "Every other organisational control", PROCESS),
        g("A.6", "People", PROCESS),
        g("A.7", "Physical security", PROCESS),
        g("A.8.13", "Backups", NOT_READ),
        g("A.8.25-A.8.34", "Secure development, change and testing", PROCESS),
        g("other", "Every other control in A.8", OTHER),
    ],
};

pub static FRAMEWORKS: [Framework; 10] = [
    NSA,
    MITRE,
    CIS,
    PCI,
    SOC2,
    ISO_27001,
    NIST_800_53,
    NIST_800_190,
    NIST_800_171,
    NIST_CSF,
];

pub fn framework(id: &str) -> Option<&'static Framework> {
    FRAMEWORKS.iter().find(|f| f.id == id)
}
