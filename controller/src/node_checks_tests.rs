use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

struct Node(PathBuf);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Node {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("kg-checks-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let n = Self(dir);
        n.process(1, "/sbin/init", "0::/init", "net:[1]");
        n
    }

    /// Started far in the future, so its files are older than it.
    fn process(&self, pid: u32, cmd: &str, cgroup: &str, net: &str) {
        let d = self.0.join(pid.to_string());
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("ns")).unwrap();
        std::fs::create_dir_all(d.join("root")).unwrap();
        symlink(net, d.join("ns/net")).unwrap();
        std::fs::write(d.join("cmdline"), cmd.replace(' ', "\0") + "\0").unwrap();
        std::fs::write(d.join("cgroup"), format!("{cgroup}\n")).unwrap();
        std::fs::write(d.join("environ"), "PATH=/bin\0").unwrap();
        self.start(pid, 900_000_000_000);
    }

    fn start(&self, pid: u32, ticks: u64) {
        let stat = format!("{pid} (a b) S {} {ticks} 0\n", vec!["0"; 18].join(" "));
        std::fs::write(self.0.join(format!("{pid}/stat")), stat).unwrap();
    }

    fn file(&self, pid: u32, path: &str, text: &str, mode: u32) {
        let f = self.0.join(format!("{pid}/root{path}"));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, text).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn kubelet(&self, args: &str) {
        self.process(
            10,
            format!("/usr/bin/kubelet {args}").trim(),
            "0::/podruntime/kubelet",
            "net:[1]",
        );
    }

    fn pod(&self, pid: u32, cmd: &str) {
        self.process(
            pid,
            cmd,
            &format!("0::/kubepods/burstable/pod{HASH}/y"),
            "net:[1]",
        );
    }

    fn status(&self, id: &str) -> &'static str {
        inspect(&self.0, "n")
            .checks
            .get(id)
            .map_or("-", |o| o.status)
    }
}

const HASH: &str = "5d314cd07333bdb000f8f308d97957e9";
const STRICT: &str = "apiVersion: kubelet.config.k8s.io/v1beta1\nauthentication:\n  anonymous: {enabled: false}\n  x509: {clientCAFile: /ca.crt}\nauthorization: {mode: Webhook}\nreadOnlyPort: 0\n";
const KUBELET_SETTINGS: [&str; 4] = [
    "kubeletAnonymousAuth",
    "kubeletAuthorization",
    "kubeletReadOnlyPort",
    "kubeletClientCA",
];

fn statuses(n: &Node, ids: &[&str]) -> Vec<&'static str> {
    ids.iter().map(|i| n.status(i)).collect()
}

#[test]
fn every_check_has_one_id_and_a_missing_component_has_none() {
    let n = Node::new("ids");
    let r = inspect(&n.0, "n");
    assert!(r.components.is_empty());
    // Nothing but the kubelet, which every node has.
    assert_eq!(r.checks.len(), ids(KUBELET).len());
    assert!(r.checks.values().all(|o| o.status == "unknown"));
    n.kubelet("--config=/k.yaml");
    n.file(10, "/k.yaml", STRICT, 0o600);
    for (i, c) in COMPONENTS[1..].iter().enumerate() {
        n.pod(20 + i as u32, &format!("/usr/local/bin/{c}"));
    }
    let r = inspect(&n.0, "n");
    assert_eq!(r.components, COMPONENTS);
    let mut want: Vec<_> = COMPONENTS.iter().flat_map(|c| ids(c)).copied().collect();
    want.sort();
    assert_eq!(r.checks.keys().copied().collect::<Vec<_>>(), want);
}

#[test]
fn the_kubelet_defaults_depend_on_whether_it_has_a_config_file() {
    let n = Node::new("defaults");
    n.kubelet("");
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), ["fail"; 4]);
    n.kubelet("--config=/k.yaml");
    n.file(10, "/k.yaml", "kind: KubeletConfiguration\n", 0o600);
    assert_eq!(
        statuses(&n, &KUBELET_SETTINGS),
        ["pass", "pass", "pass", "fail"]
    );
    n.file(10, "/k.yaml", STRICT, 0o600);
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), ["pass"; 4]);
    let open = "authentication: {anonymous: {enabled: true}}\nauthorization: {mode: AlwaysAllow}\nreadOnlyPort: 10255\n";
    n.file(10, "/k.yaml", open, 0o600);
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), ["fail"; 4]);
    // A flag wins over the file, the last one over the others.
    n.kubelet("--config /k.yaml --anonymous-auth=true --anonymous-auth=false --authorization_mode Webhook --read-only-port=0 --client-ca-file=/ca");
    n.file(10, "/k.yaml", open, 0o600);
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), ["pass"; 4]);
    for bad in [
        "authorization: {mode: Other}\n",
        "authorization: {mode: 3}\n",
    ] {
        n.kubelet("--config=/k.yaml");
        n.file(10, "/k.yaml", bad, 0o600);
        assert_eq!(n.status("kubeletAuthorization"), "unknown");
    }
}

#[test]
fn a_kubelet_config_that_was_not_read_is_unknown() {
    let n = Node::new("unread");
    n.kubelet("--config=/k.yaml --anonymous-auth=true");
    let want = ["fail", "unknown", "unknown", "unknown"];
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), want, "missing");
    n.file(10, "/k.yaml", "not: [closed", 0o600);
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), want, "not YAML");
    n.file(10, "/k.yaml", "", 0o600);
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), want, "empty");
    // Edited after the kubelet started.
    n.file(10, "/k.yaml", STRICT, 0o600);
    n.start(10, 1);
    assert_eq!(statuses(&n, &KUBELET_SETTINGS), want, "changed");
}

#[test]
fn a_link_stays_inside_the_process_root() {
    let n = Node::new("link");
    n.kubelet("--config=/k.yaml");
    n.file(10, "/etc/real.yaml", STRICT, 0o600);
    symlink("/etc/real.yaml", n.0.join("10/root/k.yaml")).unwrap();
    assert_eq!(n.status("kubeletClientCA"), "pass");
    std::fs::remove_file(n.0.join("10/root/k.yaml")).unwrap();
    symlink("../../../../../../etc/passwd", n.0.join("10/root/k.yaml")).unwrap();
    assert_eq!(n.status("kubeletClientCA"), "unknown");
}

#[test]
fn kubelet_drop_ins_are_merged_in_order() {
    let n = Node::new("dropins");
    n.kubelet("--config=/k.yaml --config-dir=/k.d");
    n.file(10, "/k.yaml", STRICT, 0o600);
    assert_eq!(n.status("kubeletReadOnlyPort"), "unknown", "no folder");
    n.file(10, "/k.d/20.conf", "readOnlyPort: 10255\n", 0o600);
    n.file(10, "/k.d/10.conf", r#"{"readOnlyPort": 0}"#, 0o600);
    n.file(
        10,
        "/k.d/30.yaml",
        "authorization: {mode: AlwaysAllow}\n",
        0o600,
    );
    assert_eq!(
        statuses(&n, &KUBELET_SETTINGS),
        ["pass", "pass", "fail", "pass"]
    );
    n.file(10, "/k.d/more/a.conf", "readOnlyPort: 0\n", 0o600);
    assert_eq!(n.status("kubeletReadOnlyPort"), "unknown");
}

#[test]
fn kubelet_files_are_for_root_only() {
    let n = Node::new("files");
    n.kubelet("");
    assert_eq!(n.status("kubeletFiles"), "unknown");
    n.kubelet("--kubeconfig=/kc --config=/k.yaml");
    assert_eq!(n.status("kubeletFiles"), "unknown");
    n.file(10, "/kc", "", 0o600);
    n.file(10, "/k.yaml", STRICT, 0o644);
    assert_eq!(n.status("kubeletFiles"), "pass");
    n.file(10, "/kc", "", 0o640);
    assert_eq!(n.status("kubeletFiles"), "fail");
    n.file(10, "/kc", "", 0o600);
    n.file(10, "/k.yaml", STRICT, 0o664);
    assert_eq!(n.status("kubeletFiles"), "fail");
    // Drop-in files and their folder count as well.
    n.kubelet("--config=/k.yaml --config-dir=/k.d");
    n.file(10, "/k.yaml", STRICT, 0o600);
    assert_ne!(n.status("kubeletFiles"), "pass", "no folder");
    n.file(10, "/k.d/a.conf", "{}", 0o600);
    let mode = |path: &str, m: u32| {
        let f = n.0.join("10/root").join(path);
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode("k.d", 0o755);
    assert_eq!(n.status("kubeletFiles"), "pass");
    mode("k.d", 0o777);
    assert_eq!(n.status("kubeletFiles"), "fail");
    mode("k.d", 0o755);
    mode("k.d/a.conf", 0o666);
    assert_eq!(n.status("kubeletFiles"), "fail");
}

#[test]
fn only_the_nodes_own_components_count() {
    let n = Node::new("own");
    let api = "/bin/kube-apiserver --anonymous-auth=false";
    // A virtual cluster's, on a pod network.
    n.process(30, api, &format!("0::/kubepods/pod{HASH}/y"), "net:[7]");
    assert_eq!(n.status("apiServerAnonymousAuth"), "-");
    // Pods made through the API, on the node's network.
    for (i, cgroup) in API_PODS.iter().enumerate() {
        n.process(40 + i as u32, api, cgroup, "net:[1]");
    }
    assert_eq!(n.status("apiServerAnonymousAuth"), "-");
    n.pod(31, "/bin/kube-apiserver --anonymous-auth=true");
    assert_eq!(n.status("apiServerAnonymousAuth"), "fail");
    // Two that could be it.
    n.pod(32, "kube-apiserver --anonymous-auth=false");
    let r = inspect(&n.0, "n");
    assert_eq!(r.checks["apiServerAnonymousAuth"].status, "unknown");
    assert!(r.components.is_empty());
    // A pod that calls itself the kubelet.
    n.pod(33, "/usr/bin/kubelet --client-ca-file=/ca");
    assert_eq!(n.status("kubeletClientCA"), "unknown");
}

#[test]
fn the_api_server() {
    let n = Node::new("api");
    let all = |args: &str| {
        n.pod(20, format!("/usr/local/bin/kube-apiserver {args}").trim());
        statuses(&n, ids(API_SERVER))
    };
    assert_eq!(all(""), ["fail"; 6]);
    assert_eq!(
        all("--anonymous-auth=false --authorization-mode=Node,RBAC --audit-log-path=/a --audit-policy-file=/p --encryption-provider-config=/e --enable-admission-plugins=A,NodeRestriction --kubelet-certificate-authority=/ca"),
        ["pass", "pass", "pass", "unknown", "pass", "pass"]
    );
    for (args, id, want) in [
        ("--authorization-mode=RBAC", "apiServerAuthorization", "fail"),
        ("--authorization-mode=Node,RBAC,AlwaysAllow", "apiServerAuthorization", "fail"),
        ("--authentication-config=/c", "apiServerAnonymousAuth", "unknown"),
        ("--anonymous-auth=maybe", "apiServerAnonymousAuth", "unknown"),
        ("--anonymous-auth", "apiServerAnonymousAuth", "fail"),
        ("--audit-log-path=/a", "apiServerAuditLog", "fail"),
        ("--audit-policy-file=/p", "apiServerAuditLog", "fail"),
        ("--audit-policy-file=/p --audit-webhook-config-file=/w", "apiServerAuditLog", "pass"),
        ("--enable-admission-plugins=NodeRestriction --disable-admission-plugins=NodeRestriction", "apiServerNodeRestriction", "fail"),
    ] {
        n.pod(20, &format!("kube-apiserver {args}"));
        assert_eq!(n.status(id), want, "{args}");
    }
}

#[test]
fn the_api_servers_authorization_file() {
    let n = Node::new("authz");
    let ask = |text: Option<&str>| {
        // The mode flag cannot be used together with the file.
        n.pod(20, "kube-apiserver --authorization-config=/a.yaml");
        if let Some(t) = text {
            n.file(20, "/a.yaml", t, 0o400);
        }
        n.status("apiServerAuthorization")
    };
    assert_eq!(ask(None), "unknown");
    assert_eq!(ask(Some("kind: AuthorizationConfiguration\n")), "unknown");
    assert_eq!(
        ask(Some("authorizers:\n- type: Node\n- type: RBAC\n")),
        "pass"
    );
    assert_eq!(ask(Some("authorizers:\n- type: RBAC\n")), "fail");
    assert_eq!(ask(Some("authorizers: []\n")), "fail");
}

#[test]
fn the_other_components() {
    let n = Node::new("others");
    for (cmd, id, want) in [
        (
            "kube-controller-manager",
            "controllerManagerServiceAccounts",
            "fail",
        ),
        (
            "kube-controller-manager --use-service-account-credentials=true",
            "controllerManagerServiceAccounts",
            "pass",
        ),
        (
            "kube-controller-manager --use-service-account-credentials --v=2",
            "controllerManagerServiceAccounts",
            "pass",
        ),
        (
            "kube-controller-manager --bind-address=127.0.0.1",
            "controllerManagerBindAddress",
            "pass",
        ),
        ("kube-scheduler", "schedulerBindAddress", "fail"),
        (
            "kube-scheduler --bind-address 0.0.0.0",
            "schedulerBindAddress",
            "fail",
        ),
        (
            "kube-scheduler --bind-address 127.0.0.1",
            "schedulerBindAddress",
            "pass",
        ),
        ("etcd", "etcdClientAuth", "fail"),
        ("etcd -client-cert-auth", "etcdClientAuth", "pass"),
        ("etcd --client-cert-auth=true", "etcdClientAuth", "pass"),
        ("etcd --client-cert-auth=true", "etcdPeerAuth", "fail"),
        ("etcd --peer-client-cert-auth=true", "etcdPeerAuth", "pass"),
        (
            "etcd --client-cert-auth=true --config-file=/e",
            "etcdClientAuth",
            "unknown",
        ),
    ] {
        n.pod(20, cmd);
        assert_eq!(n.status(id), want, "{cmd}");
    }
    n.pod(20, "etcd");
    std::fs::write(n.0.join("20/environ"), "A=b\0ETCD_CLIENT_CERT_AUTH=true\0").unwrap();
    assert_eq!(statuses(&n, ids(ETCD)), ["unknown", "fail"]);
}

const API_PODS: [&str; 3] = [
    "0::/kubepods/burstable/pod40982834-8afb-4e4c-a7f7-e0c14216d3c3/x",
    "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod40982834_8afb_4e4c_a7f7_e0c14216d3c3.slice/x",
    "11:cpu:/kubepods/pod40982834-8afb-4e4c-a7f7-e0c14216d3c3/x\n0::/x",
];

#[test]
fn a_static_pod_is_told_apart_by_its_uid() {
    for c in API_PODS {
        assert_eq!(owner(c), Some(Owner::Pod), "{c}");
    }
    for c in [
        format!("0::/kubepods/burstable/pod{HASH}/x"),
        format!("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{HASH}.slice/x"),
        format!("0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod{HASH}.slice/x"),
    ] {
        assert_eq!(owner(&c), Some(Owner::StaticPod), "{c}");
    }
    assert_eq!(owner("0::/podruntime/etcd"), Some(Owner::Host));
    // A name inside the pod's own cgroup does not count.
    let nested = format!("{}/kubepods/pod{HASH}", API_PODS[0]);
    assert_eq!(owner(&nested), Some(Owner::Pod));
    for c in ["", "0::/../podx/y", "0::/kubepods/other"] {
        assert_eq!(owner(c), None, "{c}");
    }
}

#[test]
fn oversized_and_odd_files_are_not_read() {
    let n = Node::new("bounds");
    let ask = |text: &str| {
        n.file(10, "/k.yaml", text, 0o600);
        n.status("kubeletClientCA")
    };
    n.kubelet("--config=/k.yaml");
    assert_eq!(ask(&format!("{STRICT}url: http://h/?a=1&b=2*3\n")), "pass");
    assert_eq!(ask(&format!("{STRICT}#{}", "x".repeat(70_000))), "unknown");
    assert_eq!(ask(&format!("a: &a [1]\nb: [*a,*a]\n{STRICT}")), "unknown");
    std::fs::remove_file(n.0.join("10/root/k.yaml")).unwrap();
    std::fs::create_dir(n.0.join("10/root/k.yaml")).unwrap();
    assert_eq!(n.status("kubeletClientCA"), "unknown");
    // Arguments too long to be a component's.
    n.pod(20, &format!("kube-scheduler --x={}", "y".repeat(300_000)));
    assert_eq!(n.status("schedulerBindAddress"), "-");
}

/// What leaves the node must not depend on any value found there.
#[test]
fn no_value_is_reported() {
    let n = Node::new("values");
    n.kubelet("--config=/k.yaml --kubeconfig=/s3cret --authorization-mode=s3cret --client-ca-file=/s3cret");
    n.file(
        10,
        "/k.yaml",
        "readOnlyPort: s3cret\nstaticPodURL: https://u:s3cret@h/\n",
        0o600,
    );
    n.pod(20, "kube-apiserver --authorization-mode=s3cret --anonymous-auth=s3cret --audit-log-path=/s3cret --encryption-provider-config=/s3cret");
    n.pod(21, "etcd --client-cert-auth=s3cret --name=s3cret");
    n.pod(22, "kube-scheduler --bind-address=s3cret");
    let json = serde_json::to_string(&inspect(&n.0, "n")).unwrap();
    assert!(!json.contains("s3cret"), "{json}");
}
