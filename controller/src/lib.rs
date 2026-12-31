pub mod network;
pub mod network_owner;
pub mod seccomp_crd;
/// Kernel seccomp verdicts (`type=SECCOMP` audit records), captured on
/// the node and reported to the Broker.
pub mod seccomp_denial;
pub mod seccomp_distributor;
pub mod syscall;

pub mod error;
/// Image identity + securityContext subset reported on `/pod/spec`.
pub mod image_inventory;
pub mod pod_reconciler;
pub mod pod_watcher;
pub mod service_watcher;
/// Shared supervision for the long-lived apiserver watches above.
/// Internal: nothing outside the crate should drive a watch directly.
pub(crate) mod watch_loop;
use error::*;

pub mod models;
use models::*;
pub mod client;
pub mod container;
use client::*;

pub mod bpf;
pub mod capture_tiers;
/// Node SBOM cataloging (NODE_CATALOG, default off).
pub mod catalog;
pub mod compute_config;
pub mod compute_registry;
pub mod compute_sampler;
/// Programs the image did not ship: reported or refused.
pub mod connection_guard;
pub mod contention;
pub mod dns_names;
/// Startup syscall capture: containers that run before the pod watcher
/// has registered their pod (the seccomp startup-capture gap).
pub mod early_capture;
pub(crate) mod early_flows;
pub mod exec_guard;
pub mod file_changes;
pub mod log;
pub mod node_checks;
pub mod node_facts;
pub mod node_packages;
pub mod open_connections;
pub mod plain_secrets;
pub mod policy_enforcement;
/// Capability use per container (P2-7).
pub mod runtime_capabilities;
/// Per-container executables and executable mappings (P1-2).
pub mod runtime_inventory;
/// One task per subsystem, with explicit supervision over what each
/// one stopping means. Replaces the `try_join!` fabric main used to
/// have; see the module docs for what that fused together.
pub mod supervisor;
pub mod traffic_mode;
/// The pods the exec guard and file changes watch, and their reports.
pub mod watched_pods;
