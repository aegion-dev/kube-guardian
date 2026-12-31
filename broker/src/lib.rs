pub mod access_log;
pub mod access_log_forward;
mod add;
pub mod admission;
pub mod admission_images;
mod alerts;
pub mod api_keys;
pub mod attack_path;
mod attestation;
mod audit;
mod audit_policies;
pub mod auth;
mod background_index;
pub mod ci_scans;
pub mod compliance;
pub mod compliance_exceptions;
pub mod compliance_frameworks;
pub mod compliance_history;
pub mod compliance_nodes;
mod compute;
mod compute_api;
mod compute_types;
pub mod config_secrets;
pub mod connection_guard;
mod connection_rules;
pub mod dns_names;
mod drop_cause;
mod error;
pub mod exec_guard;
pub mod file_changes;
mod follow_ups;
mod get;
mod image_inventory;
mod image_secrets;
mod image_trust;
pub mod in_use;
pub mod in_use_store;
mod ip;
mod jira;
pub mod leader;
mod mail;
mod maintenance;
pub mod malware;
pub mod namespace_limit;
mod neighbours;
mod netpol;
pub mod netpolicy_inventory;
pub mod node_catalog;
pub mod node_checks;
pub mod node_identity;
pub mod node_packages;
mod node_status;
pub mod outside_access;
mod peer;
mod pod_security;
mod profile_drift;
mod profile_export;
mod profile_vulns;
mod pss_frameworks;
pub mod rbac_analysis;
mod rbac_inventory;
mod read_budget;
pub mod report;
mod retention;
pub mod right_sizing;
mod risk_acceptance;
pub mod routes;
pub mod runtime_capabilities;
pub mod runtime_inventory;
mod runtime_threats;
pub mod scim;
mod seccomp;
mod seccomp_denial;
mod seccomp_profiles_cache;
mod setup;
pub mod supplychain;
mod supplychain_read;
mod telemetry;
mod traffic_mode;
mod types;
pub mod ui_roles;
mod version_check;
mod watch_modes;
mod workload_profile;
pub use add::{
    add_node_facts, add_pod_details, add_pods_batch, add_pods_syscalls, add_present_services,
    add_rbac_spec, add_svc_details, mark_pod_dead,
};
pub use admission::get_attestation_policy;
pub use alerts::{render_metrics as render_alert_metrics, spawn as spawn_alerts, test_alert};
pub use attestation::{
    attestation_resource, get_attestations, get_running_attestations,
    render_metrics as attestation_metrics, spawn_retention as spawn_attestation_retention,
};
pub use audit::AuditClient;
pub use audit_policies::get_audit_policies;
pub use compute::{compute_findings, ComputeThresholds};
pub use compute_api::{
    add_compute_batch, add_compute_history_batch, compute_ingest_scope, get_compute_contention,
    get_compute_findings, get_compute_history, get_compute_latest, get_compute_nodes,
};
pub use compute_types::*;
pub use error::*;
pub use image_inventory::render_malformed_metrics as image_inventory_malformed_metrics;
pub use image_inventory::{get_image, get_images, get_workload_containers};
pub use image_trust::get_image_trust;
pub use maintenance::{render_metrics as maintenance_metrics, spawn as spawn_maintenance};
pub use node_status::get_node_status;
pub use peer::spawn as spawn_peer_late_resolve;
pub use profile_drift::{spawn_metrics_refresh as spawn_drift_metrics, DriftMetrics};
pub use profile_export::{get_pod_policy, get_workload_export, post_workload_export};
pub use read_budget::*;
pub use retention::spawn as spawn_retention;
pub use runtime_capabilities::{get_workload_capabilities, runtime_capabilities_resource};
pub use runtime_inventory::{
    get_image_runtime, get_workload_runtime, runtime_coverage_resource,
    runtime_executables_resource,
};
pub use telemetry::*;
pub use types::*;
pub use version_check::{
    get_cluster_environment, get_version, spawn as spawn_version_check, VersionCheckState,
};
pub use workload_profile::{
    get_workload_profile, get_workload_profile_diff, get_workload_profile_version,
    get_workload_profile_versions, get_workloads, spawn as spawn_workload_profile_snapshotter,
};
pub(crate) mod conn;
pub use conn::*;
mod schema;
pub use get::{
    get_audit_verdicts, get_pod_by_ip, get_pod_by_name, get_pod_details, get_pod_namespaces,
    get_pod_syscall_name, get_pod_traffic, get_pod_traffic_name, get_pods_by_node, get_svc_by_ip,
    get_svc_details,
};
pub use schema::{pod_details, pod_traffic};
pub use seccomp::{
    delete_seccomp_cr, export_seccomp_profile, export_seccomp_profile_post, get_seccomp_profile,
    get_seccomp_profile_file, list_seccomp_profiles, post_seccomp_node_status, put_seccomp_cr,
};
// `seccomp_denials_resource` rather than two `#[get]`/`#[post]` handlers:
// the ingest side needs its own JSON body limit, which has to be attached to
// the resource rather than applied app-wide. See the doc comment there.
pub use seccomp_denial::{
    seccomp_denials_resource, spawn_metrics_refresh as spawn_seccomp_denial_metrics, DenialLabels,
    DenialRow, SeccompDenialMetrics, SeccompDenialSeries,
};
pub use seccomp_profiles_cache::{SeccompProfilesCache, DEFAULT_PROFILES_CACHE_TTL_SECS};
pub use supplychain_read::{
    cyclonedx_document, get_vulnerabilities, get_vulnerability_exposure,
    image_sbom_cyclonedx_resource, image_sbom_resource, image_vulnerabilities_resource,
    ExportComponent, Report as SbomReport, EXPORT_COMPONENT_COST_BYTES,
};

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard};

    /// Process-wide lock for tests that mutate environment variables.
    /// `std::env` is process-global: parallel tests mutating even
    /// *different* keys race on libc's `environ` (and one module's
    /// remove_var can crash another's concurrent var()). Every
    /// env-mutating test helper in this crate must hold this lock —
    /// per-module locks give no cross-module exclusion (the flaky
    /// conn::returns_connection_manager_when_url_set failure).
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Acquire the env lock, tolerating poison: #[should_panic] tests
    /// legitimately panic while holding it, and the next test must not
    /// fail on the poisoned mutex.
    pub fn env_lock() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod openapi_tests;
#[cfg(test)]
mod pod_identity_tests;
