//! Compliance-framework mappings for the Pod Security Standards controls
//! (#1533). Each PSS control the analyser evaluates ([`crate::pod_security`])
//! is tagged with the MITRE ATT&CK for Containers technique(s) it mitigates and
//! the NSA/CISA Kubernetes Hardening Guidance section it supports, so the
//! workload security profile can present a framework view — which ATT&CK
//! techniques and hardening sections a workload is exposed to — over the checks
//! it already evaluates, without a second scanner.
//!
//! # Sources
//!
//! MITRE technique ids and names are the ATT&CK for Containers matrix
//! (<https://attack.mitre.org/matrices/enterprise/containers/>); every id below
//! was taken from that matrix verbatim. NSA/CISA section names are the
//! Kubernetes Hardening Guidance v1.2 (2022-08-29).
//!
//! The control→technique associations are the conventional ones and are kept
//! deliberately conservative: weakening a container/host boundary maps to
//! *Escape to Host* (T1611); permitting root or privilege escalation maps to
//! *Exploitation for Privilege Escalation* (T1068); a probe/lifecycle handler
//! that can run a command on the host maps to *Container Administration
//! Command* (T1609). A control with no single defensible technique (host
//! ports, which are an exposure/network concern rather than a described
//! ATT&CK technique) carries an NSA/CISA section only — never an invented
//! technique id.

/// A MITRE ATT&CK technique as `(id, name)`.
pub type Technique = (&'static str, &'static str);

pub const MITRE_ATTACK_NAME: &str = "MITRE ATT&CK for Containers";
pub const MITRE_ATTACK_REF: &str = "https://attack.mitre.org/matrices/enterprise/containers/";
pub const NSA_CISA_NAME: &str = "NSA/CISA Kubernetes Hardening Guidance v1.2";
pub const NSA_CISA_REF: &str =
    "https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF";

// NSA/CISA Kubernetes Hardening Guidance v1.2 section names.
const NSA_POD: &str = "Kubernetes Pod security";
const NSA_NET: &str = "Network separation and hardening";

// MITRE ATT&CK for Containers techniques (verified against the matrix).
const ESCAPE_TO_HOST: Technique = ("T1611", "Escape to Host");
const PRIV_ESCALATION: Technique = ("T1068", "Exploitation for Privilege Escalation");
const CONTAINER_ADMIN_CMD: Technique = ("T1609", "Container Administration Command");

/// The frameworks one PSS control maps to.
pub struct ControlFrameworks {
    /// ATT&CK for Containers techniques this control mitigates.
    pub mitre_attack: &'static [Technique],
    /// NSA/CISA hardening sections this control supports.
    pub nsa_cisa: &'static [&'static str],
}

/// Framework tags for a PSS control id (the ids in
/// [`crate::pod_security::ALL_CHECKS`]). An unknown id maps to nothing.
pub fn frameworks_for(check: &str) -> ControlFrameworks {
    match check {
        // Boundary-weakening Baseline controls: a container that keeps these
        // can break out to the node.
        "privileged"
        | "hostProcess"
        | "capabilitiesBaseline"
        | "appArmor"
        | "seLinux"
        | "procMount"
        | "seccompBaseline"
        | "sysctls"
        | "hostPathVolumes"
        | "seccompRestricted"
        | "volumeTypes" => ControlFrameworks {
            mitre_attack: &[ESCAPE_TO_HOST],
            nsa_cisa: &[NSA_POD],
        },
        // Host namespaces also share the node's network namespace.
        "hostNamespaces" => ControlFrameworks {
            mitre_attack: &[ESCAPE_TO_HOST],
            nsa_cisa: &[NSA_POD, NSA_NET],
        },
        // Binding a node port is an exposure/network concern, not a described
        // ATT&CK technique — NSA/CISA section only, no invented technique id.
        "hostPorts" => ControlFrameworks {
            mitre_attack: &[],
            nsa_cisa: &[NSA_NET],
        },
        // Probe/lifecycle handlers that may run a command on the host.
        "hostProbesLifecycle" => ControlFrameworks {
            mitre_attack: &[CONTAINER_ADMIN_CMD],
            nsa_cisa: &[NSA_POD],
        },
        // Running as root or allowing escalation.
        "privilegeEscalation" | "runAsNonRoot" | "runAsUser" => ControlFrameworks {
            mitre_attack: &[PRIV_ESCALATION],
            nsa_cisa: &[NSA_POD],
        },
        // Added capabilities both widen the host boundary and allow escalation.
        "capabilitiesRestricted" => ControlFrameworks {
            mitre_attack: &[ESCAPE_TO_HOST, PRIV_ESCALATION],
            nsa_cisa: &[NSA_POD],
        },
        _ => ControlFrameworks {
            mitre_attack: &[],
            nsa_cisa: &[],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod_security::ALL_CHECKS;

    #[test]
    fn every_pss_control_maps_to_at_least_one_framework() {
        for (check, _lvl) in ALL_CHECKS {
            let fw = frameworks_for(check);
            assert!(
                !fw.mitre_attack.is_empty() || !fw.nsa_cisa.is_empty(),
                "control {check} has no framework mapping"
            );
        }
    }

    #[test]
    fn mapped_technique_ids_are_in_the_attack_for_containers_matrix() {
        // The only technique ids this module may emit; each was taken from the
        // ATT&CK for Containers matrix. A new mapping to an id outside this set
        // must be verified against the matrix and added here deliberately.
        let allowed = ["T1611", "T1068", "T1609"];
        for (check, _lvl) in ALL_CHECKS {
            for (id, _name) in frameworks_for(check).mitre_attack {
                assert!(
                    allowed.contains(id),
                    "control {check} maps to unvetted {id}"
                );
            }
        }
    }

    #[test]
    fn representative_mappings() {
        let p = frameworks_for("privileged");
        assert_eq!(p.mitre_attack, &[ESCAPE_TO_HOST]);
        assert_eq!(p.nsa_cisa, &[NSA_POD]);

        let r = frameworks_for("runAsNonRoot");
        assert_eq!(r.mitre_attack, &[PRIV_ESCALATION]);

        // Host ports carry a section but no technique — not an invented id.
        let hp = frameworks_for("hostPorts");
        assert!(hp.mitre_attack.is_empty());
        assert_eq!(hp.nsa_cisa, &[NSA_NET]);

        // Added capabilities map to both a boundary and an escalation technique.
        let c = frameworks_for("capabilitiesRestricted");
        assert_eq!(c.mitre_attack, &[ESCAPE_TO_HOST, PRIV_ESCALATION]);

        assert!(frameworks_for("notAControl").nsa_cisa.is_empty());
    }
}
