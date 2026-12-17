//! Stable condition vocabulary for leases and hosts, shared by CLI, API and health.
use crate::store::Lease;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub status: &'static str,
    pub reason: &'static str,
    pub message: &'static str,
    pub last_transition_at: Option<i64>,
}

/// Conditions for one lease, evaluated at `now` without mutating the ledger.
pub fn lease_conditions(lease: &Lease, now: i64) -> Vec<Condition> {
    let scheduled = if lease.host.is_some() && lease.phase != "queued" {
        Condition {
            kind: "Scheduled",
            status: "True",
            reason: "Assigned",
            message: "Lease is assigned to a host",
            last_transition_at: lease.reserved_at,
        }
    } else if lease.phase == "queued" {
        Condition {
            kind: "Scheduled",
            status: "False",
            reason: "Queued",
            message: "Waiting for a host or capacity",
            last_transition_at: lease.reserved_at,
        }
    } else {
        Condition {
            kind: "Scheduled",
            status: "False",
            reason: "Unplaced",
            message: "Lease ended before placement",
            last_transition_at: lease.reserved_at,
        }
    };
    let ready_now = if lease.profile.sandbox {
        lease.usable(now)
    } else {
        lease.phase == "running" && !lease.cancelled
    };
    let ready = if ready_now {
        Condition {
            kind: "Ready",
            status: "True",
            reason: "Running",
            message: "Lease is running",
            last_transition_at: lease.running_since,
        }
    } else if lease.terminal() {
        Condition {
            kind: "Ready",
            status: "False",
            reason: "Ended",
            message: "Lease has finished",
            last_transition_at: lease.phase_changed_at,
        }
    } else if lease.cancelled
        || lease.phase == "cleaning"
        || lease.ends_at().is_some_and(|end| now >= end)
    {
        Condition {
            kind: "Ready",
            status: "False",
            reason: "Ending",
            message: "Lease is being stopped or cleaned up",
            last_transition_at: lease.phase_changed_at,
        }
    } else if lease.phase == "queued" {
        Condition {
            kind: "Ready",
            status: "False",
            reason: "Queued",
            message: "Waiting for a host or capacity",
            last_transition_at: lease.phase_changed_at,
        }
    } else {
        Condition {
            kind: "Ready",
            status: "False",
            reason: "Starting",
            message: "Lease is being provisioned",
            last_transition_at: lease.phase_changed_at,
        }
    };
    vec![scheduled, ready]
}

/// Conditions for one host from its latest observations and ledger state.
pub fn host_conditions(
    reachable: Option<bool>,
    drained: bool,
    quarantined: bool,
    circuit_open: bool,
) -> Vec<Condition> {
    let ready = match reachable {
        Some(true) => Condition {
            kind: "Ready",
            status: "True",
            reason: "Reachable",
            message: "Host health check succeeded",
            last_transition_at: None,
        },
        Some(false) => Condition {
            kind: "Ready",
            status: "False",
            reason: "Unreachable",
            message: "Host health check failed",
            last_transition_at: None,
        },
        None => Condition {
            kind: "Ready",
            status: "Unknown",
            reason: "NotObserved",
            message: "Host reachability has not been observed",
            last_transition_at: None,
        },
    };
    let schedulable = if quarantined {
        Condition {
            kind: "Schedulable",
            status: "False",
            reason: "Quarantined",
            message: "Host quarantined after repeated provisioning failures",
            last_transition_at: None,
        }
    } else if drained {
        Condition {
            kind: "Schedulable",
            status: "False",
            reason: "Drained",
            message: "Host is drained and takes no new admissions",
            last_transition_at: None,
        }
    } else if circuit_open {
        Condition {
            kind: "Schedulable",
            status: "False",
            reason: "CircuitOpen",
            message: "Host circuit breaker is temporarily open",
            last_transition_at: None,
        }
    } else {
        Condition {
            kind: "Schedulable",
            status: "True",
            reason: "Eligible",
            message: "Host may accept admissions",
            last_transition_at: None,
        }
    };
    vec![ready, schedulable]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use anyhow::Result;

    fn lease() -> Result<Lease> {
        let config = crate::config::Config::parse(include_str!("../fleet.example.toml"))?;
        let mut store = Store::memory()?;
        let mut lease = store.enqueue(&config.profiles[0], "conditions")?;
        lease.profile.sandbox = true;
        Ok(lease)
    }

    #[test]
    fn queued_lease_reports_unplaced_not_ready() -> Result<()> {
        let lease = lease()?;
        let conditions = lease_conditions(&lease, 100);
        assert_eq!(
            (conditions[0].kind, conditions[0].status),
            ("Scheduled", "False")
        );
        assert_eq!(conditions[0].reason, "Queued");
        assert_eq!(conditions[0].last_transition_at, None);
        assert_eq!(
            (conditions[1].kind, conditions[1].status),
            ("Ready", "False")
        );
        assert_eq!(conditions[1].reason, "Queued");
        Ok(())
    }

    #[test]
    fn running_sandbox_reports_assigned_and_running() -> Result<()> {
        let mut lease = lease()?;
        lease.host = Some(
            crate::config::Config::parse(include_str!("../fleet.example.toml"))?.hosts[0].clone(),
        );
        lease.phase = "running".into();
        lease.reserved_at = Some(90);
        lease.running_since = Some(95);
        lease.deadline = Some(200);
        lease.phase_changed_at = Some(95);
        let conditions = lease_conditions(&lease, 100);
        assert_eq!(
            (conditions[0].status, conditions[0].reason),
            ("True", "Assigned")
        );
        assert_eq!(conditions[0].last_transition_at, Some(90));
        assert_eq!(
            (conditions[1].status, conditions[1].reason),
            ("True", "Running")
        );
        assert_eq!(conditions[1].last_transition_at, Some(95));

        // Past the deadline the sandbox is no longer ready even if not cleaned yet.
        let expired = lease_conditions(&lease, 200);
        assert_eq!((expired[1].status, expired[1].reason), ("False", "Ending"));

        let mut terminal = lease.clone();
        terminal.phase = "finished".into();
        terminal.phase_changed_at = Some(150);
        let ended = lease_conditions(&terminal, 200);
        assert_eq!((ended[1].status, ended[1].reason), ("False", "Ended"));
        assert_eq!(ended[1].last_transition_at, Some(150));
        Ok(())
    }

    #[test]
    fn host_conditions_keep_reason_precedence() {
        let quarantined = host_conditions(Some(false), true, true, true);
        assert_eq!(
            (quarantined[0].status, quarantined[0].reason),
            ("False", "Unreachable")
        );
        assert_eq!(quarantined[1].reason, "Quarantined");
        let drained = host_conditions(Some(true), true, false, true);
        assert_eq!(
            (drained[0].status, drained[0].reason),
            ("True", "Reachable")
        );
        assert_eq!((drained[1].status, drained[1].reason), ("False", "Drained"));
        let circuit = host_conditions(None, false, false, true);
        assert_eq!(
            (circuit[0].status, circuit[0].reason),
            ("Unknown", "NotObserved")
        );
        assert_eq!(circuit[1].reason, "CircuitOpen");
        let eligible = host_conditions(Some(true), false, false, false);
        assert_eq!(
            (eligible[1].status, eligible[1].reason),
            ("True", "Eligible")
        );
    }
}
