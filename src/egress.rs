//! Filtered sandboxes become usable only after the worker verifies its live rules.
use crate::{config::Profile, store::Lease};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pin {
    host: String,
    destination: Ipv4Addr,
    protocol: String,
    port: u16,
    resolved_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Observation {
    vm_id: String,
    enforcement: String,
    rules: Vec<Pin>,
    generation: String,
    denied_packets: u64,
    observed_at: chrono::DateTime<chrono::Utc>,
}

impl Profile {
    pub fn enforcement(&self) -> &'static str {
        if self.egress_https.is_some() {
            "pinned_ipv4_tcp_443"
        } else if self.public_egress_deny.is_some() {
            "public_ipv4_with_exclusions"
        } else {
            "offline"
        }
    }
}

impl Observation {
    pub fn verify(&self, lease: &Lease) -> Result<()> {
        let names = lease
            .profile
            .egress_https
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing filter"))?;
        ensure!(
            lease.vm_id.as_ref() == Some(&self.vm_id)
                && self.enforcement == "pinned_ipv4"
                && !self.generation.is_empty()
                && self.generation.len() <= 64
                && (1..=128).contains(&self.rules.len())
                && self.rules.iter().all(|r| r.port == 443
                    && r.protocol == "tcp"
                    && names.contains(&r.host)
                    && !r.destination.is_unspecified()
                    && !r.destination.is_multicast()
                    && !r.destination.is_broadcast())
                && names
                    .iter()
                    .all(|name| self.rules.iter().any(|r| &r.host == name)),
            "worker did not confirm the requested TCP destinations"
        );
        if let Some(previous) = &lease.egress {
            ensure!(
                previous.vm_id == self.vm_id && previous.rules == self.rules,
                "VM pins changed"
            );
        }
        Ok(())
    }

    pub fn explain(&self, lease: &Lease) -> Result<serde_json::Value> {
        self.verify(lease)?;
        let delta = lease
            .egress
            .as_ref()
            .filter(|start| {
                start.generation == self.generation && start.observed_at <= self.observed_at
            })
            .and_then(|start| self.denied_packets.checked_sub(start.denied_packets));
        Ok(
            serde_json::json!({"enforcement":lease.profile.enforcement(),"rules":self.rules,
            "observed_at":self.observed_at,"denied_packets":delta,
            "baseline_at":lease.egress.as_ref().map(|start|start.observed_at)}),
        )
    }
}
