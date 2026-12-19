//! Operational status returned by the Account Authority.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    Waiting,
}

impl Readiness {
    pub fn from_ready(ready: bool) -> Self {
        if ready { Self::Ready } else { Self::Waiting }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityHealth {
    pub ok: bool,
    pub service: String,
    pub component_role: String,
    pub owning_station: Option<String>,
    pub station_trust: Readiness,
    pub pq_hybrid_tls: Readiness,
    pub reason: Option<String>,
}
