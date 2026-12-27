//! Opaque UUID v4 identifiers, timestamps, and schema version newtypes.
//!
//! Never encode hostnames, usernames, IP addresses, or device serial numbers in IDs.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

macro_rules! uuid_id {
    ($doc:literal, $name:ident) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            /// Generates a new opaque random UUID v4 identifier.
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

uuid_id!(
    "Opaque identifier for a discovered hardware device.",
    DeviceId
);
uuid_id!("Opaque identifier for a diagnostic scan.", ScanId);
uuid_id!("Opaque identifier for a diagnostic finding.", FindingId);
uuid_id!("Opaque identifier for an evidence record.", EvidenceId);
uuid_id!("Opaque identifier for a repair plan.", RepairPlanId);
uuid_id!(
    "Opaque identifier for a repair transaction.",
    RepairTransactionId
);
uuid_id!("Opaque identifier for a single repair step.", RepairStepId);
uuid_id!("Opaque identifier for a backup record.", BackupId);
uuid_id!("Opaque identifier for a system profile.", ProfileId);
uuid_id!("Opaque identifier for a user notification.", NotificationId);
uuid_id!(
    "Opaque identifier for an invoked operation instance.",
    OperationId
);
uuid_id!("Opaque identifier for an audit event.", AuditEventId);

/// UTC timestamp represented as Unix epoch milliseconds (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);

/// Monotonic schema version number for persisted records and protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaVersion(pub u32);
