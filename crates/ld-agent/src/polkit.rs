//! Real system D-Bus Polkit authorizer (`org.freedesktop.PolicyKit1.Authority`).

use crate::{AuthorizationDecision, Authorizer};
use async_trait::async_trait;
use std::collections::HashMap;
use std::time::Duration;

/// Well-known Polkit D-Bus service name.
pub const POLKIT_BUS_NAME: &str = "org.freedesktop.PolicyKit1";
/// Well-known Polkit Authority object path.
pub const POLKIT_OBJECT_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
/// Well-known Polkit Authority D-Bus interface.
pub const POLKIT_INTERFACE_NAME: &str = "org.freedesktop.PolicyKit1.Authority";

/// Default timeout for non-interactive Polkit checks (`10 seconds`).
pub const DEFAULT_NON_INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for interactive Polkit checks (`120 seconds`).
pub const DEFAULT_INTERACTIVE_TIMEOUT: Duration = Duration::from_secs(120);

/// `CheckAuthorization` flag mode sent to `org.freedesktop.PolicyKit1.Authority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolkitFlags {
    /// `0`: never prompt interactively (fail closed when authentication is required).
    NonInteractive,
    /// `1`: `AllowUserInteraction` (may display desktop Polkit authentication dialog).
    AllowUserInteraction,
}

impl PolkitFlags {
    const fn as_u32(self) -> u32 {
        match self {
            Self::NonInteractive => 0,
            Self::AllowUserInteraction => 1,
        }
    }

    const fn default_timeout(self) -> Duration {
        match self {
            Self::NonInteractive => DEFAULT_NON_INTERACTIVE_TIMEOUT,
            Self::AllowUserInteraction => DEFAULT_INTERACTIVE_TIMEOUT,
        }
    }
}

/// Fail-closed [`Authorizer`] backed by `org.freedesktop.PolicyKit1.Authority.CheckAuthorization`.
#[derive(Debug, Clone)]
pub struct PolkitAuthorizer {
    connection: zbus::Connection,
    flags: PolkitFlags,
    timeout: Duration,
}

impl PolkitAuthorizer {
    /// Creates a [`PolkitAuthorizer`] bound to `connection` with default timeout for `flags`.
    pub const fn new(connection: zbus::Connection, flags: PolkitFlags) -> Self {
        Self {
            connection,
            flags,
            timeout: flags.default_timeout(),
        }
    }

    /// Overrides the D-Bus call timeout used for `CheckAuthorization`.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl Authorizer for PolkitAuthorizer {
    async fn authorize(&self, bus_sender: &str, action_id: &str) -> AuthorizationDecision {
        if bus_sender.trim().is_empty() || action_id.trim().is_empty() {
            return AuthorizationDecision::Denied;
        }

        let mut subject_details: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
        subject_details.insert("name", zbus::Variant::from(bus_sender));
        let subject = ("system-bus-name", subject_details);
        let details: HashMap<&str, &str> = HashMap::new();
        let flags = self.flags.as_u32();
        let cancellation_id = "";

        let body = (subject, action_id, details, flags, cancellation_id);
        let call = self.connection.call_method(
            Some(POLKIT_BUS_NAME),
            POLKIT_OBJECT_PATH,
            Some(POLKIT_INTERFACE_NAME),
            "CheckAuthorization",
            &body,
        );

        let Ok(Ok(reply)) = tokio::time::timeout(self.timeout, call).await else {
            return AuthorizationDecision::Denied;
        };
        let Ok((is_authorized, is_challenge, _out_details)) =
            reply
                .body()
                .deserialize::<(bool, bool, HashMap<String, String>)>()
        else {
            return AuthorizationDecision::Denied;
        };

        // Only (true, false, _) grants authorization; challenges, false, errors, and timeouts fail closed.
        if is_authorized && !is_challenge {
            AuthorizationDecision::Authorized
        } else {
            AuthorizationDecision::Denied
        }
    }
}
