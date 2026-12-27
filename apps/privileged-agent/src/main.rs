//! Privileged D-Bus agent binary entry point (`org.linuxdoctor.Agent1`).
//!
//! Configured for on-demand D-Bus/systemd activation (`ADR-002`). Zero mutating
//! operations are registered in this foundation milestone.

use ld_agent::{AgentCore, DenyAllAuthorizer};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let journal_path = PathBuf::from("/var/lib/linux-doctor/agent-journal.jsonl");
    // Fail-closed until Polkit system integration is enabled with reviewed operations.
    let core = AgentCore::new(journal_path, Arc::new(DenyAllAuthorizer))
        .map_err(|err| format!("{:?}: {}", err.code, err.message))?;

    let _connection = zbus::connection::Builder::system()?
        .name("org.linuxdoctor.Agent1")?
        .serve_at("/org/linuxdoctor/Agent1", core.into_dbus_interface())?
        .build()
        .await?;

    let mut sigterm = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
    Ok(())
}
