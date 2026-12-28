//! Privileged D-Bus agent binary entry point (`org.linuxdoctor.Agent1`).
//!
//! Configured for on-demand D-Bus/systemd activation (`ADR-002`). Exposes only the
//! 7 offline root operations via `PolkitAuthorizer` and an ownership-preserving `BackupStore`.

use ld_agent::AgentCore;
use ld_agent::polkit::{PolkitAuthorizer, PolkitFlags};
use ld_backup::BackupStore;
use ld_operation_registry::{DirectHostExecutor, OperationRegistry};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::signal::unix::{SignalKind, signal};

const JOURNAL_PATH: &str = "/var/lib/linux-doctor/agent-journal.jsonl";
const BACKUP_DIR: &str = "/var/lib/linux-doctor/backups";
const BUS_NAME: &str = "org.linuxdoctor.Agent1";
const OBJECT_PATH: &str = "/org/linuxdoctor/Agent1";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let connection = zbus::Connection::system().await?;
    let backup_store = BackupStore::open_or_create(Path::new(BACKUP_DIR))
        .map_err(|err| format!("{:?}: {}", err.code, err.message))?;
    let registry =
        OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let authorizer = Arc::new(PolkitAuthorizer::new(
        connection.clone(),
        PolkitFlags::AllowUserInteraction,
    ));
    let core = AgentCore::with_registry(
        PathBuf::from(JOURNAL_PATH),
        authorizer,
        Arc::new(registry),
        Some(Arc::new(backup_store)),
        Some(PathBuf::from("/")),
    )
    .map_err(|err| format!("{:?}: {}", err.code, err.message))?;

    connection
        .object_server()
        .at(OBJECT_PATH, core.into_dbus_interface())
        .await?;
    connection.request_name(BUS_NAME).await?;

    let mut sigterm = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
    Ok(())
}
