//! Additional bounded read-only collectors (`os`, `storage`, `services`, `audio`, `gpu`, `network`).

use crate::{
    Collector, CollectorContext, collector_error, make_evidence_with_source, now_unix_millis,
};
use async_trait::async_trait;
use ld_domain::{AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanRequest};
use ld_platform::{LinuxPlatformProvider, PlatformProvider};
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

pub use crate::audio::AudioCollector;
pub use crate::gpu_display::GpuCollector;
pub use crate::network::NetworkCollector;
pub use crate::services_logs::ServicesCollector;
pub use crate::storage::StorageCollector;

pub(crate) async fn run_bounded<T, F>(timeout_ms: u64, task: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
{
    if timeout_ms == 0 {
        return Err(collector_error(
            ErrorCode::InvalidArgument,
            "Collector timeout must be greater than zero milliseconds.",
            false,
        ));
    }
    let join = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::task::spawn_blocking(task),
    )
    .await;

    match join {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(collector_error(
            ErrorCode::CollectorFailed,
            "Collector worker task terminated unexpectedly.",
            false,
        )),
        Err(_) => Err(collector_error(
            ErrorCode::OperationTimeout,
            "Collector execution exceeded its timeout budget.",
            true,
        )),
    }
}

/// Collects normalized OS, kernel, architecture, and init-system evidence.
#[derive(Debug, Clone)]
pub struct OsCollector {
    provider: LinuxPlatformProvider,
}

impl OsCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self {
            provider: LinuxPlatformProvider::new(),
        }
    }

    /// Creates a collector targeting a custom fixture root.
    pub fn with_root(root: impl Into<PathBuf>, architecture: impl Into<String>) -> Self {
        Self {
            provider: LinuxPlatformProvider::with_root(root, architecture),
        }
    }
}

impl Default for OsCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for OsCollector {
    fn id(&self) -> &'static str {
        "system.os"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::System
    }
    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        if ctx.timeout_ms == 0 {
            return Err(collector_error(
                ErrorCode::InvalidArgument,
                "Collector timeout must be greater than zero milliseconds.",
                false,
            ));
        }
        let info = tokio::time::timeout(
            Duration::from_millis(ctx.timeout_ms),
            self.provider.os_info(),
        )
        .await
        .map_err(|_| {
            collector_error(
                ErrorCode::OperationTimeout,
                "OS discovery exceeded its timeout budget.",
                true,
            )
        })??;

        let ts = now_unix_millis();
        let mut out = vec![
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.id",
                json!(info.id),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.name",
                json!(info.name),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.kernel_release",
                json!(info.kernel_release),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.architecture",
                json!(info.architecture),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.init_system",
                serde_json::to_value(info.init_system).unwrap_or_else(|_| json!("unknown")),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
        ];
        if let Some(version_id) = info.version_id {
            out.push(make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.version_id",
                json!(version_id),
                None,
                ts,
                EvidenceSource::Procfs,
            ));
        }
        Ok(out)
    }
}
