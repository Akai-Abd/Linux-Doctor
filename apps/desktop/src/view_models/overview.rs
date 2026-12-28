//! Overview and finding list view models matching `TDD §6.4` verbatim.

use ld_app_service::{FindingListItemDto, OverviewDto};
use serde::{Deserialize, Serialize};

/// Presentation DTO for the Overview screen (`TDD §6.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewViewModel {
    /// Display name of the host system.
    pub system_name: String,
    /// Human-readable last scan status or age.
    pub last_scan_label: String,
    /// Total findings in the latest scan.
    pub findings_total: u32,
    /// Findings classified as High or Critical severity.
    pub high_or_critical_total: u32,
    /// Checks/findings whose outcome remained Unknown.
    pub unknown_checks_total: u32,
    /// Whether a scan is currently executing.
    pub scan_running: bool,
    /// Recent finding summary rows.
    pub recent_findings: Vec<FindingListItemVm>,
}

/// Presentation DTO for a finding row in overview lists (`TDD §6.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingListItemVm {
    /// Opaque finding identifier.
    pub id: String,
    /// Finding title.
    pub title: String,
    /// Text severity label.
    pub severity_label: String,
    /// Text qualitative confidence label.
    pub confidence_label: String,
    /// Honesty status label (`Detected`, `Suspected`, `Not detected`, `Unknown`, `Skipped`).
    pub status_label: String,
    /// Concise summary.
    pub summary: String,
}

impl From<&OverviewDto> for OverviewViewModel {
    fn from(dto: &OverviewDto) -> Self {
        Self {
            system_name: dto.system_name.clone(),
            last_scan_label: dto.last_scan_label.clone(),
            findings_total: dto.findings_total,
            high_or_critical_total: dto.high_or_critical_total,
            unknown_checks_total: dto.unknown_checks_total,
            scan_running: dto.scan_running,
            recent_findings: dto
                .recent_findings
                .iter()
                .map(FindingListItemVm::from)
                .collect(),
        }
    }
}

impl From<&FindingListItemDto> for FindingListItemVm {
    fn from(dto: &FindingListItemDto) -> Self {
        Self {
            id: dto.id.clone(),
            title: dto.title.clone(),
            severity_label: dto.severity_label.clone(),
            confidence_label: dto.confidence_label.clone(),
            status_label: dto.status_label.clone(),
            summary: dto.summary.clone(),
        }
    }
}
