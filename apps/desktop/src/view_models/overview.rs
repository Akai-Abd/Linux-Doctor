//! Overview and finding list view models matching `TDD §6.4` verbatim.

use ld_app_service::{FindingListItemDto, NotificationDto, OverviewDto};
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
    /// Whether incomplete/unknown checks exist in the latest scan.
    pub has_incomplete_checks: bool,
    /// Recent finding summary rows.
    pub recent_findings: Vec<FindingListItemVm>,
    /// Recent notifications / scan alerts.
    pub recent_activity: Vec<NotificationDto>,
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
    /// Icon identifier (never color alone).
    pub severity_icon: String,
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
            has_incomplete_checks: dto.has_incomplete_checks,
            recent_findings: dto
                .recent_findings
                .iter()
                .map(FindingListItemVm::from)
                .collect(),
            recent_activity: dto.recent_activity.clone(),
        }
    }
}

impl From<&FindingListItemDto> for FindingListItemVm {
    fn from(dto: &FindingListItemDto) -> Self {
        Self {
            id: dto.id.clone(),
            title: dto.title.clone(),
            severity_label: dto.severity_label.clone(),
            severity_icon: dto.severity_icon.clone(),
            confidence_label: dto.confidence_label.clone(),
            status_label: dto.status_label.clone(),
            summary: dto.summary.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_view_model_preserves_incomplete_checks_activity_and_severity_icon() {
        let dto: OverviewDto = serde_json::from_value(serde_json::json!({
            "system_name": "SampleOS",
            "last_scan_label": "Completed (scan recorded)",
            "findings_total": 1,
            "high_or_critical_total": 1,
            "unknown_checks_total": 1,
            "devices_total": 2,
            "scan_running": false,
            "has_incomplete_checks": true,
            "recent_findings": [{
                "id": "f-1",
                "rule_id": "gpu.unbound",
                "title": "Unbound GPU",
                "severity_label": "High",
                "severity_icon": "alert-octagon",
                "confidence_label": "Medium",
                "status_label": "Suspected",
                "lifecycle_label": "Open",
                "summary": "Card unbound",
                "detected_at": 1_700_000_000_000_i64
            }],
            "recent_activity": [{
                "id": "n-1",
                "kind": "scan",
                "severity_label": "Info",
                "title": "Scan complete",
                "body": "1 unknown check",
                "created_at": 1_700_000_000_000_i64,
                "is_read": false
            }]
        }))
        .expect("deserialize OverviewDto");

        let vm = OverviewViewModel::from(&dto);
        assert!(vm.has_incomplete_checks);
        assert_eq!(vm.recent_activity.len(), 1);
        assert!(!vm.recent_activity[0].is_read);
        assert_eq!(vm.recent_findings[0].severity_icon, "alert-octagon");

        let json = serde_json::to_value(&vm).expect("serialize OverviewViewModel");
        assert_eq!(json["has_incomplete_checks"], true);
        assert_eq!(json["recent_activity"][0]["title"], "Scan complete");
        assert_eq!(json["recent_activity"][0]["is_read"], false);
        assert_eq!(json["recent_findings"][0]["severity_icon"], "alert-octagon");
    }
}
