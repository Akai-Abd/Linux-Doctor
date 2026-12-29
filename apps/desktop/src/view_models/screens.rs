//! View models covering all 16 `TDD §6.2` screens derived strictly from `ld-app-service` DTOs.

use crate::view_models::overview::OverviewViewModel;
use ld_app_service::{
    AppSnapshotDto, AudioScreenDto, BootKernelScreenDto, CorrelationReportVm, CpuMemoryScreenDto,
    DiagnosticsScreenDto, FindingDetailDto, GpuDisplayScreenDto, HardwareScreenDto,
    NetworkScreenDto, PackagesScreenDto, RecommendationsReportVm, RepairHistoryScreenDto,
    RepairPlaybookOptionDto, RepairProgressScreenDto, RepairReviewDto, ReportsScreenDto, ScreenId,
    SettingsScreenDto, StorageScreenDto,
};
use serde::{Deserialize, Serialize};

/// Type aliases naming every `TDD §6.2` screen view model explicitly.
pub type DiagnosticsViewModel = DiagnosticsScreenDto;
/// View model for the Finding detail screen (`TDD §6.2`).
pub type FindingDetailViewModel = FindingDetailDto;
/// View model for the Hardware screen (`TDD §6.2`).
pub type HardwareViewModel = HardwareScreenDto;
/// View model for the CPU & Memory screen (`TDD §6.2`).
pub type CpuMemoryViewModel = CpuMemoryScreenDto;
/// View model for the GPU & Display screen (`TDD §6.2`).
pub type GpuDisplayViewModel = GpuDisplayScreenDto;
/// View model for the Audio screen (`TDD §6.2`).
pub type AudioViewModel = AudioScreenDto;
/// View model for the Storage screen (`TDD §6.2`).
pub type StorageViewModel = StorageScreenDto;
/// View model for the Network screen (`TDD §6.2`).
pub type NetworkViewModel = NetworkScreenDto;
/// View model for the Packages screen (`TDD §6.2`).
pub type PackagesViewModel = PackagesScreenDto;
/// View model for the Boot & Kernel screen (`TDD §6.2`).
pub type BootKernelViewModel = BootKernelScreenDto;
/// View model for the Repair review screen (`TDD §6.2`).
pub type RepairReviewViewModel = RepairReviewDto;
/// View model for the Repair progress screen (`TDD §6.2`).
pub type RepairProgressViewModel = RepairProgressScreenDto;
/// View model for the Repair history screen (`TDD §6.2`).
pub type RepairHistoryViewModel = RepairHistoryScreenDto;
/// View model for the Reports screen (`TDD §6.2`).
pub type ReportsViewModel = ReportsScreenDto;
/// View model for the Settings screen (`TDD §6.2`).
pub type SettingsViewModel = SettingsScreenDto;

/// Navigation entry exposed to `NavigationRail.qml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavItemVm {
    /// Canonical screen identifier.
    pub screen: ScreenId,
    /// Accessible screen title.
    pub title: String,
}

/// Complete view-model state driving the Qt 6/QML `AppShell` across all 16 `TDD §6.2` screens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopShellViewModel {
    /// Navigation rail items (`16` entries matching `TDD §6.2`).
    pub navigation: Vec<NavItemVm>,
    /// Exact `TDD §6.4` Overview view model.
    pub overview: OverviewViewModel,
    /// Diagnostics screen view model.
    pub diagnostics: DiagnosticsViewModel,
    /// Active Finding detail view model, if a finding exists.
    pub finding_detail: Option<FindingDetailViewModel>,
    /// Hardware screen view model.
    pub hardware: HardwareViewModel,
    /// CPU & Memory screen view model.
    pub cpu_memory: CpuMemoryViewModel,
    /// GPU & Display screen view model.
    pub gpu_display: GpuDisplayViewModel,
    /// Audio screen view model.
    pub audio: AudioViewModel,
    /// Storage screen view model.
    pub storage: StorageViewModel,
    /// Network screen view model.
    pub network: NetworkViewModel,
    /// Packages screen view model.
    pub packages: PackagesViewModel,
    /// Boot & Kernel screen view model.
    pub boot_kernel: BootKernelViewModel,
    /// Repair review screen view model, when a plan is selected.
    pub repair_review: Option<RepairReviewViewModel>,
    /// Repair progress screen view model.
    pub repair_progress: RepairProgressViewModel,
    /// Repair history screen view model.
    pub repair_history: RepairHistoryViewModel,
    /// Reports screen view model.
    pub reports: ReportsViewModel,
    /// Settings screen view model.
    pub settings: SettingsViewModel,
    /// Deterministic offline root-cause correlation report (metadata attached to existing screens; does not add a 17th screen).
    pub correlations: CorrelationReportVm,
    /// Deterministic offline evidence-based recommendations report (metadata attached to existing screens; does not add a 17th screen).
    pub recommendations: RecommendationsReportVm,
    /// Available local repair playbooks selectable on the `Repair review` screen.
    #[serde(default)]
    pub available_playbooks: Vec<RepairPlaybookOptionDto>,
}

impl DesktopShellViewModel {
    /// Converts a pure [`AppSnapshotDto`] from `ld-app-service` into the desktop shell view model.
    pub fn from_snapshot(snapshot: &AppSnapshotDto) -> Self {
        let navigation = ScreenId::ALL
            .into_iter()
            .map(|screen| NavItemVm {
                screen,
                title: screen.title().to_owned(),
            })
            .collect();
        Self {
            navigation,
            overview: OverviewViewModel::from(&snapshot.overview),
            diagnostics: snapshot.diagnostics.clone(),
            finding_detail: snapshot.selected_finding_detail.clone(),
            hardware: snapshot.hardware.clone(),
            cpu_memory: snapshot.cpu_memory.clone(),
            gpu_display: snapshot.gpu_display.clone(),
            audio: snapshot.audio.clone(),
            storage: snapshot.storage.clone(),
            network: snapshot.network.clone(),
            packages: snapshot.packages.clone(),
            boot_kernel: snapshot.boot_kernel.clone(),
            repair_review: snapshot.repair_review.clone(),
            repair_progress: snapshot.repair_progress.clone(),
            repair_history: snapshot.repair_history.clone(),
            reports: snapshot.reports.clone(),
            settings: snapshot.settings.clone(),
            correlations: snapshot.correlations.clone(),
            recommendations: snapshot.recommendations.clone(),
            available_playbooks: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_app_service::{AppService, AsyncActionState, ScanProfile};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("ld-desktop-vm-{}-{id}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn converts_snapshot_into_overview_vm_and_all_16_nav_items() {
        let root = TempRoot::new();
        root.write("etc/os-release", "ID=customos\nNAME=\"CustomOS\"\n");
        root.write("proc/sys/kernel/osrelease", "6.12.0\n");
        root.write("proc/cpuinfo", "processor : 0\nmodel name : Demo CPU\n");
        root.write(
            "proc/meminfo",
            "MemTotal: 1000000 kB\nMemAvailable: 50000 kB\n",
        );

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let state = service
            .run_profile_scan(ScanProfile::VerticalSlice, 5_000, None)
            .await;
        assert!(matches!(state, AsyncActionState::Success { .. }));

        let snapshot = service.load_snapshot().await.unwrap();
        let shell = DesktopShellViewModel::from_snapshot(&snapshot);
        assert_eq!(shell.navigation.len(), 16);
        assert_eq!(shell.overview.system_name, "CustomOS");
        assert!(shell.overview.findings_total >= 2);
        assert!(!shell.overview.recent_findings.is_empty());
        assert_eq!(shell.cpu_memory.cpu_model.display_text(), "Demo CPU");
        assert_eq!(
            shell.gpu_display.proprietary_telemetry.display_text(),
            "Unavailable"
        );
        assert!(shell.finding_detail.is_some());
        assert_eq!(shell.correlations, snapshot.correlations);
        assert!(shell.correlations.offline_only);
        assert_eq!(shell.correlations.engine_mode, "deterministic_rules_v1");
        assert!(!shell.correlations.causation_disclaimer.is_empty());
        assert_eq!(shell.recommendations, snapshot.recommendations);
        assert!(shell.recommendations.offline_only);
        assert_eq!(
            shell.recommendations.engine_mode,
            "deterministic_evidence_links_v1"
        );
        assert!(!shell.recommendations.disclaimer.is_empty());
    }

    #[tokio::test]
    async fn from_snapshot_populates_redacted_correlations_keeping_16_nav_items() {
        const MACHINE_ID_CANARY: &str = "CANARY-DESKTOP-MACHINE-ID-112233";
        const SERIAL_CANARY: &str = "SECRET-DESKTOP-SERIAL-445566";

        let root = TempRoot::new();
        root.write(
            "etc/os-release",
            "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        );
        root.write("proc/sys/kernel/osrelease", "6.8.0-generic\n");
        root.write("run/systemd/system/.keep", "");
        root.write("sys/class/dmi/id/sys_vendor", "ExampleVendor\n");
        root.write("sys/class/dmi/id/product_name", "Workstation-X\n");
        root.write(
            "sys/class/dmi/id/product_serial",
            &format!("{SERIAL_CANARY}\n"),
        );
        root.write(
            "proc/cpuinfo",
            "processor\t: 0\nmodel name\t: /home/alice token=secret123 CPU\n",
        );
        root.write(
            "proc/meminfo",
            "MemTotal:       1000000 kB\nMemAvailable:     50000 kB\nSwapTotal:            0 kB\n",
        );
        root.write(
            "var/lib/dpkg/status",
            "Package: broken-pkg\nStatus: install ok half-configured\nVersion: 1.0\n\n",
        );
        root.write("boot/vmlinuz-6.8.0-generic", "fake-kernel");
        root.write("etc/machine-id", &format!("{MACHINE_ID_CANARY}\n"));

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let state = service
            .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
            .await;
        assert!(matches!(state, AsyncActionState::Success { .. }));

        let snapshot = service.load_snapshot().await.unwrap();
        let correlated = service.correlate_latest_scan().await.unwrap();
        let shell = DesktopShellViewModel::from_snapshot(&snapshot);

        assert_eq!(shell.navigation.len(), 16);
        assert_eq!(shell.correlations, snapshot.correlations);
        assert_eq!(shell.correlations, correlated);
        assert_eq!(shell.recommendations, snapshot.recommendations);
        assert!(shell.recommendations.offline_only);
        assert_eq!(
            shell.recommendations.engine_mode,
            "deterministic_evidence_links_v1"
        );
        assert!(shell.correlations.offline_only);
        assert_eq!(shell.correlations.engine_mode, "deterministic_rules_v1");
        assert!(!shell.correlations.causation_disclaimer.is_empty());

        let chain_ids: Vec<&str> = shell
            .correlations
            .chains
            .iter()
            .map(|chain| chain.id.as_str())
            .collect();
        assert!(
            chain_ids.contains(&"corr.boot.initramfs_dkms_chain"),
            "expected boot chain in {chain_ids:?}"
        );
        assert!(
            chain_ids.contains(&"corr.packages.dpkg_boot_interruption"),
            "expected packages/boot chain in {chain_ids:?}"
        );
        assert!(
            chain_ids.contains(&"corr.memory.pressure_oom_services"),
            "expected memory chain in {chain_ids:?}"
        );

        let rendered = serde_json::to_string(&shell.correlations).unwrap();
        for forbidden in [MACHINE_ID_CANARY, SERIAL_CANARY, "/home/alice", "secret123"] {
            assert!(
                !rendered.contains(forbidden),
                "correlation JSON must not leak '{forbidden}'"
            );
        }
    }
}
