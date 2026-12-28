//! Desktop view models for Linux Doctor (`TDD §6.4`).

pub mod overview;
pub mod screens;

pub use overview::{FindingListItemVm, OverviewViewModel};
pub use screens::{
    AudioViewModel, BootKernelViewModel, CpuMemoryViewModel, DesktopShellViewModel,
    DiagnosticsViewModel, FindingDetailViewModel, GpuDisplayViewModel, HardwareViewModel,
    NavItemVm, NetworkViewModel, PackagesViewModel, RepairHistoryViewModel,
    RepairProgressViewModel, RepairReviewViewModel, ReportsViewModel, SettingsViewModel,
    StorageViewModel,
};
