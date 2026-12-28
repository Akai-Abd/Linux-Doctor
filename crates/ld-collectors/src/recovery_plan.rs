//! Pure, side-effect-free recovery planners and offline emergency-mode guides.
//!
//! These helpers evaluate safety preconditions and produce structured, read-only
//! advisory plans. They never invoke external commands, mutate host files, or
//! auto-execute repairs (`auto_executed` is unconditionally `false`).

use crate::kernel_boot::InstalledKernel;
use crate::storage::{FilesystemRepairPrecondition, check_filesystem_repair_preconditions};
use ld_config::redact_text;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DistroFamily {
    Apt,
    Dnf,
    Pacman,
    Zypper,
}

fn classify_distro(distro_id: &str) -> Option<DistroFamily> {
    match distro_id.trim().to_ascii_lowercase().as_str() {
        "ubuntu" | "debian" | "linuxmint" | "pop" => Some(DistroFamily::Apt),
        "fedora" | "rocky" | "almalinux" => Some(DistroFamily::Dnf),
        "arch" => Some(DistroFamily::Pacman),
        "opensuse-tumbleweed" | "opensuse-leap" | "opensuse" => Some(DistroFamily::Zypper),
        _ => None,
    }
}

fn redact_trimmed(value: &str) -> String {
    redact_text(value.trim()).0
}

/// Readiness status for a [`KernelDowngradePlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelDowngradeStatus {
    /// Safety preconditions passed; plan is ready for explicit human review and approval.
    ReadyForReview,
    /// One or more safety preconditions failed; operation is blocked.
    Blocked,
    /// Distribution is unknown or unsupported for distro-specific kernel guidance.
    Unsupported,
}

/// Advisory plan for switching to or retaining a fallback kernel safely.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelDowngradePlan {
    /// Safety evaluation outcome.
    pub status: KernelDowngradeStatus,
    /// Selected target kernel version.
    pub target_kernel: String,
    /// Currently running kernel version.
    pub running_kernel: String,
    /// Remaining viable kernels (installed with initramfs, not removed) other than `target_kernel`.
    pub fallback_kernels: Vec<String>,
    /// Human-readable blockers preventing approval when `status != ReadyForReview`.
    pub blocked_reasons: Vec<String>,
    /// Distro-scoped read-only inspection and non-destructive preview steps.
    pub preview_command_guidance: Vec<String>,
    /// Whether explicit human approval is required before any boot/package change.
    pub requires_explicit_approval: bool,
    /// Whether a verified `/boot` and bootloader configuration backup is required.
    pub requires_boot_backup: bool,
    /// Whether switching into the target kernel requires a system reboot.
    pub requires_reboot: bool,
    /// Always `false`; planners never execute mutations automatically.
    pub auto_executed: bool,
}

/// Evaluates whether selecting `target_kernel` (and optionally pruning `kernels_to_remove`)
/// satisfies safety invariants on the host distribution.
pub fn plan_kernel_downgrade(
    running_kernel: &str,
    installed: &[InstalledKernel],
    target_kernel: &str,
    kernels_to_remove: &[String],
    distro_id: &str,
    has_boot_backup: bool,
) -> KernelDowngradePlan {
    let running = running_kernel.trim();
    let target = target_kernel.trim();
    let remove_set = normalized_removal_set(kernels_to_remove);
    let (installed_map, ordered_versions) = deduplicate_installed_kernels(installed);

    let remaining_viable: Vec<String> = ordered_versions
        .iter()
        .filter(|version| {
            installed_map
                .get(version.as_str())
                .copied()
                .unwrap_or(false)
                && !remove_set.contains(version.as_str())
        })
        .cloned()
        .collect();

    let fallback_kernels: Vec<String> = remaining_viable
        .iter()
        .filter(|version| version.as_str() != target)
        .map(|version| redact_trimmed(version))
        .collect();

    let Some(family) = classify_distro(distro_id) else {
        return unsupported_kernel_downgrade_plan(distro_id, target, running, fallback_kernels);
    };

    let blocked_reasons = collect_downgrade_blockers(
        running,
        target,
        &remove_set,
        &installed_map,
        &remaining_viable,
        &fallback_kernels,
        has_boot_backup,
    );

    let (status, preview_command_guidance) = if blocked_reasons.is_empty() {
        (
            KernelDowngradeStatus::ReadyForReview,
            kernel_downgrade_guidance(family, &redact_trimmed(target)),
        )
    } else {
        (KernelDowngradeStatus::Blocked, Vec::new())
    };

    KernelDowngradePlan {
        status,
        target_kernel: redact_trimmed(target),
        running_kernel: redact_trimmed(running),
        fallback_kernels,
        blocked_reasons,
        preview_command_guidance,
        requires_explicit_approval: true,
        requires_boot_backup: true,
        requires_reboot: true,
        auto_executed: false,
    }
}

fn normalized_removal_set(kernels_to_remove: &[String]) -> BTreeSet<String> {
    kernels_to_remove
        .iter()
        .map(|kernel| kernel.trim())
        .filter(|kernel| !kernel.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn deduplicate_installed_kernels(
    installed: &[InstalledKernel],
) -> (BTreeMap<String, bool>, Vec<String>) {
    let mut installed_map: BTreeMap<String, bool> = BTreeMap::new();
    let mut ordered_versions: Vec<String> = Vec::new();
    for entry in installed {
        let version = entry.version.trim();
        if version.is_empty() {
            continue;
        }
        if let Some(existing_initramfs) = installed_map.get_mut(version) {
            *existing_initramfs |= entry.has_initramfs;
        } else {
            installed_map.insert(version.to_owned(), entry.has_initramfs);
            ordered_versions.push(version.to_owned());
        }
    }
    (installed_map, ordered_versions)
}

fn unsupported_kernel_downgrade_plan(
    distro_id: &str,
    target: &str,
    running: &str,
    fallback_kernels: Vec<String>,
) -> KernelDowngradePlan {
    let reason = if distro_id.trim().is_empty() {
        "Distribution identifier is empty; kernel downgrade planning is unsupported.".to_owned()
    } else {
        format!(
            "Distribution '{}' is unknown or unsupported for kernel downgrade planning.",
            redact_trimmed(distro_id)
        )
    };
    KernelDowngradePlan {
        status: KernelDowngradeStatus::Unsupported,
        target_kernel: redact_trimmed(target),
        running_kernel: redact_trimmed(running),
        fallback_kernels,
        blocked_reasons: vec![reason],
        preview_command_guidance: Vec::new(),
        requires_explicit_approval: true,
        requires_boot_backup: true,
        requires_reboot: true,
        auto_executed: false,
    }
}

fn collect_downgrade_blockers(
    running: &str,
    target: &str,
    remove_set: &BTreeSet<String>,
    installed_map: &BTreeMap<String, bool>,
    remaining_viable: &[String],
    fallback_kernels: &[String],
    has_boot_backup: bool,
) -> Vec<String> {
    let mut blocked_reasons = Vec::new();

    if running.is_empty() {
        blocked_reasons.push("Currently running kernel version could not be verified.".to_owned());
    } else {
        match installed_map.get(running) {
            None => blocked_reasons.push(format!(
                "Currently running kernel '{}' is not installed in /boot.",
                redact_trimmed(running)
            )),
            Some(false) => blocked_reasons.push(format!(
                "Currently running kernel '{}' does not have a valid initramfs image.",
                redact_trimmed(running)
            )),
            Some(true) => {}
        }
    }
    if target.is_empty() {
        blocked_reasons.push("Target kernel version must not be empty.".to_owned());
    }
    if !running.is_empty() && remove_set.contains(running) {
        blocked_reasons.push(format!(
            "Cannot remove the currently running kernel '{}'.",
            redact_trimmed(running)
        ));
    }
    if !target.is_empty() && remove_set.contains(target) {
        blocked_reasons.push(format!(
            "Cannot remove the selected target kernel '{}'.",
            redact_trimmed(target)
        ));
    }
    if !target.is_empty() {
        match installed_map.get(target) {
            None => blocked_reasons.push(format!(
                "Target kernel '{}' is not installed in /boot.",
                redact_trimmed(target)
            )),
            Some(false) => blocked_reasons.push(format!(
                "Target kernel '{}' does not have a valid initramfs image.",
                redact_trimmed(target)
            )),
            Some(true) => {}
        }
    }
    if remaining_viable.len() < 2 || fallback_kernels.is_empty() {
        blocked_reasons.push(
            "At least 2 viable kernels with initramfs (including at least 1 distinct fallback kernel) must remain installed."
                .to_owned(),
        );
    }
    if !has_boot_backup {
        blocked_reasons.push(
            "A verified /boot and bootloader configuration backup is required before planning kernel changes."
                .to_owned(),
        );
    }

    blocked_reasons
}

fn kernel_downgrade_guidance(family: DistroFamily, target_kernel: &str) -> Vec<String> {
    match family {
        DistroFamily::Apt => vec![
            "Inspect installed kernel packages (read-only): dpkg -l 'linux-image-*' 'linux-headers-*'"
                .to_owned(),
            "Verify initramfs image presence before reboot: ls -lh /boot/initrd.img-*".to_owned(),
            "Inspect APT kernel package candidates without changing state: apt-cache policy linux-image-generic"
                .to_owned(),
            format!(
                "Reboot and select target kernel '{target_kernel}' from the GRUB boot menu; keep your running kernel installed as fallback."
            ),
        ],
        DistroFamily::Dnf => vec![
            "Inspect installed kernel packages (read-only): rpm -q kernel-core kernel-modules"
                .to_owned(),
            "Inspect bootloader kernel entries without changing state: grubby --info=ALL"
                .to_owned(),
            "Verify DNF kernel package metadata (read-only): dnf repoquery --installed 'kernel*'"
                .to_owned(),
            format!(
                "Reboot and select target kernel '{target_kernel}' from the bootloader menu; keep your running kernel installed as fallback."
            ),
        ],
        DistroFamily::Pacman => vec![
            "Inspect installed kernel packages (read-only): pacman -Qs '^linux'".to_owned(),
            "Verify initramfs images in /boot (read-only): ls -lh /boot/initramfs-*.img".to_owned(),
            "Check local package cache for rollback candidates (read-only): ls -lh /var/cache/pacman/pkg/linux-*"
                .to_owned(),
            format!(
                "Select target kernel '{target_kernel}' in your bootloader menu on next reboot before considering any kernel removal."
            ),
        ],
        DistroFamily::Zypper => vec![
            "Inspect installed kernel packages (read-only): zypper se -i kernel-default".to_owned(),
            "Verify initramfs images in /boot (read-only): ls -lh /boot/initrd-*".to_owned(),
            "Review Btrfs/Snapper snapshots before any change (read-only): snapper list"
                .to_owned(),
            format!(
                "Reboot and select target kernel '{target_kernel}' in the GRUB menu; retain your running kernel as fallback."
            ),
        ],
    }
}

/// Readiness status for a [`DriverRecoveryPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverRecoveryStatus {
    /// Mismatches detected; safe read-only review steps are ready for explicit approval.
    ReadyForReview,
    /// No DKMS or driver mismatches were reported.
    NoActionNeeded,
    /// Host distribution is unknown or unsupported for distro-specific package steps.
    Unsupported,
}

/// Advisory plan for inspecting and recovering DKMS or out-of-tree driver mismatches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverRecoveryPlan {
    /// Review plan status.
    pub status: DriverRecoveryStatus,
    /// Redacted distribution identifier.
    pub distro_id: String,
    /// Deduplicated, redacted driver/DKMS mismatch items.
    pub affected_items: Vec<String>,
    /// Safe read-only diagnostic and review steps.
    pub steps: Vec<String>,
    /// Whether explicit human approval is required before rebuilding or reinstalling drivers.
    pub requires_explicit_approval: bool,
    /// Whether a verified backup or snapshot is required beforehand.
    pub requires_backup: bool,
    /// Always `false`; planners never execute mutations automatically.
    pub auto_executed: bool,
}

/// Builds a non-destructive review plan for DKMS or kernel module mismatches.
pub fn plan_driver_recovery(distro_id: &str, mismatches: &[String]) -> DriverRecoveryPlan {
    let mut seen = BTreeSet::new();
    let mut affected_items = Vec::new();
    for item in mismatches {
        let cleaned = redact_trimmed(item);
        if !cleaned.is_empty() && seen.insert(cleaned.clone()) {
            affected_items.push(cleaned);
        }
    }

    let normalized_distro = redact_trimmed(distro_id);

    if affected_items.is_empty() {
        return DriverRecoveryPlan {
            status: DriverRecoveryStatus::NoActionNeeded,
            distro_id: normalized_distro,
            affected_items,
            steps: vec![
                "No DKMS or kernel-module mismatches were provided; no driver recovery action is planned."
                    .to_owned(),
            ],
            requires_explicit_approval: true,
            requires_backup: true,
            auto_executed: false,
        };
    }

    let mut steps = vec![
        "Create a verified system/boot backup or snapshot before modifying kernel modules."
            .to_owned(),
        "Compare the running kernel (`uname -r`) against DKMS build state (`dkms status`)."
            .to_owned(),
        "Inspect recent kernel and DKMS build logs (`journalctl -b -p err`, `/var/lib/dkms/*/build/make.log`)."
            .to_owned(),
    ];

    let status = match classify_distro(distro_id) {
        Some(DistroFamily::Apt) => {
            steps.push(
                "Verify matching kernel headers are installed (read-only): dpkg -l \"linux-headers-$(uname -r)\"; consult `apt-cache policy` before approving any header install."
                    .to_owned(),
            );
            steps.push(
                "If Secure Boot is enabled, confirm MOK enrollment (`mokutil --sb-state`) before approving DKMS rebuilds or booting an unaffected fallback kernel."
                    .to_owned(),
            );
            DriverRecoveryStatus::ReadyForReview
        }
        Some(DistroFamily::Dnf) => {
            steps.push(
                "Verify matching kernel-devel/headers are installed (read-only): rpm -q \"kernel-devel-$(uname -r)\" and `dnf repoquery --installed 'kernel-devel*'`."
                    .to_owned(),
            );
            steps.push(
                "If Secure Boot is enabled, verify MOK/akmods signing readiness before approving module rebuilds."
                    .to_owned(),
            );
            DriverRecoveryStatus::ReadyForReview
        }
        Some(DistroFamily::Pacman) => {
            steps.push(
                "Verify matching kernel headers are installed (read-only): pacman -Qs 'linux.*-headers'."
                    .to_owned(),
            );
            steps.push(
                "Confirm module/kernel version alignment before approving DKMS rebuilds or selecting a fallback kernel."
                    .to_owned(),
            );
            DriverRecoveryStatus::ReadyForReview
        }
        Some(DistroFamily::Zypper) => {
            steps.push(
                "Verify matching kernel-devel packages are installed (read-only): zypper se -i kernel-default-devel."
                    .to_owned(),
            );
            steps.push(
                "Check Snapper snapshot availability (`snapper list`) and Secure Boot signing before approving module rebuilds."
                    .to_owned(),
            );
            DriverRecoveryStatus::ReadyForReview
        }
        None => {
            steps.push(
                "Verify matching kernel headers/devel packages via your distribution's package manager before approving any DKMS rebuild."
                    .to_owned(),
            );
            DriverRecoveryStatus::Unsupported
        }
    };

    DriverRecoveryPlan {
        status,
        distro_id: normalized_distro,
        affected_items,
        steps,
        requires_explicit_approval: true,
        requires_backup: true,
        auto_executed: false,
    }
}

/// Advisory plan wrapping [`check_filesystem_repair_preconditions`] with offline steps.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemRecoveryPlan {
    /// Target mountpoint passed for precondition checking.
    pub mountpoint: String,
    /// Authoritative precondition result from `crate::storage::check_filesystem_repair_preconditions`.
    pub precondition: FilesystemRepairPrecondition,
    /// Ordered offline checklist emphasizing backups, live media when needed, and read-only checks.
    pub steps: Vec<String>,
    /// Whether a verified backup or read-only disk image is recommended first (always `true`).
    pub backup_recommended: bool,
    /// Whether offline live recovery media is required (for example, when mounted).
    pub requires_live_media: bool,
    /// Whether explicit human approval is required before running any repair command.
    pub requires_explicit_approval: bool,
    /// Always `false`; planners never execute mutations automatically.
    pub auto_executed: bool,
}

/// Evaluates mount preconditions via [`check_filesystem_repair_preconditions`] and returns
/// an offline-safe filesystem recovery plan.
pub fn plan_filesystem_recovery(mountpoint: &str, mounts_content: &str) -> FilesystemRecoveryPlan {
    let precondition = check_filesystem_repair_preconditions(mountpoint, mounts_content);
    let (requires_live_media, steps) = match &precondition {
        FilesystemRepairPrecondition::RefusedMounted {
            mountpoint: mounted,
            fstype,
            guidance,
        } => (
            true,
            vec![
                format!(
                    "Online repair is refused while '{mounted}' ({fstype}) is mounted. {guidance}"
                ),
                "Create a verified backup of critical data or a read-only block image (for example with `ddrescue`) before touching the filesystem."
                    .to_owned(),
                "Boot from an offline Linux live recovery USB environment (required for `/` or active system mounts) and verify the target device UUID (`lsblk -f`, `blkid`)."
                    .to_owned(),
                format!(
                    "Confirm the target {fstype} partition is unmounted in the live environment, then perform a read-only check first (e.g., `fsck -n` for ext2/3/4) before any explicitly approved repair."
                ),
            ],
        ),
        FilesystemRepairPrecondition::NotMounted { guidance } => (
            false,
            vec![
                guidance.clone(),
                "Double-check that the target device is unmounted and not active in LVM/MD/dm-crypt (`findmnt`, `lsblk -f`)."
                    .to_owned(),
                "Run a read-only filesystem check first (for example, `fsck -n <device>` on ext2/3/4) and review findings before approving any write repair."
                    .to_owned(),
            ],
        ),
        FilesystemRepairPrecondition::Unknown { reason } => (
            true,
            vec![
                format!("Mount state could not be verified safely: {reason}"),
                "Create a verified backup or read-only disk image before attempting any filesystem inspection or repair."
                    .to_owned(),
                "Inspect `/proc/mounts` and `findmnt`, or boot from offline live recovery media to verify device identity before any read-only check."
                    .to_owned(),
            ],
        ),
    };

    FilesystemRecoveryPlan {
        mountpoint: redact_trimmed(mountpoint),
        precondition,
        steps,
        backup_recommended: true,
        requires_live_media,
        requires_explicit_approval: true,
        auto_executed: false,
    }
}

/// Curated offline recovery guide shipped inside the binary (zero network dependency).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryGuide {
    /// Stable guide identifier.
    pub id: &'static str,
    /// Human-readable guide title.
    pub title: &'static str,
    /// Symptom or condition where this guide applies.
    pub applies_when: &'static str,
    /// Prominent safety warning displayed before the steps.
    pub risk_notice: &'static str,
    /// Whether live USB/ISO recovery media is normally required.
    pub requires_live_media: bool,
    /// Ordered offline diagnostic and recovery steps.
    pub steps: Vec<&'static str>,
    /// Explicit actions the operator must avoid.
    pub do_not_do: Vec<&'static str>,
    /// Distribution-specific guidance notes.
    pub distro_notes: &'static str,
}

/// Returns the 7 built-in offline emergency-mode and boot/recovery guides.
pub fn offline_recovery_guides() -> Vec<RecoveryGuide> {
    vec![
        guide_emergency_mode(),
        guide_failed_kernel_boot(),
        guide_broken_fstab(),
        guide_mounted_filesystem_fsck(),
        guide_dkms_driver_mismatch(),
        guide_interrupted_package_update(),
        guide_missing_initramfs(),
    ]
}

fn guide_emergency_mode() -> RecoveryGuide {
    RecoveryGuide {
        id: "emergency_mode",
        title: "Systemd Emergency Mode / Rescue Shell Triage",
        applies_when: "System drops to `emergency.target` or asks for root password for maintenance during boot.",
        risk_notice: "The root filesystem may be mounted read-only or a critical mount/filesystem may be degraded. Inspect logs before remounting or editing system files.",
        requires_live_media: false,
        steps: vec![
            "Read the current boot journal for the exact failing unit: `journalctl -xb -p err`.",
            "Inspect failed systemd units: `systemctl --failed` and `systemctl status local-fs.target`.",
            "Verify block devices and UUIDs against `/etc/fstab` using `lsblk -f` and `blkid`.",
            "If a non-critical `/etc/fstab` entry is blocking boot, back up `/etc/fstab` first (`cp -a /etc/fstab /etc/fstab.bak`) after `mount -o remount,rw /`, then comment or add `nofail` to only the broken entry.",
            "Reboot cleanly (`systemctl reboot`) or press Ctrl+D only after confirming root and `/boot` mount cleanly.",
        ],
        do_not_do: vec![
            "Do not run `fsck -y` on a mounted filesystem.",
            "Do not run recursive `chmod` or `chown` on `/`, `/etc`, or `/usr`.",
            "Do not delete `/etc/fstab` or overwrite it with a template from another machine.",
        ],
        distro_notes: "Applies across systemd-based distributions (Ubuntu, Debian, Fedora, Arch, openSUSE). On Btrfs root systems, confirm subvolume mount options before editing `/etc/fstab`.",
    }
}

fn guide_failed_kernel_boot() -> RecoveryGuide {
    RecoveryGuide {
        id: "failed_kernel_boot",
        title: "Recovering from a Failed Kernel Boot via Fallback Kernel",
        applies_when: "A newly installed or updated kernel panics, hangs during initramfs, or fails to initialize display/storage drivers.",
        risk_notice: "Never delete the remaining working fallback kernel until the replacement kernel boots cleanly and passes checks.",
        requires_live_media: false,
        steps: vec![
            "Reboot and hold Shift (BIOS) or tap Esc/Space (UEFI) to open the GRUB or systemd-boot menu.",
            "Select a previous kernel entry that has a verified initramfs image.",
            "Once booted, confirm the active kernel (`uname -r`) and inspect `/boot` for missing initramfs files (`ls -lh /boot`).",
            "Check failed units and kernel errors from the previous failed boot (`journalctl -b -1 -p err`).",
            "Keep at least two viable kernels installed while diagnosing the broken kernel.",
        ],
        do_not_do: vec![
            "Do not remove the currently running fallback kernel.",
            "Do not blindly rewrite GRUB or EFI boot entries without backing up `/boot` and `/etc/default/grub`.",
        ],
        distro_notes: "Ubuntu/Debian: GRUB 'Advanced options' lists prior kernels (`apt`/`dpkg` manage images). Fedora/Rocky/AlmaLinux: GRUB BLS keeps recent kernels (`dnf`/`grubby`). Arch: ensure fallback initramfs (`linux-lts` or fallback `.img`) is selected. openSUSE: Snapper Btrfs boot snapshots can also restore a working kernel state.",
    }
}

fn guide_broken_fstab() -> RecoveryGuide {
    RecoveryGuide {
        id: "broken_fstab",
        title: "Repairing a Broken or Malformed /etc/fstab",
        applies_when: "Boot stalls waiting for a missing UUID, duplicate mountpoint, or syntax error in `/etc/fstab`.",
        risk_notice: "A single malformed root (`/`) or `/boot` line in `/etc/fstab` can prevent booting. Always keep an exact backup copy before editing.",
        requires_live_media: false,
        steps: vec![
            "Compare current UUIDs and filesystem types with `lsblk -f` and `blkid` (read-only).",
            "Make a timestamped backup of `/etc/fstab` before any edit (`cp -a /etc/fstab /etc/fstab.bak`).",
            "Fix typos or add `nofail,x-systemd.device-timeout=5s` on non-essential external/data mounts.",
            "Validate `/etc/fstab` syntax without rebooting using `findmnt --verify --verbose`.",
            "Test mounting non-root entries with `mount -a --fake` before rebooting.",
        ],
        do_not_do: vec![
            "Do not test unverified `/etc/fstab` edits by rebooting without `findmnt --verify`.",
            "Do not replace `/etc/fstab` using configuration copied from a different distribution or host.",
            "Do not mark `/` or `/usr` with `nofail`.",
        ],
        distro_notes: "Universal across Linux distributions. Fedora/openSUSE Btrfs layouts often rely on `subvol=` mount options; preserve them verbatim.",
    }
}

fn guide_mounted_filesystem_fsck() -> RecoveryGuide {
    RecoveryGuide {
        id: "mounted_filesystem_fsck",
        title: "Offline Filesystem Check via Live Recovery Media",
        applies_when: "Filesystem corruption or I/O errors are reported on `/` or another filesystem that cannot be unmounted safely while booted.",
        risk_notice: "Running repair tools on a mounted read-write filesystem risks severe data corruption. Always create a verified backup or read-only image first.",
        requires_live_media: true,
        steps: vec![
            "Back up critical user data or create a read-only block image (`ddrescue`) onto separate healthy storage first.",
            "Boot the machine from a trusted offline Linux live USB environment.",
            "Identify the target partition by UUID (`lsblk -f`, `blkid`) and confirm it is NOT mounted (`findmnt`).",
            "Run a strictly read-only check first (e.g., `fsck -n /dev/<target>` for ext2/3/4) to assess damage without writing.",
            "Only after reviewing the read-only report and verifying backups, run the filesystem-specific offline repair tool.",
        ],
        do_not_do: vec![
            "Do not run `fsck -y`, `e2fsck -y`, or `xfs_repair` on a mounted filesystem.",
            "Do not run `btrfs check --repair` unless specifically instructed after exhausting read-only recovery and backups.",
            "Do not bypass SMART hardware failure warnings before imaging failing drives.",
        ],
        distro_notes: "Live media requirement applies to all distributions when checking `/`. Use a live ISO matching your filesystem tooling versions (ext4, XFS, Btrfs).",
    }
}

fn guide_dkms_driver_mismatch() -> RecoveryGuide {
    RecoveryGuide {
        id: "dkms_driver_mismatch",
        title: "Resolving DKMS and Out-of-Tree Kernel Driver Mismatches",
        applies_when: "GPU, Wi-Fi, or virtualbox/out-of-tree modules fail to load after a kernel upgrade (`dkms status` shows mismatches or `added`/`built` instead of `installed`).",
        risk_notice: "Rebuilding modules without matching kernel headers or Secure Boot MOK enrollment can leave graphics or networking non-functional.",
        requires_live_media: false,
        steps: vec![
            "Check running kernel (`uname -r`) and current DKMS status (`dkms status`).",
            "Verify matching kernel headers/devel packages are installed for the running kernel.",
            "Inspect `/var/lib/dkms/<module>/<version>/build/make.log` for compiler or kernel-API errors.",
            "If Secure Boot is enabled (`mokutil --sb-state`), verify module signing key enrollment before rebooting.",
            "If the newest kernel lacks driver compatibility, reboot into a working fallback kernel until fixed.",
        ],
        do_not_do: vec![
            "Do not force-load mismatched modules (`modprobe -f` or `insmod --force`).",
            "Do not disable Secure Boot permanently without understanding local policy and BitLocker/TPM impacts.",
        ],
        distro_notes: "Ubuntu/Debian: check `linux-headers-$(uname -r)` via `dpkg`/`apt`. Fedora/Rocky/AlmaLinux: check `kernel-devel-$(uname -r)` via `rpm`/`dnf` (and `akmods` if used). Arch: verify `linux-headers` / `linux-lts-headers` via `pacman`. openSUSE: check `kernel-default-devel` via `zypper`.",
    }
}

fn guide_interrupted_package_update() -> RecoveryGuide {
    RecoveryGuide {
        id: "interrupted_package_update",
        title: "Recovering from an Interrupted Package Update",
        applies_when: "Power loss, terminal close, or disk-full interrupted an OS upgrade mid-transaction, leaving packages half-configured.",
        risk_notice: "Check free space in `/` and `/boot` before attempting to resume package configuration, and never force-remove core system packages.",
        requires_live_media: false,
        steps: vec![
            "Check available disk space on `/`, `/var`, and `/boot` (`df -h`) and free space safely if full.",
            "Confirm no active package-manager process is still running (`ps aux`) before touching lock files.",
            "Inspect package-manager logs (`/var/log/dpkg.log`, `/var/log/dnf.log`, `/var/log/pacman.log`, or `/var/log/zypp/history`) to see which transaction stalled.",
            "Complete pending local package configuration using your distribution's standard recovery command (for example, `dpkg --configure -a` on Debian/Ubuntu) rather than bypassing dependency checks.",
            "Verify initramfs and bootloader entries are intact before rebooting.",
        ],
        do_not_do: vec![
            "Do not delete `/var/lib/dpkg/lock*`, `/var/lib/pacman/db.lck`, or RPM locks while a package process is still active.",
            "Do not pass `--force-all` or `--nodeps` blindly to silence dependency errors.",
            "Do not reboot before verifying at least one kernel has a valid initramfs.",
        ],
        distro_notes: "Debian/Ubuntu: `dpkg --configure -a` then check `apt-get -s -f install`. Fedora/Rocky/AlmaLinux: `dnf check` and `dnf history`. Arch: inspect `/var/log/pacman.log` before removing a confirmed stale `db.lck`. openSUSE: `zypper verify` or Snapper rollback.",
    }
}

fn guide_missing_initramfs() -> RecoveryGuide {
    RecoveryGuide {
        id: "missing_initramfs",
        title: "Recovering from a Missing or Empty Initramfs Image",
        applies_when: "`/boot` contains `vmlinuz-<version>` without a matching readable `initrd.img-*` / `initramfs-*.img`, causing kernel panic on VFS root mount.",
        risk_notice: "Booting a kernel without its initramfs fails to unlock LUKS, assemble LVM/RAID, or mount root. Ensure `/boot` has sufficient free space before regenerating.",
        requires_live_media: false,
        steps: vec![
            "Check `/boot` free space (`df -h /boot`) and list kernel/initramfs pairs (`ls -lh /boot`).",
            "If booting failed on the newest kernel, select an older kernel with an intact initramfs from the boot menu first.",
            "Back up existing `/boot` metadata before regenerating any initramfs image.",
            "Regenerate initramfs using your distribution's native tool (`update-initramfs -u -k <ver>` on Debian/Ubuntu, `dracut --regenerate-all` or `dracut --force /boot/initramfs-<ver>.img <ver>` on Fedora/openSUSE, `mkinitcpio -P` on Arch) only after verifying `/boot` free space.",
            "Verify the generated initramfs file is non-empty and readable before rebooting.",
        ],
        do_not_do: vec![
            "Do not reboot into a kernel whose initramfs file is missing or zero bytes.",
            "Do not delete working older kernels to free `/boot` space if it leaves fewer than two viable kernels.",
        ],
        distro_notes: "Ubuntu/Debian: `update-initramfs` (`initramfs-tools`). Fedora/Rocky/AlmaLinux/openSUSE: `dracut`. Arch: `mkinitcpio`. If no kernel on disk can boot, use live media and chroot with `/boot` and `/boot/efi` mounted to regenerate.",
    }
}
