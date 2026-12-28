//! Tests for Phase 4 recovery planners and offline emergency-mode guides.

use ld_collectors::kernel_boot::InstalledKernel;
use ld_collectors::recovery_plan::{
    DriverRecoveryStatus, KernelDowngradeStatus, offline_recovery_guides, plan_driver_recovery,
    plan_filesystem_recovery, plan_kernel_downgrade,
};
use ld_collectors::storage::FilesystemRepairPrecondition;
use std::collections::BTreeSet;

fn kernel(version: &str, has_initramfs: bool, is_running: bool) -> InstalledKernel {
    InstalledKernel {
        version: version.to_owned(),
        has_initramfs,
        is_running,
    }
}

#[test]
fn kernel_downgrade_ready_for_review_on_valid_3_kernel_ubuntu_host() {
    let installed = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-40-generic", true, false),
        kernel("6.8.0-38-generic", true, false),
    ];

    let plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &[],
        "ubuntu",
        true,
    );

    assert_eq!(plan.status, KernelDowngradeStatus::ReadyForReview);
    assert_eq!(plan.running_kernel, "6.8.0-45-generic");
    assert_eq!(plan.target_kernel, "6.8.0-40-generic");
    assert!(!plan.auto_executed);
    assert!(plan.requires_explicit_approval);
    assert!(plan.requires_boot_backup);
    assert!(plan.requires_reboot);
    assert!(plan.blocked_reasons.is_empty());
    assert!(
        plan.fallback_kernels
            .contains(&"6.8.0-45-generic".to_owned())
    );
    assert!(
        plan.fallback_kernels
            .contains(&"6.8.0-38-generic".to_owned())
    );

    let joined = plan.preview_command_guidance.join("\n").to_lowercase();
    assert!(joined.contains("apt"));
    assert!(!joined.contains("dnf"));
    assert!(!joined.contains("pacman"));
    assert!(!joined.contains("zypper"));
}

#[test]
fn kernel_downgrade_blocks_removing_running_or_target_kernel() {
    let installed = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-40-generic", true, false),
        kernel("6.8.0-38-generic", true, false),
    ];

    let remove_running = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &["6.8.0-45-generic".to_owned()],
        "ubuntu",
        true,
    );
    assert_eq!(remove_running.status, KernelDowngradeStatus::Blocked);
    assert!(!remove_running.auto_executed);
    assert!(
        remove_running
            .blocked_reasons
            .iter()
            .any(|reason| reason.to_lowercase().contains("running"))
    );

    let remove_target = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &["6.8.0-40-generic".to_owned()],
        "ubuntu",
        true,
    );
    assert_eq!(remove_target.status, KernelDowngradeStatus::Blocked);
    assert!(!remove_target.auto_executed);
    assert!(
        remove_target
            .blocked_reasons
            .iter()
            .any(|reason| reason.to_lowercase().contains("target"))
    );
}

#[test]
fn kernel_downgrade_blocks_single_kernel_or_removing_last_fallback() {
    let single = vec![kernel("6.8.0-45-generic", true, true)];
    let single_plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &single,
        "6.8.0-45-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(single_plan.status, KernelDowngradeStatus::Blocked);
    assert!(!single_plan.auto_executed);

    let two_kernels = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-40-generic", true, false),
    ];
    let remove_fallback = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &two_kernels,
        "6.8.0-40-generic",
        &["6.8.0-40-generic".to_owned()],
        "ubuntu",
        true,
    );
    assert_eq!(remove_fallback.status, KernelDowngradeStatus::Blocked);
    assert!(!remove_fallback.auto_executed);

    let remove_other_fallback = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &[
            kernel("6.8.0-45-generic", true, true),
            kernel("6.8.0-40-generic", true, false),
            kernel("6.8.0-38-generic", false, false),
        ],
        "6.8.0-40-generic",
        &["6.8.0-40-generic".to_owned()],
        "ubuntu",
        true,
    );
    assert_eq!(remove_other_fallback.status, KernelDowngradeStatus::Blocked);

    // Duplicate entries for a single version must not count as two viable kernels.
    let duplicated_single = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-45-generic", true, true),
    ];
    let dup_plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &duplicated_single,
        "6.8.0-45-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(dup_plan.status, KernelDowngradeStatus::Blocked);
}

#[test]
fn kernel_downgrade_blocks_missing_initramfs_or_missing_target() {
    let installed = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-40-generic", false, false),
        kernel("6.8.0-38-generic", true, false),
    ];

    let no_initramfs = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(no_initramfs.status, KernelDowngradeStatus::Blocked);
    assert!(
        no_initramfs
            .blocked_reasons
            .iter()
            .any(|reason| reason.to_lowercase().contains("initramfs"))
    );

    let not_installed = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-30-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(not_installed.status, KernelDowngradeStatus::Blocked);
}

#[test]
fn kernel_downgrade_redacts_fallback_kernels_consistently() {
    let secret = "supersecret123";
    let fallback_raw = format!("6.8.0-token={secret}");
    let installed = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel(&fallback_raw, true, false),
        kernel("6.8.0-40-generic", true, false),
    ];

    let plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(plan.status, KernelDowngradeStatus::ReadyForReview);
    assert!(
        plan.fallback_kernels
            .iter()
            .all(|entry| !entry.contains(secret)),
        "secret leaked in fallback_kernels: {:?}",
        plan.fallback_kernels
    );
    assert!(
        plan.fallback_kernels
            .iter()
            .any(|entry| entry.contains("[REDACTED]")),
        "expected redacted token in fallback_kernels: {:?}",
        plan.fallback_kernels
    );

    let unsupported = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &[],
        "unknown",
        true,
    );
    assert_eq!(unsupported.status, KernelDowngradeStatus::Unsupported);
    assert!(
        unsupported
            .fallback_kernels
            .iter()
            .all(|entry| !entry.contains(secret)),
        "secret leaked in unsupported fallback_kernels: {:?}",
        unsupported.fallback_kernels
    );
}

#[test]
fn kernel_downgrade_blocks_when_running_kernel_absent_or_missing_initramfs() {
    let absent_running = vec![
        kernel("6.8.0-40-generic", true, false),
        kernel("6.8.0-38-generic", true, false),
    ];
    let absent_plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &absent_running,
        "6.8.0-40-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(absent_plan.status, KernelDowngradeStatus::Blocked);
    assert!(
        absent_plan
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("running kernel") && reason.contains("not installed")),
        "expected absent running kernel blocker, got {:?}",
        absent_plan.blocked_reasons
    );

    let missing_initramfs = vec![
        kernel("6.8.0-45-generic", false, true),
        kernel("6.8.0-40-generic", true, false),
        kernel("6.8.0-38-generic", true, false),
    ];
    let no_initramfs_plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &missing_initramfs,
        "6.8.0-40-generic",
        &[],
        "ubuntu",
        true,
    );
    assert_eq!(no_initramfs_plan.status, KernelDowngradeStatus::Blocked);
    assert!(
        no_initramfs_plan
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("running kernel") && reason.contains("initramfs")),
        "expected running kernel missing initramfs blocker, got {:?}",
        no_initramfs_plan.blocked_reasons
    );
}

#[test]
fn kernel_downgrade_blocks_without_boot_backup() {
    let installed = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-40-generic", true, false),
        kernel("6.8.0-38-generic", true, false),
    ];

    let plan = plan_kernel_downgrade(
        "6.8.0-45-generic",
        &installed,
        "6.8.0-40-generic",
        &[],
        "ubuntu",
        false,
    );
    assert_eq!(plan.status, KernelDowngradeStatus::Blocked);
    assert!(!plan.auto_executed);
    assert!(
        plan.blocked_reasons
            .iter()
            .any(|reason| reason.to_lowercase().contains("backup"))
    );
}

#[test]
fn kernel_downgrade_unsupported_distros_never_guess_package_managers() {
    let installed = vec![
        kernel("6.8.0-45-generic", true, true),
        kernel("6.8.0-40-generic", true, false),
    ];

    for distro in ["unknown", "", "   ", "gentoo"] {
        let plan = plan_kernel_downgrade(
            "6.8.0-45-generic",
            &installed,
            "6.8.0-40-generic",
            &[],
            distro,
            true,
        );
        assert_eq!(plan.status, KernelDowngradeStatus::Unsupported);
        assert!(!plan.auto_executed);
        let joined = plan.preview_command_guidance.join("\n").to_lowercase();
        assert!(!joined.contains("apt"));
        assert!(!joined.contains("dnf"));
        assert!(!joined.contains("pacman"));
        assert!(!joined.contains("zypper"));
    }
}

#[test]
fn kernel_downgrade_never_mixes_package_managers_across_distros() {
    let installed = vec![
        kernel("6.11.4-201.fc40.x86_64", true, true),
        kernel("6.10.12-200.fc40.x86_64", true, false),
        kernel("6.10.9-200.fc40.x86_64", true, false),
    ];

    let fedora = plan_kernel_downgrade(
        "6.11.4-201.fc40.x86_64",
        &installed,
        "6.10.12-200.fc40.x86_64",
        &[],
        "fedora",
        true,
    );
    assert_eq!(fedora.status, KernelDowngradeStatus::ReadyForReview);
    let fedora_guidance = fedora.preview_command_guidance.join("\n").to_lowercase();
    assert!(fedora_guidance.contains("dnf"));
    assert!(!fedora_guidance.contains("apt"));
    assert!(!fedora_guidance.contains("pacman"));
    assert!(!fedora_guidance.contains("zypper"));

    let arch = plan_kernel_downgrade(
        "6.11.4-201.fc40.x86_64",
        &installed,
        "6.10.12-200.fc40.x86_64",
        &[],
        "arch",
        true,
    );
    assert_eq!(arch.status, KernelDowngradeStatus::ReadyForReview);
    let arch_guidance = arch.preview_command_guidance.join("\n").to_lowercase();
    assert!(arch_guidance.contains("pacman"));
    assert!(!arch_guidance.contains("apt"));
    assert!(!arch_guidance.contains("dnf"));
    assert!(!arch_guidance.contains("zypper"));

    let suse = plan_kernel_downgrade(
        "6.11.4-201.fc40.x86_64",
        &installed,
        "6.10.12-200.fc40.x86_64",
        &[],
        "opensuse-tumbleweed",
        true,
    );
    assert_eq!(suse.status, KernelDowngradeStatus::ReadyForReview);
    let suse_guidance = suse.preview_command_guidance.join("\n").to_lowercase();
    assert!(suse_guidance.contains("zypper"));
    assert!(!suse_guidance.contains("apt"));
    assert!(!suse_guidance.contains("dnf"));
    assert!(!suse_guidance.contains("pacman"));

    // Verify all remaining supported distro IDs map to their exact family.
    for apt_distro in ["debian", "linuxmint", "pop"] {
        let plan = plan_kernel_downgrade(
            "6.11.4-201.fc40.x86_64",
            &installed,
            "6.10.12-200.fc40.x86_64",
            &[],
            apt_distro,
            true,
        );
        assert_eq!(plan.status, KernelDowngradeStatus::ReadyForReview);
        let text = plan.preview_command_guidance.join("\n").to_lowercase();
        assert!(text.contains("apt"));
        assert!(!text.contains("dnf"));
    }

    for dnf_distro in ["rocky", "almalinux"] {
        let plan = plan_kernel_downgrade(
            "6.11.4-201.fc40.x86_64",
            &installed,
            "6.10.12-200.fc40.x86_64",
            &[],
            dnf_distro,
            true,
        );
        assert_eq!(plan.status, KernelDowngradeStatus::ReadyForReview);
        let text = plan.preview_command_guidance.join("\n").to_lowercase();
        assert!(text.contains("dnf"));
        assert!(!text.contains("apt"));
    }

    for suse_distro in ["opensuse-leap", "opensuse"] {
        let plan = plan_kernel_downgrade(
            "6.11.4-201.fc40.x86_64",
            &installed,
            "6.10.12-200.fc40.x86_64",
            &[],
            suse_distro,
            true,
        );
        assert_eq!(plan.status, KernelDowngradeStatus::ReadyForReview);
        let text = plan.preview_command_guidance.join("\n").to_lowercase();
        assert!(text.contains("zypper"));
        assert!(!text.contains("apt"));
    }
}

#[test]
fn filesystem_recovery_reuses_mount_preconditions_and_never_auto_executes() {
    let mounts = "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n";

    let root_plan = plan_filesystem_recovery("/", mounts);
    assert!(!root_plan.auto_executed);
    assert!(root_plan.backup_recommended);
    assert!(root_plan.requires_explicit_approval);
    assert!(root_plan.requires_live_media);
    assert!(matches!(
        root_plan.precondition,
        FilesystemRepairPrecondition::RefusedMounted { .. }
    ));
    let root_steps = root_plan.steps.join("\n").to_lowercase();
    assert!(root_steps.contains("live"));
    assert!(root_steps.contains("backup"));

    let unmounted_plan = plan_filesystem_recovery("/mnt/data", mounts);
    assert!(!unmounted_plan.auto_executed);
    assert!(unmounted_plan.backup_recommended);
    assert!(unmounted_plan.requires_explicit_approval);
    assert!(!unmounted_plan.requires_live_media);
    assert!(matches!(
        unmounted_plan.precondition,
        FilesystemRepairPrecondition::NotMounted { .. }
    ));
    assert!(!unmounted_plan.steps.is_empty());
}

#[test]
fn driver_recovery_returns_safe_review_steps_and_never_auto_executes() {
    let mismatches = vec!["nvidia/550.100 built for 6.8.0-40, running 6.8.0-45".to_owned()];

    let ubuntu_plan = plan_driver_recovery("ubuntu", &mismatches);
    assert_eq!(ubuntu_plan.status, DriverRecoveryStatus::ReadyForReview);
    assert_eq!(ubuntu_plan.affected_items, mismatches);
    assert!(ubuntu_plan.requires_explicit_approval);
    assert!(ubuntu_plan.requires_backup);
    assert!(!ubuntu_plan.auto_executed);
    assert!(!ubuntu_plan.steps.is_empty());
    let ubuntu_steps = ubuntu_plan.steps.join("\n").to_lowercase();
    assert!(ubuntu_steps.contains("dkms"));
    assert!(ubuntu_steps.contains("apt"));
    assert!(!ubuntu_steps.contains("dnf"));
    assert!(!ubuntu_steps.contains("pacman"));

    let empty_plan = plan_driver_recovery("ubuntu", &[]);
    assert_eq!(empty_plan.status, DriverRecoveryStatus::NoActionNeeded);
    assert!(empty_plan.affected_items.is_empty());
    assert!(!empty_plan.auto_executed);

    let unknown_plan = plan_driver_recovery("unknown", &mismatches);
    assert_eq!(unknown_plan.status, DriverRecoveryStatus::Unsupported);
    assert!(!unknown_plan.steps.is_empty());
    assert!(!unknown_plan.auto_executed);
}

#[test]
fn offline_recovery_guides_return_all_seven_offline_unique_guides() {
    let guides = offline_recovery_guides();
    assert_eq!(guides.len(), 7);

    let expected_ids: BTreeSet<&str> = [
        "emergency_mode",
        "failed_kernel_boot",
        "broken_fstab",
        "mounted_filesystem_fsck",
        "dkms_driver_mismatch",
        "interrupted_package_update",
        "missing_initramfs",
    ]
    .into_iter()
    .collect();

    let actual_ids: BTreeSet<&str> = guides.iter().map(|guide| guide.id).collect();
    assert_eq!(actual_ids, expected_ids);

    for guide in &guides {
        assert!(!guide.title.trim().is_empty());
        assert!(!guide.applies_when.trim().is_empty());
        assert!(!guide.risk_notice.trim().is_empty());
        assert!(!guide.distro_notes.trim().is_empty());
        assert!(!guide.steps.is_empty());
        assert!(!guide.do_not_do.is_empty());
    }

    let serialized = serde_json::to_string(&guides).expect("guides serialize cleanly");
    assert!(!serialized.contains("http://"));
    assert!(!serialized.contains("https://"));
}
