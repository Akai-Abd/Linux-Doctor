//! Curated offline knowledge articles covering all built-in diagnostic rules.
//!
//! All articles in this module are bundled locally with [`ReviewStatus::Verified`],
//! operate strictly offline with zero network I/O, and contain only safe read-only
//! verification guidance. They never execute commands or claim unverified repairs.

use ld_domain::{ReviewStatus, UnixMillis};
use serde_json::json;

use crate::cache::KnowledgeCacheEntry;
use crate::trust::sha256_hex;

const ALL_SUPPORTED_DISTROS: &[&str] = &[
    "ubuntu",
    "debian",
    "linuxmint",
    "pop",
    "fedora",
    "rocky",
    "almalinux",
    "arch",
    "opensuse-tumbleweed",
    "opensuse-leap",
];

const APT_DISTROS: &[&str] = &["ubuntu", "debian", "linuxmint", "pop"];

/// A bundled, reviewed offline troubleshooting article linked to diagnostic rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineArticle {
    /// Stable article identifier (e.g., `"kb.audio.alsa_no_cards"`).
    pub id: &'static str,
    /// Human-readable article title.
    pub title: &'static str,
    /// Concise summary displayed in search results.
    pub summary: &'static str,
    /// Escaped-render Markdown body with error signatures and read-only checks.
    pub body_markdown: &'static str,
    /// Canonical diagnostic rule IDs addressed by this article.
    pub rule_ids: &'static [&'static str],
    /// Concrete log/error substrings matched by this article.
    pub error_signatures: &'static [&'static str],
    /// Functional categories (e.g., `"audio"`, `"storage"`, `"boot"`).
    pub categories: &'static [&'static str],
    /// Distribution-specific notes across supported Linux families.
    pub distro_notes: &'static str,
    /// Distribution IDs where this guidance applies.
    pub compatibility: &'static [&'static str],
    /// Explicit safety boundary and risk notice.
    pub risk_notice: &'static str,
    /// Review status (always [`ReviewStatus::Verified`] for bundled articles).
    pub review_status: ReviewStatus,
}

impl OfflineArticle {
    /// Computes the lowercase hexadecimal SHA-256 digest over `self.body_markdown`.
    #[must_use]
    pub fn content_hash(&self) -> String {
        sha256_hex(self.body_markdown.as_bytes())
    }

    /// Converts this bundled article into a [`KnowledgeCacheEntry`] compatible with `knowledge_cache`.
    #[must_use]
    pub fn to_cache_entry(&self, fetched_at: UnixMillis) -> KnowledgeCacheEntry {
        KnowledgeCacheEntry {
            id: self.id.to_owned(),
            content_type: "article".to_owned(),
            title: self.title.to_owned(),
            summary: self.summary.to_owned(),
            content_json: json!({
                "body_markdown": self.body_markdown,
                "rule_ids": self.rule_ids,
                "error_signatures": self.error_signatures,
                "categories": self.categories,
                "distro_notes": self.distro_notes,
                "risk_notice": self.risk_notice,
                "source": "bundled_article",
            }),
            source_url: None,
            review_status: ReviewStatus::Verified,
            compatibility_json: json!({
                "distribution_ids": self.compatibility,
            }),
            content_hash: self.content_hash(),
            fetched_at,
            expires_at: None,
        }
    }
}

/// A search hit pairing a matched [`OfflineArticle`] with its matching term count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineArticleMatch {
    /// Matched bundled article.
    pub article: OfflineArticle,
    /// Number of query terms that matched across searchable article fields.
    pub match_count: usize,
}

const OFFLINE_ARTICLES: [OfflineArticle; 15] = [
    OfflineArticle {
        id: "kb.audio.alsa_no_cards",
        title: "No ALSA Sound Cards Detected",
        summary: "Diagnose missing `/proc/asound/cards` entries, kernel audio drivers, and permissions using read-only checks.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `no soundcards found`\n\
- `/proc/asound/cards` is empty or missing\n\
- `snd_hda_intel` or `snd_sof` not bound to audio controller\n\
\n\
## Safe Read-Only Verification\n\
1. Check detected sound cards: `cat /proc/asound/cards`\n\
2. List PCI audio controllers and active kernel drivers: `lspci -nnk | grep -A3 -i audio`\n\
3. Inspect recent audio/firmware messages: `journalctl -k -b --no-pager | grep -Ei 'snd|sof|hda|firmware|audio'`\n\
4. Verify your user has audio device access (on non-systemd or headless sessions): `id` and `ls -l /dev/snd`\n\
\n\
## Next Steps\n\
Missing Sound Open Firmware (SOF) blobs, BIOS-disabled onboard audio, or kernel module regressions are common causes. Install missing firmware packages only through your distribution's package manager after confirming the exact PCI device ID.",
        rule_ids: &["audio.alsa.no_cards_detected"],
        error_signatures: &[
            "no soundcards found",
            "no cards detected",
            "/proc/asound/cards",
            "snd_hda_intel",
            "snd_sof",
        ],
        categories: &["audio", "hardware", "kernel"],
        distro_notes: "Ubuntu/Debian: check `linux-firmware` and `firmware-sof-signed`. Fedora/Rocky/AlmaLinux: check `alsa-sof-firmware` and `linux-firmware`. Arch: check `sof-firmware` and `alsa-utils`. openSUSE: check `sof-firmware` and `kernel-firmware-sound`.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not unload kernel audio modules, modify modprobe blacklists, or change device permissions automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.audio.pipewire_inactive",
        title: "PipeWire User Service Inactive or Audio Output Unverified",
        summary: "Inspect inactive `pipewire.service` user units and understand why audio output remains unverified without playback confirmation.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `pipewire.service` inactive or failed in the user session\n\
- `Host is down` or `Connection refused` when querying `wpctl` or `pactl`\n\
- Audio output reported as unverified by diagnostic probes\n\
\n\
## Safe Read-Only Verification\n\
1. Check user audio unit status: `systemctl --user status pipewire.service pipewire-pulse.service wireplumber.service`\n\
2. Review user session audio logs: `journalctl --user -b -u pipewire -u wireplumber --no-pager`\n\
3. Inspect available sinks when running: `wpctl status` (or `pactl info`)\n\
\n\
## Honesty About Unverified Output\n\
Even when ALSA detects a sound card and PipeWire is active, Linux Doctor cannot verify audible hardware output without an explicit user playback check or sink telemetry. Mute states, wrong default profile, or unconnected speakers/headphones require manual confirmation.",
        rule_ids: &[
            "audio.pipewire.user_service_inactive",
            "audio.output.unverified",
        ],
        error_signatures: &[
            "pipewire.service",
            "wireplumber",
            "Host is down",
            "Connection refused",
            "audio output unverified",
        ],
        categories: &["audio", "services", "desktop"],
        distro_notes: "Ubuntu/Debian: PipeWire is default on modern Ubuntu and Debian releases; older setups may still use PulseAudio. Fedora/Arch/openSUSE: PipeWire with WirePlumber is standard for desktop sessions. Rocky/AlmaLinux: verify whether desktop session packages install PipeWire or PulseAudio.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Restarting user audio services can interrupt active calls or media streams; Linux Doctor does not restart audio daemons automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.gpu.drm_no_devices",
        title: "No DRM GPU Devices Detected",
        summary: "Investigate missing `/dev/dri/card*` nodes, early boot graphics mode, and PCI visibility.",
        body_markdown: "## Symptoms & Error Signatures\n\
- No `/dev/dri/card*` or `/dev/dri/renderD*` nodes present\n\
- `nomodeset` active on kernel command line\n\
- Display server falls back to `llvmpipe` or software rendering\n\
\n\
## Safe Read-Only Verification\n\
1. Check DRM device nodes: `ls -la /dev/dri`\n\
2. Inspect kernel boot parameters for mode-setting overrides: `cat /proc/cmdline`\n\
3. List VGA/3D/Display controllers: `lspci -nnk | grep -A3 -Ei 'vga|3d|display'`\n\
4. Inspect DRM/KMS kernel messages: `journalctl -k -b --no-pager | grep -Ei 'drm|fb0|vga|nomodeset'`\n\
\n\
## Next Steps\n\
On headless servers or virtual machines without a virtual GPU, missing DRM devices can be expected. On desktops, verify BIOS/UEFI graphics settings and whether `nomodeset` was left on after a troubleshooting boot.",
        rule_ids: &["gpu.drm.no_devices_detected"],
        error_signatures: &[
            "/dev/dri",
            "no drm devices",
            "nomodeset",
            "llvmpipe",
            "no screens found",
        ],
        categories: &["gpu", "display", "kernel"],
        distro_notes: "Ubuntu/Debian/Fedora/Rocky/AlmaLinux/Arch/openSUSE: `nomodeset` is commonly added by recovery boot entries and disables KMS drivers. Check your bootloader entry read-only before assuming a hardware failure.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not edit bootloader command lines or remove `nomodeset` automatically, because removing it on incompatible hardware can leave the display blank.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.gpu.drm_no_driver",
        title: "GPU DRM Device Has No Kernel Driver Bound",
        summary: "Diagnose unbound PCI display adapters, Secure Boot module rejections, DKMS build failures, and driver status reports.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `gpu.drm.no_driver_bound` or degraded `gpu.driver.status`\n\
- `Kernel driver in use` line missing in `lspci -nnk`\n\
- `Required key not available` or `DKMS` build failure after kernel update\n\
- `nouveau`, `amdgpu`, `i915`, `xe`, or `nvidia` driver mismatch\n\
\n\
## Safe Read-Only Verification\n\
1. Inspect bound driver per GPU: `lspci -nnk | grep -A4 -Ei 'vga|3d|display'`\n\
2. Check Secure Boot state: `mokutil --sb-state` (if installed)\n\
3. Review DKMS status (read-only): `dkms status` (if installed)\n\
4. Inspect DRM/GPU driver errors: `journalctl -k -b --no-pager | grep -Ei 'drm|amdgpu|i915|xe|nouveau|nvidia|dkms|signature|tainted'`\n\
\n\
## Next Steps\n\
If an out-of-tree driver failed to build via DKMS after a kernel upgrade, boot the previous working kernel from the bootloader menu or inspect the DKMS build log before attempting any driver change.",
        rule_ids: &["gpu.drm.no_driver_bound", "gpu.driver.status"],
        error_signatures: &[
            "no driver bound",
            "DKMS",
            "Required key not available",
            "amdgpu",
            "nvidia",
            "nouveau",
            "i915",
        ],
        categories: &["gpu", "drivers", "kernel"],
        distro_notes: "Ubuntu/Debian: check `ubuntu-drivers devices` or `dkms status`. Fedora/Rocky/AlmaLinux: third-party `akmods`/`nvidia` drivers require signing under Secure Boot. Arch: check `linux-headers` matches the installed kernel for DKMS modules. openSUSE: check `mokutil --sb-state` and `zypper` kernel-module packages.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not install proprietary drivers, enroll MOK keys, disable Secure Boot, or rebuild DKMS modules automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.network.no_interface",
        title: "No Network Interfaces Detected",
        summary: "Troubleshoot missing Ethernet/Wi-Fi interfaces, rfkill blocks, and missing NIC firmware or kernel drivers.",
        body_markdown: "## Symptoms & Error Signatures\n\
- Only loopback (`lo`) interface appears in `ip link`\n\
- `No such device` or missing carrier on Ethernet/Wi-Fi\n\
- `rfkill` soft/hard block preventing wireless adapter activation\n\
\n\
## Safe Read-Only Verification\n\
1. List all network links: `ip -brief link`\n\
2. Check PCI/USB network controllers and bound drivers: `lspci -nnk | grep -A3 -Ei 'network|ethernet'` and `lsusb`\n\
3. Check radio kill switches: `rfkill list` (if installed)\n\
4. Inspect network driver and firmware messages: `journalctl -k -b --no-pager | grep -Ei 'firmware|iwlwifi|r8169|e1000|ath|mt79|netdev'`\n\
\n\
## Next Steps\n\
Confirm the adapter is not disabled in firmware/BIOS or by a hardware airplane-mode switch. If offline, note the exact PCI/USB vendor:device ID to match the right firmware or driver package from another device.",
        rule_ids: &["network.interface.none_detected"],
        error_signatures: &[
            "no network interface",
            "No such device",
            "rfkill",
            "iwlwifi",
            "firmware failed to load",
        ],
        categories: &["network", "hardware", "kernel"],
        distro_notes: "Ubuntu/Debian: check `NetworkManager` status (`nmcli general status`) and `linux-firmware`. Fedora/Rocky/AlmaLinux: check `NetworkManager` and `linux-firmware`. Arch: confirm which network stack is enabled (`NetworkManager`, `systemd-networkd`, or `iwd`). openSUSE: check `NetworkManager` or `wicked` depending on release.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not modify network profiles, unblock rfkill automatically, disable firewalls, or bring interfaces up/down.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.storage.readonly_mount",
        title: "Read-Only Filesystem Mount or Storage Health Warning",
        summary: "Identify why a filesystem remounted read-only (`ro`), review SMART/I/O errors, and prioritize data backup.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `Read-only file system`\n\
- `EXT4-fs error` or `XFS metadata I/O error` in kernel logs\n\
- `remounting filesystem read-only` triggered by kernel protection\n\
- Storage health summary warning for mounted volumes or block devices\n\
\n\
## Safe Read-Only Verification\n\
1. Inspect current mount options: `findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS`\n\
2. Check available disk space and inodes: `df -hT` and `df -ih`\n\
3. Review kernel I/O and filesystem errors: `journalctl -k -b --no-pager | grep -Ei 'read-only|EXT4-fs|XFS|BTRFS|nvme|ata.*error|I/O error'`\n\
4. Inspect drive health if installed (read-only): `lsblk -f` and `smartctl -H /dev/<device>`\n\
\n\
## Priority Action\n\
A kernel remount to `ro` protects your data from further corruption. Back up important files to separate healthy media before performing any offline filesystem repair.",
        rule_ids: &["storage.mount.readonly_detected", "storage.health.summary"],
        error_signatures: &[
            "Read-only file system",
            "EXT4-fs error",
            "I/O error",
            "remounting filesystem read-only",
            "XFS metadata",
        ],
        categories: &["storage", "filesystem", "recovery"],
        distro_notes: "Ubuntu/Debian/Fedora/Rocky/AlmaLinux/Arch/openSUSE: on root or `/home` filesystems, repair must be performed from a live USB/rescue environment with the target partition unmounted.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "CRITICAL: Never force a read-write remount or run `fsck -y` on a failing or mounted filesystem. Prioritize backing up readable data first.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.storage.mounted_fsck_refused",
        title: "Mounted Filesystem Repair Refused (Safety Guard)",
        summary: "Understand why Linux Doctor refuses filesystem repair on mounted partitions and how to inspect safely from rescue media.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `mounted filesystem repair refused`\n\
- `WARNING!!! The filesystem is mounted`\n\
- `e2fsck: Cannot continue, aborting` or `fsck` refused on active mount\n\
\n\
## Why Repair Is Refused\n\
Running repair tools (`fsck`, `e2fsck`, `xfs_repair`) with write flags on a mounted read-write filesystem can cause severe metadata corruption and permanent data loss. Linux Doctor enforces a hard refusal whenever a target partition is mounted.\n\
\n\
## Safe Read-Only Verification\n\
1. Confirm mount state and source device: `findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS`\n\
2. Check filesystem UUID and parent device: `lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT,UUID`\n\
3. Review recent filesystem errors: `journalctl -k -b --no-pager | grep -Ei 'fsck|EXT4-fs|XFS|BTRFS'`\n\
\n\
## Safe Recovery Workflow\n\
1. Back up important readable files to another drive.\n\
2. Boot into a live USB or rescue shell where the target partition is NOT mounted.\n\
3. Confirm the partition is unmounted with `findmnt` before running any read-only check (`fsck -n` or distro-appropriate dry-run).",
        rule_ids: &["storage.fs.mounted_repair_refused"],
        error_signatures: &[
            "mounted repair refused",
            "filesystem is mounted",
            "Cannot continue, aborting",
            "e2fsck",
            "xfs_repair",
        ],
        categories: &["storage", "safety", "recovery"],
        distro_notes: "All supported distributions (Ubuntu/Debian, Fedora/Rocky/AlmaLinux, Arch, openSUSE): offline repair requires unmounting the partition or booting live rescue media. For Btrfs and XFS, follow distro-specific read-only inspection guides before using any repair flag.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Never bypass the mounted-filesystem safety guard and never run `fsck -y` on a mounted partition. Linux Doctor never executes destructive filesystem repairs.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.system.memory_low",
        title: "Low Available Memory & Snapshot Disclaimer",
        summary: "Interpret low `MemAvailable` warnings, check OOM killer logs, and understand why single-point memory snapshots are not proof of leaks.",
        body_markdown: "## Symptoms & Error Signatures\n\
- Low available memory (`MemAvailable`) reported by diagnostic snapshot\n\
- `Out of memory: Killed process` in kernel logs\n\
- `oom-killer` or `systemd-oomd` terminating desktop or build processes\n\
\n\
## Safe Read-Only Verification\n\
1. Check current memory breakdown: `free -h` and `cat /proc/meminfo | head -n 20`\n\
2. Inspect recent OOM events: `journalctl -k -b --no-pager | grep -Ei 'out of memory|oom-killer|killed process'`\n\
3. Review memory pressure indicators (if PSI enabled): `cat /proc/pressure/memory`\n\
4. Inspect top resident memory processes: `ps -eo pid,comm,%mem,rss --sort=-rss | head -n 15`\n\
\n\
## Understanding the Snapshot Disclaimer\n\
A single diagnostic snapshot captures memory usage at one instant. Linux uses free RAM aggressively for disk cache (`buff/cache`), which the kernel can reclaim. Repeated observations over time are needed before diagnosing a memory leak.",
        rule_ids: &[
            "system.memory.low_available",
            "system.memory.snapshot_disclaimer",
        ],
        error_signatures: &[
            "Out of memory",
            "oom-killer",
            "Killed process",
            "MemAvailable",
            "snapshot disclaimer",
        ],
        categories: &["memory", "performance", "system"],
        distro_notes: "Ubuntu/Debian/Fedora/Arch/openSUSE: desktop editions commonly enable `systemd-oomd` or `earlyoom` under memory pressure. Rocky/AlmaLinux: review `journalctl` for kernel `oom-killer` entries under heavy server workloads.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not kill user processes, drop kernel caches (`drop_caches`), or modify OOM killer policies automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.system.no_swap",
        title: "No Swap Space Configured",
        summary: "Inspect missing swap/zram configuration and evaluate whether adding swap or zram matches your workload.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `SwapTotal: 0 kB` in `/proc/meminfo`\n\
- `swapon --show` returns empty output\n\
- No active zram swap device or swap partition/file\n\
\n\
## Safe Read-Only Verification\n\
1. Check active swap devices: `swapon --show`\n\
2. Inspect memory and swap totals: `free -h`\n\
3. Review `/etc/fstab` for commented or failed swap entries (read-only): `grep -i swap /etc/fstab`\n\
4. Check systemd swap units: `systemctl status --type=swap --no-pager`\n\
\n\
## Context\n\
Systems with ample RAM may intentionally run without disk swap, though a modest swapfile or `zram` device helps absorb sudden spikes and supports smooth memory reclamation. Hibernation specifically requires disk-backed swap at least as large as RAM.",
        rule_ids: &["system.memory.no_swap_configured"],
        error_signatures: &["SwapTotal: 0 kB", "no swap configured", "swapon", "zram"],
        categories: &["memory", "configuration", "system"],
        distro_notes: "Fedora/Arch: `zram-generator` is widely used for compressed RAM swap. Ubuntu/Debian: installers commonly create `/swap.img` or `/swapfile`. openSUSE/Rocky/AlmaLinux: installers typically configure a swap partition or LVM swap volume.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not create swapfiles, format partitions, or edit `/etc/fstab` automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.system.init_unknown",
        title: "Unknown or Non-systemd Init System Detected",
        summary: "Understand which Linux Doctor probes require systemd and how to verify the active PID 1 init system.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `system.init.unknown` diagnostic finding\n\
- `System has not been booted with systemd as init system`\n\
- Service unit probes unavailable or skipped\n\
\n\
## Safe Read-Only Verification\n\
1. Check the process name of PID 1: `ps -p 1 -o pid,comm,args`\n\
2. Inspect `/proc/1/comm`: `cat /proc/1/comm`\n\
3. Check whether systemd runtime directory exists: `ls -ld /run/systemd/system`\n\
\n\
## Impact on Diagnostics\n\
Linux Doctor skips systemd-only unit queries inside containers, chroots, or non-systemd init environments (such as OpenRC, runit, or SysVinit) instead of failing silently or guessing service state. Hardware, memory, and mount probes remain available where kernel procfs/sysfs interfaces are exposed.",
        rule_ids: &["system.init.unknown"],
        error_signatures: &[
            "init unknown",
            "not been booted with systemd",
            "PID 1",
            "openrc",
            "runit",
        ],
        categories: &["system", "init", "compatibility"],
        distro_notes: "Ubuntu/Debian/Fedora/Rocky/AlmaLinux/Arch/openSUSE: standard desktop and server installs boot with `systemd`. Containers, WSL without systemd, and rescue chroots often report another PID 1.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor never attempts to replace or reconfigure the host init system.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.system.unsupported_distro",
        title: "Unsupported or Unrecognized Linux Distribution",
        summary: "Verify `/etc/os-release` identity and understand compatibility boundaries on unsupported distributions.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `system.os.unsupported_distribution` diagnostic finding\n\
- `/etc/os-release` missing, unreadable, or reporting an unrecognized `ID`\n\
- Distro-specific package and recovery commands marked unsupported\n\
\n\
## Safe Read-Only Verification\n\
1. Inspect distribution metadata: `cat /etc/os-release`\n\
2. Check kernel release and architecture: `uname -r -m`\n\
3. Confirm standard LSB/release fallback files if present: `ls -la /etc/*-release`\n\
\n\
## Compatibility Boundaries\n\
Generic Linux kernel, memory, audio, GPU, network, and read-only mount probes still run safely. However, package manager checks and distro-specific recovery instructions are disabled on unrecognized distributions to avoid showing wrong or unsafe commands.",
        rule_ids: &["system.os.unsupported_distribution"],
        error_signatures: &[
            "unsupported distribution",
            "/etc/os-release",
            "unrecognized distribution",
            "ID=",
        ],
        categories: &["system", "compatibility", "platform"],
        distro_notes: "Primary tested families: Ubuntu/Debian/Linux Mint/Pop!_OS (APT), Fedora/Rocky/AlmaLinux (DNF), Arch Linux (pacman), and openSUSE Tumbleweed/Leap (zypper). Derivatives with custom `ID=` values may be treated as unsupported until validated.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Never spoof `/etc/os-release` to bypass compatibility checks; distro-specific recovery advice could mismatch your system.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.services.failed_units",
        title: "Failed systemd Service Units",
        summary: "Inspect failed systemd units and extract root-cause logs safely without restarting services blindly.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `Unit failed` or `loaded failed failed` in `systemctl`\n\
- `Main process exited, code=exited, status=`\n\
- `Result: start-limit-hit` or dependency timeout errors\n\
\n\
## Safe Read-Only Verification\n\
1. List failed system units: `systemctl --failed --no-pager`\n\
2. List failed user units: `systemctl --user --failed --no-pager`\n\
3. Inspect unit state and recent journal lines: `systemctl status <unit> --no-pager`\n\
4. Read full boot logs for the unit: `journalctl -u <unit> -b --no-pager -n 100`\n\
5. Check syntax of modified unit files (read-only): `systemd-analyze verify <unit>`\n\
\n\
## Next Steps\n\
Review configuration errors, missing files, or failed dependency units before restarting a service. Repeated restarts can trigger `start-limit-hit` or worsen partial state on stateful services such as databases.",
        rule_ids: &["services.systemd.failed_units"],
        error_signatures: &[
            "Unit failed",
            "failed units",
            "start-limit-hit",
            "Main process exited",
            "loaded failed failed",
        ],
        categories: &["services", "systemd", "diagnostics"],
        distro_notes: "Ubuntu/Debian/Fedora/Rocky/AlmaLinux/Arch/openSUSE: all use `systemctl` and `journalctl` on standard installs. Some distributions restrict system journal visibility to the `systemd-journal` or `adm` group.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "Read-only guidance only. Linux Doctor does not automatically restart, disable, mask, or reset failed state on systemd units.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.packages.apt_health",
        title: "APT / dpkg Package Health & Interrupted State",
        summary: "Diagnose interrupted `dpkg` transactions, lock contention, and broken dependencies on Debian/Ubuntu systems using read-only checks.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `dpkg was interrupted`\n\
- `Could not get lock /var/lib/dpkg/lock-frontend`\n\
- `Unmet dependencies` or half-configured packages (`iU`, `iF`, `iH`)\n\
- `apt` audit reporting broken or held packages\n\
\n\
## Safe Read-Only Verification\n\
1. Check package audit state (read-only): `dpkg --audit`\n\
2. Check if another package manager process holds a lock: `ps aux | grep -Ei 'apt|dpkg|unattended-upgrade'`\n\
3. Inspect broken or held packages without changing anything: `apt-mark showhold` and `apt-get -s check`\n\
4. Inspect recent APT history: `tail -n 60 /var/log/apt/history.log`\n\
\n\
## Safety Warning About Locks\n\
If `unattended-upgrades` or another `apt` process is actively running, wait for it to finish. Never force-remove lock files while a package manager process is alive, as doing so can corrupt the `dpkg` database.",
        rule_ids: &["packages.apt.health"],
        error_signatures: &[
            "dpkg was interrupted",
            "Could not get lock",
            "Unmet dependencies",
            "lock-frontend",
            "dpkg --audit",
        ],
        categories: &["packages", "apt", "debian"],
        distro_notes: "Applies to APT/dpkg distributions: Ubuntu, Debian, Linux Mint, and Pop!_OS. Fedora/Rocky/AlmaLinux use DNF/RPM, Arch uses pacman, and openSUSE uses zypper.",
        compatibility: APT_DISTROS,
        risk_notice: "Read-only guidance only. Never force-remove `/var/lib/dpkg/lock*` while an APT/dpkg process is running. Linux Doctor does not execute `dpkg --configure -a` or `apt -f install` automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.system.files_integrity",
        title: "System File Integrity, Broken Symlinks & Permission Anomalies",
        summary: "Inspect broken symlinks and unexpected ownership/mode anomalies without running destructive recursive `chmod`/`chown` commands.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `broken symlink` reported under critical system or configuration paths\n\
- Unexpected world-writable permissions or ownership anomalies\n\
- `Permission denied` errors on service configs or runtime directories\n\
\n\
## Safe Read-Only Verification\n\
1. Inspect a flagged symlink target (read-only): `readlink -f <path>` and `ls -la <path>`\n\
2. Check file ownership, mode, and ACLs: `stat <path>`\n\
3. Verify whether the path belongs to a system package before making changes:\n\
   - Debian/Ubuntu: `dpkg -S <path>`\n\
   - Fedora/Rocky/AlmaLinux/openSUSE: `rpm -qf <path>` and `rpm -V <package>`\n\
   - Arch: `pacman -Qo <path>` and `pacman -Qkk <package>`\n\
\n\
## Why Recursive Permission Changes Are Blocked\n\
Running recursive `chmod` or `chown` on system directories (`/etc`, `/usr`, `/var`, `/`) breaks setuid binaries, SSH host keys, sudo, and package metadata. Repair only the single verified path after confirming its expected owner and mode.",
        rule_ids: &["system.files.integrity"],
        error_signatures: &[
            "broken symlink",
            "permission anomaly",
            "Permission denied",
            "world-writable",
            "recursive permission",
        ],
        categories: &["files", "integrity", "security"],
        distro_notes: "Ubuntu/Debian: use `dpkg -S` (and `debsums` if installed) for read-only ownership checks. Fedora/Rocky/AlmaLinux/openSUSE: use `rpm -V`. Arch: use `pacman -Qkk`.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "CRITICAL: Never run recursive `chmod` or `chown` on system trees. Linux Doctor never performs recursive permission changes automatically.",
        review_status: ReviewStatus::Verified,
    },
    OfflineArticle {
        id: "kb.boot.kernel_recovery",
        title: "Kernel Health, Initramfs Recovery & Bootloader Write Guard",
        summary: "Inspect missing `vmlinuz`/initramfs artifacts, tainted kernels, downgrade fallback requirements, and bootloader write protections.",
        body_markdown: "## Symptoms & Error Signatures\n\
- `missing initramfs` for an installed kernel version\n\
- Missing `vmlinuz` kernel image under `/boot`\n\
- `tainted` kernel flags in `/proc/sys/kernel/tainted` (e.g., out-of-tree/unsigned modules)\n\
- `boot.kernel.downgrade_safety` blocking kernel removal without a verified fallback\n\
- `boot.bootloader.write_guard` blocking unapproved bootloader edits\n\
\n\
## Safe Read-Only Verification\n\
1. Check currently running kernel: `uname -r`\n\
2. List kernel images and initramfs files in `/boot` (read-only): `ls -lh /boot/vmlinuz* /boot/initrd* /boot/initramfs*`\n\
3. Check kernel taint value: `cat /proc/sys/kernel/tainted`\n\
4. Inspect free space on `/boot` and EFI partition: `df -h /boot /boot/efi`\n\
5. Inspect recent boot/kernel warnings: `journalctl -k -b --no-pager -p warning`\n\
\n\
## Downgrade & Bootloader Safety Rules\n\
- Always retain at least one working fallback kernel with a verified initramfs before removing or downgrading any kernel.\n\
- Never force-remove the currently running kernel.\n\
- Back up `/boot` and bootloader configuration to separate media before approving any bootloader change.\n\
- Check `DKMS` status if out-of-tree modules are installed.",
        rule_ids: &[
            "boot.kernel.health",
            "boot.kernel.downgrade_safety",
            "boot.bootloader.write_guard",
        ],
        error_signatures: &[
            "vmlinuz",
            "missing initramfs",
            "tainted",
            "DKMS",
            "downgrade safety",
            "bootloader write guard",
        ],
        categories: &["boot", "kernel", "recovery", "safety"],
        distro_notes: "Ubuntu/Debian: initramfs tools are typically `initramfs-tools` (`/boot/initrd.img-*`). Fedora/Rocky/AlmaLinux: typically `dracut` (`/boot/initramfs-*.img`) with BLS entries. Arch: typically `mkinitcpio` or `dracut`. openSUSE: typically `dracut` with Snapper rollback on Btrfs root.",
        compatibility: ALL_SUPPORTED_DISTROS,
        risk_notice: "CRITICAL: Linux Doctor enforces both downgrade safety and bootloader write guards. It never force-removes kernels, edits GRUB/systemd-boot configs, or writes to EFI/MBR automatically.",
        review_status: ReviewStatus::Verified,
    },
];

/// Returns all 15 curated, reviewed offline troubleshooting articles.
#[must_use]
pub fn offline_articles() -> Vec<OfflineArticle> {
    OFFLINE_ARTICLES.to_vec()
}

/// Searches bundled offline articles using ASCII-lowercased whitespace-split substring terms.
///
/// Terms shorter than 2 bytes are ignored. Returns an empty vector when no valid terms remain
/// or when `limit == 0`. Results are ranked by descending matching-term count and ascending
/// article ID for deterministic ordering.
#[must_use]
pub fn search_offline_articles(query: &str, limit: usize) -> Vec<OfflineArticleMatch> {
    let needle = query.to_ascii_lowercase();
    let terms: Vec<&str> = needle.split_whitespace().filter(|t| t.len() >= 2).collect();
    if terms.is_empty() || limit == 0 {
        return Vec::new();
    }

    let mut ranked: Vec<OfflineArticleMatch> = OFFLINE_ARTICLES
        .into_iter()
        .filter_map(|article| {
            let haystack = build_searchable_text(&article);
            let match_count = terms
                .iter()
                .filter(|term| haystack.contains(**term))
                .count();
            (match_count > 0).then_some(OfflineArticleMatch {
                article,
                match_count,
            })
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.match_count
            .cmp(&a.match_count)
            .then_with(|| a.article.id.cmp(b.article.id))
    });
    ranked.truncate(limit);
    ranked
}

fn build_searchable_text(article: &OfflineArticle) -> String {
    [
        article.id.to_owned(),
        article.title.to_owned(),
        article.summary.to_owned(),
        article.body_markdown.to_owned(),
        article.rule_ids.join(" "),
        article.error_signatures.join(" "),
        article.categories.join(" "),
        article.distro_notes.to_owned(),
        article.risk_notice.to_owned(),
    ]
    .join(" ")
    .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const ALL_CANONICAL_RULE_IDS: [&str; 21] = [
        "audio.alsa.no_cards_detected",
        "audio.pipewire.user_service_inactive",
        "audio.output.unverified",
        "gpu.drm.no_devices_detected",
        "gpu.drm.no_driver_bound",
        "gpu.driver.status",
        "network.interface.none_detected",
        "storage.mount.readonly_detected",
        "storage.health.summary",
        "storage.fs.mounted_repair_refused",
        "system.memory.low_available",
        "system.memory.snapshot_disclaimer",
        "system.memory.no_swap_configured",
        "system.init.unknown",
        "system.os.unsupported_distribution",
        "services.systemd.failed_units",
        "packages.apt.health",
        "system.files.integrity",
        "boot.kernel.health",
        "boot.kernel.downgrade_safety",
        "boot.bootloader.write_guard",
    ];

    #[test]
    fn pack_has_exactly_15_unique_verified_articles_with_required_metadata() {
        let articles = offline_articles();
        assert_eq!(articles.len(), 15);

        let mut seen_ids = HashSet::new();
        for article in &articles {
            assert!(seen_ids.insert(article.id), "duplicate id: {}", article.id);
            assert!(!article.id.trim().is_empty());
            assert!(!article.title.trim().is_empty());
            assert!(!article.summary.trim().is_empty());
            assert!(!article.body_markdown.trim().is_empty());
            assert!(!article.rule_ids.is_empty());
            assert!(!article.error_signatures.is_empty());
            assert!(!article.categories.is_empty());
            assert!(!article.distro_notes.trim().is_empty());
            assert!(!article.compatibility.is_empty());
            assert!(!article.risk_notice.trim().is_empty());
            assert_eq!(article.review_status, ReviewStatus::Verified);
        }
    }

    #[test]
    fn pack_covers_all_21_real_rule_ids() {
        let covered: HashSet<&str> = offline_articles()
            .into_iter()
            .flat_map(|article| article.rule_ids.iter().copied())
            .collect();

        for rule_id in ALL_CANONICAL_RULE_IDS {
            assert!(
                covered.contains(rule_id),
                "missing article coverage for rule_id: {rule_id}"
            );
        }
        assert_eq!(covered.len(), ALL_CANONICAL_RULE_IDS.len());
    }

    #[test]
    fn content_hash_is_valid_lowercase_sha256_of_body_markdown() {
        for article in offline_articles() {
            let hash = article.content_hash();
            assert_eq!(hash.len(), 64);
            assert!(
                hash.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "hash not lowercase hex for {}: {hash}",
                article.id
            );
            assert_eq!(hash, sha256_hex(article.body_markdown.as_bytes()));
        }
    }

    #[test]
    fn to_cache_entry_sets_expected_verified_article_contract() {
        let article = offline_articles()[0];
        let fetched_at = UnixMillis(1_700_000_000_000);
        let entry = article.to_cache_entry(fetched_at);

        assert_eq!(entry.id, article.id);
        assert_eq!(entry.content_type, "article");
        assert_eq!(entry.title, article.title);
        assert_eq!(entry.summary, article.summary);
        assert_eq!(entry.source_url, None);
        assert_eq!(entry.expires_at, None);
        assert_eq!(entry.review_status, ReviewStatus::Verified);
        assert_eq!(entry.fetched_at, fetched_at);
        assert_eq!(entry.content_hash, article.content_hash());
        assert_eq!(entry.content_json["source"], "bundled_article");
        assert_eq!(entry.content_json["body_markdown"], article.body_markdown);
        assert_eq!(entry.content_json["distro_notes"], article.distro_notes);
        assert_eq!(entry.content_json["risk_notice"], article.risk_notice);
        assert_eq!(
            entry.compatibility_json["distribution_ids"],
            json!(article.compatibility)
        );
    }

    #[test]
    fn search_handles_empty_short_terms_and_zero_limit() {
        assert!(search_offline_articles("", 10).is_empty());
        assert!(search_offline_articles("   \t\n  ", 10).is_empty());
        assert!(search_offline_articles("a b c", 10).is_empty());
        assert!(search_offline_articles("audio", 0).is_empty());
    }

    #[test]
    fn search_matches_rule_ids_error_signatures_and_distro_notes() {
        let by_rule = search_offline_articles("storage.fs.mounted_repair_refused", 5);
        assert_eq!(by_rule[0].article.id, "kb.storage.mounted_fsck_refused");

        let by_sig = search_offline_articles("dpkg was interrupted", 5);
        assert_eq!(by_sig[0].article.id, "kb.packages.apt_health");

        let by_audio = search_offline_articles("no soundcards found", 5);
        assert_eq!(by_audio[0].article.id, "kb.audio.alsa_no_cards");

        let by_kernel = search_offline_articles("missing initramfs vmlinuz", 5);
        assert_eq!(by_kernel[0].article.id, "kb.boot.kernel_recovery");

        let by_distro = search_offline_articles("zypper", 10);
        assert!(
            by_distro
                .iter()
                .any(|m| m.article.id == "kb.packages.apt_health")
        );
    }

    #[test]
    fn search_ranks_multi_term_hits_first_and_breaks_ties_by_id() {
        let ranked = search_offline_articles("boot initramfs tainted dkms", 5);
        assert_eq!(ranked[0].article.id, "kb.boot.kernel_recovery");
        assert_eq!(ranked[0].match_count, 4);
        assert!(ranked.windows(2).all(|pair| {
            pair[0].match_count > pair[1].match_count
                || (pair[0].match_count == pair[1].match_count
                    && pair[0].article.id <= pair[1].article.id)
        }));

        let tied = search_offline_articles("Read-only guidance only", 50);
        assert!(tied.len() >= 2);
        for pair in tied.windows(2) {
            if pair[0].match_count == pair[1].match_count {
                assert!(pair[0].article.id <= pair[1].article.id);
            }
        }
        assert_eq!(search_offline_articles("read-only", 3).len(), 3);
    }
}
