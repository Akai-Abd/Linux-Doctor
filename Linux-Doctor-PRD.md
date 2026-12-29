# Linux Doctor

## Product Requirements Document (PRD)

**Version:** 1.0\
**Status:** Draft for engineering planning\
**Product type:** Cross-distribution Linux desktop diagnostics,
troubleshooting, repair, and recovery platform

------------------------------------------------------------------------

## 1. Executive Summary

Linux Doctor is a modular desktop application intended to help Linux
users detect, understand, troubleshoot, repair, and prevent
operating-system, hardware, driver, package, network, storage, audio,
graphics, boot, and application problems.

The product combines: - Local system inventory and diagnostics. -
Distribution-aware troubleshooting. - A controlled, auditable repair
engine. - Backup, rollback, and recovery workflows. - A searchable,
versioned knowledge base. - Optional AI-assisted explanations and
solution discovery. - An accessible GUI for beginners and advanced
users.

**Product promise:** maximize the number of issues that can be safely
diagnosed and resolved, while clearly identifying problems that require
manual intervention, vendor support, or physical hardware replacement.

A universal 100% repair guarantee is not technically achievable. Linux
Doctor must never claim a repair succeeded without verification, and
must never disguise uncertainty as certainty.

## 2. Product Vision and Goals

### 2.1 Vision

Become a trusted Linux system health and recovery platform that makes
complex troubleshooting safer and more understandable.

### 2.2 Primary goals

1.  Detect supported hardware and software conditions accurately.
2.  Identify likely root causes using evidence from the local system.
3.  Recommend distribution- and version-compatible remedies.
4.  Execute approved repairs through narrowly scoped privileged
    operations.
5.  Verify outcomes and provide rollback or recovery guidance.
6.  Work offline for core diagnostics and locally available repairs.
7.  Improve coverage through reviewed, versioned community knowledge.
8.  Support additional distributions and modules without redesigning the
    core.

### 2.3 Non-goals

-   Guaranteeing repair of every possible Linux problem.
-   Replacing hardware service or vendor firmware tools.
-   Acting as an unrestricted root shell.
-   Automatically applying arbitrary internet or AI-generated scripts.
-   Replacing distribution package managers.
-   Silently changing boot, storage, security, or network
    configurations.

## 3. Target Users

  -----------------------------------------------------------------------
  User group                          Needs
  ----------------------------------- -----------------------------------
  Beginner desktop users              Clear explanations and guided
                                      repair

  Advanced Linux users                Detailed evidence, logs, controls,
                                      and manual options

  Developers                          Toolchain, container, package, and
                                      environment diagnostics

  System administrators               Repeatable reports, audit trails,
                                      and fleet-oriented capabilities

  Linux community maintainers         Structured, reviewable repair
                                      knowledge
  -----------------------------------------------------------------------

## 4. Supported Platforms and Compatibility

### 4.1 Initial distribution targets

> **Scope decision (2026-12-28):** Current v1.0 scope targets **Ubuntu and Debian only** (`x86_64`, `systemd`, APT/dpkg, `.deb` packaging). All other distributions below are **future plans** and are deferred out of the current release scope.

**Current targets (v1.0):**
-   Ubuntu
-   Debian

**Future targets (deferred):**
-   Linux Mint, Pop!\_OS (Ubuntu/Debian derivatives)
-   Fedora
-   Arch Linux and derivatives
-   openSUSE
-   Rocky Linux and AlmaLinux
-   NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS, and other distributions

### 4.2 Compatibility discovery

At startup, collect and normalize: - `/etc/os-release` identity and
version - Kernel release and architecture - Init system and service
manager - Package manager and package database - Desktop environment and
display server - CPU and GPU identity - Driver and firmware state where
discoverable - Filesystem and mount information - Bootloader and Secure
Boot state where accessible

Each module must declare its supported distributions, versions,
architectures, kernel ranges, dependencies, and capability limitations.
Unsupported combinations must produce an explicit "not supported" result
rather than attempting a potentially unsafe operation.

## 5. Product Scope and Functional Requirements

Priority definitions: - **P0:** required for a safe initial production
release. - **P1:** important follow-on capability. - **P2:** advanced or
later capability.

### 5.1 Dashboard and system overview --- P0

-   Display detected distribution, kernel, architecture, uptime, and
    desktop environment.
-   Show CPU, memory, storage, GPU, and network status when available.
-   Summarize critical issues, warnings, and informational findings.
-   Show recent scans, repairs, and pending actions.
-   Provide links to relevant diagnostic modules.
-   Show data freshness and unavailable sensors clearly.
-   Never calculate a misleading single "health score" without exposing
    its inputs and methodology.

### 5.2 One-click diagnostic scan --- P0

-   Run a read-only baseline scan.
-   Allow users to select scan categories.
-   Display progress, elapsed time, and cancellable tasks.
-   Avoid excessive disk, CPU, or network load.
-   Save scan results locally.
-   Allow export of a redacted diagnostic report.
-   Clearly separate confirmed findings from suspicions and unavailable
    checks.

### 5.3 Hardware Doctor --- P0/P1

> **Phase 2 status (2026-12-28):** Read-only `HardwareCollector` (`system.hardware`) collects allowlisted DMI attributes (excluding serials/UUIDs/asset tags), PCI (marking unbound devices as `"driver_failure_candidate"`), USB, power supply, hwmon, and device class summaries from `sysfs`.

Inventory and diagnostics for: - CPU, cores, threads, frequency, and
load - RAM capacity, use, pressure, and available error evidence - GPU
vendor, model, driver, rendering APIs, and utilization where available -
Motherboard and chipset where exposed - SATA, NVMe, SSD, and HDD
devices - SMART and NVMe health data where supported - Battery,
charging, and cycle information where exposed - Temperature and fan
sensors where available - USB and PCI devices - Wi-Fi, Ethernet,
Bluetooth, and audio devices - Camera, keyboard, mouse, printer, and
display devices

Requirements: - Identify missing drivers and firmware only when evidence
supports the finding. - Distinguish device absence, permission
limitations, driver failure, and hardware failure. - Do not infer
physical hardware health from utilization or inventory data alone. -
Provide links to the relevant subsystem diagnostics.

### 5.4 CPU and memory diagnostics --- P0

> **Phase 2 status (2026-12-28):** Read-only `CpuMemoryCollector` (`system.cpu_memory`) and `MemorySnapshotDisclaimerRule` (`system.memory.snapshot_disclaimer`) always emit `memory.physical_ram_health_proven = false` and never represent a software snapshot as proof of physical RAM health.

-   Identify sustained high CPU use and responsible processes.
-   Report load average, frequency, and throttling evidence where
    available.
-   Inspect CPU governor and power-management configuration.
-   Report memory use, pressure, swap, ZRAM, and OOM events.
-   Identify likely memory pressure and suspicious process growth.
-   Offer optional, clearly labeled memory tests.
-   Never represent a software-level memory snapshot as proof that
    physical RAM is healthy.

### 5.5 GPU and graphics diagnostics --- P1

> **Phase 2 status (2026-12-28):** Read-only `GpuCollector` (`system.gpu`) and `GpuDriverRule` (`gpu.driver.status`) collect DRM devices (handling per-card `uevent` `PermissionDenied`/read failures non-fatally via `driver_status` without inflating `gpu.unbound_card_count` or dropping sibling cards/connectors), drivers, hybrid markers, session type, connector/EDID presence, and optional bounded `vulkaninfo`/`glxinfo`/`xrandr` probes while always emitting `gpu.driver_switch_performed = false`.

Support common NVIDIA, AMD, and Intel configurations. - Identify GPU and
active driver. - Inspect kernel module and firmware status. - Check
OpenGL and Vulkan availability where tools exist. - Diagnose rendering
and hardware-acceleration failures. - Detect likely driver/kernel
compatibility problems. - Inspect hybrid graphics configuration. -
Provide distribution-specific, reversible repair plans. - Do not switch
drivers or graphics stacks without informed approval and recovery
guidance.

### 5.6 Display diagnostics --- P1

-   Detect connected displays and available modes.
-   Inspect resolution, refresh rate, EDID, scaling, and display server.
-   Troubleshoot black screens, missing outputs, tearing, and external
    display issues.
-   Preserve known-good display configuration.
-   Provide recovery instructions before risky changes.

### 5.7 Audio Doctor --- P0

> **Phase 2 status (2026-12-28):** Read-only `AudioCollector` (`system.audio`) and `AudioNotVerifiedRule` (`audio.output.unverified`) collect ALSA cards and optional bounded audio probes while always emitting `audio.audible_output_verified = false`.

-   Detect ALSA devices and PipeWire/PulseAudio availability.
-   Inspect audio services, default devices, routes, and relevant logs.
-   Diagnose missing output/input devices, muted routes, service
    failures, and common Bluetooth audio problems.
-   Provide safe service restart and configuration repair playbooks.
-   Verify device and server availability after repair.
-   Do not claim audible output is verified unless an appropriate test
    is performed or the user confirms it.

### 5.8 Storage Doctor --- P0

> **Phase 2 status (2026-12-28):** Read-only `StorageCollector` (`system.storage`), `check_filesystem_repair_preconditions`, `MountedFilesystemRepairRefusalRule` (`storage.fs.mounted_repair_refused`), and `StorageHealthRule` (`storage.health.summary`) collect mounts, block devices, complex layout markers (UUID-redacting `LVM-` `dm/name` values), optional bounded `LC_ALL=C`-pinned SMART/journal probes (ranking blind spots ahead of `"available"` on `storage.smart_status`), and refuse online repair guidance on mounted filesystems.

-   Inventory disks, partitions, filesystems, mounts, and free space.
-   Report inode exhaustion, read-only mounts, and I/O errors.
-   Read SMART/NVMe health information where supported.
-   Detect common mount and filesystem configuration problems.
-   Identify large files and safe cleanup candidates.
-   Recognize LVM, RAID, Btrfs, encryption, and other complex storage
    arrangements.
-   Offer filesystem checks only with correct preconditions.
-   Never automatically format, repartition, discard, or delete user
    data.
-   Never run a repair on a mounted filesystem when the operation
    requires it to be unmounted.
-   Recommend backup or imaging before potentially destructive recovery.

### 5.9 Network Doctor --- P0

> **Phase 2 status (2026-12-28, Option A):** `NetworkCollector` (`system.network`) inspects local state only by default (`ScanRequest::allow_network_probes = false`, `DisabledNetworkProbe` with zero hardcoded external targets, `network.layer.{gateway,dns,external}.status = "skipped_offline_default"`). Active layer probes run only when an explicit `NetworkProbe` is injected and opted in.

-   Inspect interfaces, addresses, routes, DNS, DHCP, gateway, and link
    state.
-   Diagnose Wi-Fi, Ethernet, VPN, proxy, firewall, IPv4, and IPv6
    conditions.
-   Test local gateway, DNS resolution, and external reachability
    separately.
-   Report latency and packet loss with measurement context.
-   Distinguish local host, router, DNS provider, ISP, and
    remote-service failures.
-   Avoid changing firewall or network configuration without approval.
-   Do not transmit diagnostic data to remote services without consent.

### 5.10 Software and package management --- P0

> **Phase 2 status (2026-12-28):** Read-only `PackagesCollector` (`system.packages`), `AptDpkgAdapter` (scoped strictly to `ubuntu`, `debian`, `linuxmint`, `pop`), and `PackageHealthRule` (`packages.apt.health`) are implemented with `apt-get -s`/`--simulate` and `dpkg` read-only argument guards. All other package managers (`Dnf`, `Zypper`, `Pacman`, `Apk`, `Nix`, `Portage`, `Flatpak`, `Snap`, `AppImage`) are declared via `UnsupportedPackageAdapter` (`package.adapters.unsupported`).

Adapters for APT/dpkg, DNF/RPM, Pacman, Zypper, APK, Nix, and Portage as
supported. - Detect interrupted package transactions and dependency
issues. - Inspect repository availability and signature errors. -
Identify package conflicts and missing dependencies. - Diagnose Flatpak,
Snap, and AppImage issues where applicable. - Detect stale metadata and
package cache problems. - Provide version and downgrade compatibility
analysis. - Never mix package-manager commands across distributions. -
Never remove essential packages without explicit review of the
transaction plan.

### 5.11 System files and configuration --- P1

> **Phase 4 status (2026-12-28, read-only & planning + mutating recovery slices):** `SystemFilesCollector` (`system.files`, wired into `AppService::build_collectors` with allowlisted `/usr/sbin/ldconfig`/`/usr/bin/ldconfig -p` probe), metadata-only `/etc/machine-id` checking (contents never read), `build_config_diff_preview` (allowlisted single-file paths `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`, `/etc/systemd/resolved.conf`, bounded/redacted unified diff up to `MAX_DIFF_LINES = 200`, SHA-256 digests, `backup_required: true`), exported validators (`validate_fstab`, `validate_hosts`, `validate_nsswitch`, `validate_ld_so_conf`, and new `validate_resolved_conf`), and `SystemFileIntegrityRule` (`system.files.integrity`, enforcing `system.files.recursive_permission_changes_allowed == false`) are implemented and wired into `BootKernelScreenDto` and `BootKernelPage.qml`. Privileged offline mutating config editing is now registered in `ld-operation-registry` and `privileged-agent`: `file.apply_config_edit` (`org.linuxdoctor.agent.storage-recovery`, `Medium`, `EditableConfigId`: `hosts`, `nsswitch_conf`, `resolved_conf`; `ld_so_conf`, `/etc/resolv.conf`, `fstab`, and `wireplumber_conf` excluded; `MAX_EDIT_CONTENT_BYTES = 256 KiB`, CAS `expected_current_sha256`, `source_distro_id`/`source_version_id` match, pre-edit backup, `write_safe_file_preserving_stat`, rollback handle) and `file.apply_fstab_edit` (`org.linuxdoctor.agent.boot-repair`, `High`, enforcing `validate_fstab` plus an active-`/` mount invariant). Live Ubuntu 24.04 LTS QEMU/KVM Polkit VM verification passed for both ops (`tests/vm/run_phase4_mutators_vm_tests.sh`, commits `db95e69` + `e8d8f88`, kernel `6.8.0-155-generic`: `M1` no-rule deny with `3` `authorization.denied` audits / `0` backups / unchanged hashes, `M2` D-Bus `check_operation` `7` rejected / `3` allowed, `M3` Polkit scoping allowing `storage-recovery` while denying `boot-repair`, `M4` `/etc/hosts` edit+verify+rollback restoring `0:0:644` + baseline SHA-256 with `0700`/`0600` backups, and `M5` active-`/` drop rejected with `InvalidArgument` plus `/etc/fstab` edit+verify+rollback restoring `0:0:644` + baseline SHA-256).

-   Inspect selected critical configuration files.
-   Detect invalid syntax where a reliable validator exists.
-   Identify broken links, missing files, and permission anomalies.
-   Inspect dynamic linker and shared-library errors.
-   Diagnose `/etc/fstab`, hosts, resolver, and selected environment
    configuration.
-   Back up files before changes.
-   Show diffs before applying edits.
-   Never apply broad recursive ownership or permission changes.
-   Never replace system files with files from a different distribution
    or release.

### 5.12 Kernel and boot diagnostics --- P1

> **Phase 4 status (2026-12-28, read-only & planning + mutating recovery slices):** `KernelBootCollector` (`system.boot_kernel`, wired into `AppService::build_collectors`) inspects running/installed kernels and initramfs pairing, `/proc/modules`, Linux ABI `/proc/sys/kernel/tainted` bits 0–18, firmware mode, UEFI `SecureBoot-*` efivar with allowlisted `mokutil --sb-state` fallback, `dkms status` (resolving `/usr/sbin/dkms` before `/usr/bin/dkms`, commit `b07d2ae`), `bootctl {status,list} --no-pager`, and `efibootmgr` (`[]`/`-v`, count-only without raw device paths), always emitting `boot.bootloader_write_performed: false`. Side-effect-free planners (`plan_kernel_downgrade`, `plan_driver_recovery`, `plan_filesystem_recovery`), 7 built-in `offline_recovery_guides()`, and deterministic rules (`boot.kernel.health`, `boot.kernel.downgrade_safety`, `boot.bootloader.write_guard`) are wired into `BootKernelScreenDto` and `BootKernelPage.qml`. Live Ubuntu 24.04 LTS QEMU/KVM VM smoke tests `Q1`–`Q4` passed in `38s` (`tests/vm/run_phase4_vm_tests.sh`, Legacy BIOS), and UEFI/Secure Boot/`systemd-boot`/DKMS live VM smoke tests `U1`–`U2` passed in `88s` (`tests/vm/run_phase4_uefi_vm_tests.sh`, commit `89afb04`, after `probe_bootctl` `Permission denied` fix `21189d1`; `U1` Secure Boot enabled + GRUB + DKMS `ld-smoke/0.1.0`, `U2` Secure Boot disabled [Setup Mode] + `systemd-boot 255.4-1ubuntu8.19` + DKMS `ld-smoke/0.1.0`, non-secboot `OVMF_CODE_4M.fd` diagnostic reporting `secure_boot=unavailable`; `KernelBootCollector`'s direct `mokutil` fallback was not invoked inside `U1`/`U2` because `SecureBoot-*` was `644`, and `efibootmgr_only` fallback was not exercised under real UEFI without GRUB/`systemd-boot`). Privileged `boot.initramfs.rebuild` (`org.linuxdoctor.agent.boot-repair`, `High`, `NonIdempotent`, `120s` timeout, `MAX_KERNEL_VERSION_LEN = 118`, `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, `MIN_BOOT_FREE_BYTES = 128 MiB`, Debian/Ubuntu/Mint/Pop!\_OS `/usr/sbin/update-initramfs` and Fedora/Rocky/AlmaLinux/openSUSE `/usr/bin/dracut`, `ALLOWED_BINARIES` entries `/usr/bin/lsinitramfs` and `/usr/bin/lsinitrd`, `HostExecutor::run_with_output_limit` with `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB` and `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged, `BoundedReadOutput` raw-byte overflow detection prior to lossy UTF-8 conversion/redaction, `ensure_inspector_available` precheck before mutating `/boot`, fail-closed auto-restore of clobbered prior image on missing `.ko` modules/`fsck`/`etc/mtab` [`etc/mtab` required for `UpdateInitramfs` only], and archive-inspecting `verify()`) is now registered in `ld-operation-registry` and `privileged-agent`, with honest `rollback_handle: None` when `had_prior_image == false`. Live Ubuntu 24.04 LTS QEMU/KVM Polkit VM verification passed for `boot.initramfs.rebuild` (`tests/vm/run_phase4_mutators_vm_tests.sh`, commits `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, kernel `6.8.0-155-generic`, `61s`: `M1`/`M3` denied without `org.linuxdoctor.agent.boot-repair`; `M6` rebuilt `/boot/initrd.img-6.8.0-155-generic` in `ELAPSED_MS=12976`, `total_elapsed_ms=19866` vs `TOKEN_TTL=60s`, validated runtime `lsinitramfs` contents inside `phase4_ops.rs` [`entries=567`, `modules=149`, `has_fsck=true`, `has_mtab=true`], and rolled back to exact baseline `0:0:644` + SHA-256 after `e8d8f88` + `d9de636` systemd sandbox hardening). Fedora/openSUSE `dracut` live VM pass and Arch `mkinitcpio` (`CapabilityUnavailable`) are deferred future plans outside the Ubuntu/Debian v1.0 scope; kernel downgrade, driver, and bootloader mutations remain pending.

-   Identify installed and running kernels.
-   Inspect module loading, DKMS, initramfs, firmware, and boot logs.
-   Diagnose failed boot services and boot delays.
-   Inspect bootloader configuration without modifying it by default.
-   Provide recovery guidance for emergency mode and failed updates.
-   Support distribution-specific kernel downgrade plans.
-   Preserve the current working kernel and at least one viable fallback
    where the distribution supports it.
-   Require explicit approval and recovery preparation before bootloader
    or kernel changes.

### 5.13 Services and logs --- P0

> **Phase 2 status (2026-12-28):** Read-only `ServicesCollector` (`system.services`) and `DisabledServiceNotFailureRule` (`services.systemd.failed_units`) separate failed from disabled systemd units (never flagging disabled or unavailable/tool-missing units as failures) and bound/redact `journalctl` warnings (`MAX_JOURNAL_LINES = 50`, `RedactionLevel::LocalOnly`).

-   Inspect systemd service state where systemd is present.
-   Display relevant journal entries with time and source context.
-   Identify failed units and dependency failures.
-   Distinguish intentionally disabled services from failures.
-   Provide bounded log collection and redaction.
-   Avoid changing service enablement without user approval.

### 5.14 Security Doctor --- P1

-   Inspect firewall state, SSH configuration, update status, package
    signatures, Secure Boot, and selected permission risks.
-   Identify exposed services and suspicious startup entries as findings
    requiring review.
-   Provide remediation guidance with impact descriptions.
-   Never delete files or disable services based solely on heuristic
    detection.
-   Do not claim to be a complete antivirus or endpoint detection
    product.

### 5.15 Power and battery --- P1

-   Inspect battery status, charging, suspend/resume, hibernation, and
    power profiles.
-   Identify available ACPI and power-management evidence.
-   Offer reversible power configuration recommendations.
-   Do not promise battery capacity restoration through software.

### 5.16 Performance Doctor --- P1

-   Correlate CPU, memory, disk I/O, network, and thermal evidence.
-   Identify boot delays and resource-heavy processes.
-   Detect possible bottlenecks and regressions.
-   Recommend changes only when measurements support them.
-   Provide before/after measurements for approved optimizations.

### 5.17 Additional specialist modules --- P2

-   Printer/CUPS
-   Camera and media devices
-   USB and Bluetooth
-   Firmware and BIOS/UEFI information
-   Virtualization: KVM/QEMU and other supported platforms
-   Containers: Docker and Podman
-   Developer environments: Python, Node.js, Rust, GCC
-   Gaming: Steam, Proton, Vulkan
-   Desktop environments: GNOME, KDE Plasma, XFCE
-   Remote access: SSH, VNC, RDP
-   Time synchronization and RTC
-   Backup integrity and restore verification
-   Accessibility technology

## 6. Diagnostic Engine

### 6.1 Processing pipeline

1.  Discover platform and capabilities.
2.  Collect only required evidence.
3.  Normalize observations into a common schema.
4.  Run deterministic diagnostic rules.
5.  Correlate related findings and logs.
6.  Rank plausible root causes.
7.  Match compatible, reviewed remediation playbooks.
8.  Evaluate risk and preconditions.
9.  Present a repair plan for approval.
10. Execute approved operations.
11. Verify postconditions.
12. Record outcome and offer rollback or next steps.

### 6.2 Finding schema

Each finding must contain: - Unique finding ID - Category and title -
Severity and confidence - Evidence and evidence timestamps - Affected
component - Likely causes - Alternative explanations - Supported
platform range - Recommended next action - Risk and expected impact -
Verification procedure - References to relevant playbooks

Confidence must be derived from documented evidence and calibrated
against test data. Do not invent confidence percentages.

### 6.3 Diagnostic principles

-   Prefer read-only checks.
-   Minimize collection of personal information.
-   Explain missing permissions and unavailable tools.
-   Avoid treating correlation as causation.
-   Record tool versions and command exit status.
-   Bound execution time, output size, and resource use.
-   Support offline operation.

## 7. Repair Engine

### 7.1 Repair modes

1.  **Diagnose only:** no system changes.
2.  **Guided repair:** explain each step and request confirmation.
3.  **Approved safe repair:** execute low-risk, reversible operations
    under user policy.
4.  **Advanced repair:** explicit confirmation, backup checks, and
    detailed impact review.
5.  **Recovery workflow:** offline or bootable recovery guidance for
    systems that cannot start normally.

### 7.2 Repair playbook contract

Every playbook must declare: - Stable ID and version - Description and
category - Supported distributions, versions, architectures, and
kernels - Preconditions and required capabilities - Required privilege
level - Evidence that justifies the repair - Exact allowlisted operation
identifiers - Validated arguments - Timeout and cancellation behavior -
Risk classification - Backup requirements - Expected side effects -
Rollback procedure - Post-repair verification - Test coverage and review
status - Deprecation and supersession metadata

Playbooks must not contain arbitrary shell strings that are executed
directly. They should invoke typed, allowlisted operations with strict
argument schemas.

### 7.3 Risk levels

-   **Informational:** no change.
-   **Low:** reversible user-level or service-level action.
-   **Medium:** system configuration or package changes.
-   **High:** boot, kernel, driver, filesystem, or security changes.
-   **Critical:** partitioning, formatting, encryption, data deletion,
    or other potentially irreversible operations.

Critical operations should be excluded from unattended automation. If
supported at all, they require specialized workflows, explicit
confirmation, and verified backups.

### 7.4 Transaction lifecycle

`planned -> preflight -> approved -> executing -> verifying -> succeeded | failed | rolled_back | needs_manual_intervention`

Every state transition must be persisted. Interrupted operations must be
detectable after application restart.

## 8. Backup, Rollback, and Recovery

-   Create configuration backups before edits.
-   Record package state before package transactions.
-   Capture relevant boot configuration before boot changes.
-   Integrate with Btrfs snapshots, Timeshift, Snapper, or LVM only when
    the host configuration supports them.
-   Verify backup integrity where possible.
-   Clearly state what a snapshot does and does not cover.
-   Do not imply that a configuration backup is a full-system backup.
-   Provide recovery instructions if automatic rollback is impossible.
-   Preserve logs and transaction state after failure.

## 9. AI Assistant

### 9.1 Capabilities

-   Translate natural-language problem descriptions into diagnostic
    intents.
-   Ask only necessary follow-up questions.
-   Explain evidence and Linux terminology.
-   Search the approved knowledge base.
-   Summarize logs after redaction.
-   Compare compatible repair plans.
-   Explain risks and expected outcomes.
-   Draft a repair plan using existing playbook IDs.
-   Help interpret verification failures.

### 9.2 Restrictions

-   AI must not execute arbitrary generated commands.
-   AI must not bypass the repair engine or authorization layer.
-   AI must not invent packages, device identities, or system state.
-   AI must not present unverified community content as authoritative.
-   AI must not claim a repair succeeded without verification.
-   Remote AI processing requires explicit disclosure and consent.
-   Provide a non-AI path for core diagnostics and repairs.

## 10. Community Knowledge Platform

### 10.1 Capabilities

> **Offline knowledge search status (Option A, 2026-12-28):** Local-only unified search is implemented across 7 built-in recovery guides, 15 curated Phase 2/4 offline articles (covering all 21 real rule IDs across `rules/catalog/` and `crates/ld-rules/src/`), redacted local diagnostic findings, and unexpired verified `knowledge_cache` rows over existing `migrations/0002_knowledge_cache.sql` `LIKE` search — with zero schema migrations and zero new external crates. Matching is strictly local, case-insensitive ASCII substring (`"substring_like"`, `offline_only: true`) with no stemming, BM25 ranking, or fuzzy matching; search scans up to the 200 most recent local findings and pre-filters up to 50 unexpired verified `knowledge_cache` rows on `title`/`summary` only (`id`/`body_markdown` are post-filtered in memory). Remote community submission/review and live TLS HTTP search remain pending.

-   Search by error signature, distribution, version, kernel, hardware,
    and application.
-   Submit issues and proposed solutions.
-   Publish reviewed repair playbooks.
-   Track compatibility and known regressions.
-   Collect anonymized success/failure feedback.
-   Deprecate outdated solutions.
-   Attribute sources and licenses.

### 10.2 Review workflow

`submitted -> automated_checks -> sandbox_tests -> maintainer_review -> published -> monitored -> deprecated`

Community ratings alone are not sufficient evidence of safety.
Community-provided scripts must never execute automatically.

### 10.3 Source governance

Respect source terms, licenses, rate limits, attribution, and API
policies when integrating documentation, wikis, issue trackers, and
repositories.

## 11. GUI and User Experience

### 11.1 Main navigation

-   Dashboard
-   One-Click Scan
-   Hardware
-   Drivers
-   Audio
-   Graphics
-   Display
-   CPU & Memory
-   Storage
-   Network
-   Software & Packages
-   System Files
-   Kernel & Boot
-   Services & Logs
-   Security
-   Performance
-   AI Assistant
-   Community Knowledge
-   Repair Center
-   Recovery Center
-   Reports
-   Settings

### 11.2 Finding presentation

Every issue view should show: - Title and severity - Confirmed
evidence - What is known and unknown - Likely causes - Recommended
action - Compatibility status - Risk and expected impact - Backup and
rollback details - Repair and verification status - Links to trustworthy
references

### 11.3 UX requirements

-   Dark, light, and system themes
-   Search across modules
-   Keyboard navigation and shortcuts
-   Screen-reader support
-   Scalable text and high contrast
-   Clear progress and cancellation
-   Beginner and advanced detail levels
-   Accessible charts and status indicators
-   Localization-ready text resources
-   No color-only communication of severity

## 12. Technical Architecture

### 12.1 Recommended initial approach

Use a modular monolith with explicit module boundaries. Split into
network services only when scaling requirements justify the operational
complexity.

### 12.2 Candidate technology stack

  Layer                     Candidate
  ------------------------- --------------------------------------------------------------
  Core language             Rust
  Desktop GUI               Qt 6/QML (`cxx-qt` 0.10.0 bridge behind `--features qt`)
  Alternative UI            Tauri
  Local database            SQLite
  Remote database           PostgreSQL
  Privilege authorization   Polkit
  Desktop IPC               D-Bus
  Remote API                HTTPS REST; WebSocket for live updates where needed
  Packaging                 Native packages and Flatpak
  CI                        Automated build, test, security, and compatibility pipelines

Choose one primary GUI framework before implementation. Do not combine
multiple UI frameworks without a specific, justified boundary.

### 12.3 Logical components

-   Desktop UI
-   Application state and configuration
-   Platform discovery service
-   Diagnostic orchestrator
-   Evidence normalization layer
-   Distribution adapters
-   Hardware adapters
-   Repair orchestrator
-   Privileged system agent
-   Backup and recovery manager
-   Local knowledge cache
-   Optional cloud API client
-   Audit and reporting subsystem

### 12.4 Privileged agent

-   Run the GUI as the logged-in user.
-   Use Polkit for authorization.
-   Expose narrowly scoped D-Bus methods.
-   Validate every operation and argument.
-   Use an allowlist of operation IDs.
-   Apply timeouts and cancellation.
-   Log actor, request, authorization, arguments, result, and
    timestamps.
-   Never expose a general-purpose root command execution API.

## 13. Data Model

### 13.1 Local SQLite entities

-   `system_profiles`
-   `hardware_devices`
-   `diagnostic_scans`
-   `diagnostic_findings`
-   `evidence_records`
-   `repair_playbooks_cache`
-   `repair_transactions`
-   `repair_steps`
-   `backup_records`
-   `rollback_records`
-   `application_logs`
-   `notifications`
-   `user_settings`
-   `knowledge_cache`

### 13.2 Remote PostgreSQL entities

Where cloud features are enabled: - Accounts and organizations -
Community submissions - Reviewed playbooks and versions - Compatibility
records - Issue reports - Moderation decisions - Feedback and outcome
metrics - Audit events

Core local diagnostics must not require an account or cloud database.

## 14. Privacy and Security

-   Data minimization by default.
-   Local-first diagnostics.
-   Explicit consent before remote uploads.
-   Redact usernames, home paths, IP addresses, serial numbers, tokens,
    and secrets where applicable.
-   Never upload personal files by default.
-   Encrypt network traffic.
-   Sign application updates and repair definitions.
-   Verify package and artifact integrity.
-   Protect local databases and logs with appropriate file permissions.
-   Apply secure update and dependency-management practices.
-   Threat-model the privileged agent and update mechanism.
-   Provide a security contact and vulnerability disclosure process.
-   Maintain a tamper-evident audit trail where feasible.

> **Phase 4 privilege-boundary note (2026-12-28):** Privileged offline operations in `privileged-agent` expanded from 4 to 7 (`file.apply_config_edit` under `org.linuxdoctor.agent.storage-recovery`, `file.apply_fstab_edit` and `boot.initramfs.rebuild` under `org.linuxdoctor.agent.boot-repair`). `AgentDbusInterface::check_operation` now runs async `AgentCore::check_operation_with_preflight` under a `5s` `PREFLIGHT_TIMEOUT` (redacting preflight failure reasons via `ld_config::redact_text`), `AuthorizePlan` capability token TTL scales from `TOKEN_TTL = 60s` up to `MAX_TOKEN_TTL = 600s` (with `TOKEN_ROLLBACK_BUFFER = 60s`), `RequestLimiter` enforces per-sender caps and isolated `AuthorizePlan` concurrency alongside `send_type="method_call"` D-Bus policy rules, `AgentCore` compacts completed journal entries at `2_000`/`500` and atomically quarantines torn tail lines (`journal.torn_tail_quarantined`), `validate_safe_strings_for_op` exempts only top-level string `proposed_content` for the two config edit ops, `validate_ld_so_conf` rejects `..` traversal segments and restricts library paths/includes to trusted system prefixes, `EditableConfigId` structurally excludes `ld_so_conf`, `/etc/resolv.conf`, `fstab`, and `wireplumber_conf`, `file.apply_config_edit` / `file.apply_fstab_edit` re-check `pre_edit.checksum_sha256` after backup and bind rollbacks (and `file.restore_config_backup` pre-restore checks) to `ctx.transaction_id`, `boot.initramfs.rebuild` refuses Arch `mkinitcpio` (`CapabilityUnavailable`), binds rollbacks to host `os-release` canonical filename and `ctx.transaction_id`, auto-restores on SHA-256 mismatch, and reports `rollback_handle: None` when no prior image exists, `ld-backup` and `ld-platform` open files with `OFlags::NONBLOCK` (`read_bounded_file_under_root` enforces canonical-root symlink containment), `ld-backup` enforces `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB` with `64 KiB` streaming I/O (`sha256_file_nofollow`, `verify_backup_streaming`) and `write_safe_file_preserving_stat`, `run_direct_blocking` and `ld-collectors::probe::run_command_bounded` drain `stdout`/`stderr` concurrently and kill the full process group on timeout, and `packaging/systemd/linux-doctor-agent.service` adds optional `-/boot` to `ReadWritePaths` with `MemoryMax=512M` and `TasksMax=64`, and (per sandbox fix `e8d8f88`) sets `PrivateDevices=false`, `DevicePolicy=closed`, `DeviceAllow=block-* r` (`CAP_MKNOD` omitted; systemd reports sorted `DeviceAllow=block-* r,char-rtc r` due to `ProtectClock=true`, commit `d9de636`), `ProtectKernelModules=false` (still read-only under `ProtectSystem=strict`, `CAP_SYS_MODULE` omitted), `ProcSubset=all` (keeping `ProtectProc=invisible`), and a separate `SystemCallFilter=~@module` line (verified excluding `init_module`, `finit_module`, `delete_module`). In `ld-operation-registry`, `HostExecutor::run_with_output_limit` (`MAX_INSPECTION_OUTPUT_BYTES = 16 MiB`, keeping `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged) uses `BoundedReadOutput` raw-byte overflow detection prior to lossy UTF-8 conversion/redaction, and `boot.initramfs.rebuild` prechecks `ensure_inspector_available` before mutating `/boot`. Live Ubuntu 24.04 LTS QEMU/KVM Polkit VM verification (`tests/vm/run_phase4_mutators_vm_tests.sh`, commits `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, kernel `6.8.0-155-generic`) passed `M1`–`M6` + systemd hardening in `61s` (`MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M` / `512.0M`], `TasksCurrent=4` / `64`, `DevicePolicy=closed`, `DeviceAllow=block-* r,char-rtc r`, `CapabilityBoundingSet=cap_chown cap_dac_override cap_fowner`, `RestrictAddressFamilies=AF_UNIX`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, zero network listeners, clean `journalctl`). `tests/vm/run_polkit_vm_tests.sh` (`T1`–`T7` + hardening PASS in `34s`, `MemoryCurrent=2510848` [`2.3M`, peak `2.6M`], `TasksCurrent=3`) and `tests/vm/run_release_vm_tests.sh` (`R1`–`R6` + hardening PASS in `53s`, `capabilities=7`, `tcp_udp_sockets=0`) were re-verified live on Ubuntu 24.04 LTS QEMU/KVM after `d9de636`.

## 15. Performance and Reliability Targets

Initial targets to validate on reference hardware: - Cold application
startup: under 3 seconds. - Idle memory: target under 150 MB, excluding
optional embedded services. - Idle CPU: target under 1% average on
reference hardware. - Typical UI response: under 100 ms for local
interactions. - Baseline diagnostic scan: target under 30 seconds. -
Full scan: target under 5 minutes on reference systems. - Offline
diagnostics: required. - Long-running scans: cancellable and
resource-bounded.

Targets are not guarantees. Hardware, storage, distribution, tool
availability, and scan scope affect duration and resource use.

## 16. Testing and Quality Assurance

### 16.1 Test categories

-   Unit tests for rules, schemas, and state transitions
-   Integration tests for system adapters
-   GUI and accessibility tests
-   Privilege-boundary and authorization tests
-   Distribution compatibility tests
-   Repair playbook sandbox tests
-   Backup and rollback tests
-   Failure-injection and interruption tests
-   Performance and resource-use tests
-   Security review and penetration testing
-   Regression tests for previously fixed issues

### 16.2 Test matrix

Include representative supported releases and kernels across Ubuntu,
Debian, Fedora, Arch, Mint, and openSUSE. Test X11 and Wayland,
NVIDIA/AMD/Intel graphics, UEFI and BIOS where practical, Secure Boot
states, ext4/Btrfs/XFS, LVM, encrypted storage, and virtual machines.

### 16.3 Mandatory failure scenarios

-   Package transaction interrupted
-   Disk nearly full
-   DNS or DHCP failure
-   Audio service unavailable
-   GPU driver/kernel mismatch
-   Missing firmware
-   Kernel module build failure
-   Boot configuration error
-   Filesystem errors
-   Power loss during repair
-   User cancels an operation
-   Privileged agent crashes
-   Network unavailable during cloud-dependent actions

## 17. Packaging, Updates, and Release Engineering

-   Provide signed release artifacts.
-   Support native packages for prioritized distributions.
-   Evaluate Flatpak for GUI distribution while documenting required
    host integrations and permissions.
-   Keep privileged components separately reviewable.
-   Maintain release channels: stable, beta, and development.
-   Publish checksums and provenance.
-   Support safe application updates and rollback.
-   Version APIs, database migrations, and repair playbooks
    independently.
-   Publish compatibility notes and known limitations.

*Current implementation baseline (2026-12-29):* Split native packaging specs (`packaging/distro/{deb,rpm,arch}/`), Flatpak sandbox manifest (`packaging/distro/flatpak/`), standalone reproducible builders (`scripts/build-release-bundles.sh` and `scripts/build-deb-packages.sh`, with `readelf -d`/`dpkg-shlibdeps`/`readelf -V` dynamic dependency resolution and zero file overlap), and `.github/workflows/release.yml` (pinned Rust `1.95.0`, `--locked`, `SOURCE_DATE_EPOCH`, invoking `./scripts/build-release-bundles.sh` with `SKIP_BUILD: "1"` for separate headless tarballs with `-C link-arg=-fuse-ld=lld` scoped to `x86_64-unknown-linux-gnu`, CycloneDX 1.5 SBOMs, and `SHA256SUMS`, optional `build-qt-deb` Ubuntu 24.04 `amd64` Qt 6 split `.deb` job controlled by `workflow_dispatch.inputs.build_qt_deb` [default `true`] and automatic on `v*.*.*` tags with `SHA256SUMS-deb-ubuntu24.04-amd64.txt` and `release-deb-ubuntu24.04-amd64`, `publish-draft-release` depending on `[build-artifacts, build-qt-deb]` with stale pending-Qt notes removed, `actions/attest-build-provenance`, secret-gated GPG signing) plus `.github/workflows/ci.yml` (`qt-desktop-and-deb` on `ubuntu-24.04` with `RUSTFLAGS="-D warnings -C link-arg=-fuse-ld=lld"`, Qt 6 clippy/test/release build, `build-deb-packages.sh`, `dpkg-deb -I`/`-c` checks, and 7-day `deb-ubuntu-24.04-amd64` artifact upload) cover both `linux-doctor-agent` (`privileged-agent`, `packaging/{systemd,dbus,polkit}/`, `rules/`) and `linux-doctor-desktop`. Ubuntu/Debian split `.deb` packaging now compiles `linux-doctor-desktop` with `--features ld-desktop/qt` (`packaging/distro/deb/control` `Build-Depends: qt6-base-dev, qt6-declarative-dev`, runtime `Depends` adding `qml6-module-qtquick`, `qml6-module-qtquick-controls`, `qml6-module-qtquick-layouts`, `Recommends: linux-doctor-agent, qt6-qpa-plugins, qt6-wayland`, `packaging/distro/deb/changelog` `0.1.0-2` while `scripts/build-deb-packages.sh` retains default `VERSION=0.1.0`), installs `/usr/share/applications/org.linuxdoctor.Desktop.desktop` (`0644`) and `/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` (`0644`), allowlists `libQt6Core.so.6`, `libQt6Gui.so.6`, `libQt6Qml.so.6`, and `libstdc++.so.6` in `scripts/build-deb-packages.sh`, and fails fast on any non-`dpkg-shlibdeps` fallback when `libQt6*` is linked (`DEB_ARCH=arm64` fallback test exited `1`). `.cargo/config.toml` sets `[target.x86_64-unknown-linux-gnu] rustflags = ["-C", "link-arg=-fuse-ld=lld"]` so `qt-build-utils` `0.10.0` does not override Rust `1.95.0`'s bundled `rust-lld` with GNU `ld.gold` on Ubuntu 24.04 (callers setting custom `RUSTFLAGS` must include `-C link-arg=-fuse-ld=lld`; `scripts/build-release-bundles.sh` and `release.yml`'s `build-artifacts` preserve it strictly on `x86_64-unknown-linux-gnu`, and `qt-desktop-and-deb`/`build-qt-deb` pass it explicitly). **Native per-release build requirement:** `linux-doctor-desktop` links `Qt_6_PRIVATE_API` (from `qmlcachegen` AOT compilation), and `dpkg-shlibdeps` output varies by release — host Qt 6.10.2 (`resolute`/Linux Mint 27) emitted `libc6 (>= 2.39), libgcc-s1 (>= 4.2), libqt6core6t64 (>= 6.8.2), libqt6gui6 (>= 6.1.2), libqt6qml6 (>= 6.10.2), libstdc++6 (>= 14), qt6-base-private-abi (= 6.10.2), qt6-declarative-private-abi (= 6.10.2), qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts`, whereas Ubuntu 24.04 LTS (`noble`, Qt 6.4.2) emitted `libc6 (>= 2.39), libgcc-s1 (>= 4.2), libqt6core6t64 (>= 6.4.0), libqt6gui6t64 (>= 6.1.2), libqt6qml6 (>= 6.4.0), libstdc++6 (>= 5), qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts` (no `qt6-*-private-abi` pins on Noble Qt 6.4.2). Disposable Ubuntu 24.04 LTS QEMU/KVM release acceptance tests (`BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh`, `VM_RAM_MB=4096`, `VM_CPUS=min(nproc,4)`, `20G` resized overlay, `R1`–`R6` PASS in `9m28s`) verified clean split `.deb` install via `apt-get` (`0.1.0`), `.desktop`/`.svg` install (`0644`) & removal, zero missing `ldd` libraries, unprivileged `unshare -n` offline startup (`0700` dir, `0600` DB), on-demand D-Bus `GetAgentInfo` activation + `AF_UNIX`-only/`DevicePolicy=closed`/zero-listener hardening, `0.1.0`→`0.1.1` upgrade & `0.1.1`→`0.1.0` downgrade preserving semantic `--dump-snapshot` state and fresh activation, and `dpkg -r`/`dpkg -P` preserving user DB SHA-256. Flatpak strictly omits `privileged-agent`, `--filesystem=host`, and `--share=network`. `SqliteStorage` implements `KnowledgeCacheStore` over `migrations/0002_knowledge_cache.sql`. Pure-Rust `ed25519-dalek` `3.0.0` (`curve25519-dalek` `5.1.1`, resolving `RUSTSEC-2026-0620`) signature verification is wired in `ld-playbooks` and `ld-knowledge` (empty trust stores fail closed). Feature-gated `Qt 6.10.2` / `cxx-qt` `0.10.0` (`cxx` `1.0`) bridge compilation, `RequestCounters` monotonic request-ID ordering, dedicated QML UI feedback wiring (`status_message`, `is_scanning`, `search_results_json`, `report_preview_json`, `approval_message`, `error_occurred`), non-eager navigation, layout/mnemonic fixes, and live X11 (`DISPLAY=:0`) AT-SPI (`NAV_FOUND=16/16`) + 16-screen visual verification pass on `ld-desktop --features qt`. Remaining honest gaps: the updated GitHub Actions workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`) were validated locally for YAML syntax, Bash syntax, `DEB_VERSION` derivation, and contract assertions (`knowledge_and_packaging_tests` `11/11`), but `actionlint` is not installed locally and the workflows have not yet executed on GitHub-hosted `ubuntu-24.04` runners; live GUI rendering inside the headless VM was not tested (`R2` verifies `--scan-once`/`--dump-snapshot` offline without `DISPLAY`); full `dpkg-buildpackage` debhelper execution was not run; full host `cargo test --workspace` with `.cargo/config.toml` present subsequently passed on `main` at `44d3566` (`406/406` across `76` test/doc-test targets in `4m59s`); Wayland/high-DPI runtime QA, live Ed25519 playbook selection/execution, `arm64` Qt `.deb` builds, offline Flatpak Cargo vendoring, release signing keys, and live TLS HTTP transport remain pending; native Fedora `.rpm` and Arch `PKGBUILD` VM install/upgrade/uninstall/rollback suites are deferred to future planning (see `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md`).

## 18. Observability and Support

-   Structured local logs.
-   Diagnostic bundle export with preview and redaction.
-   Repair transaction timeline.
-   Crash reporting only with consent.
-   Clear error codes and support references.
-   Version and platform information in reports.
-   No silent telemetry.
-   Documented support lifecycle and security update policy.

## 19. Roadmap

### Phase 1 --- Foundation

> **Implementation progress (2026-12-28):** Canonical ADRs (`docs/adr/`), CI, all 10 read-only backend crates (`ld-domain`, `ld-contracts`, `ld-config`, `ld-platform`, `ld-capabilities`, `ld-collectors`, `ld-diagnostics`, `ld-rules` with 10 rules, `ld-storage` with migrations `0001`–`0003` plus additive `AppReadRepository`, `ld-reporting`), `ld-app-service` (pure presentation facade with honesty labels, async lifecycle/cancellation, `"Unavailable"` metrics, indeterminate progress, and `High`/`Critical` typed confirmation gating), and `apps/desktop` (`OverviewViewModel`/`FindingListItemVm`, all 16 `TDD §6.2` screen view models, non-root `linux-doctor-desktop` vertical-slice CLI, and declarative Qt 6/QML component tree under `apps/desktop/qml/`) are merged on `main` alongside Task 7 (`112/112` passing across `38` targets, `20` workspace members). Feature-gated `Qt 6.10.2` / `cxx-qt` `0.10.0` (`cxx` `1.0`, `cxx-qt-lib` `0.10.0`, `cxx-qt-build` `0.10.0`) bridge compilation (`--features qt`), static QML module `org.linuxdoctor.desktop` `1.0`, `LinuxDoctorBridge` with monotonic `RequestCounters` ordering (across `snapshot`/`finding`/`search`/`report` lanes, invalidating in-flight finding lookups on navigation or snapshot replacement), dedicated QML UI feedback (`status_message`, `is_scanning`, `search_results_json`, `report_preview_json`, `approval_message`, `error_occurred`), non-eager `finding_detail`/`repair_progress` navigation, layout/mnemonic fixes (`NavigationRail.qml` `&` -> `&&`, `AppShell.qml` `StackView` margins `16`/`12`, `320`px unclipped `GlobalSearch`), `qmllint` on modified `.qml` files (pre-existing `unqualified` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`), and live X11 (`DISPLAY=:0`, Cinnamon/X11, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, synthetic Ubuntu 24.04 fixture DB) visual & AT-SPI verification (`NAV_FOUND=16/16`, all 16 screens rendered with unique screenshots, interactive offline knowledge search / redacted report preview / non-eager `Inspect` finding transition verified, zero QML runtime errors/warnings on `stderr`) are verified (`cargo build -p ld-desktop --features qt`, `cargo test -p ld-desktop --features qt` `11` lib + `7` bin passed, `cargo test -p ld-desktop` `2` lib + `7` bin passed, `cargo test --test gui_vertical_slice_tests` `25` passed, `cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings` clean; full workspace suite was not re-run in this slice), while Wayland, high-DPI, live triggering on the read-only fixture of `error_occurred` / `approval_message` (no repair plan in fixture DB) / `is_scanning` busy-cancel controls during an active long-running scan (all three wired in QML, `qmllint`-clean, and covered by `gui_vertical_slice_tests`), and live Ed25519 playbook selection/execution from Repair Review remain pending. Live privileged repair execution in `ld-app-service` remains `Unavailable` until wired to the Task 7 engine behind the Polkit VM gate.

-   Architecture and threat model
-   GUI shell
-   Distribution detection
-   Hardware inventory
-   Read-only diagnostic framework
-   Local SQLite storage
-   Diagnostic report export

### Phase 2 --- Core diagnostics

> **Implementation progress (2026-12-28):** Wired all 9 read-only collectors (`system.os`, `system.hardware`, `system.cpu_memory`, `system.storage`, `system.services`, `system.audio`, `system.gpu`, `system.network`, `system.packages`) and 7 deterministic honesty/safety rules (`ld_rules::core_rules_for_category`) into `AppService::build_collectors` and `AppService::build_rules`. Added `ScanRequest::allow_network_probes` (`#[serde(default)]`, default `false`), `CollectorContext::allow_network_probes`, allowlisted `ProbeRunner` (`SystemProbeRunner` restricted to `self.root == Path::new("/")`, `NoopProbeRunner` for fixture roots), offline-default `DisabledNetworkProbe` (Option A, zero external targets), and Debian/Ubuntu-only `AptDpkgAdapter` with `UnsupportedPackageAdapter` declarations for non-APT managers. Host-verified (`226/226` workspace tests across `49` non-doc targets; `ld-collectors` `60/60`) and verified live in a disposable Ubuntu 24.04 LTS QEMU/KVM VM (`tests/vm/run_phase2_vm_tests.sh` + `tests/vm/phase2_probes_vm_client.rs`, `P1`–`P4` PASS in `59s`): fixed `dpkg-query` format escaping (`\\t`/`\\n`, `284/284` valid 3-column tab rows) and enforced `validate_probe_request` in mock test runners; dropped `--no-download` from `build_apt_simulation_args` (while preserving `-s` and keeping `--no-download` on `apt_get.check`) after confirming uncached upgradable `.deb` archives caused `--no-download` exit `100` (`E: Unable to fetch some archives...`) and verifying offline safety via `Debug::Acquire::http`/`https` (empty stderr, zero HTTP workers) and `unshare -rn apt-get -s upgrade` (exit `0` with only `lo` `DOWN`), yielding `preview_would_upgrade_count: 23` and `preview_limitations: []` for both `unpriv` and `root`; excluded `fd<digits>` and `sr<digits>` (alongside `zram*`, `loop*`, `ram*`) from `StorageCollector` SMART probing in both `read_block_devices` and `merge_lsblk_devices` via `is_indexed_device`/`is_non_smart_device` (retained in `storage.block_devices` inventory), yielding `smart_probes: ["storage.smart.vda", "storage.smart.vdb"]`; confirmed `apt-get -s --no-download check`, `apt-get -s upgrade`, `dpkg --audit`, `dpkg-query`, `apt-cache policy`, `systemctl` (`29` disabled units), `journalctl` (`permission_denied` unprivileged, `available` with `local_only` redaction and `8` warnings as `root`), and `smartctl` (`tool_missing` before `smartmontools`, `failed` on virtio `vda`/`vdb` with zero false `hardware_failure`); verified exact EN (`C.UTF-8`) vs DE (`de_DE.UTF-8`, `4/6` raw CLI diffs including `apt-get -s upgrade`) output parity (including `preview_limitations`) and unchanged `/var/lib/dpkg/status` SHA-256 and `/var/lib/dpkg/updates`. **Known limitations:** virtual `vda`/`vdb` disks lack physical SMART hardware sensors (`smart_status: "failed"`, zero false `hardware_failure`); non-APT adapters remain unsupported declarations.

-   CPU and memory
-   Audio
-   Storage
-   Network
-   Package managers
-   Services and logs
-   Initial GPU and display detection

### Phase 3 --- Safe repair

> **Implementation progress (2026-12-28):** Pure-Rust `ed25519-dalek` `3.0.0` (`curve25519-dalek` `5.1.1`, resolving `RUSTSEC-2026-0620`) verification (`ld-playbooks`, `ld-knowledge`, `verify_strict`, empty trust stores fail closed), ownership-preserving `ld-backup` (`original_uid`/`original_gid`/`original_mode` + `rustix::fs::fchown`, backward-compatible legacy `.meta.json`), `ld-agent` `PolkitAuthorizer` (`org.freedesktop.PolicyKit1.Authority.CheckAuthorization` over system D-Bus, `AgentCore::with_registry`, multiset capability tokens, async sender-scoped `verify_operation`, strict UUID live handlers), `apps/privileged-agent` exposing the **4 offline root operations** (`file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`, `AF_UNIX`-only), unprivileged user-session dispatch (`systemd.user_service.inspect`, `systemd.user_service.restart`), `ld-repair` remote backup delegation + always-authorize agent calls, and `ld-app-service` async `execute_playbook_repair` (preserving sync `submit_repair_approval`) are implemented and verified (`165/165` workspace tests passing across `46` targets). End-to-end verification ran inside a disposable QEMU/KVM Ubuntu 24.04 LTS minimal cloud image VM (`tests/vm/run_polkit_vm_tests.sh` + `tests/vm/polkit_vm_client.rs`, re-run on rebuilt `ed25519-dalek 3.0.0` binaries in `41s`) with real `dbus-daemon`, `polkitd 124`, `systemd`, and `systemd-resolved`: `T1` (Polkit deny + audit + zero mutation), `T2` (ephemeral Ed25519 playbook pass / tampered & empty-store reject + D-Bus execute), `T3` (`1001:1001` mode `0640` backup `0600` & restore preserving `1001:1001:640`), `T4` (`verify_operation` `true` for backup, `CapabilityUnavailable` for DNS flush, `PermissionDenied` cross-user), `T5` (multiset 2x execution, replay rejection, distinct backup+restore+rollback, rollback replay rejection), `T6` (seeded `"executing"` → `"needs_recovery"` non-replay on restart), `T7` (symlink target rejected fail-closed), and systemd sandbox hardening (`RestrictAddressFamilies=AF_UNIX`, `CapabilityBoundingSet=cap_chown cap_dac_override cap_fowner`, `ProtectSystem=strict`, `MemoryCurrent=2519040` / `2.4M` / peak `2.6M` / `64.0M`, `TasksCurrent=3` / `16`, `CPU=90ms`, zero listeners/denials) all passed. **Limitations:** `package.apt.refresh_metadata` and `package.dnf.refresh_metadata` remain compiled in `ld-operation-registry` but excluded from the live network-isolated root agent; release signing keys are not yet provisioned; live TLS HTTP transport remains pending; `ld-backup::restore_backup` preserves existing target `(uid, gid, mode)` when overwriting an existing file (using `original_*` for absent targets); pre-existing `RUSTSEC-2024-0449` unmaintained warning via `serde_yaml_ng` remains unchanged.

-   Privileged agent
-   Polkit authorization
-   Typed operation registry
-   Repair playbook format
-   Backup and transaction tracking
-   Verification and rollback framework

### Phase 4 --- Advanced recovery

> **Implementation progress (2026-12-28, read-only & planning slice, live-VM smoke-tested):** Added allowlisted read-only probes (`/usr/sbin/dkms` & `/usr/bin/dkms`, `bootctl`, `efibootmgr`, `mokutil`, `ldconfig`), `SystemFilesCollector` (`system.files`) + `build_config_diff_preview`, `KernelBootCollector` (`system.boot_kernel`), side-effect-free planners (`plan_kernel_downgrade`, `plan_driver_recovery`, `plan_filesystem_recovery`) + 7 built-in `offline_recovery_guides()`, 4 deterministic Phase 4 safety rules (`system.files.integrity`, `boot.kernel.health`, `boot.kernel.downgrade_safety`, `boot.bootloader.write_guard`), and `AppService` / `BootKernelScreenDto` / `BootKernelPage.qml` end-to-end wiring (`11` collectors total in `ScanProfile::FullReadOnly`, `293/293` workspace tests at initial Phase 4 slice; `/usr/sbin/dkms` fix `b07d2ae` and `probe_bootctl` `Permission denied` fix `21189d1` verified by `probe_allowlist_phase4_tests` `5/5`, `kernel_boot_tests` `26/26`, `probe_runner_tests` `10/10`, and `361/361` workspace tests passing across `54` non-doc targets, `0` failed, `0` ignored; `20` doc-test targets, `0` doc-tests). Live Ubuntu 24.04 LTS QEMU/KVM VM smoke tests `Q1`–`Q4` passed in `38s` (`tests/vm/run_phase4_vm_tests.sh`, `phase4_probes_vm_client`): `ldconfig` `ok`/`0` (`137` → `161` libs), `dkms` `tool_missing` → `ok`/`0` (`dkms=available:0`), `efibootmgr` `non_zero_exit`/`2` & `mokutil` `non_zero_exit`/`1` (Legacy BIOS), `bootctl` absent, `/boot` mode `755` (`ldtest` `grub:permission_denied` vs `root` `grub:available:4`; no `initrd.img-6.8.0-155-generic`, `missing_initramfs=1` accurate), `linux-doctor-desktop --scan-once --scope all` (`findings=12`, `chains=2`, `uncorrelated=1`, `system_file_checks=8`, `recovery_guides=7`, matching `--correlate` & `--recommend`), and unchanged `dpkg`/`/etc`/`/boot` state. Live UEFI / Secure Boot / `systemd-boot` / DKMS VM smoke tests `U1`–`U2` passed in `88s` (`tests/vm/run_phase4_uefi_vm_tests.sh`, commit `89afb04`, exit `0`, kernel `6.8.0-155-generic`, `/usr/share/OVMF/`, redacting 32-hex machine-id tokens in `BOOTCTL_LIST_ENTRY_IDS` as `<machine-id>`): **`U1`** (`OVMF_CODE_4M.secboot.fd` + `OVMF_VARS_4M.ms.fd`, Secure Boot enabled, GRUB, DKMS `ld-smoke/0.1.0` built/installed with disposable unenrolled key, not `insmod`ed) observed `firmware=uefi`, `secure_boot=enabled` (`SecureBoot-*` mode `644 root:root`, 5 bytes), `dkms=available:1` (`driver_mismatches=0`, `ok`/`0`), `efibootmgr` `ok`/`0`, `ldconfig` `ok`/`0` (`161` libs), direct `/usr/bin/mokutil --sb-state` exit `0` (`enabled`) for both `ldtest` and `root`, `grub:permission_denied:None` (`ldtest`) vs `grub:available:4` (`root`), CLI `--scan-once --scope all --json` (`findings=11`, `firmware=UEFI`, `secure_boot=Enabled`, `dkms_status=Available`, `system_file_checks=8`, `recovery_guides=7`), and unchanged read-only SHA-256; **`U2`** (`OVMF_CODE_4M.secboot.fd` + blank `OVMF_VARS_4M.fd`, Secure Boot disabled [Setup Mode] `06 00 00 00 00`, `systemd-boot 255.4-1ubuntu8.19`, DKMS `ld-smoke/0.1.0`) observed `firmware=uefi`, `secure_boot=disabled`, direct `mokutil --sb-state` exit `0` (`disabled`) for both `ldtest` and `root`, `efibootmgr` `ok`/`0`, `dkms` `ok`/`0` (`available:1`, `driver_mismatches=0`), `missing_initramfs=0`, `ldtest` `bootctl_status`/`bootctl_list` `non_zero_exit`/`1` (ESP `/boot/efi` mounted `fmask=0077,dmask=0077`) classified as `systemd-boot:permission_denied:None` (fix `21189d1`) vs `root` `ok`/`0` (`systemd-boot:available:3`), CLI `--scan-once --scope all --json` + `--correlate --json` + `--recommend --json` (`findings=10`, `chains=0`, `uncorrelated=3`, `chain_bundles=0`, `finding_bundles=3`, `boot_entries="systemd-boot (permission denied)"`, `system_file_checks=8`, `recovery_guides=7`), and unchanged read-only SHA-256; a separate non-secboot `OVMF_CODE_4M.fd` + `OVMF_VARS_4M.fd` diagnostic omitted `SecureBoot-*`, exited `255` from `mokutil --sb-state`, and reported `secure_boot=unavailable`. **Phase 4 mutating recovery slice (2026-12-28, unit/integration-tested + Ubuntu 24.04 LTS QEMU/KVM Polkit VM verified):** Expanded `OperationRegistry::with_privileged_offline_operations` (`4` → `7` ops) and `with_default_operations` (`8` → `11` ops) with `file.apply_config_edit` (`org.linuxdoctor.agent.storage-recovery`, `Medium`, `EditableConfigId`: `hosts`, `nsswitch_conf`, `resolved_conf`, `ld_so_conf`; excludes `/etc/resolv.conf`, `fstab`, `wireplumber_conf`; `MAX_EDIT_CONTENT_BYTES = 256 KiB`, CAS digest + `os-release` checks, pre-edit backup, `write_safe_file_preserving_stat`), `file.apply_fstab_edit` (`org.linuxdoctor.agent.boot-repair`, `High`, `validate_fstab` + active-`/` mount invariant), and `boot.initramfs.rebuild` (`org.linuxdoctor.agent.boot-repair`, `High`, `NonIdempotent`, `120s` timeout, `MAX_KERNEL_VERSION_LEN = 118`, `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, `MIN_BOOT_FREE_BYTES = 128 MiB`, `/usr/sbin/update-initramfs` and `/usr/bin/dracut`, auto-restore of clobbered prior image on failure, honest `rollback_handle: None` when `had_prior_image == false`, Arch `mkinitcpio` deferred with `CapabilityUnavailable`). Added `ld-backup` `*_with_limit` APIs, `available_bytes_on_dir` (`rustix::fs::fstatvfs`), and `b'+'` in `validate_resource_id`; added `/etc/systemd/resolved.conf` to `ALLOWLISTED_CONFIG_PATHS` and `validate_resolved_conf` in `ld-collectors`; wired async `AgentCore::check_operation_with_preflight` (`TOKEN_TTL = 60s` unchanged) into `AgentDbusInterface::check_operation`; added `DbusAgentClient::connect_system_with_exec_timeout` (`130s` in `ld-app-service`); added runtime `lsinitramfs` (`/usr/bin/lsinitramfs`) and `lsinitrd` (`/usr/bin/lsinitrd`) validation in `crates/ld-operation-registry/src/phase4_ops.rs` (`ALLOWED_BINARIES`, `HostExecutor::run_with_output_limit` with `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB` and `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged, `BoundedReadOutput` raw-byte overflow check, `ensure_inspector_available` precheck, fail-closed auto-restore on missing modules/`fsck`/`etc/mtab` [`etc/mtab` required for `UpdateInitramfs` only], and `verify()` archive inspection, commits `98b9b57` + `2a7a5e9`); and tightened `packaging/systemd/linux-doctor-agent.service` with `DevicePolicy=closed` + `DeviceAllow=block-* r` paired with `PrivateDevices=false` (`CAP_MKNOD` omitted; systemd reports `DeviceAllow=block-* r,char-rtc r` due to `ProtectClock=true`, commit `d9de636`). Verified workspace (`cargo fmt --check` clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, `cargo test --workspace` `401/401` passing across `76` suites [`56` non-doc targets + `20` doc-test targets, `0` failed, `0` ignored]) and live Ubuntu 24.04 LTS QEMU/KVM Polkit VM suites: `M1`–`M6` + systemd hardening PASS (`tests/vm/run_phase4_mutators_vm_tests.sh`, `61s`, kernel `6.8.0-155-generic`, `ELAPSED_MS=12976`, `total_elapsed_ms=19866`, `567` `lsinitramfs` entries / `149` modules / `has_fsck=true` / `has_mtab=true`, `MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M`], `TasksCurrent=4`, exact `0:0:644` + SHA-256 rollbacks, clean `journalctl`), `T1`–`T7` + hardening PASS (`tests/vm/run_polkit_vm_tests.sh`, `34s`, `MemoryCurrent=2510848` [`2.3M`, peak `2.6M`], `TasksCurrent=3`), and `R1`–`R6` + hardening PASS (`tests/vm/run_release_vm_tests.sh`, `53s`, `capabilities=7`, `tcp_udp_sockets=0`). **Remaining:** Fedora/openSUSE `dracut` live VM pass and Arch `mkinitcpio` (`CapabilityUnavailable`) are deferred future plans outside the Ubuntu/Debian v1.0 target scope; kernel downgrade/driver/bootloader mutations, `KernelBootCollector`'s direct `mokutil` fallback execution (bypassed in `U1`/`U2` because `SecureBoot-*` was `644`; covered by direct `mokutil`, Legacy BIOS `Q1`/`Q2`, and non-secboot diagnostic), `efibootmgr_only` fallback under real UEFI without GRUB/`systemd-boot`, and Wayland/high-DPI QA remain pending (X11 AT-SPI `NAV_FOUND=16/16` and 16-screen visual inspection verified).

-   Kernel and boot workflows
-   Driver recovery
-   Filesystem recovery guidance
-   Package downgrade workflows
-   Offline recovery support

### Phase 5 --- Intelligence

> **Implementation progress (2026-12-28, Option A offline knowledge search + deterministic root-cause correlation + deterministic evidence-based recommendations; non-AI side of Phase 5 complete):**
> - **Offline knowledge search (Option A):** Implemented `ld-knowledge::offline_articles` (15 reviewed Phase 2/4 articles covering all 21 real rule IDs), `AppService::search_offline_knowledge` (unifying 7 built-in recovery guides + 15 bundled articles + redacted local findings + unexpired verified `knowledge_cache` rows over existing `migrations/0002_knowledge_cache.sql` `LIKE` search with zero schema migrations and zero new external crates), `KnowledgeSourceKind`/`KnowledgeSearchResultVm`/`KnowledgeSearchResponseVm`, `ld-desktop --search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]` (default `--limit 10`, clamped to `50`), and updated `GlobalSearch.qml` placeholder/`Accessible.description`.
> - **Deterministic root-cause correlation:** Implemented `ld-diagnostics::correlation` (`CORRELATION_ENGINE_MODE = "deterministic_rules_v1"`, `CAUSATION_DISCLAIMER`, `CorrelationRole`/`CorrelationStep`/`CorrelationChain`/`CorrelationReport`, `correlate_findings`, and 6 deterministic rules: `corr.boot.initramfs_dkms_chain`, `corr.packages.dpkg_boot_interruption`, `corr.storage.readonly_service_package_chain`, `corr.memory.pressure_oom_services`, `corr.gpu.driver_display_chain`, `corr.audio.pipewire_alsa_chain`), `AppService::correlate_latest_scan` + redacted `CorrelationRoleVm`/`CorrelationStepVm`/`CorrelationChainVm`/`CorrelationReportVm` on `ScanRunDto.correlations` and `AppSnapshotDto.correlations`, `DesktopShellViewModel.correlations` (preserving 16 canonical screens), and `linux-doctor-desktop --correlate [--db <path>] [--root <path>] [--json]` CLI with zero schema migrations, zero new external crates, and zero privileged operations.
> - **Deterministic evidence-based recommendations:** Implemented private module `crates/ld-app-service/src/recommendations.rs` (`RECOMMENDATIONS_ENGINE_MODE = "deterministic_evidence_links_v1"`, `RECOMMENDATIONS_DISCLAIMER`, `build_recommendations`) linking `15` curated offline articles, `7` recovery guides, and `3` verified unsigned metadata-only catalog playbooks (`audio.restart_pipewire_user_service`, `network.flush_dns_cache`, `system.backup_resolved_config`) to correlation chains and active (`Detected`/`Suspected`) findings. Re-exported `RecommendationCompatibility`, `RecommendationTargetKind`, `RecommendedArticleVm`, `RecommendedGuideVm`, `RecommendedPlaybookVm`, `RecommendationBundleVm`, and `RecommendationsReportVm`; wired `ScanRunDto.recommendations`, `AppSnapshotDto.recommendations`, `AppService::recommend_for_latest_scan`, `DesktopShellViewModel.recommendations` (preserving 16 canonical screens), and `linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]` CLI with zero schema migrations, zero new external crates, zero network I/O, and zero privileged operations (`357/357` workspace tests passing across `54` non-doc targets, `0` failed, `0` ignored; `20` doc-test targets, `0` doc-tests).
> - **Trade-offs & limitations:** Evidence-based recommendations are non-AI deterministic links over offline catalogs and unsigned catalog playbook metadata only (`is_signed: false`; execution requires a verified signature and explicit user approval), never execute automatically, perform no network I/O or privileged ops, and do not prove causation; deterministic correlation never proves causation (`offline_only: true`, hedged hypothesis language, `min` confidence / `max` severity across triggering findings only, safety-guard isolation for `boot.bootloader.write_guard`, `storage.fs.mounted_repair_refused`, `system.memory.snapshot_disclaimer`, and `audio.output.unverified`, non-numeric `memory.oom_killer_events` status limitation e.g. `"tool_missing"`, explicit `/boot` free-space unmeasured limitation when no direct inode/space exhaustion evidence exists, and `Unknown` domain-rule limitations); knowledge search uses substring-only case-insensitive ASCII `LIKE` matching (`"substring_like"`, `offline_only: true`) with no stemming, BM25 ranking, or fuzzy matching; `--db` requires a private subdirectory because `SqliteStorage::open` applies `0o700` to the DB parent directory; optional AI assistant, Wayland/high-DPI QA (X11 AT-SPI `NAV_FOUND=16/16` and 16-screen visual inspection verified), and live TLS HTTP transport remain pending.

-   Root-cause correlation
-   Local knowledge search
-   Optional AI assistant
-   Evidence-based recommendations

### Phase 6 --- Community platform

-   Submission and moderation
-   Sandbox testing
-   Reviewed playbook publishing
-   Compatibility and outcome tracking
-   *Status:* Offline-first `ld-knowledge` client contracts (`ADR-011` `/api/v1` endpoints, `ConsentReceipt`-gated strict redaction payload builder, `SignatureVerifier`/`ContentTrustStore` with pure-Rust `Ed25519SignatureVerifier` and strict RFC 4648 base64 decoding, `KnowledgeCacheStore` mirroring `0002_knowledge_cache.sql` implemented by `SqliteStorage`) are implemented with fail-closed `OfflineTransport` default and empty trust stores failing closed; live TLS HTTP adapter and release signing keys remain pending.

### Phase 7 --- Production maturity

> **Implementation progress (2026-12-28):** Reproducible release bundle/CycloneDX 1.5 SBOM builder (`scripts/build-release-bundles.sh`, invoked by `.github/workflows/release.yml` with `SKIP_BUILD: "1"`), split `.deb` package builder (`scripts/build-deb-packages.sh`), and disposable Ubuntu 24.04 LTS QEMU/KVM release VM suite (`tests/vm/run_release_vm_tests.sh`, `R1`–`R6` PASS in `46s`) are implemented and verified alongside `165/165` workspace tests across `46` targets (`knowledge_and_packaging_tests` `11/11`). Qt 6/QML split `.deb` packaging (`--features ld-desktop/qt`, verified on host Qt 6.10.2 and Noble Qt 6.4.2 VM `R1`–`R6`), full host `cargo test --workspace` (`406/406` across `76` targets on `main` at `44d3566` with `.cargo/config.toml`), and Ubuntu 24.04 CI/release Qt 6 `.deb` jobs (`.github/workflows/ci.yml` `qt-desktop-and-deb`, `.github/workflows/release.yml` `build-qt-deb` with `x86_64-unknown-linux-gnu`-scoped `-C link-arg=-fuse-ld=lld`) are now wired (workflows validated locally for YAML/syntax/contracts; not yet executed on GitHub-hosted runners, `actionlint` unavailable). Live TLS HTTP transport, offline Flatpak Cargo vendoring, real release signing keys, `arm64` Qt `.deb` builds, `dpkg-buildpackage`, native RPM/Arch VM runs (deferred), external security audit, and Wayland/high-DPI QA (X11 AT-SPI `NAV_FOUND=16/16` and 16-screen visual inspection verified) / full screen-reader accessibility review remain pending.

-   Broad compatibility matrix
-   External security audit
-   Accessibility review
-   Release automation
-   Documentation and support processes

## 20. Acceptance Criteria and Definition of Done

A feature is not complete merely because its screen exists. It is
complete only when: - Supported platforms and limitations are
documented. - Detection is tested against representative fixtures and
real systems. - Findings include evidence and provenance. - Repair
operations have validated preconditions. - Privileged actions require
appropriate authorization. - Backup and rollback behavior is documented
and tested where applicable. - Postconditions are verified. - Failures
and cancellations are handled safely. - Sensitive data is minimized and
redacted. - Automated tests and user documentation exist. -
Accessibility requirements are met.

## 21. Product Success Metrics

Measure: - Detection precision and recall by issue category - Percentage
of findings with actionable evidence - Repair success rate by playbook
and platform - Rollback success rate - Repeated-issue rate -
False-positive rate - Time to diagnose - User-reported resolution rate -
Compatibility coverage - Crash-free sessions - Security vulnerabilities
and time to remediation - Community solution review and deprecation time

Do not optimize for the raw number of "issues fixed." A safe refusal to
perform an uncertain or destructive repair is a successful safety
outcome.

## 22. Key Risks and Mitigations

  -----------------------------------------------------------------------
  Risk                                Mitigation
  ----------------------------------- -----------------------------------
  Distribution differences            Versioned adapters and
                                      compatibility declarations

  Privileged agent compromise         Narrow D-Bus API, Polkit, audit,
                                      security review

  Destructive repair                  Preflight, approval, backups,
                                      rollback, exclusion of unsafe
                                      automation

  Incorrect AI advice                 AI limited to evidence
                                      interpretation and approved
                                      playbooks

  Stale community content             Review, versioning, compatibility
                                      checks, deprecation

  Hardware data unavailable           Report capability limitations
                                      clearly

  Interrupted repair                  Durable transaction state and
                                      recovery handling

  Excessive scope                     Phased roadmap and measurable
                                      release gates
  -----------------------------------------------------------------------

## 23. Open Decisions Before Implementation

> **Reconciliation note (2026-12-28):** Decisions #1, #2 (initial CI
> baseline), #3, #4, #5, and #7 (license) are recorded canonically in
> `docs/adr/` (`ADR-001`–`ADR-012`). Items still open before their
> respective phases are noted inline below.

1.  ~~Select the primary GUI framework: Qt 6/QML, GTK 4, or Tauri.~~
    **Decided (2026-12-28, `ADR-006`):** Qt 6/QML with a Rust backend
    bridge (implemented behind optional `qt` Cargo feature in
    `apps/desktop/Cargo.toml` pinning `cxx` `1.0`, `cxx-qt` `0.10.0`,
    `cxx-qt-lib` `0.10.0`, `cxx-qt-build` `0.10.0` against `Qt 6.10.2`,
    static QML module `org.linuxdoctor.desktop` `1.0`,
    `LinuxDoctorBridge` (with monotonic `RequestCounters` ordering and
    dedicated QML UI feedback/layout fixes verified on X11 `DISPLAY=:0`),
    and `apps/desktop` `unsafe_code = "deny"` /
    `#[allow(unsafe_code)]` scoped strictly to `qt_bridge`; default
    headless builds stay Qt-free).
2.  ~~Select the first supported distributions and release versions.~~
    **Decided (2026-12-28, `ADR-012` — updated):** Current v1.0 scope
    targets **Ubuntu and Debian only** (`x86_64`, `systemd`, APT/dpkg,
    `.deb` packaging). All other distributions (Fedora, Rocky Linux,
    AlmaLinux, openSUSE, Arch Linux, derivatives, etc.) and their
    adapters/packaging (`dracut`, `mkinitcpio`, DNF, Zypper, Pacman,
    `.rpm`, `PKGBUILD`) are deferred as future plans.
3.  ~~Decide whether the first release is entirely offline or includes
    optional cloud services.~~ **Decided (2026-12-28, `ADR-012`):**
    Offline-first core for v1; optional cloud/AI adapters in Phases 5–6.
4.  ~~Define the privileged agent boundary and threat model.~~ **Boundary
    decided (2026-12-28, `ADR-002`, `ADR-003`):** `org.linuxdoctor.Agent1`
    D-Bus/systemd-activated agent with Polkit and compiled allowlist.
    Formal threat-model review remains a pre-Phase 3 gate.
5.  ~~Define the repair playbook schema and operation registry.~~
    **Decided (2026-12-28, `ADR-003`, `ADR-007`):** Signed declarative
    YAML playbooks validated against JSON Schema referencing compiled
    operation IDs.
6.  ~~Choose the initial hardware and package-manager adapters.~~
    **Phase 2 scope decided (2026-12-28):** Read-only `sysfs`/`procfs`
    hardware inventory plus allowlisted unprivileged `ProbeRunner`,
    Debian/Ubuntu-only read-only `AptDpkgAdapter` (all other package
    managers explicitly declared via `UnsupportedPackageAdapter`), and
    Option A offline-default `DisabledNetworkProbe` (zero hardcoded
    external probe targets; `allow_network_probes: false` by default).
    DNF/RPM, Pacman, Zypper, and other distro adapters remain deferred
    to future phases.
7.  ~~Decide the licensing model and community governance.~~ **License
    decided (2026-12-28, `ADR-012`):** MIT License (`LICENSE`, Copyright
    (c) 2026 Abdurrahman). Community governance remains open before
    Phase 6.
8.  Establish reference hardware and CI test environments.

## 24. Final Product Principle

Linux Doctor should be a reliable system diagnosis and recovery
platform, not a "magic fixer" that makes unsupported promises.

Its operating principle is:

**Detect with evidence. Explain uncertainty. Repair only within verified
boundaries. Preserve user data. Verify every result. Recover safely when
a repair fails.**
