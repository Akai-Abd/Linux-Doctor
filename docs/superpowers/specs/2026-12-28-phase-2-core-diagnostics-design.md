# Phase 2 Core Diagnostics: Collector/Tool Contracts and Ubuntu/Debian-Only APT/dpkg Boundary

**Date:** 2026-12-28  
**Status:** Implemented (2026-12-28; Option A selected for `DisabledNetworkProbe` default; `217/217` workspace tests passing across `49` non-doc targets, `0` failed, `0` ignored; live Ubuntu 24.04 VM smoke testing for the new read-only APT/systemd/journalctl probes was not executed in this host-only run)  
**Scope:** `ld-domain`, `ld-collectors`, `ld-rules`, `ld-diagnostics`, `ld-app-service`, plus canonical doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, and affected companion specs).  
**Tracks:** Tasks 5 & 6 of `docs/superpowers/plans/2026-12-28-linux-doctor-prd-plan.md` (PRD §5.3, §5.4, §5.5, §5.6, §5.7, §5.8, §5.9, §5.10, §5.13, §6.3; SAD §14).

## 1. Intent and Why

`ld-collectors` currently ships 7 minimal `procfs`/`sysfs`-only collectors (`OsCollector`, `CpuMemoryCollector`, `StorageCollector`, `ServicesCollector`, `AudioCollector`, `GpuCollector`, `NetworkCollector`) wired into `ld-app-service::build_collectors`, with no subprocess probe contract, no `ld-config` redaction dependency, and no `PackageManagerAdapter` implementation.

Phase 2 deepens those collectors and adds `HardwareCollector`, `PackagesCollector`, and deterministic core honesty/safety rules (`ld-rules::core_rules`) so Linux Doctor delivers real Core Diagnostics (PRD §5.3–§5.10, §5.13) on its verified Ubuntu 24.04 baseline — **without** breaking offline-first defaults, widening the privileged root agent boundary, or building untested cross-distro package adapters.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Define a small, reusable, read-only `ProbeRunner` contract inside `ld-collectors` enforcing fixed binary allowlists, zero shell execution, bounded stdout/stderr, hard timeouts with child kill, tool version capture, exit status recording, and `ld_config::redact_text` sanitization.
- Keep partial failures non-fatal: missing optional tools, `permission_denied`, unreadable files, and unsupported probes emit structured `Evidence` records instead of returning `Err(AppError)` (because `ld-diagnostics::run_collectors_bounded` drops all evidence from any collector that returns `Err`).
- Implement `PackageManagerAdapter` (aligned with `Linux-Doctor-SAD.md` §14.1) with **full read-only `inspect_health` and `preview_transaction` for APT/dpkg only** (`ubuntu`, `debian`, `linuxmint`, `pop` family), and explicit capability/unsupported declarations for all other package managers (`Dnf`, `Zypper`, `Pacman`, `Apk`, `Nix`, `Portage`, `Flatpak`, `Snap`, `AppImage`). *(User decision #1: Option A.)*
- Keep **Network Doctor strictly offline by default**: baseline scans inspect only local state (zero outbound packets); active gateway, DNS, and external reachability probes run only behind an explicit `allow_network_probes` opt-in flag (`#[serde(default)]`, default `false`) via an injectable `NetworkProbe` trait. *(User decision #2: Option A.)*
- Deepen Hardware, CPU/Memory, Audio, Storage, Network, Services/Logs, GPU/Display, and Packages collectors plus deterministic honesty/safety rules in `ld-rules/src/core_rules.rs` using existing collector IDs and evidence keys backwards-compatibly.
- Keep Phase 2 execution cleanly structured into two independent tracks matching Tasks 5 and 6 so subagent-driven development can execute them in one pass.

### Non-Goals
- No live package-manager inspection or mutation for DNF/RPM, Pacman, Zypper, APK, Nix, Portage, Flatpak, Snap, or AppImage (explicitly deferred alongside Fedora/Arch VM suites in `205333a`).
- No new D-Bus methods or capability relaxations on `org.linuxdoctor.Agent1` / `apps/privileged-agent`.
- No changes to `ld-operation-registry` or `ld-repair` (already VM-verified).
- No mutating repairs, driver switches, filesystem repairs/formatting/repartitioning/discard/deletion, or unsolicited package changes.
- No SQLite schema migrations (`0001`–`0003` remain untouched).
- No physical RAM stress tests executed automatically (only labeled opt-in metadata/guidance).
- No native Qt 6/QML linking or UI screen redesign beyond preserving existing DTO compatibility (new collectors flow through existing `ScanRunDto` / evidence lists).

### Anti-Goals (Unacceptable Outcomes)
- Returning "healthy" or "no issues found" when evidence is missing, stale, `permission_denied`, or a probe tool is not installed.
- Claiming software memory snapshots prove physical RAM is healthy.
- Claiming audible audio output is verified without an active test or user confirmation.
- Flagging intentionally disabled systemd services as failures.
- Allowing `apt-get`, `dpkg`, or any package command to mutate state or run on a non-Debian/Ubuntu host.
- Emitting LAN, DNS, or external network packets during a default baseline scan (`allow_network_probes == false`).
- Logging or persisting unredacted credentials, proxy URLs with userinfo, device serial numbers, `/home/<user>` paths, or raw oversized command output.
- Using `/bin/sh`, `PATH`-based arbitrary command execution, or `unsafe` code (`unsafe_code = "forbid"`).

## 3. Constraints

- Rust workspace edition `2024`, pinned toolchain `1.95.0`, MSRV `1.89`, `unsafe_code = "forbid"`, `clippy -D warnings`.
- Preserve `ld-domain` runtime dependency isolation (`serde`, `serde_json`, `uuid` only).
- `ld-collectors` may add `ld-config` (redaction only) — it **must not** depend on `ld-operation-registry`, `ld-agent`, `ld-agent-protocol`, `ld-backup`, or `ld-storage`.
- `ld-rules` remains pure and side-effect-free (no OS/process/network dependencies).
- Follow `AGENTS.md` mandatory same-task doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, plus `Linux-Doctor-SAD.md` / `Linux-Doctor-TDD.md` where contracts change).
- Preserve all existing collector IDs (`system.os`, `system.cpu_memory`, `system.storage`, `system.services`, `system.audio`, `system.gpu`, `system.network`) and existing evidence keys consumed by `rules/catalog/*.yaml` and integration tests.

## 4. Approaches Considered

| Approach | Description | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **1. Extend `ld-collectors` in place** | Add `probe.rs`, `hardware.rs`, `cpu_memory.rs`, `audio.rs`, `storage.rs`, `network.rs`, `packages.rs`, `services_logs.rs`, `gpu_display.rs` inside `ld-collectors` (plus `ld-config` dep) and `core_rules.rs` in `ld-rules`. Preserve existing collector names and wiring. | ~120 lines of bounded process-spawn code separate from `ld-operation-registry::DirectHostExecutor`; zero changes to VM-verified privileged repair crate; exact match with `ADR-008` and `SAD §14.1`. | **Selected by user** |
| **2. Extract shared `ld-exec` crate** | Move `HostExecutor`/`DirectHostExecutor` out of `ld-operation-registry` into a new crate shared by collectors and privileged repair ops. | Removes small duplication, but modifies VM-verified repair crate, blurs read-only vs privileged binary allowlists, and adds a crate not in `ADR-008`. | Rejected |
| **3. New `ld-adapters` crate for CLI/APT/journal** | Keep `ld-collectors` strictly `procfs`/`sysfs` file-only and push subprocess/package adapters to a new crate. | Stronger file-only isolation inside `ld-collectors`, but contradicts `ADR-008` and adds extra orchestrator/app-service wiring. | Rejected |

## 5. Detailed Design

### 5.1 Domain & Context Extension (`ld-domain`, `ld-diagnostics`, `ld-collectors`, `ld-app-service`)
- **`ld-domain::ScanRequest`**: add `#[serde(default)] pub allow_network_probes: bool` (default `false`, preserving offline-first deserialization of older JSON payloads). Update existing struct-literal call sites in `ld-app-service` (`run_profile_scan` sets `false`), `ld-diagnostics` tests, `ld-collectors` tests, and `tests/integration/gui_vertical_slice_tests.rs`.
- **`ld-collectors::CollectorContext`**: add `pub allow_network_probes: bool`.
- **`ld-diagnostics::run_collectors_bounded`**: forward `allow_network_probes: request.allow_network_probes` into `CollectorContext`.
- **No change** to `Collector::collect(&self, request: &ScanRequest, context: &CollectorContext)` trait signature.

### 5.2 Read-Only `ProbeRunner` Contract (`crates/ld-collectors/src/probe.rs`)
- `DEFAULT_MAX_PROBE_OUTPUT_BYTES: usize = 64 * 1024` (64 KiB per stream).
- `ProbeStatus` (serialized `snake_case`):
  - `Ok` — exited with code `0`
  - `NonZeroExit` — executed, exited with non-zero code (structured, not necessarily fatal)
  - `ToolMissing` — allowlisted binary path does not exist on disk
  - `PermissionDenied` — binary execution or target read returned `EACCES`/`EPERM`
  - `Unsupported` — feature/probe unsupported on this host or distro
  - `TimedOut` — exceeded deadline; child killed and reaped
  - `Failed` — spawn/IO error or output parse failure
- `ProbeOutput`:
  - `binary: &'static str`
  - `status: ProbeStatus`
  - `exit_code: Option<i32>`
  - `stdout: String` (UTF-8 lossy, capped at `max_bytes`, redacted via `ld_config::redact_text`)
  - `stderr: String` (same capping + redaction)
  - `truncated: bool`
  - `duration_ms: u64`
  - `tool_version: Option<String>` (bounded, redacted single-line version string when available)
  - `reason: Option<String>` (safe redacted explanation when `status != Ok`)
- `ProbeRequest`:
  - `program: &'static str` (must be in `READ_ONLY_ALLOWED_BINARIES`)
  - `args: Vec<String>` (validated to reject `\0` and control chars; passed directly via `Command::new(program).args(&args)` with zero shell)
  - `timeout: Duration`
  - `max_output_bytes: usize`
  - `capture_version_args: Option<&'static [&'static str]>` (optional, bounded short timeout)
- `#[async_trait] pub trait ProbeRunner: Send + Sync`:
  - `async fn run(&self, request: ProbeRequest) -> ProbeOutput;`
  - Rejects any `program` not in `READ_ONLY_ALLOWED_BINARIES` with `ProbeStatus::Unsupported` and reason `"Binary is not in the read-only probe allowlist."` (never spawns).
  - Resolves no `PATH` lookup — only exact absolute paths from `READ_ONLY_ALLOWED_BINARIES`.
- **`SystemProbeRunner`**: production implementation using `tokio::task::spawn_blocking`, `Stdio::null()` stdin, bounded reader threads/loops up to `max_output_bytes + 1` (setting `truncated = true` when exceeded), polling `try_wait()` with `kill()` + `wait()` on deadline expiry. Never panics on missing binaries or malformed UTF-8.
- **Helper `resolve_allowlisted_binary(root: &Path, candidates: &[&'static str]) -> Option<&'static str>`**: picks the first candidate whose `root.join(rel)` exists as a regular file, keeping fixture roots clean and avoiding host leakage during tests.
- **Helper `emit_probe_evidence(...)`**: emits structured `Evidence` with `EvidenceSource::Command`:
  - `probe.<probe_id>.status` (`ProbeStatus` string)
  - `probe.<probe_id>.exit_code` (when `Some`)
  - `probe.<probe_id>.duration_ms`
  - `probe.<probe_id>.truncated`
  - `probe.<probe_id>.tool_version` (when `Some`)
  - `probe.<probe_id>.reason` (when `Some`, `RedactionLevel::Public` after `redact_text`)
- **`READ_ONLY_ALLOWED_BINARIES`** (strictly unprivileged, read-only):
  - Storage/hardware: `"/usr/sbin/smartctl"`, `"/usr/bin/smartctl"`, `"/usr/sbin/nvme"`, `"/usr/bin/nvme"`, `"/usr/bin/lsblk"`
  - Audio: `"/usr/bin/pactl"`, `"/usr/bin/pw-cli"`, `"/usr/bin/aplay"`
  - Services/logs: `"/usr/bin/systemctl"`, `"/usr/bin/journalctl"`
  - GPU/display: `"/usr/bin/vulkaninfo"`, `"/usr/bin/glxinfo"`, `"/usr/bin/xrandr"`
  - Network (local read-only): `"/usr/sbin/ip"`, `"/usr/bin/ip"`, `"/usr/bin/resolvectl"`, `"/usr/bin/nmcli"`, `"/usr/sbin/ufw"`, `"/usr/bin/ufw"`
  - APT/dpkg (strictly read-only/simulate): `"/usr/bin/dpkg"`, `"/usr/bin/dpkg-query"`, `"/usr/bin/apt-cache"`, `"/usr/bin/apt-config"`, `"/usr/bin/apt-get"` (caller enforces `-s` / `--simulate` only — **argument guard inside `ProbeRunner` rejects `/usr/bin/apt-get` unless args contain `-s` or `--simulate`, and rejects `/usr/bin/dpkg` unless args are `--audit` or `-l`/`--list`/`-s`/`--status`**).
  - **Explicitly excluded:** `dnf`, `rpm`, `pacman`, `zypper`, `apk`, `nix`, `emerge`, `flatpak`, `snap`, `appimage*`, `sh`, `bash`, `env`, `sudo`, `pkexec`.

### 5.3 Partial-Failure & Honesty Evidence Convention
- A collector returns `Err(AppError)` only for invalid invocation (`timeout_ms == 0`) or unrecoverable collector-wide failure.
- For individual missing files/tools/permissions inside multi-source collectors, emit explicit `Evidence`:
  - Status vocabulary: `"available"`, `"not_detected"`, `"tool_missing"`, `"permission_denied"`, `"driver_failure_candidate"`, `"hardware_failure"`, `"unsupported"`, `"timed_out"`, `"failed"`.
  - Redaction: mark raw/sensitive local log snippets `RedactionLevel::LocalOnly` (never `Public`); pass all command/journal/config strings through `ld_config::redact_text`.
  - Never fabricate values (`0`, `"ok"`, `"healthy"`) for unreadable or missing metrics.

### 5.4 `PackageManagerAdapter` & Ubuntu/Debian-Only APT/dpkg (`crates/ld-collectors/src/packages.rs`)
Aligned with `Linux-Doctor-SAD.md` §14.1:
- `DEBIAN_FAMILY_IDS: &[&str] = &["ubuntu", "debian", "linuxmint", "pop"];`
- `AdapterMetadata`: `kind: PackageManagerKind`, `supported_distro_ids: &'static [&'static str]`, `implemented: bool`, `supported_diagnostics: &'static [&'static str]`, `known_limitations: &'static [&'static str]`.
- `DetectionResult`: `Detected { version: Option<String> }`, `NotInstalled`, `UnsupportedDistro { detected_id: String }`.
- `PackageHealth`:
  - `kind: PackageManagerKind`
  - `interrupted_transactions: bool`
  - `broken_packages: Vec<String>`
  - `held_packages: Vec<String>`
  - `unmet_dependencies: Vec<String>`
  - `stale_metadata_detected: Option<bool>`
  - `metadata_age_seconds: Option<u64>`
  - `signature_errors: Vec<String>`
  - `repository_warnings: Vec<String>`
  - `downgrade_warnings: Vec<String>`
  - `probe_statuses: Vec<ProbeSummary>`
  - `limitations: Vec<String>`
- `PackageChangeRequest`:
  - `CheckUpgrade`
  - `Install { packages: Vec<String> }`
  - `Remove { packages: Vec<String> }`
  - `RepairBroken`
  - Package name validation: non-empty, length `<= 128`, matches `^[a-z0-9][a-z0-9+.:-]*$` (rejects leading `-` flag injection and shell metacharacters with `ErrorCode::InvalidArgument`).
- `PackageTransactionPreview`:
  - `kind: PackageManagerKind`
  - `supported: bool`
  - `would_install: Vec<String>`
  - `would_upgrade: Vec<String>`
  - `would_remove: Vec<String>`
  - `essential_removal_warning: bool`
  - `summary_redacted: String`
  - `limitations: Vec<String>`
- `#[async_trait] pub trait PackageManagerAdapter: Send + Sync`:
  - `fn kind(&self) -> PackageManagerKind;`
  - `fn metadata(&self) -> AdapterMetadata;`
  - `async fn detect(&self, os: &OsInfo) -> DetectionResult;`
  - `async fn inspect_health(&self, os: &OsInfo) -> Result<PackageHealth, AppError>;`
  - `async fn preview_transaction(&self, os: &OsInfo, request: &PackageChangeRequest) -> Result<PackageTransactionPreview, AppError>;`
- **`AptDpkgAdapter`**:
  - Rejects any `os.id` not in `DEBIAN_FAMILY_IDS` with `ErrorCode::PlatformUnsupported` before running any command or reading `/var/lib/dpkg`.
  - Reads bounded state beneath `root`: `/var/lib/dpkg/updates` (non-empty update journal files signal interrupted transactions), `/var/lib/dpkg/status` (bounded; skipped with limitation note if larger than configured limit — **never** fails silently; parses `Status:` lines for half-installed/half-configured/unpacked/hold states), `/var/lib/apt/lists` mtime (stale metadata if older than `STALE_APT_METADATA_SECONDS = 7 * 86_400`, `None` if unavailable), `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*` (redacted HTTP/unsigned/`trusted=yes` repo warnings, never exposing embedded credentials).
  - Uses `ProbeRunner` for read-only commands when available: `dpkg --audit`, `dpkg-query -W -f=...` (held/broken), `apt-cache policy` / `apt-get -s check` (unmet dependencies & signature/lock warnings), and `apt-get -s` (with `--no-download` where applicable) for `preview_transaction`.
  - Sets `essential_removal_warning = true` if simulated removal references any package flagged `Essential: yes` or matches Debian/Ubuntu essential removal prompt lines (`"Yes, do as I say!"`, `"essential package"`).
- **`UnsupportedPackageAdapter`**:
  - Constructed for `Dnf`, `Zypper`, `Pacman`, `Apk`, `Nix`, `Portage`, `Flatpak`, `Snap`, `AppImage` (`implemented: false`, zero binary execution).
  - `detect()` returns `NotInstalled` or `UnsupportedDistro` (or `Detected { version: None }` strictly from `ld_platform::detect_package_managers` marker presence, while `metadata().implemented == false` and `inspect_health()` / `preview_transaction()` always return `Err(ErrorCode::CapabilityUnavailable)` with an explicit explanation).
- **`PackagesCollector`** (`id = "system.packages"`, `DiagnosticCategory::Packages`):
  - Discovers `OsInfo` via `LinuxPlatformProvider::with_root(...)`, selects `AptDpkgAdapter` for Debian-family hosts, and emits normalized `package.*` evidence plus explicit `package.adapters.unsupported` declarations for all non-APT managers.

### 5.5 Task 5 Collectors & Core Rules
Existing files `crates/ld-collectors/src/lib.rs` and `system_collectors.rs` remain backwards-compatible (re-exporting all existing public types and keeping existing IDs/evidence keys).

- **`hardware.rs` — `HardwareCollector`** (`id = "system.hardware"`, `DiagnosticCategory::System`):
  - Reads bounded sysfs/procfs beneath `root`: motherboard/vendor/BIOS (`/sys/class/dmi/id/{sys_vendor,product_name,board_vendor,board_name,bios_version}` — **explicitly excludes serial numbers, UUIDs, asset tags**), PCI devices (`/sys/bus/pci/devices/*/{vendor,device,class,driver}` symlink basename), USB devices (`/sys/bus/usb/devices/*/{idVendor,idProduct,product}`), battery/power supply (`/sys/class/power_supply/*/{type,status,capacity,cycle_count}`), thermal/fan hwmon sensors (`/sys/class/hwmon/hwmon*/{name,temp*_input,fan*_input}`), and device class presence summaries (audio, net, bluetooth, input, video/camera, display/drm, storage).
  - Distinguishes absent directory (`not_detected`), `EACCES`/`EPERM` (`permission_denied`), unbound PCI/DRM device (`driver_failure_candidate`), and readable state (`available`).
- **`cpu_memory.rs` — `CpuMemoryCollector`** (`id = "system.cpu_memory"`, `DiagnosticCategory::CpuMemory`):
  - Preserves `parse_cpuinfo`, `parse_meminfo`, `CpuInfo`, `MemoryInfo`, and all existing keys (`cpu.model`, `cpu.logical_cores`, `memory.total_bytes`, `memory.available_bytes`, `memory.swap_total_bytes`, `memory.swap_free_bytes`).
  - Adds: `cpu.load_avg_{1m,5m,15m}` (`/proc/loadavg`), `cpu.scaling_governor` & `cpu.freq_khz` (`/sys/devices/system/cpu/cpu0/cpufreq/*`), `cpu.pressure_some_avg10` & `memory.pressure_some_avg10` (`/proc/pressure/{cpu,memory}`), `memory.zram_devices` (`/sys/block/zram*`), `cpu.thermal_throttle_events` (`/sys/devices/system/cpu/cpu*/thermal_throttle/*` where readable), `memory.oom_killer_events` (bounded count only when `journalctl` / `/proc` evidence is readable; `permission_denied` otherwise), and `memory.physical_ram_health_proven = false`.
- **`audio.rs` — `AudioCollector`** (`id = "system.audio"`, `DiagnosticCategory::Audio`):
  - Preserves `audio.alsa_cards_count`.
  - Adds: `audio.alsa_cards` (sanitized card names), `audio.pipewire_available`, `audio.pulseaudio_available`, `audio.default_sink`, `audio.default_sink_muted`, `audio.default_source`, `audio.default_source_muted`, `audio.bluetooth_card_count`, `audio.user_service_states` (via `ProbeRunner` running `pw-cli`/`pactl`/`systemctl --user is-active` when installed), and `audio.audible_output_verified = false`.
- **`storage.rs` — `StorageCollector`** (`id = "system.storage"`, `DiagnosticCategory::Storage`):
  - Preserves `storage.mount_count`, `storage.readonly_mounts`.
  - Adds: `storage.block_devices` (`/sys/block/*` excluding loop/ram, plus optional `lsblk -J -b`), `storage.partitions`, `storage.complex_layouts` (markers for LVM `dm-*`, RAID `/proc/mdstat`, Btrfs `/sys/fs/btrfs`, LUKS/crypt), `storage.inode_usage` (via `df -P -i`? — **no**, `df` is not needed if we use `rustix::fs::statvfs` on safe mountpoints, or wait: avoid adding `rustix` to `ld-collectors` — use `std::fs` + optional `lsblk`, and report `unavailable` cleanly when `statvfs` isn't available without new deps; **builder call:** keep `storage.inodes_status = "unavailable"` unless `statvfs` via existing dep or fixture-injectable provider is used), `storage.smart_status` (`smartctl -H -j` / `nvme smart-log -o json` via `ProbeRunner`, cleanly emitting `tool_missing` or `permission_denied` when unprivileged), `storage.io_error_indicators`, and pure helper `check_filesystem_repair_preconditions(mountpoint, mounts_content) -> FilesystemRepairPrecondition` which **always refuses** online repair for mounted filesystems with explicit backup/imaging guidance.
  - Note: keep `AudioCollector::with_root` and `StorageCollector::with_root` signatures unchanged (existing tests pass) and add `with_probe_runner(...)` constructors so `ld-app-service` and new tests can inject `ProbeRunner`.
- **`crates/ld-rules/src/core_rules.rs`**:
  - Deterministic compiled rules implementing `DiagnosticRule`:
    - `MemorySnapshotDisclaimerRule` — emits `Info` / `NotDetected` disclaimer or attaches limitation confirming software memory snapshots never prove physical RAM health (Wait: keeps findings clean without spamming false alarms: emits `Info`/`ResultStatus::Unknown` limitation only when `memory.physical_ram_health_proven` is evaluated, or `LowAvailableMemoryRule` already has the limitation; specifically tests assert the finding/limitation text forbids claiming RAM is healthy!).
    - `AudioNotVerifiedRule` — when `audio.audible_output_verified == false` or audio cards are missing, ensures explicit limitation that audible output is unverified without test/user confirmation.
    - `MountedFilesystemRepairRefusalRule` — when storage evidence includes a mounted repair request / read-only mount, emits explicit refusal/backup guidance (never suggests formatting/repartitioning/deleting).
    - `DisabledServiceNotFailureRule` — evaluates `service.disabled_units` vs `service.failed_units`, emitting findings **only** for genuinely failed units and never for intentionally disabled units.
    - `PackageHealthRule` — evaluates `package.interrupted_transactions`, `package.broken_packages`, `package.unmet_dependencies`, `package.signature_errors`, `package.stale_metadata_detected`, and emits `Unknown` when distro is unsupported.
    - `StorageHealthRule` — evaluates `storage.readonly_mounts`, `storage.smart_status`, and inode exhaustion evidence, keeping `permission_denied`/`tool_missing` as `ResultStatus::Unknown` (never healthy, never hardware failure).
    - `GpuDriverRule` — evaluates `gpu.unbound_card_count`, `gpu.drivers_bound`, `gpu.vulkan_available`, `gpu.opengl_available` with explicit approval + recovery-guide limitation.

### 5.6 Task 6 Collectors (`network.rs`, `services_logs.rs`, `gpu_display.rs`)
- **`network.rs` — `NetworkCollector`** (`id = "system.network"`, `DiagnosticCategory::Network`):
  - Preserves `network.interface_count`, `network.interfaces`.
  - Local-only baseline (zero outbound packets, always runs): interface operstate/link/MAC-excluded attributes (`/sys/class/net/<iface>/{operstate,speed,carrier,type}`), IPv4 default gateway & route count (`/proc/net/route`), IPv6 route count (`/proc/net/ipv6_route`), `/etc/resolv.conf` nameserver count & redacted servers (`RedactionLevel::LocalOnly`), proxy env var **presence booleans only** (`network.proxy_configured`, never raw URL/credentials), firewall status marker (`ufw status` via `ProbeRunner` if present, or `/sys/module/nftables`), and optional `ip -j addr` / `nmcli -t` (redacted `LocalOnly`).
  - Active layer-separated probes via `#[async_trait] pub trait NetworkProbe: Send + Sync`:
    - `async fn probe_gateway(&self, gateway: &str, timeout: Duration) -> LayerProbeResult`
    - `async fn probe_dns(&self, hostname: &str, timeout: Duration) -> LayerProbeResult`
    - `async fn probe_external(&self, target: &str, timeout: Duration) -> LayerProbeResult`
    - `LayerProbeResult`: `layer` (`"gateway" | "dns" | "external"`), `reachable: bool`, `latency_ms: Option<u64>`, `packet_loss_pct: Option<f32>`, `measurement_context: String`, `error_reason: Option<String>`.
    - Runs **strictly when `context.allow_network_probes == true`**. When `false` (default), emits `network.active_probes_enabled = false`, `network.layer.{gateway,dns,external}.status = "skipped_offline_default"`, and never calls `NetworkProbe`.
    - When `true`, classifies likely fault domain (`local_host`, `router`, `dns_provider`, `isp_or_remote`, `none`) strictly from the three independent layer results (no correlation-as-causation claims).
    - Default production `NetworkProbe`: `DisabledNetworkProbe` (Option A approved by user on 2026-12-28 — no hardcoded external probe targets; active probing runs only when an explicit `NetworkProbe` implementation is injected and `context.allow_network_probes == true`). Never transmits diagnostic data.
- **`services_logs.rs` — `ServicesCollector`** (`id = "system.services"`, `DiagnosticCategory::Services`):
  - Preserves `service.init_system`.
  - Adds: `service.failed_units` (via `systemctl list-units --state=failed --plain --no-legend --no-pager`), `service.disabled_units` (via `systemctl list-unit-files --state=disabled --plain --no-legend --no-pager` — explicitly separated from failures), `service.journal_warnings` (bounded `journalctl --no-pager -n 50 -p warning --output=short-iso`, redacted with `ld_config::redact_text`, `RedactionLevel::LocalOnly`, handling `PermissionDenied` cleanly when unprivileged user lacks `adm`/`systemd-journal`).
- **`gpu_display.rs` — `GpuCollector`** (`id = "system.gpu"`, `DiagnosticCategory::GpuDisplay`):
  - Preserves `gpu.device_count`, `gpu.unbound_card_count`, `gpu.drivers_bound`.
  - Adds: `gpu.devices` (bounded list of `{ card, vendor_id, device_id, driver, pci_class }` from sysfs), `gpu.hybrid_detected` (`device_count >= 2` with distinct vendors), `display.session_type` (`wayland` / `x11` / `unknown` from env markers), `display.connectors` (connected connectors & modes from `/sys/class/drm/card*-*/{status,modes}`), `display.edid_present_count` (bounded check of `edid` file size `>= 128`, never raw dump), `gpu.vulkan_available` (`vulkaninfo --summary`), `gpu.opengl_available` (`glxinfo -B`), `display.xrandr_available` (`xrandr --query`, only when X11 display env present), and `gpu.driver_switch_performed = false`.

### 5.7 Integration (`ld-app-service`)
- `build_collectors(&self)` registers `HardwareCollector` and `PackagesCollector` alongside the 7 existing collectors, passing `Arc<SystemProbeRunner>` for live host root (and a no-op / root-scoped runner for custom fixture roots so tests never hit the developer's host!).
- `build_rules(&categories)` registers the deterministic `core_rules.rs` rules alongside existing compiled and YAML rules.

### 5.8 Backwards Compatibility & Existing Tests
- All existing constructors (`OsCollector::with_root`, `CpuMemoryCollector::with_root`, `StorageCollector::with_root`, `ServicesCollector::with_root`, `AudioCollector::with_root`, `GpuCollector::with_root`, `NetworkCollector::with_root`) remain intact and host-isolated (never spawn host binaries when pointed at a fixture root).
- Existing tests in `ld-collectors`, `ld-rules`, `ld-diagnostics`, and `tests/integration/gui_vertical_slice_tests.rs` continue to pass after adding `allow_network_probes: false` to `ScanRequest` literals.

## 6. What's Left to the Builder

- Exact parsing helpers for `lsblk -J`, `pactl info`/`list`, `pw-cli`, `systemctl list-units`, `dpkg --audit`, `dpkg-query`, `apt-get -s`, `vulkaninfo --summary`, `glxinfo -B`, and `/proc/net/route` hex gateway conversion.
- Exact `STALE_APT_METADATA_SECONDS` (default 7 days), `MAX_JOURNAL_LINES` (default 50), and `MAX_DPKG_STATUS_BYTES` (default 8 MiB) constants.
- Modular split of `system_collectors.rs` vs re-exports as long as all existing public symbols keep their exact paths and signatures.
- Exact fixture files and synthetic test data (no real host serials, IPs, usernames, or secrets).

## 7. Verification Plan

- **Unit & fixture tests (no root, no internet, no host leakage):**
  - `cargo test -p ld-collectors` — `core_collectors_tests.rs` (Task 5 honesty/safety invariants + `ProbeRunner` allowlist/timeout/truncation/redaction tests) and `subsystem_collectors_tests.rs` (Task 6 APT/dpkg-only cross-distro refusal, `apt-get -s` guard, offline network default vs opt-in `NetworkProbe`, disabled vs failed systemd services, GPU/display read-only checks).
  - `cargo test -p ld-rules` — `core_rules.rs` tests covering missing/stale/`permission_denied`/`tool_missing` → `Unknown`, memory disclaimer, audio unverified, mounted FS refusal, disabled service non-failure, APT health & unsupported distro.
  - `cargo test --workspace` — confirms zero regressions across all 46+ targets.
  - `cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check`.
- **Canonical docs update (same task per `AGENTS.md`):**
  - `README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, plus `Linux-Doctor-SAD.md` / `Linux-Doctor-TDD.md` if public contracts (`ScanRequest`, `CollectorContext`, `PackageManagerAdapter`) changed.
- **Note on Ubuntu 24.04 VM verification:** Live read-only APT/dpkg and systemd/journalctl smoke tests can be executed against the existing disposable Ubuntu 24.04 QEMU/KVM harness if needed, without running mutating package commands on the developer host.
