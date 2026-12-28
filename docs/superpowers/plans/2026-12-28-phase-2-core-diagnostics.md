# Phase 2 Core Diagnostics Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Phase 2 Core Diagnostics (`ld-collectors` bounded `ProbeRunner`, deepened Hardware/CPU-Memory/Audio/Storage/Network/Services-Logs/GPU-Display/APT-dpkg collectors, `ld-rules::core_rules`, and `ld-app-service` wiring) with `DisabledNetworkProbe` as the default production `NetworkProbe` (Option A).

**Architecture:** Extend `ld-collectors` in place (adding `ld-config` for redaction only) with a read-only allowlisted `ProbeRunner` separate from `ld-operation-registry::DirectHostExecutor`, an Ubuntu/Debian-only `AptDpkgAdapter` implementing `PackageManagerAdapter`, an offline-first `NetworkProbe` trait defaulting to `DisabledNetworkProbe`, and pure deterministic honesty/safety rules in `ld-rules::core_rules`. Existing collector IDs, evidence keys, and `with_root` constructors remain backwards-compatible and host-isolated during fixture tests.

**Tech Stack:** Rust 1.95.0 (edition 2024, MSRV 1.89), `tokio` (rt/sync/time/macros), `async-trait`, `serde`/`serde_json`, `ld-config::redact_text`, `ld-platform`.

**Spec:** `docs/superpowers/specs/2026-12-28-phase-2-core-diagnostics-design.md`

## Global Constraints

- Rust workspace edition `2024`, pinned toolchain `1.95.0`, MSRV `1.89`, `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy -D warnings`, `clippy::pedantic`.
- Preserve `ld-domain` runtime dependency isolation (`serde`, `serde_json`, `uuid` only).
- `ld-collectors` may add `ld-config` (redaction only) — it **must not** depend on `ld-operation-registry`, `ld-agent`, `ld-agent-protocol`, `ld-backup`, or `ld-storage`.
- `ld-rules` remains pure and side-effect-free (no OS/process/network dependencies).
- No new dependencies added to `Cargo.toml` / `Cargo.lock`.
- No SQLite schema migrations (`0001`–`0003` untouched).
- No changes to `ld-operation-registry`, `ld-repair`, `apps/privileged-agent`, or D-Bus/Polkit contracts.
- Preserve all existing collector IDs (`system.os`, `system.cpu_memory`, `system.storage`, `system.services`, `system.audio`, `system.gpu`, `system.network`) and existing evidence keys consumed by `rules/catalog/*.yaml` and integration tests.
- Preserve all existing `with_root` constructor signatures and guarantee fixture-root runs never spawn live host binaries.
- Never use `/bin/sh`, `bash`, `env`, `sudo`, `pkexec`, `PATH` lookups, or arbitrary command execution.
- `AppService` defaults `NetworkCollector` to `DisabledNetworkProbe` (Option A approved 2026-12-28) with zero hardcoded external probe targets; baseline scans keep `allow_network_probes: false`.
- Partial failures (missing optional tools, `permission_denied`, unreadable files, unsupported probes) emit structured `Evidence` records instead of returning `Err(AppError)` so `run_collectors_bounded` does not drop healthy sibling evidence.
- Redact command/journal/config output via `ld_config::redact_text`; mark sensitive local log/config evidence `RedactionLevel::LocalOnly`.
- Follow `AGENTS.md` mandatory same-task doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, plus `Linux-Doctor-SAD.md` / `Linux-Doctor-TDD.md` where contracts change).

## Review Focus

- **Legacy `ScanRequest` JSON deserialization without `allow_network_probes`:** must deserialize with `allow_network_probes == false` (pinned in Task 1).
- **Read-only `ProbeRunner` argument bypass attempts:** `/usr/bin/apt-get` without `-s`/`--simulate` (or containing mutating flags alongside), `/usr/bin/dpkg` with mutating subcommands (`-i`, `--configure`, `--remove`), leading `\0`/control characters, or non-allowlisted absolute paths must be rejected before spawn (pinned in Task 1).
- **Oversized/hanging probe or `/var/lib/dpkg/status`:** bounded reader stops at `max_output_bytes`, marks `truncated = true`, kills & reaps timed-out children; oversized `dpkg/status` records a limitation instead of failing silently or OOMing (pinned in Tasks 1 and 3).
- **Hardware/network privacy leakage:** `/sys/class/dmi/id` must never read serial numbers, UUIDs, or asset tags; proxy env vars emit presence booleans only (never URLs or credentials); journal warnings and `/etc/resolv.conf` servers are redacted and `RedactionLevel::LocalOnly` (pinned in Tasks 2 and 3).
- **Ambiguous/missing/disabled state dishonesty:** `permission_denied`/`tool_missing` remain `Unknown` (never healthy or hardware failure); disabled systemd units never appear in failed findings; `memory.physical_ram_health_proven == false`, `audio.audible_output_verified == false`, `gpu.driver_switch_performed == false`, and mounted FS repair checks always refuse online repair with backup guidance (pinned in Tasks 2, 3, and 4).

---

### Task 1: Domain `allow_network_probes` Flag and Read-Only `ProbeRunner` Contract

**Files:**
- Modify: `crates/ld-domain/src/scan.rs`
- Modify: `crates/ld-domain/tests/serde_roundtrip.rs`
- Modify: `crates/ld-diagnostics/src/lib.rs`
- Modify: `crates/ld-diagnostics/tests/diagnostics_tests.rs`
- Modify: `crates/ld-collectors/Cargo.toml`
- Modify: `crates/ld-collectors/src/lib.rs`
- Modify: `crates/ld-collectors/tests/cpu_memory_tests.rs`
- Modify: `crates/ld-collectors/tests/system_collectors_tests.rs`
- Modify: `crates/ld-app-service/src/service.rs`
- Modify: `tests/integration/gui_vertical_slice_tests.rs`
- Create: `crates/ld-collectors/src/probe.rs`
- Create: `crates/ld-collectors/tests/probe_runner_tests.rs`

**Interfaces:**
- Consumes: `ld_config::redact_text`, `ld_domain::{Evidence, EvidenceSource, RedactionLevel, ScanId, ScanRequest, UnixMillis}`.
- Produces:
  - `ld_domain::ScanRequest::allow_network_probes: bool` (`#[serde(default)]`, default `false`).
  - `ld_collectors::CollectorContext::allow_network_probes: bool`.
  - `ld_collectors::probe::{DEFAULT_MAX_PROBE_OUTPUT_BYTES, READ_ONLY_ALLOWED_BINARIES, ProbeStatus, ProbeOutput, ProbeRequest, ProbeRunner, SystemProbeRunner, NoopProbeRunner, validate_probe_request, resolve_allowlisted_binary, emit_probe_evidence}`.
  - `ProbeStatus` (`#[serde(rename_all = "snake_case")]`): `Ok`, `NonZeroExit`, `ToolMissing`, `PermissionDenied`, `Unsupported`, `TimedOut`, `Failed` (plus `as_str(&self) -> &'static str`).
  - `READ_ONLY_ALLOWED_BINARIES: &[&str]` containing exactly: `"/usr/sbin/smartctl"`, `"/usr/bin/smartctl"`, `"/usr/sbin/nvme"`, `"/usr/bin/nvme"`, `"/usr/bin/lsblk"`, `"/usr/bin/pactl"`, `"/usr/bin/pw-cli"`, `"/usr/bin/aplay"`, `"/usr/bin/systemctl"`, `"/usr/bin/journalctl"`, `"/usr/bin/vulkaninfo"`, `"/usr/bin/glxinfo"`, `"/usr/bin/xrandr"`, `"/usr/sbin/ip"`, `"/usr/bin/ip"`, `"/usr/bin/resolvectl"`, `"/usr/bin/nmcli"`, `"/usr/sbin/ufw"`, `"/usr/bin/ufw"`, `"/usr/bin/dpkg"`, `"/usr/bin/dpkg-query"`, `"/usr/bin/apt-cache"`, `"/usr/bin/apt-config"`, `"/usr/bin/apt-get"`.
  - `validate_probe_request(request: &ProbeRequest) -> Result<(), String>`: rejects programs outside `READ_ONLY_ALLOWED_BINARIES`; rejects args containing `\0` or ASCII control chars (`c.is_control()`); rejects `/usr/bin/apt-get` unless args contain `"-s"` or `"--simulate"`; rejects `/usr/bin/dpkg` unless args contain `"--audit"`, `"-l"`, `"--list"`, `"-s"`, or `"--status"` and none of `"-i"`, `"--install"`, `"--configure"`, `"-r"`, `"--remove"`, `"-P"`, `"--purge"`, `"--unpack"`.
  - `NoopProbeRunner`: returns `ProbeStatus::ToolMissing` with reason `"Probe execution is disabled for fixture roots."` without spawning any process.
  - `resolve_allowlisted_binary(root: &Path, candidates: &[&'static str]) -> Option<&'static str>`: checks `root.join(candidate.trim_start_matches('/')).is_file()`.
  - `emit_probe_evidence(out: &mut Vec<Evidence>, scan_id: ScanId, collector_id: &str, probe_id: &str, result: &ProbeOutput, observed_at: UnixMillis)`: emits `probe.<probe_id>.{status,exit_code?,duration_ms,truncated,tool_version?,reason?}` with `EvidenceSource::Command` and `RedactionLevel::Public` (values already redacted via `redact_text`).

- [ ] **Step 1: Write failing tests for `allow_network_probes` backward compatibility and `ProbeRunner` safety guards**
  In `crates/ld-domain/tests/serde_roundtrip.rs`, add `scan_request_defaults_allow_network_probes_to_false` deserializing a JSON object without `allow_network_probes`.
  In `crates/ld-collectors/tests/probe_runner_tests.rs`, add tests covering:
  - rejecting non-allowlisted binaries (`/bin/sh`, `/usr/bin/dnf`, `/usr/bin/pacman`, `/usr/bin/sudo`, `ls`);
  - rejecting `\0` and `\n` control characters in args;
  - rejecting `/usr/bin/apt-get install vim` (missing `-s`/`--simulate`) and allowing `/usr/bin/apt-get -s check`;
  - rejecting `/usr/bin/dpkg --configure -a` and allowing `/usr/bin/dpkg --audit`;
  - `NoopProbeRunner` returning `ProbeStatus::ToolMissing` without spawning;
  - `SystemProbeRunner` returning `ProbeStatus::ToolMissing` for absent allowlisted binary (wait: only if absent, or use `resolve_allowlisted_binary` with temp root to stay host-independent);
  - `resolve_allowlisted_binary` selecting the first candidate present beneath a temp root;
  - `emit_probe_evidence` emitting `probe.<id>.*` keys with `EvidenceSource::Command` and redacted `reason`;
  - bounded reader helper `read_stream_bounded` setting `truncated = true` when input exceeds `max_bytes` and redacting secrets/home paths/IPs via `ld_config::redact_text`;
  - timeout helper killing & reaping a sleeping child cleanly (or direct unit test of `run_command_with_timeout` helper on `/bin/sleep`? Wait: never expose non-allowlisted binary in `READ_ONLY_ALLOWED_BINARIES` — make `run_command_bounded` a `#[cfg(test)]`-accessible internal helper so timeout + kill + truncation + `NonZeroExit` + `PermissionDenied` are deterministically tested without widening the production allowlist!).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-domain --test serde_roundtrip && cargo test -p ld-collectors --test probe_runner_tests`
  Expected: FAIL (field and module missing).
- [ ] **Step 3: Implement `allow_network_probes` across crates and `crates/ld-collectors/src/probe.rs`**
  Add `ld-config.workspace = true` to `crates/ld-collectors/Cargo.toml`.
  Add `#[serde(default)] pub allow_network_probes: bool` to `ScanRequest` and update all existing `ScanRequest { ... }` literals to set `allow_network_probes: false`.
  Forward `allow_network_probes: request.allow_network_probes` in `ld-diagnostics::run_collectors_bounded`.
  Add `pub allow_network_probes: bool` to `CollectorContext` and update existing `CollectorContext { ... }` literals in tests.
  Implement `probe.rs` using `std::process::Command` with `Stdio::null()` stdin inside `tokio::task::spawn_blocking`, bounded reader threads capped at `max_output_bytes + 1` (preventing pipe deadlock and unbounded memory), polling `try_wait()` until `request.timeout` then `kill()` + `wait()`, single-line redacted `tool_version` capture (bounded short timeout, e.g., 2s), and `ld_config::redact_text` on `stdout`, `stderr`, `tool_version`, and `reason`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-domain -p ld-collectors -p ld-diagnostics && cargo clippy -p ld-domain -p ld-collectors -p ld-diagnostics --all-targets -- -D warnings`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add Cargo.toml crates/ld-domain crates/ld-diagnostics crates/ld-collectors crates/ld-app-service tests/integration/gui_vertical_slice_tests.rs && git commit -m "feat: add offline-default allow_network_probes flag and read-only ProbeRunner"`

---

### Task 2: Hardware, CPU/Memory, Audio, and Storage Collectors

**Files:**
- Create: `crates/ld-collectors/src/hardware.rs`
- Create: `crates/ld-collectors/src/cpu_memory.rs`
- Create: `crates/ld-collectors/src/audio.rs`
- Create: `crates/ld-collectors/src/storage.rs`
- Modify: `crates/ld-collectors/src/lib.rs`
- Modify: `crates/ld-collectors/src/system_collectors.rs`
- Create: `crates/ld-collectors/tests/core_collectors_tests.rs`

**Interfaces:**
- Consumes: Task 1 `probe::{ProbeRequest, ProbeRunner, ProbeStatus, NoopProbeRunner, emit_probe_evidence, resolve_allowlisted_binary}`, `Collector`, `CollectorContext`, `ld_platform::read_bounded_file`, `ld_config::redact_text`.
- Produces:
  - `ld_collectors::hardware::HardwareCollector` (`id = "system.hardware"`, `DiagnosticCategory::System`, `new()`, `with_root(root, max_file_bytes)`).
  - `ld_collectors::cpu_memory::{CpuMemoryCollector, CpuInfo, MemoryInfo, parse_cpuinfo, parse_meminfo}` (re-exported from `ld_collectors` root; adds `with_probe_runner(root, max_file_bytes, runner)`).
  - `ld_collectors::audio::AudioCollector` (re-exported from `ld_collectors` root and `system_collectors`; preserves `new()` and `with_root(root, max_file_bytes)` using `NoopProbeRunner`, adds `with_probe_runner(root, max_file_bytes, runner)`).
  - `ld_collectors::storage::{StorageCollector, FilesystemRepairPrecondition, check_filesystem_repair_preconditions}` (`StorageCollector` re-exported from `ld_collectors` root and `system_collectors`; preserves `new()` and `with_root(root, max_file_bytes)` using `NoopProbeRunner`, adds `with_probe_runner(root, max_file_bytes, runner)`).
  - Exact `FilesystemRepairPrecondition` enum: `RefusedMounted { mountpoint: String, fstype: String, guidance: String }`, `NotMounted { guidance: String }`, `Unknown { reason: String }`.

- [ ] **Step 1: Write failing fixture tests in `crates/ld-collectors/tests/core_collectors_tests.rs`**
  Cover:
  - `HardwareCollector`: DMI reads `sys_vendor`, `product_name`, `board_vendor`, `board_name`, `bios_version` and **never** emits `product_serial`, `product_uuid`, `board_serial`, or `chassis_asset_tag` even when those files exist; PCI unbound device flagged as driver-failure candidate (`hardware.pci.unbound_devices`); USB, battery (`power_supply`), hwmon temp/fan sensors, device class presence summary; absent dir → `"not_detected"`, `0o000` (skip if running as root) → `"permission_denied"`.
  - `CpuMemoryCollector`: preserves existing keys (`cpu.model`, `cpu.logical_cores`, `memory.total_bytes`, `memory.available_bytes`, `memory.swap_total_bytes`, `memory.swap_free_bytes`); adds `cpu.load_avg_{1m,5m,15m}`, `cpu.scaling_governor`, `cpu.freq_khz`, `cpu.pressure_some_avg10`, `memory.pressure_some_avg10`, `memory.zram_devices`, `cpu.thermal_throttle_events`, `memory.oom_killer_events` (status/count via bounded runner or `"permission_denied"`), `memory.physical_ram_health_proven == false`, and `memory.stress_test_opt_in_only == true`.
  - `AudioCollector`: preserves `audio.alsa_cards_count`; adds sanitized `audio.alsa_cards`, `audio.pipewire_available`, `audio.pulseaudio_available`, `audio.default_sink`, `audio.default_sink_muted`, `audio.default_source`, `audio.default_source_muted`, `audio.bluetooth_card_count`, `audio.user_service_states`, and `audio.audible_output_verified == false`; mock `ProbeRunner` returning `pactl`/`pw-cli`/`systemctl` outputs; partial failure (`ToolMissing`/`PermissionDenied`) does not fail collector. Note: verify existing test `absent_audio_or_gpu_reports_error_instead_of_fake_data` still passes! Wait — read Task 2 note carefully: `system_collectors_tests.rs` currently asserts `AudioCollector::with_root(&empty_root)` returns `Err(ErrorCode::NotFound)`. Keep that exact behavior when `proc/asound/cards` is missing so existing test stays green, OR wait: check spec §2 ("missing optional tools, `permission_denied`, unreadable files, and unsupported probes emit structured `Evidence` records instead of returning `Err(AppError)`") vs §5.8 ("Existing tests in `ld-collectors`... continue to pass"). Ruling: keep `AudioCollector`'s existing `NotFound` error when `proc/asound/cards` itself is absent (preserving `absent_audio_or_gpu_reports_error_instead_of_fake_data`), while all optional probes (`pactl`, `pw-cli`, `aplay`, `systemctl --user`) and secondary files emit non-fatal `Evidence` records! Same for `GpuCollector` when `sys/class/drm` is absent (`CapabilityUnavailable`). Record this ruling in the ledger!
  - `StorageCollector`: preserves `storage.mount_count`, `storage.readonly_mounts`; adds `storage.block_devices` (excluding `loop*`/`ram*`), `storage.partitions`, `storage.complex_layouts` (LVM `dm-*`, RAID `/proc/mdstat`, Btrfs `/sys/fs/btrfs`, LUKS/crypt), `storage.inodes_status = "unavailable"`, `storage.smart_status` (mock `smartctl -H -j` / `nvme smart-log -o json`, plus `tool_missing`/`permission_denied` non-fatal), `storage.io_error_indicators`, and `check_filesystem_repair_preconditions("/mnt/data", mounts)` returning `RefusedMounted` with backup/imaging guidance and never suggesting format/repartition/discard/delete.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test core_collectors_tests`
  Expected: FAIL (modules missing).
- [ ] **Step 3: Implement `hardware.rs`, `cpu_memory.rs`, `audio.rs`, `storage.rs` and update `lib.rs` / `system_collectors.rs`**
  Keep `CpuMemoryCollector::new()` using `SystemProbeRunner` and `with_root` using `NoopProbeRunner` (same for `AudioCollector` and `StorageCollector`). Note: `CpuMemoryCollector::collect` must preserve `memory.physical_ram_health_proven = false` and `cpu_memory_tests.rs` assertions (`RedactionLevel::Public`, `EvidenceSource::Procfs` — keep `Procfs` for existing procfs keys and `Command` for probe evidence, and only emit `all` check? WAIT: `cpu_memory_tests.rs` lines 129-135 assert ALL evidence returned by `CpuMemoryCollector::with_root` has `source == EvidenceSource::Procfs && redaction == RedactionLevel::Public`! Great catch! Ensure `CpuMemoryCollector::with_root` emits `EvidenceSource::Procfs` for all records when using `NoopProbeRunner`, and don't emit `Command` probe evidence when no probe was actually invoked (or check `system_collectors` too)). That avoids breaking `cpu_memory_tests.rs` cleanly!
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors && cargo clippy -p ld-collectors --all-targets -- -D warnings`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors && git commit -m "feat: add hardware, CPU/memory, audio, and storage diagnostics"`

---

### Task 3: Network (`DisabledNetworkProbe`), APT/dpkg-Only Package Adapter, Services/Logs, and GPU/Display Collectors

**Files:**
- Create: `crates/ld-collectors/src/network.rs`
- Create: `crates/ld-collectors/src/packages.rs`
- Create: `crates/ld-collectors/src/services_logs.rs`
- Create: `crates/ld-collectors/src/gpu_display.rs`
- Modify: `crates/ld-collectors/src/lib.rs`
- Modify: `crates/ld-collectors/src/system_collectors.rs`
- Create: `crates/ld-collectors/tests/subsystem_collectors_tests.rs`

**Interfaces:**
- Consumes: Task 1 `probe::*`, `Collector`, `CollectorContext`, `ld_platform::{LinuxPlatformProvider, PlatformProvider, detect_init_system, detect_package_managers, read_bounded_file}`, `ld_config::redact_text`, `ld_domain::{OsInfo, PackageManagerKind}`.
- Produces:
  - `ld_collectors::network::{NetworkCollector, NetworkProbe, DisabledNetworkProbe, LayerProbeResult, NetworkFaultDomain, classify_fault_domain}` (`NetworkCollector` re-exported from root and `system_collectors`; preserves `new()` and `with_root(root, max_file_bytes)` defaulting to `DisabledNetworkProbe` + `NoopProbeRunner`; adds `with_probes(root, max_file_bytes, runner, network_probe)`).
  - `NetworkProbe`: `probe_gateway(&self, gateway: &str, timeout: Duration) -> LayerProbeResult`, `probe_dns(&self, hostname: &str, timeout: Duration) -> LayerProbeResult`, `probe_external(&self, target: &str, timeout: Duration) -> LayerProbeResult`.
  - `NetworkFaultDomain` (`snake_case`): `None`, `LocalHost`, `Router`, `DnsProvider`, `IspOrRemote`, `Unknown`.
  - `classify_fault_domain(gateway: Option<&LayerProbeResult>, dns: Option<&LayerProbeResult>, external: Option<&LayerProbeResult>) -> NetworkFaultDomain`.
  - `ld_collectors::packages::{DEBIAN_FAMILY_IDS, STALE_APT_METADATA_SECONDS, MAX_DPKG_STATUS_BYTES, AdapterMetadata, DetectionResult, PackageHealth, PackageChangeRequest, PackageTransactionPreview, ProbeSummary, PackageManagerAdapter, AptDpkgAdapter, UnsupportedPackageAdapter, PackagesCollector, validate_package_name, build_unsupported_adapters}` (`PackagesCollector` has `id = "system.packages"`, `DiagnosticCategory::Packages`).
  - `ld_collectors::services_logs::{ServicesCollector, MAX_JOURNAL_LINES}` (re-exported from root and `system_collectors`; preserves `new()` and `with_root(root)` using `NoopProbeRunner`, adds `with_probe_runner(root, runner)`).
  - `ld_collectors::gpu_display::GpuCollector` (re-exported from root and `system_collectors`; preserves `new()` and `with_root(root, max_file_bytes)` using `NoopProbeRunner`, adds `with_probe_runner(root, max_file_bytes, runner)`).

- [ ] **Step 1: Write failing tests in `crates/ld-collectors/tests/subsystem_collectors_tests.rs`**
  Cover:
  - `NetworkCollector`:
    - When `context.allow_network_probes == false`, emits `network.active_probes_enabled = false`, `network.layer.{gateway,dns,external}.status = "skipped_offline_default"`, and asserts mock `NetworkProbe` call counter is `0`.
    - When `context.allow_network_probes == true` with mock `NetworkProbe`, probes gateway, DNS, and external independently, records latency/packet-loss/measurement_context, and verifies `classify_fault_domain` for all 5 cases (`Router`, `DnsProvider`, `IspOrRemote`, `None`, `Unknown`).
    - With `DisabledNetworkProbe` and `allow_network_probes == true`, emits `skipped_disabled` / `Unknown` without panicking or hitting any network.
    - Proxy env vars (tested via injected proxy-env map or helper `detect_proxy_env`) emit `network.proxy_configured` boolean only — never raw URLs or credentials.
    - `/etc/resolv.conf` nameservers are redacted and marked `RedactionLevel::LocalOnly`.
    - `/proc/net/route` hex gateway parsing (little-endian `0101A8C0` → `192.168.1.1`) works cleanly.
    - Preserves `network.interface_count`, `network.interfaces`.
  - `packages`:
    - `validate_package_name` accepts `"curl"`, `"libssl3t64"`, `"g++-13"`, `"libc6:amd64"`, rejects `""`, `"-y"`, `"foo;rm"`, `"foo bar"`, and length `> 128`.
    - `AptDpkgAdapter` refuses `fedora`, `arch`, `opensuse-tumbleweed`, `alpine`, `unknown` with `ErrorCode::PlatformUnsupported` before running any probe or reading `/var/lib/dpkg`.
    - `AptDpkgAdapter` on `ubuntu` detects interrupted transactions from non-empty `/var/lib/dpkg/updates/*`, half-installed/held packages from `/var/lib/dpkg/status`, stale metadata (> 7 days), HTTP/unsigned/`trusted=yes` redacted repo warnings (no embedded credentials leaked), oversized `dpkg/status` limitation note (no silent drop, no OOM), and `essential_removal_warning = true` on `Essential: yes` simulated removal.
    - `AptDpkgAdapter::preview_transaction` runs only `apt-get -s` (verified via recording mock `ProbeRunner`).
    - `UnsupportedPackageAdapter` covers all 9 non-APT managers (`Dnf`, `Zypper`, `Pacman`, `Apk`, `Nix`, `Portage`, `Flatpak`, `Snap`, `AppImage`) with `implemented == false` and returns `ErrorCode::CapabilityUnavailable` on `inspect_health` and `preview_transaction`.
    - `PackagesCollector` emits normalized `package.*` evidence and `package.adapters.unsupported`.
  - `ServicesCollector`:
    - Preserves `service.init_system`.
    - Separates `service.failed_units` from `service.disabled_units` (intentionally disabled units never appear in `service.failed_units`).
    - Collects bounded `service.journal_warnings` (capped at `MAX_JOURNAL_LINES = 50`), redacted with `ld_config::redact_text`, `RedactionLevel::LocalOnly`, and handles `PermissionDenied` cleanly as non-fatal evidence (`service.journal_status = "permission_denied"`).
  - `GpuCollector`:
    - Preserves `gpu.device_count`, `gpu.unbound_card_count`, `gpu.drivers_bound`, and `CapabilityUnavailable` when `sys/class/drm` is absent.
    - Emits `gpu.devices`, `gpu.hybrid_detected` (`true` when `>= 2` distinct vendors), `display.session_type`, `display.connectors`, `display.edid_present_count` (never raw EDID bytes), `gpu.vulkan_available`, `gpu.opengl_available`, `display.xrandr_available`, and `gpu.driver_switch_performed == false`.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test subsystem_collectors_tests`
  Expected: FAIL (modules missing).
- [ ] **Step 3: Implement `network.rs`, `packages.rs`, `services_logs.rs`, `gpu_display.rs` and update `lib.rs` / `system_collectors.rs`**
  Keep `NetworkCollector::with_root` emitting only `EvidenceSource::Procfs` for local procfs keys and no outbound probes (`DisabledNetworkProbe`), and `ServicesCollector::with_root` / `GpuCollector::with_root` using `NoopProbeRunner`. Ensure `NetworkCollector` redacts `/etc/resolv.conf` lines with `ld_config::redact_text` and tags them `RedactionLevel::LocalOnly`, and never emits raw MAC addresses in `Public` evidence.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors && cargo clippy -p ld-collectors --all-targets -- -D warnings`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors && git commit -m "feat: add network, APT/dpkg package, service/log, and GPU/display diagnostics"`

---

### Task 4: Deterministic Core Honesty & Safety Rules (`ld-rules::core_rules`)

**Files:**
- Create: `crates/ld-rules/src/core_rules.rs`
- Modify: `crates/ld-rules/src/lib.rs`
- Create: `crates/ld-rules/tests/core_rules_tests.rs`

**Interfaces:**
- Consumes: `ld_rules::{DiagnosticRule, RuleContext, is_fresh, deduplication_key, latest_evidence, unknown_finding, MEMORY_SAMPLE_MAX_AGE_MS}`, `ld_domain::{Evidence, Finding, FindingStatus, ResultStatus, Severity, Confidence}`.
- Produces in `ld_rules::core_rules` (also re-exported from `ld_rules`):
  - `MemorySnapshotDisclaimerRule` (`id = "system.memory.snapshot_disclaimer"`)
  - `AudioNotVerifiedRule` (`id = "audio.output.unverified"`)
  - `MountedFilesystemRepairRefusalRule` (`id = "storage.fs.mounted_repair_refused"`)
  - `DisabledServiceNotFailureRule` (`id = "services.systemd.failed_units"`)
  - `PackageHealthRule` (`id = "packages.apt.health"`)
  - `StorageHealthRule` (`id = "storage.health.summary"`)
  - `GpuDriverRule` (`id = "gpu.driver.status"`)
  - `core_rules_for_category(category: DiagnosticCategory) -> Vec<Arc<dyn DiagnosticRule>>` (helper or individual constructors so `ld-app-service` can wire cleanly).

- [ ] **Step 1: Write failing tests in `crates/ld-rules/tests/core_rules_tests.rs`**
  Cover:
  - `MemorySnapshotDisclaimerRule`: when `memory.physical_ram_health_proven == false`, emits `Info` / `Unknown` disclaimer explicitly stating a software memory snapshot never proves physical RAM health; missing evidence → `Unknown`.
  - `AudioNotVerifiedRule`: when `audio.audible_output_verified == false`, emits `Info` / `Unknown` limitation stating audible output is unverified without active test or user confirmation.
  - `MountedFilesystemRepairRefusalRule`: when `storage.readonly_mounts` is non-empty or `storage.repair_requested_on_mounted == true`, emits finding refusing online repair with backup/imaging guidance and never mentioning formatting/repartitioning/discarding/deleting; empty → no findings.
  - `DisabledServiceNotFailureRule`: `service.disabled_units = ["cups.service"]` and `service.failed_units = []` produces **zero** findings; `service.failed_units = ["foo.service"]` emits `Detected` finding referencing only `foo.service` (not `cups.service`). Missing `service.failed_units` → `Unknown`.
  - `PackageHealthRule`: unsupported distro (`package.adapter_supported == false`) → `Unknown` (never healthy); interrupted transactions / broken packages / unmet dependencies / signature errors → `Detected` findings with appropriate severities; stale metadata → `Medium`/`Low` warning; clean fresh APT evidence → no findings.
  - `StorageHealthRule`: `storage.smart_status = "permission_denied"` or `"tool_missing"` → `Unknown` (never healthy, never hardware failure); `storage.smart_status = "hardware_failure"` → `High` `Detected`.
  - `GpuDriverRule`: `gpu.unbound_card_count > 0` emits finding with explicit approval + recovery-guide limitation (`limitations` contains `"approval"` and `"recovery"`). `gpu.vulkan_available == "tool_missing"` → `Unknown` (never healthy).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-rules --test core_rules_tests`
  Expected: FAIL (module missing).
- [ ] **Step 3: Implement `crates/ld-rules/src/core_rules.rs` and export from `crates/ld-rules/src/lib.rs`**
  Note: `ld-rules` must remain pure and side-effect-free (no OS/process/network imports). Keep `deduplication_key` unique per rule + scope so findings never collide across rules in `ld-diagnostics::deduplicate_findings`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-rules && cargo clippy -p ld-rules --all-targets -- -D warnings`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-rules && git commit -m "feat: add deterministic Phase 2 honesty and safety rules"`

---

### Task 5: `AppService` Wiring, Integration Verification, and Canonical Docs

**Files:**
- Modify: `crates/ld-app-service/src/service.rs`
- Modify: `tests/integration/gui_vertical_slice_tests.rs`
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `Linux-Doctor-SAD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `docs/superpowers/specs/2026-12-28-phase-2-core-diagnostics-design.md`

**Interfaces:**
- Consumes: Tasks 1–4 (`HardwareCollector`, `PackagesCollector`, `CpuMemoryCollector`, `AudioCollector`, `StorageCollector`, `ServicesCollector`, `GpuCollector`, `NetworkCollector`, `SystemProbeRunner`, `NoopProbeRunner`, `DisabledNetworkProbe`, `ld_rules::core_rules`).
- Produces:
  - `AppService::build_collectors(&self)` registers all 9 collectors (`system.os`, `system.hardware`, `system.cpu_memory`, `system.storage`, `system.services`, `system.audio`, `system.gpu`, `system.network`, `system.packages`). Uses `SystemProbeRunner` only when `self.root == Path::new("/")`, and `NoopProbeRunner` for any custom fixture root. Always uses `DisabledNetworkProbe` (Option A).
  - `AppService::build_rules(&categories)` registers `ld_rules::core_rules` rules alongside existing compiled and YAML rules.

- [ ] **Step 1: Write failing integration test(s) in `tests/integration/gui_vertical_slice_tests.rs`**
  Add a test verifying that a `ScanProfile::FullReadOnly` scan on a synthetic Ubuntu 24.04 fixture root:
  - schedules and completes all 9 collectors (`system.hardware` and `system.packages` present in stored evidence);
  - keeps `allow_network_probes == false` (`network.active_probes_enabled == false`, `network.layer.gateway.status == "skipped_offline_default"`) and never spawns host binaries;
  - emits `memory.physical_ram_health_proven == false`, `audio.audible_output_verified == false`, `gpu.driver_switch_performed == false`, and `package.adapters.unsupported`;
  - runs `core_rules` cleanly without dropping findings or triggering false failures for disabled systemd units.
- [ ] **Step 2: Run integration test to verify failure**
  Run: `cargo test -p ld-app-service --test gui_vertical_slice_tests phase_2`
  Expected: FAIL (`system.hardware` / `system.packages` not registered yet).
- [ ] **Step 3: Wire `AppService::build_collectors` and `AppService::build_rules` in `crates/ld-app-service/src/service.rs`**
  Update existing integration test assertions ONLY if collector count changed (e.g., if an existing test asserts exact collector count `7` — check first and update honestly!).
- [ ] **Step 4: Update canonical documentation in the same task (`AGENTS.md` mandatory rule)**
  Update proportional sections of:
  - `README.md` (9 collectors, `ProbeRunner`, Ubuntu/Debian-only APT/dpkg adapter, offline-default `DisabledNetworkProbe`, updated verified test counts);
  - `Linux-Doctor-PRD.md` (§5.3–§5.10, §5.13, §19 Phase 2 status, Option A `DisabledNetworkProbe` and APT/dpkg-only scope decisions);
  - `CHANGELOG.md` (`[Unreleased]` section);
  - `Linux-Doctor-SAD.md` (§14.1 `PackageManagerAdapter`, `ProbeRunner` boundary, `DisabledNetworkProbe`);
  - `Linux-Doctor-TDD.md` (`ScanRequest::allow_network_probes`, `CollectorContext::allow_network_probes`, collector & core rule contracts);
  - `docs/superpowers/specs/2026-12-28-phase-2-core-diagnostics-design.md` (status Implemented).
- [ ] **Step 5: Run full verification suite**
  Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check`
  Expected: PASS (zero errors, zero clippy warnings, formatted cleanly).
- [ ] **Step 6: Commit**
  `git add crates/ld-app-service tests/integration/gui_vertical_slice_tests.rs README.md Linux-Doctor-PRD.md CHANGELOG.md Linux-Doctor-SAD.md Linux-Doctor-TDD.md docs/superpowers/specs/2026-12-28-phase-2-core-diagnostics-design.md && git commit -m "feat: wire Phase 2 core diagnostics into AppService and sync canonical docs"`
