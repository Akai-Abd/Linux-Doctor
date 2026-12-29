# Backend & Data-Wiring Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix six backend/data-wiring defects with minimal churn: expose `Packages`/`BootKernel` in `available_categories`, project `system.hardware` evidence into `HardwareScreenDto`, replace hardcoded `MetricDisplay::unavailable(...)` fields in `screens.rs` with real collected metrics, emit canonical `service.user.pipewire.active` and `network.dns.status` keys matching signed playbooks/rules, parse `smartctl -j` stdout error messages in `storage.rs`, and walk parent PCI directories in `gpu_display.rs` when `cardN/device` lacks PCI attributes.

**Architecture:** Fix collectors in place without changing signed YAML playbooks, `ld-domain`, DTO schemas, or QML files. Add thin, `RedactionLevel::Public`-gated projection helpers in `crates/ld-app-service/src/screens.rs` so existing DTOs and QML pages immediately render real collected values with honest fallback reasons when evidence is absent, non-public, or denied.

**Tech Stack:** Rust workspace (`ld-collectors`, `ld-app-service`), `tokio`, `serde_json`, `cargo test` / `cargo clippy`.

**Spec:** No separate spec document (targeted bug-fix slice from verified codebase gaps against `TDD §6.2`, `rules/catalog/audio.pipewire.user_service_inactive.yaml`, `playbooks/catalog/audio.restart_pipewire_user_service.yaml`, and `playbooks/catalog/network.flush_dns_cache.yaml`).

## Global Constraints

- Target **Ubuntu and Debian only** (`x86_64`, `systemd`, APT/dpkg).
- Rust workspace lints: `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::pedantic = "warn"`.
- `ld-domain` isolation (`ADR-008` / `ADR-009`): do not modify `ld-domain` or add workspace dependencies.
- **Do not edit signed YAML playbooks** under `playbooks/catalog/` (would invalidate `release-2027-01` Ed25519 signatures).
- **Do not modify DTO structs (`dto.rs`) or QML files (`apps/desktop/qml/`):** existing field names and shapes already cover all six fixes.
- Keep diffs surgical; follow `AGENTS.md` proportional doc rule (add one `[Unreleased]` bullet to `CHANGELOG.md` only if completing the user-visible fix slice; do not edit `PRD`/`SRS`/`SAD`/`TDD`).
- Never leak `LocalOnly`/`Sensitive` evidence or unredacted paths/IPs/MACs/secrets into screen DTOs; never report blind spots (`permission_denied`, `tool_missing`, `timed_out`) as healthy or inactive.

## Review Focus

1. **Non-public (`LocalOnly`/`Sensitive`) evidence in `screens.rs`:** Every new projection helper (`build_hardware`, `map_pressure_indicator`, `map_display_topology`, `map_smart_status`, `map_route_table`, `map_dns_status`, `map_broken_dependency_status`, `map_audio_server_status`) must skip non-`Public` records and pass displayed strings through `redact_text`.
2. **Audio user-service blind spots:** When `systemctl --user is-active` returns `permission_denied`, `tool_missing`, `timed_out`, `unavailable`, or omits `pipewire`, `AudioCollector` must **not** emit `service.user.pipewire.active = false` (which would trigger a false-positive `audio.pipewire.user_service_inactive` finding), and `build_audio` must return `MetricDisplay::unavailable(...)` with an honest reason.
3. **`smartctl -H -j` stdout error payloads:** When `smartctl` exits non-zero with empty `stderr` and writes `{"smartctl":{"messages":[{"string":"...Permission denied","severity":"error"}]}}` to `stdout` (or wraps JSON with stray prefix/suffix lines), `classify_smart_output` must report `"permission_denied"` rather than `"failed"`, while still returning `"hardware_failure"` when `smart_status.passed == false`.
4. **DRM `cardN/device` symlink containment:** `resolve_pci_attr_dir` must canonicalize both `root` and `device_dir`, cap ancestor walks (max 4 levels), and stop at `canonical_root` so malformed or fixture symlinks cannot escape `root`; if no ancestor has PCI attributes, fall back to `device_dir`.
5. **Pre-scan or legacy snapshots missing new keys:** `build_hardware` must fall back to `input.devices` (keeping `overview.devices_total == hardware.devices.len()`), `build_audio` must fall back to `audio.user_service_states`, and `build_network` must fall back to `network.layer.dns.status` / `network.dns_nameserver_count`.

---

## File Structure

- Modify: `crates/ld-collectors/src/audio.rs` — derive and emit canonical `service.user.pipewire.active` alongside `audio.user_service_states`.
- Modify: `crates/ld-collectors/src/network.rs` — emit canonical `network.dns.status` alongside `network.layer.dns.status`.
- Modify: `crates/ld-collectors/src/storage.rs` — parse `smartctl -j` JSON robustly (including `smartctl.messages` for permission errors when `stderr` is empty).
- Modify: `crates/ld-collectors/src/gpu_display.rs` — bounded ancestor PCI attribute lookup inside `root` for nested DRM devices such as `simple-framebuffer.0`.
- Modify: `crates/ld-app-service/src/screens.rs` — add `Packages` and `BootKernel` to `available_categories`, project `system.hardware` into `HardwareScreenDto`, and wire collected metrics for CPU pressure, display topology, audio server, SMART status, route table, DNS status, and broken package dependencies.
- Modify: `crates/ld-collectors/tests/core_collectors_tests.rs` — tests for Task 1 (audio key) and Task 2 (`smartctl -j` stdout parsing).
- Modify: `crates/ld-collectors/tests/subsystem_collectors_tests.rs` — tests for Task 1 (network DNS key) and Task 3 (GPU parent-PCI lookup & root containment).
- Modify: `CHANGELOG.md` — concise `[Unreleased]` entry in Task 4.

Tasks 1, 2, and 3 touch disjoint files and have no dependencies on each other. Task 4 consumes the evidence keys added in Task 1 and existing collector keys.

---

### Task 1: Emit canonical `service.user.pipewire.active` and `network.dns.status` keys

**Files:**
- Modify: `crates/ld-collectors/src/audio.rs`
- Modify: `crates/ld-collectors/src/network.rs`
- Test: `crates/ld-collectors/tests/core_collectors_tests.rs`
- Test: `crates/ld-collectors/tests/subsystem_collectors_tests.rs`

**Interfaces:**
- Produces (evidence keys consumed by Task 4, existing rules, and signed playbooks):
  - `service.user.pipewire.active`: `bool` emitted by `AudioCollector` **only** when `audio.user_service_states["pipewire"]` is `"active"` (`true`) or an explicit inactive state in `["inactive", "failed", "dead", "deactivating", "not-found"]` (`false`); omitted on blind spots.
  - `network.dns.status`: `String` emitted by `NetworkCollector` with the exact same value as `network.layer.dns.status` (`"skipped_offline_default"`, `"reachable"`, `"unreachable"`, `"not_detected"`, or skipped layer `measurement_context`).
- Existing keys `audio.user_service_states` and `network.layer.dns.status` remain emitted unchanged.

- [ ] **Step 1: Write failing tests for canonical audio and network DNS keys**

In `crates/ld-collectors/tests/core_collectors_tests.rs`:
- In `audio_collector_combines_alsa_and_optional_probes_non_fatally`, assert `find_ev(&evidence, "service.user.pipewire.active").value == true`.
- In `audio_collector_handles_partial_probe_failures_non_fatally`, assert `!ev_partial.iter().any(|ev| ev.key == "service.user.pipewire.active")` (no false inactive finding on `permission_denied`).
- Add `audio_collector_emits_pipewire_inactive_when_unit_explicitly_inactive` with `systemctl --user is-active` returning `ProbeStatus::NonZeroExit` and stdout `"inactive\nactive\nactive\n"`, asserting `find_ev(&evidence, "service.user.pipewire.active").value == false`.

In `crates/ld-collectors/tests/subsystem_collectors_tests.rs`:
- In `network_offline_default_skips_active_probes_and_redacts_local_state`, assert `find_evidence(&evidence, "network.dns.status").value == "skipped_offline_default"`.
- In the existing online DNS probe test(s) asserting `network.layer.dns.status`, also assert `network.dns.status` matches `network.layer.dns.status` (`"reachable"` / `"unreachable"`).

- [ ] **Step 2: Run the targeted tests to verify they fail**

Run: `cargo test -p ld-collectors --test core_collectors_tests audio_collector && cargo test -p ld-collectors --test subsystem_collectors_tests network_`
Expected: FAIL because `service.user.pipewire.active` and `network.dns.status` are not emitted.

- [ ] **Step 3: Implement `pipewire_active_from_user_services` in `crates/ld-collectors/src/audio.rs` and mirror DNS status in `crates/ld-collectors/src/network.rs`**

In `crates/ld-collectors/src/audio.rs`:
- Add `fn pipewire_active_from_user_services(user_service_states: &Value) -> Option<bool>` matching `user_service_states.as_object()?.get("pipewire")?.as_str()`:
  - `Some("active") => Some(true)`
  - `Some("inactive" | "failed" | "dead" | "deactivating" | "not-found") => Some(false)`
  - `_ => None`
- In `push_audio_summary`, when `pipewire_active_from_user_services(&user_service_states)` returns `Some(active)`, push `make_cmd(scan_id, "service.user.pipewire.active", json!(active), observed_at)`.

In `crates/ld-collectors/src/network.rs`:
- In `emit_layer_evidence`, return the emitted `&str` status (or add a tiny helper `fn layer_status_str(result: Option<&LayerProbeResult>) -> &str`) so there is one source of truth.
- In `NetworkCollector::collect_layer_probes`:
  - Offline branch: after emitting `network.layer.{layer}.status = "skipped_offline_default"`, emit `network.dns.status = "skipped_offline_default"` with `EvidenceSource::Command`.
  - Online branch: after emitting `"dns"` layer evidence, emit `network.dns.status` with the identical status string and `EvidenceSource::Command`.

- [ ] **Step 4: Run targeted tests to verify they pass**

Run: `cargo test -p ld-collectors --test core_collectors_tests audio_collector && cargo test -p ld-collectors --test subsystem_collectors_tests network_`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-collectors/src/audio.rs crates/ld-collectors/src/network.rs crates/ld-collectors/tests/core_collectors_tests.rs crates/ld-collectors/tests/subsystem_collectors_tests.rs
git commit -m "Emit canonical pipewire and DNS status evidence keys"
```

---

### Task 2: Fix `smartctl -j` stdout parsing in `storage.rs`

**Files:**
- Modify: `crates/ld-collectors/src/storage.rs`
- Test: `crates/ld-collectors/tests/core_collectors_tests.rs`

**Interfaces:**
- Consumes: `ProbeOutput` from `crate::probe`.
- Preserves: `storage.smart_status` and `storage.smart_devices` canonical status strings (`"available"`, `"hardware_failure"`, `"permission_denied"`, `"tool_missing"`, `"timed_out"`, `"failed"`, `"not_detected"`, `"unavailable"`).

- [ ] **Step 1: Write failing tests for `smartctl -j` stdout JSON parsing**

In `crates/ld-collectors/tests/core_collectors_tests.rs` (add test `storage_collector_classifies_smartctl_json_stdout_errors_and_wrapped_json`):
- Case A: `ProbeStatus::NonZeroExit`, `exit_code: Some(2)`, empty `stderr`, `stdout` set to a realistic `smartctl 7.5 -H -j` payload containing `"smartctl":{"messages":[{"string":"Smartctl open device: /dev/sda failed: Permission denied","severity":"error"}],"exit_status":2}` (and NVMe returning `"available"`). Assert `storage.smart_status == "permission_denied"`.
- Case B: `ProbeStatus::Ok`, `stdout` containing a leading warning line before `{"smart_status":{"passed":true}}` (and NVMe `"available"`). Assert `storage.smart_status == "available"`.
- Case C: `ProbeStatus::NonZeroExit`, `exit_code: Some(8)`, empty `stderr`, `stdout` containing a leading warning line before `{"smart_status":{"passed":false}}`. Assert `storage.smart_status == "hardware_failure"`.
- Case D: `ProbeStatus::NonZeroExit`, `exit_code: Some(1)`, empty `stderr`, `stdout` containing `{"smartctl":{"messages":[{"string":"/dev/sda: Unable to detect device type","severity":"error"}],"exit_status":1}}` (no permission text). Assert `storage.smart_status == "failed"`.

- [ ] **Step 2: Run the new test to verify it fails**

Run: `cargo test -p ld-collectors --test core_collectors_tests storage_collector_classifies_smartctl_json_stdout_errors_and_wrapped_json`
Expected: FAIL (Cases A, B, and C misclassified because `stderr` is empty and leading text defeats raw `serde_json::from_str`).

- [ ] **Step 3: Implement `parse_json_object` and `smartctl_messages_indicate_permission_denied` in `crates/ld-collectors/src/storage.rs`**

- Add `fn parse_json_object(stdout: &str) -> Option<Value>`: try `serde_json::from_str::<Value>(stdout).ok()`, else slice `stdout.find('{')..=stdout.rfind('}')` (checking `start <= end`) and parse that slice as `Value`.
- Add `fn is_permission_text(text: &str) -> bool`: lowercase check for `"permission"` or `"operation not permitted"`.
- Add `fn smartctl_json_indicates_permission_denied(parsed: &Value) -> bool`: iterate `parsed.pointer("/smartctl/messages").and_then(Value::as_array)` and return `true` if any item's `"string"` field satisfies `is_permission_text`.
- In `classify_smart_output(output: &ProbeOutput, is_nvme: bool) -> &'static str`:
  - Parse `let parsed = if matches!(output.status, ProbeStatus::Ok | ProbeStatus::NonZeroExit) { parse_json_object(&output.stdout) } else { None };`
  - Keep existing `critical_warning` (NVMe) and `smart_status.passed` (smartctl) checks first so `"hardware_failure"` and `"available"` always take priority.
  - In the `ProbeStatus::NonZeroExit` arm: return `"permission_denied"` if `is_permission_text(&output.stderr)` or `(!is_nvme && parsed.as_ref().is_some_and(smartctl_json_indicates_permission_denied))`, else `"failed"`.

- [ ] **Step 4: Run targeted storage tests to verify they pass**

Run: `cargo test -p ld-collectors --test core_collectors_tests storage_collector && cargo test -p ld-collectors --lib storage::tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-collectors/src/storage.rs crates/ld-collectors/tests/core_collectors_tests.rs
git commit -m "Parse smartctl JSON stdout messages and wrapped payloads"
```

---

### Task 3: Add bounded parent-PCI attribute lookup in `gpu_display.rs`

**Files:**
- Modify: `crates/ld-collectors/src/gpu_display.rs`
- Test: `crates/ld-collectors/tests/subsystem_collectors_tests.rs`

**Interfaces:**
- Preserves existing `gpu.devices` schema (`card`, `vendor_id`, `device_id`, `driver`, `driver_status`, `pci_class`) and `gpu.hybrid_detected`.
- `driver` and `driver_status` continue to be read from `cardN/device/uevent`.
- `vendor_id`, `device_id`, and `pci_class` are read from `resolve_pci_attr_dir(&device_dir, root)` (falls back to `device_dir` when absent).

- [ ] **Step 1: Write failing tests for nested DRM parent-PCI lookup and root containment**

In `crates/ld-collectors/tests/subsystem_collectors_tests.rs`:
- Add `gpu_collector_resolves_parent_pci_attributes_for_nested_drm_device`:
  - Build a fixture mirroring Linux `simple-framebuffer`:
    - `sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/{vendor,device,class}` (`0x10de`, `0x25a0`, `0x030000`)
    - `sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0/uevent` (`DRIVER=simple-framebuffer\n`)
    - Symlink `sys/class/drm/card0/device` → `../../../devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0` (relative path under `root`).
  - Assert `gpu.devices[0]["driver"] == "simple-framebuffer"`, `vendor_id == "0x10de"`, `device_id == "0x25a0"`, `pci_class == "0x030000"`.
- Add `gpu_collector_parent_pci_lookup_never_escapes_fixture_root`:
  - Place a fake `vendor`/`device`/`class` in a sibling temp parent outside `root` (or symlink `sys/class/drm/card0/device` into a directory outside `root` containing `vendor`/`class` files) and assert `vendor_id`, `device_id`, and `pci_class` are all `null`.
- Add case in the nested test for a virtual DRM device with no ancestor PCI files: asserts `vendor_id`, `device_id`, and `pci_class` are `null` without failing collection.

- [ ] **Step 2: Run the new GPU tests to verify they fail**

Run: `cargo test -p ld-collectors --test subsystem_collectors_tests gpu_collector_`
Expected: FAIL (`vendor_id`/`device_id`/`pci_class` are `null` for `simple-framebuffer.0`).

- [ ] **Step 3: Implement `resolve_pci_attr_dir(device_dir: &Path, root: &Path) -> Option<PathBuf>` in `crates/ld-collectors/src/gpu_display.rs`**

- Add `const MAX_PCI_PARENT_DEPTH: usize = 4;`.
- Fast path: if `device_dir.join("vendor").is_file()`, return `Some(device_dir.to_path_buf())` (zero change for direct PCI cards and existing non-symlink fixtures).
- Otherwise, canonicalize `root` and `device_dir` (return `None` if either fails or `!canonical_device.starts_with(&canonical_root)`).
- Walk `parent()` up to `MAX_PCI_PARENT_DEPTH` steps, stopping immediately if `!ancestor.starts_with(&canonical_root)`; return the first ancestor where `ancestor.join("vendor").is_file() && (ancestor.join("device").is_file() || ancestor.join("class").is_file())`.
- In `read_drm_sysfs`, compute `let pci_dir = resolve_pci_attr_dir(&device_dir, root); let attr_dir = pci_dir.as_deref().unwrap_or(&device_dir);` and read `vendor`, `device`, and `class` from `attr_dir` while keeping `read_card_driver(&device_dir, max_bytes)`.

- [ ] **Step 4: Run GPU tests to verify they pass**

Run: `cargo test -p ld-collectors --test subsystem_collectors_tests gpu_collector_`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-collectors/src/gpu_display.rs crates/ld-collectors/tests/subsystem_collectors_tests.rs
git commit -m "Resolve parent PCI attributes for nested DRM devices"
```

---

### Task 4: Wire `available_categories`, `HardwareScreenDto`, and collected metrics in `screens.rs`

**Files:**
- Modify: `crates/ld-app-service/src/screens.rs`
- Modify: `CHANGELOG.md`

**Interfaces:**
- Consumes evidence keys emitted by Task 1 and existing collectors:
  - Hardware: `hardware.dmi.status`, `hardware.dmi.{sys_vendor,product_name,board_vendor,board_name}`, `hardware.pci.devices`, `hardware.usb.devices`, `hardware.power_supply.devices`
  - CPU/Memory: `cpu.pressure_some_avg10`, `memory.pressure_some_avg10`
  - GPU/Display: `display.connectors`, `display.edid_present_count`
  - Audio: `service.user.pipewire.active` (fallback: `audio.user_service_states`)
  - Storage: `storage.smart_status`, `storage.smart_devices`
  - Network: `network.ipv4_route_count`, `network.ipv6_route_count`, `network.default_gateway_present`, `network.dns.status` (fallback: `network.layer.dns.status`), `network.dns_nameserver_count`
  - Packages: `package.adapter_supported`, `package.status`, `package.broken_packages`, `package.unmet_dependencies`, `package.interrupted_transactions`, `package.limitations`
- Keeps `cpu_memory.usage_history_status`, `gpu_display.proprietary_telemetry`, and `storage.capacity_status` honestly `MetricDisplay::unavailable(...)` (not collected by current read-only collectors).
- Keeps `overview.devices_total == hardware.devices.len()`.

- [ ] **Step 1: Write failing unit tests in `crates/ld-app-service/src/screens.rs`**

Add unit tests in `#[cfg(test)] mod tests`:
- `build_diagnostics_includes_packages_and_boot_kernel_categories`: asserts `available_categories` contains all 9 implemented categories (`System`, `CpuMemory`, `GpuDisplay`, `Audio`, `Storage`, `Network`, `Services`, `Packages`, `BootKernel`).
- `build_hardware_projects_system_hardware_evidence_and_falls_back_when_absent`:
  - With `Public` DMI + PCI (bound, unbound, `permission_denied`, `failed`) + USB + power supply evidence: asserts `hardware.devices` replaces stub `input.devices`, `overview.devices_total == hardware.devices.len()`, driver states map honestly, and `LocalOnly`/`Sensitive` hardware evidence is excluded.
  - With empty evidence and 2 stub `input.devices`: asserts fallback returns the 2 stub device summaries.
- `build_screen_metrics_map_collected_evidence_and_hide_non_public`:
  - Asserts `cpu_memory.pressure_indicator` formats CPU/Mem `some avg10` values (and returns `Unavailable` when absent or `LocalOnly`).
  - Asserts `gpu_display.display_topology` summarizes connected/total connectors and EDID count (and returns `Unavailable` when absent or `LocalOnly`).
  - Asserts `audio.audio_server_status` reads `service.user.pipewire.active` (`"Active"`/`"Inactive"`), falls back to `audio.user_service_states` object (`pipewire`) for legacy scans, and returns `Unavailable` with a clear reason on `"permission_denied"` / `"tool_missing"` / `"timed_out"`.
  - Asserts `storage.smart_status` maps `"available"` → `"Passed"`, `"hardware_failure"` → `"Failure reported"` (available, not hidden!), and blind spots (`"permission_denied"`, `"tool_missing"`, `"timed_out"`, `"not_detected"`, `"failed"`) → `Unavailable` with specific reasons.
  - Asserts `network.route_table` summarizes IPv4/IPv6 counts and default gateway presence.
  - Asserts `network.dns_status` reads `network.dns.status` (falling back to `network.layer.dns.status` and `network.dns_nameserver_count`) for `"reachable"`, `"unreachable"`, `"skipped_offline_default"` (with and without nameservers), and absent evidence.
  - Asserts `packages.broken_dependency_status` maps `0 broken, 0 unmet` → `"None detected"` (appending `"(partial)"` when `package.limitations` is non-empty), nonzero counts → `"2 broken, 1 unmet (interrupted dpkg)"`, and `package.adapter_supported == false` → `Unavailable` with limitation text.
  - Asserts `usage_history_status`, `proprietary_telemetry`, and `capacity_status` remain `Unavailable`.
  - Asserts all `LocalOnly`/`Sensitive` inputs produce `Unavailable` (no leak).

- [ ] **Step 2: Run the new `ld-app-service` unit tests to verify they fail**

Run: `cargo test -p ld-app-service --lib screens::tests`
Expected: FAIL on missing `Packages`/`BootKernel`, stub-only `hardware`, and hardcoded `Unavailable` metrics.

- [ ] **Step 3: Implement projections in `crates/ld-app-service/src/screens.rs`**

- Add `DiagnosticCategory::Packages` and `DiagnosticCategory::BootKernel` to `build_diagnostics`.
- Add tiny `RedactionLevel::Public`-gated helpers matching existing `ev_public_str`/`ev_public_u64` style: `ev_public_bool`, `ev_public_f64`, `ev_public_value` (never leak `LocalOnly`/`Sensitive`).
- Add `build_hardware(devices: &[Device], ev_by_key: &HashMap<&str, &Evidence>) -> HardwareScreenDto`:
  - Map `hardware.dmi.*` (when `hardware.dmi.status == "available"`), `hardware.pci.devices`, `hardware.usb.devices`, and `hardware.power_supply.devices` with `redact_text` on every string and honest `driver` labels (never treat DMI BIOS version or battery status as a driver).
  - If no `system.hardware` device entries were produced, fall back to `build_device_summaries(devices)` with the existing procfs freshness note.
  - In `build_snapshot`, compute `let hardware = build_hardware(&input.devices, &ev_by_key);` and pass `hardware.devices.len()` to `build_overview`.
- Implement focused mappers in `screens.rs`:
  - `map_pressure_indicator(ev_by_key)`
  - `map_display_topology(ev_by_key)`
  - `map_audio_server_status(ev_by_key)`
  - `map_smart_status(ev_by_key)`
  - `map_route_table(ev_by_key)`
  - `map_dns_status(ev_by_key)`
  - `map_broken_dependency_status(ev_by_key)`
- Update `build_packages(os_info, &ev_by_key)` call site in `build_snapshot`.
- Add one concise bullet under `[Unreleased]` in `CHANGELOG.md` summarizing the data-wiring and collector parsing fixes (no private paths or synthetic-less host info).

- [ ] **Step 4: Run full workspace verification**

Run:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --all-targets
```
Expected: exit 0 with zero warnings and all tests passing.

If Qt 6 dev packages are installed in the execution environment, also verify:
```bash
cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings && cargo test --locked -p ld-desktop --features qt
```

- [ ] **Step 5: Commit**

```bash
git add crates/ld-app-service/src/screens.rs CHANGELOG.md
git commit -m "Wire collected hardware, category, and subsystem metrics into screens"
```
