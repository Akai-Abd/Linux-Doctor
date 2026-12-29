# Linux Doctor Uncompleted Development Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete all remaining v1.0 Ubuntu/Debian code, playbook, QA, documentation, and pre-release security/governance items after `v0.1.2` (`7e45978`), while cleanly isolating deferred multi-distro and cloud work in a dedicated Future Plan.

**Architecture:** Deliver independent, reviewable tracks without breaking `ADR-002` privilege separation, `ADR-003` typed operations, `ADR-007` Ed25519 playbook signing, `ADR-008`/`ADR-009` `ld-domain` isolation, or `linux-doctor-agent.service` `RestrictAddressFamilies=AF_UNIX` network isolation. Track A unblocks `RepairRisk::High` desktop review and adds signed Ubuntu/Debian Phase 4 playbooks. Track B reconciles stale docs/plans and codifies the deferred Future Plan in `PRD` and `ADR-012`. Tracks C and D close QA, packaging, `package.apt.refresh_metadata` architecture, and pre-release security/governance gates. Track E implements optional post-core live knowledge transport while keeping `OfflineTransport` the default.

**Tech Stack:** Rust 2024 (`1.95.0` pinned, MSRV `1.89`), `tokio`, `zbus`, `rustix`, `ed25519-dalek`, `rusqlite`, `serde` / `serde_yaml_ng`, Qt 6 / QML (`cxx-qt` `0.10.0` behind `--features qt`), QEMU/KVM Ubuntu 24.04 & Debian VMs, `dpkg-dev` / `dpkg-buildpackage`, GitHub Actions.

**Spec:** Repository baseline at `v0.1.2` (`7e45978`), `Linux-Doctor-PRD.md`, `Linux-Doctor-SRS.md`, `Linux-Doctor-SAD.md`, `Linux-Doctor-TDD.md`, `docs/adr/ADR-001`–`ADR-012`, `docs/playbook-signing.md`, and `CHANGELOG.md`.

## Global Constraints

- Target **Ubuntu and Debian only** (`x86_64`, `systemd`, APT/dpkg, single `linux-doctor` `.deb`) for v1.0.
- All other distributions and non-APT tooling/packaging belong exclusively in the **Future Plan** section at the end of this document.
- Rust workspace lints (`Cargo.toml`): `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::pedantic = "warn"`. (`apps/desktop` uses `unsafe_code = "deny"` with `#[allow(unsafe_code)]` scoped strictly to `qt_bridge`.)
- `ld-domain` runtime dependencies must remain strictly `serde`, `serde_json`, `uuid` (`ADR-008` / `ADR-009`).
- Never add arbitrary root command execution or weaken `linux-doctor-agent.service` `RestrictAddressFamilies=AF_UNIX` without an explicit ADR.
- Never package `tools/ld-playbook-signer` or private signing keys into `.deb`s or release tarballs.
- `RepairRisk::Critical` remains disabled in desktop automation; never allow bulk `"fix all"` for `High` or `Critical`.
- Canonical checks: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --all-targets`; Qt desktop checks (where Qt 6 dev packages exist): `cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings` and `cargo test --locked -p ld-desktop --features qt`.
- On Ubuntu 24.04 `x86_64`, pass `-C link-arg=-fuse-ld=lld` in `RUSTFLAGS` whenever overriding `RUSTFLAGS` with `--features ld-desktop/qt`.
- Follow `AGENTS.md` proportional documentation rules; update `CHANGELOG.md` `[Unreleased]` once per shipped slice.

## Review Focus

1. **Empty or whitespace-only `recovery_guidance` on `High`-risk playbooks:** A `RepairRisk::High` playbook with no non-empty `recovery_guidance` must remain blocked (`can_execute: false`) in both `ld-app-service` and `evaluate_bridge_approval`, and `ld-repair` must continue rejecting it with `ErrorCode::PreconditionFailed`.
2. **Stale signature after catalog YAML changes:** Adding or editing any YAML under `playbooks/catalog/` (including tightening `platforms.distro_ids`) invalidates its `signature_hex`; CI `--require-signed` must fail until re-signed offline via `ld-playbook-signer` with a trusted key.
3. **High-risk playbook missing backup requirement:** Any `High`-risk catalog playbook added in Track A without `backup: { required: { config_id: ... } }` on at least one step must be rejected by `ld-repair` (`ErrorCode::BackupFailed`) before calling the root agent.
4. **Accidental `AF_UNIX` sandbox regression for APT refresh:** Enabling `package.apt.refresh_metadata` inside `linux-doctor-agent.service` without an approved network-isolation ADR would silently violate `ADR-002` and `TDD §10 #1`; keep `DEFERRED_PACKAGE_OPS` intact until Task 7's ADR is accepted.
5. **Silent network fallback or unverified cache poisoning in Track E:** A live `KnowledgeTransport` adapter must never activate without explicit user consent, must reject non-HTTPS/oversized/redirect-loop responses, and must refuse unsigned or unverified `ReviewStatus::Verified` articles (`ADR-007` addendum).

---

## Scope Breakdown (Track Map)

| Track | Subsystem | Independent? | Priority |
|---|---|---|---|
| **Track A** (Tasks 1–3) | High-risk repair review UI + Ubuntu/Debian Phase 4 catalog playbooks | Yes (depends on `v0.1.2` only) | P1 |
| **Track B** (Task 4) | Doc/plan drift reconciliation + explicit Future Plan recording | Yes | P1 |
| **Track C** (Tasks 5–6) | Ubuntu/Debian VM, packaging, CI, Wayland, and high-DPI QA gaps | Yes (after Track A if re-running release VM) | P1 |
| **Track D** (Tasks 7–8) | `package.apt.refresh_metadata` ADR, boot/kernel/driver ADRs, threat model, key custody & governance | Yes (decision gates) | P2 |
| **Track E** (Task 9) | Optional live TLS knowledge transport + real Ed25519 article verifier | Yes (post-core v1.x) | P3 |
| **Future Plan** | Non-Ubuntu/Debian distros, adapters, packaging, Flatpak, optional AI/cloud | Deferred (out of v1.0) | Future |

---

## File Structure

### Track A — High-Risk Repair Review & Signed Ubuntu/Debian Playbooks
- Modify: `crates/ld-app-service/src/dto.rs` — add `#[serde(default)] pub recovery_guidance: Option<String>` to `RepairReviewDto` (line 640).
- Modify: `crates/ld-app-service/src/screens.rs` — populate `recovery_guidance` in `plan_to_review_dto` (line 120) and `playbook_to_review_dto` (line 165).
- Modify: `crates/ld-app-service/src/service.rs` — derive deterministic offline recovery guidance per operation/risk in `evaluate_playbook_availability` (line 1448), unblock `RepairRisk::High` **only** when `backup` requirement and non-empty `recovery_guidance` exist (plus valid signature/platform).
- Modify: `apps/desktop/src/qt_bridge.rs` — forward `review.recovery_guidance` inside `evaluate_bridge_approval` (line 582), failing closed when `review.risk.requires_typed_confirmation` is `true` and guidance is empty/blank.
- Modify: `apps/desktop/qml/pages/RepairReviewPage.qml` — display `recovery_guidance` in a clearly framed section (with `Accessible.role` / `Accessible.name` / `Accessible.description`) above `ApprovalFooter`.
- Modify: `apps/desktop/qml/components/ApprovalFooter.qml` — accept `property string recoveryGuidance: ""`, fail closed when `requiresTypedConfirmation` is `true` and `recoveryGuidance.trim() === ""`.
- Create: `playbooks/catalog/system.edit_hosts_config.yaml` (`file.apply_config_edit` with `config_id: hosts`, `Medium`/`High` backup+verify+rollback; Ubuntu/Debian only).
- Create: `playbooks/catalog/storage.edit_fstab_config.yaml` (`file.apply_fstab_edit`, `High`, backup+verify+rollback, `requires_reboot: false`, Ubuntu/Debian only).
- Create: `playbooks/catalog/boot.rebuild_initramfs.yaml` (`boot.initramfs.rebuild`, `High`, `requires_reboot: true`, backup+verify, Ubuntu/Debian only).
- Test: `crates/ld-app-service/src/service.rs` (unit tests), `apps/desktop/src/qt_bridge.rs` (unit tests), `tests/integration/gui_vertical_slice_tests.rs`, `tests/integration/knowledge_and_packaging_tests.rs`.

### Track B — Doc, Plan & Future Plan Reconciliation
- Modify: `Linux-Doctor-PRD.md` (§4.1 deferred list, §23 #8, stale unsigned-playbook note at §477).
- Modify: `Linux-Doctor-TDD.md` (stale unsigned-playbook / pending-keys note at line 2090).
- Modify: `docs/adr/ADR-012-licensing-and-governance.md` (explicit deferred distro/tooling list + key custody note).
- Modify: `docs/superpowers/plans/*.md` (mark superseded/merged 2026-12-29 plans with a brief `Status: Completed` banner so unchecked boxes do not mislead future agents).
- Modify: `CHANGELOG.md` (`[Unreleased]`).

### Track C — QA, Packaging & CI Verification
- Modify: `tests/vm/run_release_vm_tests.sh` (only if Debian image flags need parameterization; otherwise execute as-is).
- Modify: `apps/desktop/qml/AppShell.qml` / `Main.qml` (only if high-DPI 2x clamping bug reproduces on target WM).
- Record exact outcomes in `CHANGELOG.md` `[Unreleased]`.

### Track D — Architecture, Security & Governance Gates
- Create: `docs/adr/ADR-013-networked-package-refresh-boundary.md` (decides whether APT refresh stays deferred or moves to a separate narrowly scoped helper outside `AF_UNIX` `privileged-agent`).
- Create: `docs/security/threat-model.md` (reconciles `ADR-002`, `ADR-003`, `ADR-007`, and `v0.1.2` hardening fixes).
- Modify: `docs/playbook-signing.md` (record `release-2027-01` custody, rotation timeline, and offline backup verification checklist).
- Create: `GOVERNANCE.md` (MIT contribution & playbook review governance policy per `ADR-012`).

### Track E — Optional Live Knowledge Transport (Post-Core v1.x)
- Create: `crates/ld-knowledge/src/http_transport.rs` (feature-gated TLS `KnowledgeTransport` with HTTPS-only, size cap, timeout, redirect limit, no silent telemetry).
- Create: `crates/ld-knowledge/src/ed25519_verifier.rs` (implements `ld_knowledge::trust::SignatureVerifier` reusing `ed25519-dalek` already in `Cargo.toml`).
- Modify: `crates/ld-knowledge/Cargo.toml`, `crates/ld-knowledge/src/lib.rs`.

---

## Track A: High-Risk Repair Review & Signed Ubuntu/Debian Playbooks

### Task 1: Expose Operator Recovery Guidance and Unblock Eligible `High`-Risk Repairs in `ld-app-service`

**Files:**
- Modify: `crates/ld-app-service/src/dto.rs` (`RepairReviewDto`, line 640)
- Modify: `crates/ld-app-service/src/screens.rs` (`plan_to_review_dto`, line 120; `playbook_to_review_dto`, line 165)
- Modify: `crates/ld-app-service/src/service.rs` (`evaluate_playbook_availability`, line 1448)
- Test: `crates/ld-app-service/src/service.rs` (existing `#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: `BackupRequirement::Required`, `RepairRisk::High`, `RepairRisk::Critical`, `REQUIRED_HIGH_RISK_PHRASE` (`"CONFIRM HIGH RISK REPAIR"`).
- Produces:
  - `RepairReviewDto.recovery_guidance: Option<String>` (`#[serde(default)]` for backwards JSON compatibility).
  - `pub(crate) fn derive_recovery_guidance(playbook: &Playbook) -> Option<String>` returning explicit offline recovery steps for `RepairRisk::High` playbooks with a `BackupRequirement::Required` step (`file.apply_config_edit`, `file.apply_fstab_edit`, `boot.initramfs.rebuild`), and `None` when a `High`-risk playbook lacks backup coverage or for `Informational`/`Low`/`Medium`.

- [ ] **Step 1: Write failing unit tests in `crates/ld-app-service/src/service.rs`**

Add tests:
- `high_risk_playbook_with_backup_and_valid_signature_is_review_ready` — asserts `can_execute == true`, `required_confirmation_phrase == Some("CONFIRM HIGH RISK REPAIR")`, `bulk_fix_all_allowed == false`, and `recovery_guidance.as_deref().is_some_and(|g| !g.trim().is_empty())`.
- `high_risk_playbook_without_backup_stays_blocked` — asserts `can_execute == false` and `ErrorCode::BackupFailed` / `PreconditionFailed` message explains backup/recovery requirement.
- `critical_risk_playbook_stays_blocked_even_with_backup_and_guidance` — asserts `can_execute == false` and message states critical-risk repairs are disabled.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p ld-app-service high_risk_playbook_`
Expected: FAIL (`recovery_guidance` field missing; `High`-risk playbook unconditionally blocked).

- [ ] **Step 3: Add `recovery_guidance: Option<String>` to `RepairReviewDto` and implement `derive_recovery_guidance`**

In `crates/ld-app-service/src/dto.rs`, add `#[serde(default)] pub recovery_guidance: Option<String>` on `RepairReviewDto`.
In `crates/ld-app-service/src/screens.rs`, set `recovery_guidance: None` in `plan_to_review_dto` and accept/set `recovery_guidance` in `playbook_to_review_dto`.
In `crates/ld-app-service/src/service.rs`, replace the unconditional `RepairRisk::High` block in `evaluate_playbook_availability` (lines 1448–1455) with a check requiring:
1. At least one `BackupRequirement::Required { .. }` step (`ErrorCode::BackupFailed` if absent).
2. Non-empty `derive_recovery_guidance(playbook)` (`ErrorCode::PreconditionFailed` if `None`).
Then continue to platform compatibility, trust store, and Ed25519 signature verification (do not skip any later gate).

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p ld-app-service && cargo clippy -p ld-app-service --all-targets -- -D warnings`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-app-service/src/dto.rs crates/ld-app-service/src/screens.rs crates/ld-app-service/src/service.rs
git commit -m "Expose recovery guidance for eligible high-risk playbooks"
```

---

### Task 2: Wire `recovery_guidance` Through `qt_bridge.rs` and QML Review/Approval UI

**Files:**
- Modify: `apps/desktop/src/qt_bridge.rs` (`evaluate_bridge_approval`, line 582)
- Modify: `apps/desktop/qml/pages/RepairReviewPage.qml`
- Modify: `apps/desktop/qml/components/ApprovalFooter.qml`
- Test: `apps/desktop/src/qt_bridge.rs` (`#[cfg(test)] mod tests`)
- Test: `tests/integration/gui_vertical_slice_tests.rs`

**Interfaces:**
- Consumes: `RepairReviewDto.recovery_guidance: Option<String>` (from Task 1), `RepairApprovalDto.recovery_guidance: Option<String>`.
- Produces:
  - `evaluate_bridge_approval` rejects `review.risk.requires_typed_confirmation == true` when `review.recovery_guidance` is `None` or whitespace-only, and copies the trimmed string into `RepairApprovalDto.recovery_guidance`.
  - `ApprovalFooter` property `recoveryGuidance: string` (default `""`) gates `canApprove` when `requiresTypedConfirmation` is `true`.

- [ ] **Step 1: Write failing tests**

In `apps/desktop/src/qt_bridge.rs`, add `evaluate_bridge_approval_requires_recovery_guidance_for_high_risk` asserting:
- High-risk `ready` review with `recovery_guidance: None` or `Some("   ")` returns `Err` mentioning `"recovery guidance"`.
- High-risk `ready` review with `Some("Restore backup from live USB.")` and exact phrase `"CONFIRM HIGH RISK REPAIR"` returns `Ok(dto)` with `dto.recovery_guidance == Some("Restore backup from live USB.".to_owned())`.

In `tests/integration/gui_vertical_slice_tests.rs`, add `qml_repair_review_displays_and_gates_recovery_guidance` asserting `RepairReviewPage.qml` references `recovery_guidance` inside a `Frame` using `contentItem:` and `ApprovalFooter.qml` gates `canApprove` on `recoveryGuidance` when `requiresTypedConfirmation` is true.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p ld-desktop --features qt evaluate_bridge_approval_requires_recovery_guidance_for_high_risk && cargo test --test gui_vertical_slice_tests qml_repair_review_displays_and_gates_recovery_guidance`
Expected: FAIL.

- [ ] **Step 3: Implement bridge check and QML recovery guidance card**

- Update `evaluate_bridge_approval` in `apps/desktop/src/qt_bridge.rs` to validate and forward `recovery_guidance`.
- Add a framed `Recovery guidance` section in `apps/desktop/qml/pages/RepairReviewPage.qml` (using `contentItem:`, `Accessible.role: Accessible.Note` or `Accessible.Grouping`, visible when `page.viewModel && page.viewModel.recovery_guidance`) and pass `recoveryGuidance: (page.viewModel && page.viewModel.recovery_guidance) ? page.viewModel.recovery_guidance : ""` to `ApprovalFooter`.
- Update `apps/desktop/qml/components/ApprovalFooter.qml` to fail closed with an explicit error `Label` when `requiresTypedConfirmation && recoveryGuidance.trim() === ""`.

- [ ] **Step 4: Run tests, clippy, and `qmllint`**

Run: `cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings && cargo test --locked -p ld-desktop --features qt && cargo test --test gui_vertical_slice_tests && /usr/lib/qt6/bin/qmllint -I target/cxxqt/qml_modules apps/desktop/qml/pages/RepairReviewPage.qml apps/desktop/qml/components/ApprovalFooter.qml`
Expected: PASS (zero errors / zero new warnings).

- [ ] **Step 5: Commit**

```bash
git add apps/desktop/src/qt_bridge.rs apps/desktop/qml/pages/RepairReviewPage.qml apps/desktop/qml/components/ApprovalFooter.qml tests/integration/gui_vertical_slice_tests.rs
git commit -m "Display and enforce recovery guidance in desktop repair review"
```

---

### Task 3: Add Signed Ubuntu/Debian Phase 4 Catalog Playbooks

**Files:**
- Create: `playbooks/catalog/storage.edit_fstab_config.yaml` (`file.apply_fstab_edit`, `risk: high`, `distro_ids: [ubuntu, debian]`, `backup: { required: { config_id: fstab } }`)
- Create: `playbooks/catalog/boot.rebuild_initramfs.yaml` (`boot.initramfs.rebuild`, `risk: high`, `requires_reboot: true`, `distro_ids: [ubuntu, debian]`, `backup: { required: { config_id: initramfs } }`)
- Create: `playbooks/catalog/system.edit_hosts_config.yaml` (`file.apply_config_edit`, `risk: medium`, `distro_ids: [ubuntu, debian]`, `backup: { required: { config_id: hosts } }`)
- Modify: `crates/ld-app-service/src/service.rs` (include new catalog YAMLs in `CATALOG_PLAYBOOKS` if embedded via `include_str!`; check existing `load_all_playbooks` loader)
- Test: `tests/integration/knowledge_and_packaging_tests.rs`

**Interfaces:**
- Consumes: `playbooks/schemas/playbook.schema.json`, `tools/ld-playbook-signer`, `OperationRegistry::with_privileged_offline_operations`.
- Produces: Catalog playbooks referencing only registered Phase 4 ops and passing `ld-playbook-signer verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json` (and `--require-signed` once maintainer signs offline).

> **Note on existing 3 catalog playbooks:** Do **not** edit `audio.restart_pipewire_user_service.yaml`, `network.flush_dns_cache.yaml`, or `system.backup_resolved_config.yaml` without access to the offline private key for `release-2027-01`, because editing their `platforms.distro_ids` invalidates existing signatures. Schedule narrowing their `distro_ids` to `[ubuntu, debian]` for the next offline signing ceremony.

- [ ] **Step 1: Verify exact `BackupRequirement` / `config_id` enum accepted by `file.apply_fstab_edit`, `file.apply_config_edit`, and `boot.initramfs.rebuild`**

Run: `grep -rn "enum AllowlistedConfigId\|enum EditableConfigId" -A 15 crates/ld-operation-registry/src/ && grep -rn "struct ApplyFstabEditArgs\|struct RebuildInitramfsArgs" -A 12 crates/ld-operation-registry/src/`
Expected: exact JSON field names and allowed `config_id` strings confirmed before authoring YAML. (If `boot.initramfs.rebuild` takes a per-host `kernel_version`, leave it parameterized via the plan builder / review UI rather than hardcoding a kernel version in a static YAML.)

- [ ] **Step 2: Author Ubuntu/Debian YAML playbooks conforming to `playbook.schema.json`**

Ensure every new YAML:
- Targets `distro_ids: [ubuntu, debian]`, `architectures: [x86_64]`, `init_systems: [systemd]`.
- Uses only registered operation IDs and exact `arguments` keys verified in Step 1.
- Declares `backup: { required: { config_id: ... } }`, explicit `verify`, and `rollback` where supported.
- Leaves `signature: null` until signed offline by the maintainer with `tools/ld-playbook-signer` (do not commit dummy/test signatures).

- [ ] **Step 3: Add contract test in `tests/integration/knowledge_and_packaging_tests.rs`**

Add `new_phase4_catalog_playbooks_validate_schema_and_scope` asserting schema compliance, `distro_ids` subset of `["ubuntu", "debian"]`, and presence of `backup: required`.

- [ ] **Step 4: Run verification**

Run: `cargo test --test knowledge_and_packaging_tests && cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json`
Expected: PASS (non-strict verify; record in `CHANGELOG.md` that offline signing via maintainer key is required before tagging a release with `--require-signed`).

- [ ] **Step 5: Sign offline (maintainer-only manual step) & verify `--require-signed`**

Run offline on maintainer key host (per `docs/playbook-signing.md`):
`cargo run --locked -p ld-playbook-signer -- sign --playbook playbooks/catalog/<new>.yaml --key-file <OFFLINE_KEY> --key-id release-2027-01`
Then verify:
`cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json --require-signed`
Expected: PASS with zero unsigned playbooks.

- [ ] **Step 6: Commit**

```bash
git add playbooks/catalog/ tests/integration/knowledge_and_packaging_tests.rs
git commit -m "Add Ubuntu/Debian Phase 4 catalog playbooks"
```

---

## Track B: Doc, Plan & Future Plan Reconciliation

### Task 4: Reconcile Stale Status Notes and Record the Complete Future Plan

**Files:**
- Modify: `Linux-Doctor-PRD.md` (§4.1 deferred targets list, line 95; stale unsigned-playbook note at line 477; §23 #8 reference hardware matrix note)
- Modify: `Linux-Doctor-TDD.md` (stale unsigned-playbook / pending-keys note at line 2090)
- Modify: `docs/adr/ADR-012-licensing-and-governance.md` (ensure exact deferred distro/adapter/packaging list matches `PRD` §4.1)
- Modify: `docs/superpowers/plans/2026-12-29-*.md` (add `> **Status:** Completed and merged prior to v0.1.2 (7e45978).` line at top of each completed 2026-12-29 plan)
- Modify: `CHANGELOG.md` (`[Unreleased]`)

**Interfaces:**
- Consumes: `playbooks/trusted-keys.json` (`release-2027-01`), `playbooks/catalog/*.yaml` (signed), `git log` history.
- Produces: Single source of truth for current v1.0 scope vs the explicit Future Plan expansion list.

- [ ] **Step 1: Add the exact Future Plan scope verbatim to `Linux-Doctor-PRD.md` §4.1 and `docs/adr/ADR-012-licensing-and-governance.md`**

Ensure both explicitly record:
> **Future plan (deferred out of v1.0):** Non-Ubuntu/Debian distros (Fedora, Rocky, AlmaLinux, openSUSE, Arch, Linux Mint, Pop!_OS, NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS) and their adapters/packaging (dracut, mkinitcpio, DNF/RPM, Zypper, Pacman, .rpm, PKGBUILD, Flatpak).

- [ ] **Step 2: Reconcile stale "unsigned playbooks / signing keys pending" statements**

Update the dated status notes in `Linux-Doctor-PRD.md` and `Linux-Doctor-TDD.md` (line 2090) to reflect that `playbooks/trusted-keys.json` contains `release-2027-01` and the 3 starter playbooks in `playbooks/catalog/` carry Ed25519 signatures (leaving formal key custody/rotation as an open governance item).

- [ ] **Step 3: Mark the 6 merged 2026-12-29 plans as completed and add 1 concise `[Unreleased]` bullet in `CHANGELOG.md`**

Do not rewrite untouched spec prose or historical changelog entries.

- [ ] **Step 4: Check diff**

Run: `git diff --stat`
Expected: Only targeted documentation lines changed; zero unrelated formatting churn.

- [ ] **Step 5: Commit**

```bash
git add Linux-Doctor-PRD.md Linux-Doctor-TDD.md docs/adr/ADR-012-licensing-and-governance.md docs/superpowers/plans/ CHANGELOG.md
git commit -m "Reconcile stale signing notes and record deferred multi-distro future plan"
```

---

## Track C: Ubuntu/Debian QA, Packaging & CI Verification Gaps

### Task 5: Close VM, Packaging & CI Verification Gaps

**Files:**
- Modify: `CHANGELOG.md` (`[Unreleased]` — record exact commands, pass/fail/skip outcomes, and remaining gaps)
- Modify (only if a real bug surfaces): `tests/vm/run_release_vm_tests.sh` or `packaging/distro/deb/*`

**Interfaces:**
- Consumes: `v0.1.2` (or post-Track-A HEAD) `.deb` built on Ubuntu 24.04 with `--features ld-desktop/qt`; legacy `v0.1.0` split `.deb`s for `R1B`.
- Produces: Honest, reproducible verification log across all unrun Ubuntu/Debian checks.

- [ ] **Step 1: Run `actionlint` and `dpkg-buildpackage` checks locally (or in Ubuntu 24.04 container)**

Run:
```bash
actionlint .github/workflows/ci.yml .github/workflows/release.yml
dpkg-buildpackage -us -uc -b   # inspect control/rules/debhelper parity with scripts/build-deb-packages.sh
```
Expected: zero workflow errors; clean debhelper build or documented delta.

- [ ] **Step 2: Run full Ubuntu 24.04 VM suite including `R1B` and Phase 2/4 scripts**

Run:
```bash
LEGACY_SPLIT_AGENT_DEB=<path> LEGACY_SPLIT_DESKTOP_DEB=<path> BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh
./tests/vm/run_phase2_vm_tests.sh
./tests/vm/run_phase4_vm_tests.sh
./tests/vm/run_phase4_uefi_vm_tests.sh
./tests/vm/run_polkit_vm_tests.sh
./tests/vm/run_phase4_mutators_vm_tests.sh
```
Expected: `PASS` on all suites; additionally verify `KernelBootCollector` direct `mokutil` fallback (via `0600` `SecureBoot-*` efivar simulation or non-readable path) and `efibootmgr_only` fallback under UEFI without GRUB/`systemd-boot`.

- [ ] **Step 3: Execute a separate Debian Stable VM run**

Run `BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh` against a Debian 12/13 cloud image (confirming Qt 6 module dependencies, `0600` DB, D-Bus on-demand activation, upgrade/downgrade/remove/purge). Record any Debian-specific `Depends` or `ldd` differences.

- [ ] **Step 4: Trigger and confirm GitHub Actions runs (`ci.yml` incl. `qt-desktop-and-deb` and `release.yml` dry-run `workflow_dispatch`)**

Verify `ubuntu-24.04` Qt 6 `.deb` build, `ld-playbook-signer verify --require-signed`, `aarch64` headless tarball build, and `rustsec/audit-check`.

- [ ] **Step 5: Record exact verification results in `CHANGELOG.md` `[Unreleased]` and commit**

---

### Task 6: Close Desktop GUI Runtime QA Gaps (Wayland, High-DPI, Active States, GUI+Polkit)

**Files:**
- Modify (only if defects reproduce): `apps/desktop/qml/Main.qml`, `apps/desktop/qml/AppShell.qml`
- Modify: `CHANGELOG.md` (`[Unreleased]`)

- [ ] **Step 1: Test Wayland compositor rendering and AT-SPI**

Launch `linux-doctor-desktop --gui` under a real Wayland session (`weston` / GNOME / KDE) with `QT_QPA_PLATFORM=wayland` and `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`. Confirm zero QML warnings, clean scaling, keyboard traversal, and AT-SPI tree parity with X11.

- [ ] **Step 2: Fix and verify high-DPI 2x window sizing**

Reproduce the `2560x1600` overflow on a `1280x800` logical screen without WM clamping. If reproduced, clamp initial window geometry in `apps/desktop/qml/Main.qml` to `Math.min(preferredWidth, Screen.desktopAvailableWidth)` / `Math.min(preferredHeight, Screen.desktopAvailableHeight)` and verify at 1x and 2x.

- [ ] **Step 3: Live-trigger previously unverified dynamic UI states**

Using a test fixture / slow scan / denied Polkit rule, capture and verify:
1. `BusyIndicator` `Accessible.name` transition across `isScanning` / `isRepairing` / idle.
2. Active scan `Cancel` control cleanly persisting `ScanStatus::Cancelled`.
3. `error_occurred` dismissible alert banner.
4. `approval_message` feedback banner on denied/blocked approval.
5. Combined GUI + Polkit execution inside a desktop-enabled Ubuntu 24.04 VM (installed single `linux-doctor` `.deb`).

- [ ] **Step 4: Record results (and any non-fatal `GetApplicationBusAddress` / portal app-ID notes) in `CHANGELOG.md` and commit**

---

## Track D: Pre-v1.0 Architecture, Security & Governance Gates

### Task 7: Resolve `package.apt.refresh_metadata` Sandbox ADR & Boot/Kernel/Driver Scope Decision

**Files:**
- Create: `docs/adr/ADR-013-networked-package-refresh-boundary.md`
- Modify: `docs/adr/README.md`

- [ ] **Step 1: Author `ADR-013` deciding the network boundary for APT metadata refresh**

Compare explicitly:
- **Option A (Recommended for v1.0):** Keep `package.apt.refresh_metadata` deferred (`DEFERRED_PACKAGE_OPS`) so `linux-doctor-agent.service` stays strictly `RestrictAddressFamilies=AF_UNIX`.
- **Option B (Future):** Add a separate, dedicated systemd-activated helper unit with scoped network egress solely for `/usr/bin/apt-get update` (never widening `privileged-agent`).

- [ ] **Step 2: Record scope boundary for kernel downgrade, driver recovery, and bootloader mutations**

Confirm whether they remain planning/read-only guides for v1.0 (recommended until a dedicated recovery-image VM matrix and ADR exist).

- [ ] **Step 3: Update `docs/adr/README.md` index and commit**

```bash
git add docs/adr/ADR-013-networked-package-refresh-boundary.md docs/adr/README.md
git commit -m "Add ADR-013 for networked package refresh boundary"
```

---

### Task 8: Complete Pre-Release Security, Key Custody, Governance & Hardware Matrix Docs

**Files:**
- Create: `docs/security/threat-model.md`
- Modify: `docs/playbook-signing.md`
- Create: `GOVERNANCE.md`
- Modify: `Linux-Doctor-PRD.md` (§23 #8 reference hardware table)

- [ ] **Step 1: Write `docs/security/threat-model.md`**

Cover trust boundaries (unprivileged UI ↔ D-Bus/Polkit ↔ `privileged-agent` ↔ host OS), attacker models (malicious local user, crafted YAML/DB/FIFO/symlink, compromised remote knowledge endpoint, stale/replayed rollback), implemented mitigations (`v0.1.2` hardening), and residual risks. Track external security audit sign-off status honestly.

- [ ] **Step 2: Formalize `release-2027-01` key custody & rotation in `docs/playbook-signing.md`**

Document offline storage expectations, rotation cadence before `expires_at` (`1830072312858`), emergency sticky revocation (`"revoked": true` in `playbooks/trusted-keys.json`), and verification of backup/recovery procedure.

- [ ] **Step 3: Add `GOVERNANCE.md` and CI physical reference hardware matrix**

Define MIT contribution rules, playbook review/signing SLA, security disclosure contact, and the minimum reference hardware matrix for GPU/battery/thermal validation (`PRD` §23 #8).

- [ ] **Step 4: Commit**

```bash
git add docs/security/threat-model.md docs/playbook-signing.md GOVERNANCE.md Linux-Doctor-PRD.md
git commit -m "Add threat model, key custody checklist, governance, and hardware matrix"
```

---

## Track E: Optional Live Knowledge Transport (Post-Core v1.x)

### Task 9: Add Feature-Gated TLS `KnowledgeTransport` & Real `Ed25519` Article Verifier

**Files:**
- Create: `crates/ld-knowledge/src/ed25519_verifier.rs`
- Create: `crates/ld-knowledge/src/http_transport.rs` (behind optional Cargo feature `http-transport`, off by default)
- Modify: `crates/ld-knowledge/Cargo.toml`
- Modify: `crates/ld-knowledge/src/lib.rs`
- Test: `tests/integration/knowledge_and_packaging_tests.rs`

**Interfaces:**
- Consumes: `ld_knowledge::trust::{SignatureVerifier, ContentTrustStore, canonical_article_digest}`, `ld_knowledge::transport::{KnowledgeTransport, TransportRequest, TransportResponse, validate_transport_request}`, `ed25519-dalek` (already locked in `Cargo.toml`).
- Produces:
  - `pub struct Ed25519ContentVerifier;` implementing `SignatureVerifier`.
  - `#[cfg(feature = "http-transport")] pub struct TlsHttpTransport` implementing `KnowledgeTransport` with HTTPS-only enforcement, bounded response size, connect/read timeouts, max redirect cap, and explicit consent check (`OfflineTransport` remains the default in `KnowledgeClient::offline_default`).

- [ ] **Step 1: Write failing tests for `Ed25519ContentVerifier` and transport safety**

Assert:
- Valid Ed25519 signature over `canonical_article_digest` passes; tampered metadata, expired key, revoked key, or `signature: None` on `ReviewStatus::Verified` fails with `ErrorCode::PlaybookInvalid`.
- `TlsHttpTransport` (unit test with local mock/validator) rejects `http://` URLs, oversized bodies, redirect loops, and missing consent without touching the network.

- [ ] **Step 2: Implement `ed25519_verifier.rs` (no new dependency needed) and optional `http_transport.rs`**

Pin any newly added TLS HTTP client version explicitly in `Cargo.toml` and keep `http-transport` disabled by default so offline/v1.0 builds incur zero extra network dependencies.

- [ ] **Step 3: Run tests, clippy, and dependency audit**

Run: `cargo test -p ld-knowledge && cargo test -p ld-knowledge --features http-transport && cargo clippy -p ld-knowledge --all-targets -- -D warnings && cargo test --test knowledge_and_packaging_tests`
Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add crates/ld-knowledge/ tests/integration/knowledge_and_packaging_tests.rs Cargo.toml Cargo.lock
git commit -m "Add Ed25519 content verifier and optional TLS knowledge transport"
```

---

## Future Plan (Explicitly Deferred — Out of v1.0 Scope)

> **Future expansion target (deferred):**
> **Non-Ubuntu/Debian distros (Fedora, Rocky, AlmaLinux, openSUSE, Arch, Linux Mint, Pop!\_OS, NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS) and their adapters/packaging (`dracut`, `mkinitcpio`, DNF/RPM, Zypper, Pacman, `.rpm`, `PKGBUILD`, Flatpak).**

Planned phased exit criteria when these are brought into scope post-v1.0:

1. **Ubuntu/Debian derivatives (`Linux Mint`, `Pop!_OS`, `Kali`, `Raspberry Pi OS`):**
   - Relax/extend exact `ubuntu`/`debian` `distro_ids` compatibility rules and playbooks using tested `ID`/`ID_LIKE` policy + distro-specific VM smoke tests (`arm64` Qt `.deb` required for Raspberry Pi OS).
2. **RPM / `dracut` family (`Fedora`, `Rocky`, `AlmaLinux`):**
   - Enable `DNF/RPM` read-only adapter and optional scoped refresh per `ADR-013`.
   - Execute live `dracut` + `lsinitrd` verification inside Fedora/Rocky/AlmaLinux QEMU/KVM VMs (`boot.initramfs.rebuild` already contains `dracut` code paths).
   - Validate and build `.rpm` packaging (`packaging/distro/rpm/linux-doctor.spec`) in CI.
3. **`openSUSE` (`Zypper` + `dracut`):**
   - Add read-only `Zypper` package adapter, compatibility fixtures, and VM smoke suite.
4. **`Arch` (`Pacman` + `mkinitcpio`):**
   - Add read-only `Pacman` package adapter.
   - Implement `mkinitcpio` preset resolution for `boot.initramfs.rebuild` (currently fails closed with `CapabilityUnavailable`) and test in an Arch VM.
   - Validate and build `PKGBUILD` (`packaging/distro/arch/`).
5. **Immutable / source-based / minimal distros (`NixOS`, `Gentoo`, `Alpine`):**
   - Add explicit detection and honest read-only / guidance-only capability profiles (respecting declarative configs on NixOS, Portage/OpenRC on Gentoo, and `apk`/OpenRC/musl on Alpine — never applying APT/systemd assumptions).
6. **Sandboxed distribution (`Flatpak`):**
   - Finalize offline Cargo vendoring and D-Bus portal/host-agent boundary validation for `packaging/distro/flatpak/org.linuxdoctor.Desktop.yml`.
7. **Other deferred post-v1.0 capabilities:**
   - Optional remote AI explanations / cloud knowledge submission & moderation backend (strict opt-in consent + redaction).
   - Ranked local search (BM25 / FTS5 / stemming) replacing ASCII `substring_like`.
   - Kernel downgrade, driver recovery, and bootloader mutating operations (after dedicated ADR and rescue-tested VM matrix).
   - `arm64` Qt 6 `.deb` release builds.

---

## Verification Matrix Summary

After completing any code track:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings
cargo test --locked -p ld-desktop --features qt
```
Before tagging a release:
```bash
cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json --require-signed
```
