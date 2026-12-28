# Phase 5 — Offline Deterministic Evidence-Based Recommendations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Link every `CorrelationChain` and active `Finding` deterministically and offline to matching curated `offline_articles` (15), `offline_recovery_guides` (7), and verified catalog playbook metadata (3), completing the non-AI side of Phase 5 with zero schema migrations, zero new crates, zero network I/O, and zero privileged operations.

**Architecture:** Place pure, redacted presentation DTOs in `crates/ld-app-service/src/dto.rs` and a pure deterministic linker module in `crates/ld-app-service/src/recommendations.rs` (since `ld-app-service` already depends on `ld-diagnostics`, `ld-knowledge`, `ld-collectors`, `ld-playbooks`, `ld-config`, and `ld-domain` — zero `Cargo.toml` changes anywhere). Wire `recommendations` into `build_snapshot`, `AppService::run_readonly_scan`, and `AppService::recommend_for_latest_scan`. Expose `recommendations` on `DesktopShellViewModel` (preserving 16 canonical screens) and add `linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]`. Update canonical docs (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`).

**Tech Stack:** Rust workspace (edition 2024, MSRV 1.89), `ld-app-service`, `ld-diagnostics`, `ld-knowledge`, `ld-collectors`, `ld-playbooks`, `ld-config`, `ld-domain`, `apps/desktop`.

---

## Global Constraints

1. **Zero schema migrations:** Do NOT modify any file under `migrations/`. Recommendations are computed deterministically in memory over persisted findings, evidence, and correlation output.
2. **Zero new external crates and zero new workspace crates:** Do NOT modify any `Cargo.toml` or `Cargo.lock`.
3. **Strict offline, non-AI, non-privileged honesty:**
   - Zero network I/O, zero LLMs, zero subprocesses, zero privileged operations, zero auto-remediation.
   - `RecommendationsReportVm` MUST carry `offline_only: true`, `engine_mode: "deterministic_evidence_links_v1"`, and an explicit `disclaimer` stating recommendations are deterministic offline links (not AI advice, not proof of causation, and never auto-executed).
   - Never fabricate articles, guides, or playbooks. Use only:
     - the 15 bundled articles from `ld_knowledge::offline_articles()`
     - the 7 bundled guides from `ld_collectors::offline_recovery_guides()`
     - the 3 verified catalog YAML playbooks under `playbooks/catalog/` (`audio.restart_pipewire_user_service.yaml`, `network.flush_dns_cache.yaml`, `system.backup_resolved_config.yaml`).
   - Only active findings (`ResultStatus::Detected | ResultStatus::Suspected`) appear in `finding_recommendations`. `NotDetected`, `Unknown`, and `Skipped` findings MUST NOT generate finding recommendations.
   - Catalog playbook metadata in `playbooks/catalog/` is unsigned (`signature: None`). `RecommendedPlaybookVm` MUST report `is_signed: false` and an honest `execution_status_label` (`"Metadata only — signed playbook and user approval required before execution"`). Only link playbooks whose `review_status == ReviewStatus::Verified && deprecation.is_none()`.
   - Never falsely claim compatibility: compute `RecommendationCompatibility` (`Compatible`, `Incompatible`, `Unknown`) honestly against host `os_info` (`distro_id`, `architecture`, `init_system`).
   - Every `RecommendationBundleVm` MUST carry non-empty `limitations` explaining gaps (e.g., when no verified playbook exists, when unsigned metadata cannot execute, when compatibility is unknown/incompatible, and for correlation chains that correlation does not prove causation).
4. **Canonical identifiers & API hygiene:**
   - Keep `ScreenId::ALL` at 16 canonical screens (do NOT add a 17th screen).
   - Keep `recommendations` as a private module (`mod recommendations;`) in `ld-app-service` so no `ld_playbooks`/`ld_knowledge`/`ld_collectors` types leak into `ld-app-service` public API (preserves `public_api_does_not_leak_backend_crate_types`).
   - Use only real rule IDs, real correlation chain IDs, real article IDs, real guide IDs, and real catalog playbook IDs from this repository.
   - Do NOT modify `ld-domain`, `ld-diagnostics`, `ld-knowledge`, `ld-collectors`, or `ld-playbooks`.
5. **Privacy & redaction:** Run `ld_config::redact_text(...).0` on all human-readable text fields placed into recommendation DTOs (`disclaimer`, bundle `title`, `limitations`, article `title`/`summary`/`distro_notes`/`risk_notice`/`match_basis`, guide `title`/`applies_when`/`risk_notice`/`distro_notes`/`steps`/`do_not_do`/`match_basis`, playbook `title`/`description`/`execution_status_label`/`compatibility_note`/`match_basis`).
6. **Lint & verification hygiene:** Workspace lints enforce `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all = "warn"`, and `clippy::pedantic = "warn"`. Run focused tests while iterating, and run full verification (`cargo fmt --check`, `cargo clippy`, `cargo test`) on touched crates before completing.

---

## Task 1: Recommendation DTOs and deterministic linker module in `ld-app-service`

**Files:**
- Modify: `crates/ld-app-service/src/dto.rs`
- Create: `crates/ld-app-service/src/recommendations.rs`
- Modify: `crates/ld-app-service/src/lib.rs` (add `mod recommendations;` and re-export new DTOs)
- Test: unit tests inside `crates/ld-app-service/src/recommendations.rs`

**Requirements:**
- [ ] Zero changes to any `Cargo.toml` or `Cargo.lock`.
- [ ] Add serializable DTOs in `crates/ld-app-service/src/dto.rs` (with full doc comments for `missing_docs = "warn"`):
  - `RecommendationCompatibility` (`#[serde(rename_all = "snake_case")]`: `Compatible`, `Incompatible`, `Unknown`)
  - `RecommendationTargetKind` (`#[serde(rename_all = "snake_case")]`: `CorrelationChain`, `Finding`)
  - `RecommendedArticleVm`:
    - `pub id: String`
    - `pub title: String`
    - `pub summary: String`
    - `pub matched_rule_ids: Vec<String>` (sorted, deduplicated)
    - `pub distro_notes: String`
    - `pub risk_notice: String`
    - `pub review_status_label: String` (`"Verified (bundled)"`)
    - `pub compatibility: RecommendationCompatibility`
    - `pub compatibility_note: String`
    - `pub content_hash: String`
    - `pub match_basis: String`
  - `RecommendedGuideVm`:
    - `pub id: String`
    - `pub title: String`
    - `pub applies_when: String`
    - `pub risk_notice: String`
    - `pub requires_live_media: bool`
    - `pub distro_notes: String`
    - `pub steps: Vec<String>`
    - `pub do_not_do: Vec<String>`
    - `pub match_basis: String`
  - `RecommendedPlaybookVm`:
    - `pub id: String`
    - `pub version: String`
    - `pub title: String`
    - `pub description: String`
    - `pub risk: RiskDisplay` (via `crate::labels::risk_display`)
    - `pub requires_reboot: bool`
    - `pub review_status_label: String` (`"Verified metadata (bundled catalog)"`)
    - `pub is_signed: bool`
    - `pub execution_status_label: String`
    - `pub compatibility: RecommendationCompatibility`
    - `pub compatibility_note: String`
    - `pub supported_distros: Vec<String>`
    - `pub match_basis: String`
  - `RecommendationBundleVm`:
    - `pub target_kind: RecommendationTargetKind`
    - `pub target_id: String`
    - `pub title: String`
    - `pub rule_ids: Vec<String>` (sorted, deduplicated)
    - `pub articles: Vec<RecommendedArticleVm>` (sorted by `id` asc)
    - `pub recovery_guides: Vec<RecommendedGuideVm>` (sorted by `id` asc)
    - `pub playbooks: Vec<RecommendedPlaybookVm>` (sorted by `id` asc)
    - `pub limitations: Vec<String>` (non-empty)
  - `RecommendationsReportVm`:
    - `pub offline_only: bool` (always `true`)
    - `pub engine_mode: String` (`"deterministic_evidence_links_v1"`)
    - `pub disclaimer: String`
    - `pub chain_recommendations: Vec<RecommendationBundleVm>` (preserves input `report.chains` order)
    - `pub finding_recommendations: Vec<RecommendationBundleVm>` (active `Detected`/`Suspected` findings sorted by severity desc, confidence desc, `rule_id` asc, `target_id` asc)
    - `pub catalog_articles_total: usize` (`15`)
    - `pub catalog_guides_total: usize` (`7`)
    - `pub catalog_playbooks_total: usize` (`3`)
- [ ] Re-export `RecommendationBundleVm`, `RecommendationCompatibility`, `RecommendationTargetKind`, `RecommendationsReportVm`, `RecommendedArticleVm`, `RecommendedGuideVm`, `RecommendedPlaybookVm` from `crates/ld-app-service/src/lib.rs`.
- [ ] Implement `crates/ld-app-service/src/recommendations.rs`:
  - Constants:
    - `pub(crate) const RECOMMENDATIONS_ENGINE_MODE: &str = "deterministic_evidence_links_v1";`
    - `pub(crate) const RECOMMENDATIONS_DISCLAIMER: &str = "Recommendations are deterministically linked offline from curated local articles, recovery guides, and verified catalog playbook metadata. They are not AI-generated advice, do not prove causation, and never execute automatically.";`
    - `const UNSIGNED_PLAYBOOK_EXECUTION_STATUS: &str = "Metadata only — signed playbook and user approval required before execution";`
    - `const SIGNED_PLAYBOOK_EXECUTION_STATUS: &str = "Signed metadata — explicit review and user approval required before execution";`
  - Bundled catalog playbooks loaded via `include_str!` from `../../../playbooks/catalog/`:
    - `audio.restart_pipewire_user_service.yaml`
    - `network.flush_dns_cache.yaml`
    - `system.backup_resolved_config.yaml`
    - Parse via `Playbook::from_yaml`; filter to `review_status == ReviewStatus::Verified && deprecation.is_none()` when building recommendations, while `catalog_playbooks_total` reports the count of bundled catalog playbooks loaded (`3`).
    - Explicit static `PLAYBOOK_LINKS` mapping verified catalog playbooks to rules/chains:
      - `audio.restart_pipewire_user_service` -> rules: `["audio.pipewire.user_service_inactive"]`, chains: `["corr.audio.pipewire_alsa_chain"]`
      - Also match ANY verified non-deprecated catalog playbook whose `id` is listed in a finding's `remediation_ids` (or in a chain's supporting findings' `remediation_ids`), recording exact match basis (e.g., `"Declared by finding remediation_ids"` or `"Matches rule 'audio.pipewire.user_service_inactive'"`).
      - Do NOT blindly attach `network.flush_dns_cache` or `system.backup_resolved_config` to unrelated rules/chains when not referenced by `remediation_ids`.
  - Curated offline articles (`ld_knowledge::offline_articles()`):
    - Match every `OfflineArticle` where `article.rule_ids` intersects the target's `rule_ids`.
    - Compatibility against `os_info: Option<&OsInfo>`:
      - `None` -> `Unknown` (`"Host distribution unavailable; verify article compatibility before following steps."`)
      - `Some(os)` matching `article.compatibility` (case-insensitive) -> `Compatible` (`format!("Applies to distribution '{}'.", os.id)`)
      - `Some(os)` not matching -> `Incompatible` (`format!("Guidance targets {}; host reported '{}'.", article.compatibility.join(", "), os.id)`)
    - Record `content_hash: article.content_hash()` and `match_basis` listing matched rule ID(s).
  - Curated offline recovery guides (`ld_collectors::offline_recovery_guides()`):
    - Static `GUIDE_LINKS` mapping covering **all 7** real guide IDs:
      - `emergency_mode` -> chains: `["corr.storage.readonly_service_package_chain", "corr.packages.dpkg_boot_interruption"]`, rules: `["services.systemd.failed_units", "system.files.integrity"]`
      - `failed_kernel_boot` -> chains: `["corr.boot.initramfs_dkms_chain"]`, rules: `["boot.kernel.health", "boot.kernel.downgrade_safety", "boot.bootloader.write_guard"]`
      - `broken_fstab` -> chains: `["corr.storage.readonly_service_package_chain"]`, rules: `["system.files.integrity", "storage.mount.readonly_detected"]`
      - `mounted_filesystem_fsck` -> chains: `["corr.storage.readonly_service_package_chain"]`, rules: `["storage.fs.mounted_repair_refused", "storage.mount.readonly_detected", "storage.health.summary"]`
      - `dkms_driver_mismatch` -> chains: `["corr.boot.initramfs_dkms_chain", "corr.gpu.driver_display_chain"]`, rules: `["boot.kernel.health", "gpu.drm.no_driver_bound", "gpu.driver.status"]`
      - `interrupted_package_update` -> chains: `["corr.packages.dpkg_boot_interruption"]`, rules: `["packages.apt.health"]`
      - `missing_initramfs` -> chains: `["corr.boot.initramfs_dkms_chain", "corr.packages.dpkg_boot_interruption"]`, rules: `["boot.kernel.health"]`
    - Note for `missing_initramfs` / `dkms_driver_mismatch` when matched by `boot.kernel.health` rule alone: phrase `match_basis` honestly as `"Related to rule 'boot.kernel.health'"` (never claim initramfs is missing or DKMS mismatched purely from the rule ID).
  - Playbook platform compatibility against `os_info: Option<&OsInfo>`:
    - `None` -> `Unknown` (`"Host platform unavailable; verify distro, architecture, and init system compatibility."`)
    - `Some(os)` checking `distro_ids` (case-insensitive), `architecture` (case-insensitive), and `init_system` membership -> `Compatible` or `Incompatible` with explicit reason naming every mismatch.
  - Primary public-within-crate function:
    ```rust
    pub(crate) fn build_recommendations(
        correlation: &CorrelationReport,
        findings: &[Finding],
        os_info: Option<&OsInfo>,
    ) -> RecommendationsReportVm
    ```
  - Always redact all human-readable text fields with `ld_config::redact_text(...).0`.
  - Guarantee non-empty `limitations` on every bundle:
    - Always note for chains: `"Linked from a correlation hypothesis; correlation does not prove causation."`
    - If `playbooks.is_empty()`: `"No verified catalog repair playbook is currently mapped to this item; use read-only guidance above."`
    - If any playbook has `!is_signed`: `"Linked catalog playbook metadata is unsigned; execution requires a verified signature and explicit user approval."`
    - If any article or playbook is `Incompatible` or `Unknown`: add concise compatibility warning.
    - If `articles.is_empty() && recovery_guides.is_empty()`: `"No curated offline article or recovery guide matches this rule ID."`
  - Unit tests (TDD: write failing tests or verify behavior thoroughly):
    - Empty input returns `offline_only: true`, `engine_mode`, non-empty `disclaimer`, zero bundles, and catalog totals `(15, 7, 3)`.
    - All 3 catalog YAML playbooks parse cleanly as `ReviewStatus::Verified` with `deprecation.is_none()`.
    - Exact bijection between `GUIDE_LINKS` IDs and `offline_recovery_guides()` IDs (all 7 real IDs, zero phantoms, zero missing).
    - Every one of the 21 canonical rule IDs links to at least 1 curated `offline_articles` entry when presented as an active finding.
    - Inactive findings (`NotDetected`, `Unknown`, `Skipped`) never appear in `finding_recommendations`.
    - `audio.pipewire.user_service_inactive` active finding (and `corr.audio.pipewire_alsa_chain`) links `kb.audio.pipewire_inactive` and `audio.restart_pipewire_user_service` with `is_signed == false` and honest metadata-only `execution_status_label`.
    - `remediation_ids` direct reference links `network.flush_dns_cache` when explicitly present, and does NOT link `network.flush_dns_cache` or `system.backup_resolved_config` to unrelated rules.
    - Compatibility evaluation: `ubuntu` marks `kb.packages.apt_health` `Compatible` while `fedora` marks it `Incompatible`; `os_info == None` marks articles and playbooks `Unknown`; `ubuntu` + `systemd` + `x86_64` marks `audio.restart_pipewire_user_service` `Compatible`, whereas `InitSystem::OpenRc` marks it `Incompatible`.
    - Redaction: finding title containing `/home/aliceuser`, `token=sk-recsecret9876543210`, and `10.20.30.40` is redacted in `RecommendationBundleVm.title`.
    - Determinism: shuffling input `findings` yields identical `RecommendationsReportVm`.
- [ ] Run `cargo test -p ld-app-service --lib` and `cargo clippy -p ld-app-service --lib --tests`.

---

## Task 2: Wire `recommendations` into `screens.rs`, `AppService`, `DesktopShellViewModel`, `--recommend` CLI, and integration tests

**Files:**
- Modify: `crates/ld-app-service/src/dto.rs` (add `pub recommendations: RecommendationsReportVm` to `ScanRunDto` and `AppSnapshotDto`)
- Modify: `crates/ld-app-service/src/screens.rs` (compute `recommendations` in `build_snapshot` using `&correlation_report`, `&input.latest_findings`, `input.os_info.as_ref()`)
- Modify: `crates/ld-app-service/src/service.rs` (populate `recommendations` in `run_readonly_scan` and add `pub async fn recommend_for_latest_scan(&self) -> Result<RecommendationsReportVm, SafeUiError>`)
- Modify: `apps/desktop/src/view_models/screens.rs` (add `pub recommendations: RecommendationsReportVm` on `DesktopShellViewModel`, keeping `navigation.len() == 16`)
- Modify: `apps/desktop/src/main.rs` (add `Command::Recommend { db_path: Option<PathBuf>, root: Option<PathBuf> }`, `--recommend` flag, usage line, and parser unit tests)
- Modify: `tests/integration/gui_vertical_slice_tests.rs` (add empty-DB and fixture-scan end-to-end integration tests matching the `--correlate` test pattern)

**Requirements:**
- [ ] In `crates/ld-app-service/src/service.rs`:
  - `run_readonly_scan`: reuse the `CorrelationReport` already computed from `correlate_findings(&output.findings, &evidence)` and pass it plus `self.platform.os_info().await.ok().as_ref()` into `build_recommendations(...)`.
  - Add `pub async fn recommend_for_latest_scan(&self) -> Result<RecommendationsReportVm, SafeUiError>`:
    - Loads `os_info = self.platform.os_info().await.ok()`.
    - Loads latest scan via `self.storage.list_scans(1)`.
    - If empty DB, returns `build_recommendations(&correlate_findings(&[], &[]), &[], os_info.as_ref())` (never errors on empty DB, preserves `offline_only: true`, catalog totals `15`/`7`/`3`).
    - Otherwise loads `findings` and `evidence` for the latest scan, computes `correlation = correlate_findings(&findings, &evidence)`, and returns `build_recommendations(&correlation, &findings, os_info.as_ref())`.
  - Note: `recommend_for_latest_scan` signature MUST only expose `RecommendationsReportVm` and `SafeUiError` (passes `public_api_does_not_leak_backend_crate_types`).
- [ ] In `apps/desktop/src/view_models/screens.rs`:
  - Add `pub recommendations: RecommendationsReportVm` to `DesktopShellViewModel` and populate from `snapshot.recommendations.clone()`.
  - Keep `navigation` at 16 canonical screens.
- [ ] In `apps/desktop/src/main.rs`:
  - Add `Command::Recommend { db_path: Option<PathBuf>, root: Option<PathBuf> }` for `--recommend [--db <path>] [--root <path>] [--json]`.
  - Update `print_usage()`.
  - Call `service.recommend_for_latest_scan().await` and emit JSON via `emit_json`.
  - Add CLI parser unit tests (`parse_recommend_bare_defaults_to_none_paths`, `parse_recommend_accepts_db_root_and_json`).
- [ ] In `tests/integration/gui_vertical_slice_tests.rs`:
  - Add `recommend_latest_scan_and_cli_on_empty_db_return_empty_offline_report` verifying `offline_only`, `engine_mode`, non-empty `disclaimer`, zero bundles, catalog totals `(15, 7, 3)`, and exact equality across `recommend_for_latest_scan`, `load_snapshot`, and `--recommend` CLI.
  - Add `recommend_fixture_scan_links_articles_guides_playbooks_and_redacts` verifying:
    - Real Phase 2/4 fixture scan (`ubuntu`, `dpkg` broken, missing initramfs, low memory/no swap) produces linked `chain_recommendations` and `finding_recommendations`.
    - `corr.boot.initramfs_dkms_chain` links `kb.boot.kernel_recovery` and recovery guides including `missing_initramfs`.
    - `corr.packages.dpkg_boot_interruption` links `kb.packages.apt_health` and `interrupted_package_update`.
    - Persisting an active `audio.pipewire.user_service_inactive` finding (plus sensitive `/home/recuser`, `token=sk-recsecret9876543210`, `10.20.30.40` canary) links `kb.audio.pipewire_inactive` and `audio.restart_pipewire_user_service` (`is_signed: false`, `compatibility: compatible`), redacts all raw secrets in JSON output, and matches `load_snapshot` and `--recommend` CLI identically.
    - `ScreenId::ALL.len() == 16`.
- [ ] Run `cargo test -p ld-app-service --lib`, `cargo test -p ld-app-service --test gui_vertical_slice_tests`, `cargo test -p ld-desktop --all-targets`, and `cargo clippy -p ld-app-service -p ld-desktop --all-targets`.

---

## Task 3: Canonical documentation updates

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `CHANGELOG.md`

**Requirements:**
- [ ] Update `README.md` with `--recommend` CLI flag, `ld-app-service` deterministic evidence-based recommendations summary (15 articles, 7 guides, 3 verified catalog playbooks), explicit honesty limits (unsigned metadata-only playbooks, non-AI, no network/privileged ops), and verified workspace test count.
- [ ] Update `Linux-Doctor-PRD.md` Phase 5 progress block to record evidence-based recommendations completing the non-AI side of Phase 5 (keeping optional AI assistant, native Qt 6/QML linking/rendering, and live TLS HTTP transport explicitly pending).
- [ ] Update `Linux-Doctor-TDD.md` with the `RecommendationsReportVm` / `RecommendationBundleVm` / `RecommendedArticleVm` / `RecommendedGuideVm` / `RecommendedPlaybookVm` contracts, `AppService::recommend_for_latest_scan`, and `--recommend` CLI flag.
- [ ] Update `CHANGELOG.md` under `[Unreleased]` -> `Added` with concise, factual, user-facing bullets naming exact modules, DTOs, CLI flag, zero-migration/zero-dep invariants, and verified test counts on this branch.
- [ ] Run final workspace checks: `cargo fmt --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`.
