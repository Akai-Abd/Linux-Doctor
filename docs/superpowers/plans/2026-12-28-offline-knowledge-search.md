# Offline Knowledge Search (Option A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement offline-only substring (`LIKE`) knowledge search across the 7 existing built-in recovery guides, a curated 15-article reviewed Phase 2/4 offline article pack, persisted redacted local diagnostic findings, and unexpired verified `knowledge_cache` rows using existing `migrations/0002_knowledge_cache.sql` — with zero schema migrations and zero new external crates.

**Architecture:** Add a self-contained static article pack and substring search helper in `ld-knowledge`, orchestrate unified 4-source search/redaction/ranking in `ld-app-service` (`AppService::search_offline_knowledge`), expose it via the headless desktop CLI (`linux-doctor-desktop --search`) and update `GlobalSearch.qml` accessibility/copy, and document the change across `README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, and `CHANGELOG.md`.

**Tech Stack:** Rust workspace (edition 2024, MSRV 1.89), `ld-knowledge`, `ld-collectors`, `ld-storage` (`rusqlite` + existing `migrations/0002_knowledge_cache.sql`), `ld-config` (`redact_text`), `ld-app-service`, `apps/desktop`.

---

## Global Constraints

1. **Zero schema migrations:** Do NOT modify `migrations/0001_initial.sql`, `migrations/0002_knowledge_cache.sql`, or `migrations/0003_repair_integrity.sql`. Reuse `SqliteStorage::search_knowledge` as-is (`LIKE` substring search with `ESCAPE '\'`, unexpired `review_status = 'verified'` rows only).
2. **Zero new external crates:** Do NOT add any external dependency to root `Cargo.toml` or `Cargo.lock`. Only workspace-internal dependency `ld-knowledge.workspace = true` may be added to `crates/ld-app-service/Cargo.toml`.
3. **Zero network I/O and fail-closed offline honesty:** All search paths operate 100% locally. Explicitly disclose `"substring_like"` match mode (no stemming, no BM25, no fuzzy ranking) and `offline_only: true`.
4. **Lint & safety hygiene:** Workspace lints enforce `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all = "warn"`, and `clippy::pedantic = "warn"`. Run `cargo clippy` and `cargo fmt --check` on touched crates before claiming completion.
5. **Security & privacy hygiene:**
   - Only `ReviewStatus::Verified` articles/cache rows are returned.
   - Redact `title`, `summary`, and `body_or_steps` for `LocalFinding` and `LocalCache` items using `ld_config::redact_text`.
   - Validate query length (`<= ld_knowledge::MAX_QUERY_LEN`, i.e., `256` bytes) and clamp `limit` to `1..=ld_knowledge::MAX_SEARCH_LIMIT` (`50`), returning empty results when `limit == 0` or when whitespace-split ASCII-lowercased terms of length `>= 2` are empty (matching `SqliteStorage::search_knowledge`).
   - Do NOT auto-execute any command, repair, or remote request. Never emit fake repair success claims.
6. **Exact canonical identifiers:** Keep `ScreenId::ALL` at 16 canonical screens. Match all 21 real rule IDs across `rules/catalog/` and `crates/ld-rules/src/`. Use `source` strings: `"bundled_guide"`, `"bundled_article"`, `"local_finding"`, `"local_cache"`.
7. **Repo test conventions:** Do NOT use `cargo clean` or alter unrelated files. Leave `crates/ld-storage/src/knowledge_cache.rs` untouched unless a real defect is found.

---

## Task 1: Curated 15-article offline pack in `ld-knowledge`

**Files:**
- Create: `crates/ld-knowledge/src/offline_articles.rs`
- Modify: `crates/ld-knowledge/src/lib.rs`
- Test: unit tests inside `crates/ld-knowledge/src/offline_articles.rs`

**Requirements:**
- [ ] Define `OfflineArticle` (fields: `id: &'static str`, `title: &'static str`, `summary: &'static str`, `body_markdown: &'static str`, `rule_ids: &'static [&'static str]`, `error_signatures: &'static [&'static str]`, `categories: &'static [&'static str]`, `distro_notes: &'static str`, `compatibility: &'static [&'static str]`, `risk_notice: &'static str`, `review_status: ReviewStatus` = `ReviewStatus::Verified`).
- [ ] Implement `OfflineArticle::content_hash(&self) -> String` computing lowercase SHA-256 hex digest over `self.body_markdown` using existing `crate::trust::sha256_hex`.
- [ ] Implement `OfflineArticle::to_cache_entry(&self, fetched_at: UnixMillis) -> KnowledgeCacheEntry` with:
  - `content_type: "article".to_owned()`
  - `source_url: None`
  - `review_status: ReviewStatus::Verified`
  - `content_json`: JSON object containing `body_markdown`, `rule_ids`, `error_signatures`, `categories`, `distro_notes`, `risk_notice`, `source: "bundled_article"`
  - `compatibility_json`: JSON object containing `distribution_ids` (`self.compatibility`)
  - `content_hash`: `self.content_hash()`
  - `fetched_at`
  - `expires_at: None`
- [ ] Define `OfflineArticleMatch` (fields: `article: OfflineArticle`, `match_count: usize`).
- [ ] Implement `pub fn offline_articles() -> Vec<OfflineArticle>` returning **exactly 15** reviewed, honest, non-destructive Phase 2/4 articles covering **all 21** real rule IDs in this repository:
  1. `kb.audio.alsa_no_cards` → `["audio.alsa.no_cards_detected"]`
  2. `kb.audio.pipewire_inactive` → `["audio.pipewire.user_service_inactive", "audio.output.unverified"]`
  3. `kb.gpu.drm_no_devices` → `["gpu.drm.no_devices_detected"]`
  4. `kb.gpu.drm_no_driver` → `["gpu.drm.no_driver_bound", "gpu.driver.status"]`
  5. `kb.network.no_interface` → `["network.interface.none_detected"]`
  6. `kb.storage.readonly_mount` → `["storage.mount.readonly_detected", "storage.health.summary"]`
  7. `kb.storage.mounted_fsck_refused` → `["storage.fs.mounted_repair_refused"]`
  8. `kb.system.memory_low` → `["system.memory.low_available", "system.memory.snapshot_disclaimer"]`
  9. `kb.system.no_swap` → `["system.memory.no_swap_configured"]`
  10. `kb.system.init_unknown` → `["system.init.unknown"]`
  11. `kb.system.unsupported_distro` → `["system.os.unsupported_distribution"]`
  12. `kb.services.failed_units` → `["services.systemd.failed_units"]`
  13. `kb.packages.apt_health` → `["packages.apt.health"]`
  14. `kb.system.files_integrity` → `["system.files.integrity"]`
  15. `kb.boot.kernel_recovery` → `["boot.kernel.health", "boot.kernel.downgrade_safety", "boot.bootloader.write_guard"]`
  Each article MUST include concrete error signatures (e.g. `no soundcards found`, `Read-only file system`, `Unit failed`, `dpkg was interrupted`, `broken symlink`, `vmlinuz`, `missing initramfs`, `DKMS`, `tainted`), safe read-only verification commands (no destructive commands, no `fsck -y` on mounted FS, no force-removal of locks/kernels, no recursive chmod/chown), explicit risk notice, and distribution notes (Ubuntu/Debian, Fedora/Rocky/AlmaLinux, Arch, openSUSE where relevant).
- [ ] Implement `pub fn search_offline_articles(query: &str, limit: usize) -> Vec<OfflineArticleMatch>` using ASCII-lowercased whitespace-split terms with `len() >= 2`. Return `Vec::new()` when `terms.is_empty() || limit == 0`. Search across `id`, `title`, `summary`, `body_markdown`, `rule_ids`, `error_signatures`, `categories`, `distro_notes`, `risk_notice`. Rank by descending term hit count (`match_count`), then ascending `article.id`. Truncate to `limit`.
- [ ] Re-export `OfflineArticle`, `OfflineArticleMatch`, `offline_articles`, `search_offline_articles` from `crates/ld-knowledge/src/lib.rs`.
- [ ] Add unit tests verifying:
  - Exactly 15 articles with unique non-empty IDs, titles, summaries, bodies, distro notes, risk notices, and `ReviewStatus::Verified`.
  - All 21 real rule IDs appear across the 15 articles.
  - `content_hash()` returns valid 64-char lowercase hex SHA-256 matching `sha256_hex(article.body_markdown.as_bytes())`.
  - `to_cache_entry()` produces `content_type == "article"`, `source_url == None`, `expires_at == None`, `review_status == ReviewStatus::Verified`.
  - `search_offline_articles` handles empty/whitespace/1-char/`limit == 0`, matches rule IDs, error signatures, distro notes, ranks multi-term hits above single-term hits, and sorts deterministically on ties.
- [ ] Run `cargo test -p ld-knowledge` and `cargo clippy -p ld-knowledge --all-targets`.

---

## Task 2: Unified 4-source offline knowledge search in `ld-app-service`

**Files:**
- Modify: `crates/ld-app-service/Cargo.toml` (add `ld-knowledge.workspace = true`)
- Modify: `crates/ld-app-service/src/dto.rs`
- Create: `crates/ld-app-service/src/knowledge.rs`
- Modify: `crates/ld-app-service/src/service.rs`
- Modify: `crates/ld-app-service/src/lib.rs`
- Test: unit tests inside `crates/ld-app-service/src/knowledge.rs`

**Requirements:**
- [ ] Add DTO types in `crates/ld-app-service/src/dto.rs`:
  - `KnowledgeSourceKind` enum (`#[serde(rename_all = "snake_case")]`):
    - `BundledGuide` (label `"Bundled recovery guide"`)
    - `BundledArticle` (label `"Bundled offline article"`)
    - `LocalFinding` (label `"Local diagnostic finding"`)
    - `LocalCache` (label `"Cached knowledge entry"`)
  - `KnowledgeSearchResultVm`:
    - `id: String`
    - `source: KnowledgeSourceKind`
    - `source_label: String`
    - `title: String`
    - `summary: String`
    - `body_or_steps: String`
    - `rule_ids: Vec<String>`
    - `distro_notes: Option<String>`
    - `risk_notice: Option<String>`
    - `requires_live_media: bool`
    - `review_status_label: String`
    - `match_count: usize`
    - `content_hash: Option<String>`
  - `KnowledgeSearchResponseVm`:
    - `query: String`
    - `match_mode: String` (always `"substring_like"`)
    - `offline_only: bool` (always `true`)
    - `total_matches: usize` (count before `limit` truncation)
    - `results: Vec<KnowledgeSearchResultVm>`
    - `limitation_note: String` (explicitly states substring-only case-insensitive matching; no stemming, BM25, or remote lookup)
- [ ] Implement `crates/ld-app-service/src/knowledge.rs` with `pub(crate) fn search_all_offline_sources(...)` (and query validation helper) combining:
  1. `ld_collectors::offline_recovery_guides()` (7 guides — searchable across `id`, `title`, `applies_when`, `risk_notice`, `steps`, `do_not_do`, `distro_notes`; `review_status_label: "Built-in offline guide"`).
  2. `ld_knowledge::offline_articles()` (15 articles — searchable across `id`, `title`, `summary`, `body_markdown`, `rule_ids`, `error_signatures`, `categories`, `distro_notes`, `risk_notice`; `review_status_label: "Verified (bundled)"`).
  3. Persisted local findings from `storage.list_all_findings(MAX_FINDING_SEARCH_SCAN)` where `MAX_FINDING_SEARCH_SCAN = 200` (searchable across `rule_id`, redacted `title`, redacted `summary`, redacted `explanation`; `review_status_label: "Local finding (<status>)"`; `risk_notice: None`; **never search unredacted raw text** — redact first, then match on redacted text so sensitive terms cannot be oracle-probed!).
  4. Cached `knowledge_cache` rows via `storage.search_knowledge(trimmed_query, effective_limit, now)` (`migrations/0002_knowledge_cache.sql` `LIKE` search — already filters `review_status = 'verified'` and unexpired rows; redact `title`, `summary`, and optional `body_markdown`/`body` string extracted from `content_json`; `review_status_label: "Verified (cached)"`).
  - Note on `knowledge_cache` limit: pass `MAX_SEARCH_LIMIT` (`50`) to `storage.search_knowledge` so total cross-source ranking doesn't miss a multi-term cached hit if `limit` is small (e.g. `limit = 3`), then truncate merged results to `effective_limit`.
  - Query validation:
    - Trim leading/trailing whitespace.
    - If `trimmed.len() > ld_knowledge::MAX_QUERY_LEN`, return `SafeUiError` with `ErrorCode::InvalidArgument`.
    - Clamp `effective_limit = limit.min(ld_knowledge::MAX_SEARCH_LIMIT as usize)`.
    - Extract unique whitespace-separated ASCII-lowercased terms with `len() >= 2`.
    - If `terms.is_empty() || effective_limit == 0`, return `Ok(KnowledgeSearchResponseVm { query, match_mode: "substring_like", offline_only: true, total_matches: 0, results: vec![], limitation_note })` without hitting SQLite.
  - Deduplication & deterministic ranking:
    - Deduplicate by `(source, id)` — Wait: if a `local_cache` row has the same `id` as a `bundled_article`, prefer keeping the entry with higher `match_count`, tie-breaking by source priority: `LocalFinding` (0) < `BundledGuide` (1) < `BundledArticle` (2) < `LocalCache` (3), then ascending `id`.
    - Sort all hits by `b.match_count.cmp(&a.match_count)`, then source priority asc, then `a.id.cmp(&b.id)`.
    - Set `total_matches = ranked.len()` and truncate `results` to `effective_limit`.
- [ ] Add `pub async fn search_offline_knowledge(&self, query: &str, limit: usize) -> Result<KnowledgeSearchResponseVm, SafeUiError>` on `AppService` in `crates/ld-app-service/src/service.rs`.
- [ ] Re-export `KnowledgeSearchResponseVm`, `KnowledgeSearchResultVm`, `KnowledgeSourceKind` from `crates/ld-app-service/src/lib.rs`.
- [ ] Add focused unit tests in `crates/ld-app-service/src/knowledge.rs` covering:
  - Query validation (overlong > 256 bytes rejected, empty/1-char/`limit == 0` return empty with `offline_only: true` and `match_mode: "substring_like"`).
  - Deduplication between `bundled_article` and identical-ID `local_cache` entry.
  - Ranking by `match_count` desc, source priority asc, `id` asc.
  - Redaction prevents matching or exposing secrets/home paths/IPs from local findings.
  - `limit` truncation preserves `total_matches`.
- [ ] Run `cargo test -p ld-app-service` and `cargo clippy -p ld-app-service --all-targets`.

---

## Task 3: Headless desktop `--search` CLI, `GlobalSearch.qml` copy, and integration tests

**Files:**
- Modify: `apps/desktop/src/main.rs`
- Modify: `apps/desktop/qml/components/GlobalSearch.qml`
- Modify: `tests/integration/gui_vertical_slice_tests.rs`

**Requirements:**
- [ ] Extend `apps/desktop/src/main.rs` with:
  - `--search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]`
  - Default `--limit` = `10`; reject missing/invalid/non-numeric `--limit` with clear message and `ExitCode::FAILURE`.
  - Reject missing `<query>` after `--search`.
  - Output pretty JSON of `KnowledgeSearchResponseVm` (matching `--scan-once` and `--dump-snapshot` style).
  - Update `print_usage()` to list `--search`.
- [ ] Update `apps/desktop/qml/components/GlobalSearch.qml` placeholder and `Accessible.description` to note offline knowledge, recovery guides, findings, and cached articles (keep file minimal; do NOT add uncompilable speculative QML pages).
- [ ] Add integration test(s) in `tests/integration/gui_vertical_slice_tests.rs` using `AppService::open_in_memory(...)` + `SqliteStorage` (wait: check if `AppService` exposes a test hook or if we can use `AppService::open(&db_path, root, arch)` with a temp SQLite file populated via `SqliteStorage::open(&db_path)` + `put_knowledge(...)` — YES! Using a temp SQLite file tests the real `migrations/0002_knowledge_cache.sql` on disk AND `AppService::open` end-to-end!):
  - Verify `storage.applied_migrations()` is still `[1, 2, 3]` (zero new schema migrations).
  - Run a scan producing local findings, seed `knowledge_cache` with:
    1. A valid verified unexpired entry (`kb.cache.test_custom`) containing a realistic diagnostic phrase and a secret/path token to verify redaction.
    2. A verified **expired** entry (`kb.cache.expired`) — MUST NOT appear.
    3. Verify `search_offline_knowledge` finds:
       - `BundledGuide` (e.g., query `"emergency.target"` or `"fstab"`)
       - `BundledArticle` (e.g., query `"system.files.integrity"` or `"pipewire"`)
       - `LocalFinding` (e.g., matching a finding produced by the scan; confirm redacted title/summary)
       - `LocalCache` (e.g., query matching `kb.cache.test_custom`; confirm expired entry excluded and redaction applied)
       - SQL `LIKE` wildcard characters (`"%%"`, `"__"`) return empty results without matching everything.
       - `match_mode == "substring_like"`, `offline_only == true`, non-empty `limitation_note`.
       - Verify `kb.boot.kernel_recovery` bundled article can be round-tripped via `to_cache_entry()` into `SqliteStorage::put_knowledge` and retrieved back cleanly.
- [ ] Run `cargo test --test gui_vertical_slice_tests`, `cargo test -p linux-doctor-desktop`, `cargo clippy -p linux-doctor-desktop --all-targets`, and a CLI smoke run (`cargo run -p linux-doctor-desktop -- --search fstab --limit 5 --db <temp>`).

---

## Task 4: Mandatory documentation updates and full workspace verification

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `CHANGELOG.md`

**Requirements:**
- [ ] Update `README.md` (feature list / CLI usage with `--search`, offline knowledge search behavior, substring-only limitation, `migrations/0002` reuse).
- [ ] Update `Linux-Doctor-PRD.md` (knowledge search status noting Option A implementation: 7 recovery guides + 15 bundled Phase 2/4 articles + redacted local findings + cached `knowledge_cache` rows over existing `LIKE` search; explicitly disclose substring-only trade-off, no stemming/BM25).
- [ ] Update `Linux-Doctor-TDD.md` (note `ld-knowledge::offline_articles`, `AppService::search_offline_knowledge`, `KnowledgeSourceKind`/`KnowledgeSearchResultVm`/`KnowledgeSearchResponseVm`, `--search` CLI flag, zero schema migrations).
- [ ] Update `CHANGELOG.md` `[Unreleased]` with accurate, concise imperative entries under `Added`, `Changed`, and known limitation (`LIKE` substring matching only, no stemming/BM25).
- [ ] Run full verification:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets`
  - `cargo test --workspace`
- [ ] Verify exact test counts before recording them in docs.
