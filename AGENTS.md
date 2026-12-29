# AGENTS.md — Project Instructions for AI Agents

## Scope

- **Target distributions (decided 2026-12-28):** Target **Ubuntu and Debian only** (`x86_64`, `systemd`, APT/dpkg, `.deb` packaging). All other distributions (Fedora, Rocky Linux, AlmaLinux, openSUSE, Arch Linux, NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS, etc.) and their package/initramfs/packaging work (`dracut`, `mkinitcpio`, `dnf`, `zypper`, `pacman`, `.rpm`, `PKGBUILD`) are deferred as future plans; do not treat them as current v1.0 scope or blockers.

## Repository Layout

- `apps/`: `desktop` (`ld-desktop`, Qt 6/QML) and `privileged-agent` (root D-Bus helper)
- `crates/`: `ld-domain`, `ld-contracts`, `ld-config`, `ld-platform`, `ld-capabilities`, `ld-collectors`, `ld-diagnostics`, `ld-rules`, `ld-storage`, `ld-reporting`, `ld-knowledge`, `ld-agent-protocol`, `ld-agent-client`, `ld-agent`, `ld-backup`, `ld-operation-registry`, `ld-playbooks`, `ld-repair`, `ld-app-service`
- `migrations/`: SQLite migrations (`0001+`, immutable once shipped)
- `playbooks/` & `rules/`: declarative repair playbooks and diagnostic rules
- `packaging/` & `scripts/`: `.deb` and release bundle packaging (`scripts/build-deb-packages.sh`, `scripts/build-release-bundles.sh`)
- `docs/adr/`: canonical ADRs (`ADR-001`–`ADR-012`); `docs/superpowers/`: plans & design specs

## Canonical Checks & Invariants

- Format: `cargo fmt --all -- --check`
- Lint & test: `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace --all-targets`
- Qt desktop (requires Qt 6 dev packages): `cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings` and `cargo test --locked -p ld-desktop --features qt`
- Rust workspace lints (`Cargo.toml`): `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::pedantic = "warn"`.
- `ld-domain` isolation (`ADR-008` / `ADR-009`, enforced in CI): runtime dependencies may only be `serde`, `serde_json`, `uuid`.
- Never add arbitrary root command execution; preserve D-Bus/Polkit privilege boundaries and explicit consent rules.

## Mandatory Documentation Rule

Update documentation **proportionally by change type** — do not touch unrelated specs on every task:

| Change type | Required docs | Skip |
|---|---|---|
| **Internal refactor, lint/CI tweak, minor bug fix, UI polish** | None (or 1 bullet in `CHANGELOG.md` `[Unreleased]` if user-visible) | `PRD`, `SRS`, `SAD`, `TDD` |
| **Build, test, env flag, or packaging command change** | `README.md` (affected section only) + 1 bullet in `CHANGELOG.md` `[Unreleased]` | `PRD`, `SRS`, `SAD`, `TDD` |
| **New or changed user-facing feature, playbook, rule, or GUI/CLI behavior** | `CHANGELOG.md` `[Unreleased]` + `README.md` (if usage changed) + **only the single owning spec section** | Unrelated specs |
| **Contract, trust-boundary, D-Bus/Polkit, enum, SQLite schema, or architecture change** | Short ADR in `docs/adr/` + affected `SRS`/`SAD`/`TDD` section + `CHANGELOG.md` `[Unreleased]` | Untouched docs |

**Single source of truth:**
- **Specs (`Linux-Doctor-PRD.md`, `Linux-Doctor-SRS.md`, `Linux-Doctor-SAD.md`, `Linux-Doctor-TDD.md`):** Keep only durable requirements, contracts, and decisions. **Do not** record volatile test counts, line counts, or per-commit VM/CI status notes in specs.
- **`CHANGELOG.md` (`[Unreleased]`):** Single place for notable shipped changes, migrations (`0001+`), breaking changes, Polkit/privileged op changes, privacy/consent changes, and verification/limitation notes.
- **`README.md`:** Current user/developer setup, build/run/test commands, supported scope, privilege boundary overview, and links to specs and `docs/adr/`.
- **Names & enums:** Keep identifiers identical across code and docs — crate names, D-Bus bus/path/interface (`org.linuxdoctor.Agent1`), Polkit action IDs, operation IDs, playbook/rule IDs, error codes, SQLite table/column names, REST paths (`/api/v1/...`), and status/risk/severity enum values.

**Scope, honesty & safety rules:**
- **Do not edit `PRD`/`SRS`/`SAD`/`TDD` unless a requirement, contract, schema, enum, or architecture decision changed.**
- **Batch doc updates once per shipped slice/task:** Update affected docs once before completing/merging a slice, not in intermediate checkpoint commits or standalone wording-only follow-ups. Keep `README.md` and `CHANGELOG.md` diffs concise.
- **Proportional edits only:** Never rewrite unrelated sections, reformat untouched prose, or delete historical `CHANGELOG.md` entries (amend only `[Unreleased]` for unreleased changes).
- **Security & privacy hygiene:** Never paste real credentials, tokens, API keys, private paths, usernames, IPs, device serial numbers, or unredacted host logs into any doc or changelog entry; use synthetic placeholders.
- **Honesty & verification:** Never promise 100% repair coverage, never claim unverified repair success, never add arbitrary root command execution, and never mark a feature, target, distro, or security control as implemented, supported, or passing until verified by tests/builds/review. Document partial support, unavailable capabilities, and unrun checks explicitly.
- **Explicit reconciliation:** When resolving a known conflict between `PRD`, `SRS`, `SAD`, and `TDD`, or resolving an open decision in `PRD` §23, document the canonical decision in `docs/adr/` and update only the affected spec sections so no silent drift remains.

## Workflow & Output

- Use installed Superpowers workflow skills when applicable. For agents without Superpowers skills (or the full task-request template and checklist), see [docs/ai-engineering-guide.md](docs/ai-engineering-guide.md).
- Keep diffs small, verify with the relevant checks above, inspect `git status` before/after, and never commit/push/run destructive commands without authorization.
- Report exact commands run and any unrun checks or limitations honestly; never claim unverified success.
- Always end responses with a concise `Recommended next steps` section **only when necessary**. Include clear, prioritized options and mark the best option as `(Recommended)` with a brief rationale or trade-off (e.g., `<option> — <why it is the smallest/cleanest fit>`). When a relevant skill applies (see [docs/ai-engineering-guide.md](docs/ai-engineering-guide.md)), name the exact skill/command to invoke (using the active harness's syntax, e.g. `superpowers:subagent-driven-development` or `ponytail-review`) and its prerequisite/requirement to run:
  - **Design & plan:** `superpowers:brainstorming` (new/ambiguous feature, no spec yet) → `superpowers:writing-plans` (requires approved spec).
  - **Isolate & execute:** `superpowers:using-git-worktrees` (non-`main` branch/worktree) → `superpowers:subagent-driven-development` (delegated subtasks) or `superpowers:executing-plans` (inline execution) — both require a written plan and non-`main` branch; `superpowers:dispatching-parallel-agents` (2+ independent tasks without shared state).
  - **Build & debug:** `superpowers:test-driven-development` (failing test before behavior change/fix), `superpowers:systematic-debugging` (bugs, test failures, unexpected behavior), `ponytail` (keep changes minimal; `lite`/`full`/`ultra`).
  - **Verify & review:** `superpowers:verification-before-completion` (run checks before claiming done/passing), `superpowers:requesting-code-review` / `ponytail-review` (review a diff/commit/PR before merge), `superpowers:receiving-code-review` (evaluate review feedback before editing), `superpowers:finishing-a-development-branch` (verify & integrate/close a completed branch).
  - **Audits & maintenance:** `ponytail-audit` (whole-repo read-only quality/bloat audit), `ponytail-debt` (list `shortcut:`/`ponytail:` debt), `superpowers:diagnosing-superpowers` (debug a stalled/rough Superpowers session), `superpowers:writing-skills` (author/update skills).
  - Only recommend skills installed and available in the active harness; if none apply or no meaningful next step is needed, omit the section entirely.
