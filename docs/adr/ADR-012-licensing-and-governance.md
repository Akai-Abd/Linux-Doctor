# ADR-012: Licensing, Initial Distros & Remaining Open Decisions

- **Status:** Accepted (partial — items marked Open require sign-off before their phase)
- **Date:** 2026-12-28
- **Reconciles:** PRD §23, SRS §15, TDD `ADR-001`, SAD §6.3, TDD Appendix A

## Decisions Recorded

1. **License (PRD §23 #7):** **MIT License** (`LICENSE`, Copyright (c) 2026 Abdurrahman). Supersedes draft `GPL-3.0-or-later` placeholders in SAD §6.3 and TDD Appendix A.
2. **Initial Reference Distribution Baseline (TDD `ADR-001`, PRD §23 #2, updated 2026-12-28):** Current v1.0 scope targets **Ubuntu and Debian only** on `x86_64`, `systemd`, APT/dpkg, and single `.deb` packaging (`linux-doctor`, keeping separate binaries and `ADR-002` runtime isolation). Expanding to Fedora, Rocky Linux, AlmaLinux, openSUSE, Arch Linux, Linux Mint, Pop!_OS, and other distributions (including `dracut`, `mkinitcpio`, DNF, Zypper, Pacman, `.rpm`, and `PKGBUILD`) is deferred as a future plan.
3. **Offline vs Cloud v1 (PRD §23 #3):** **Offline-first core for v1.** Cloud knowledge, community submissions, and remote AI are optional Phase 5–6 adapters.
4. **Rust Toolchain:** Pin stable Rust in `rust-toolchain.toml` (`1.95.0` at workspace bootstrap; `edition = "2024"`).

## Still Open (Gate Before Respective Phase)

- Community contribution & moderation governance policy (before Phase 6).
- Dedicated CI physical reference hardware matrix for GPU/battery/thermal tests (before Phase 2/7 performance sign-off).
- Formal external security review & signing key custody ceremony (before stable release).
