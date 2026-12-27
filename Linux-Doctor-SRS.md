# Linux Doctor

# Software Requirements Specification (SRS)

**Document ID:** LD-SRS-001\
**Version:** 1.0\
**Status:** Engineering baseline --- draft for review\
**Source:** Linux Doctor Product Requirements Document (PRD), Version
1.0\
**Audience:** Product, desktop, systems, security, QA, infrastructure,
and community-platform engineering teams

------------------------------------------------------------------------

## Document Control

  -----------------------------------------------------------------------
  Field                               Value
  ----------------------------------- -----------------------------------
  Product                             Linux Doctor

  Document type                       Software Requirements Specification

  Version                             1.0

  Status                              Draft / baseline candidate

  Primary client                      Linux desktop application

  Initial architecture                Modular monolith with isolated
                                      privileged agent

  Local persistence                   SQLite

  Optional remote services            HTTPS API + PostgreSQL

  Core operating principle            Evidence-led diagnosis, authorized
                                      repair, verified outcome
  -----------------------------------------------------------------------

### Requirement language

The terms **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and
**MAY** are normative: - MUST / MUST NOT: mandatory requirement. -
SHOULD / SHOULD NOT: recommended unless a documented exception is
approved. - MAY: optional capability.

### Important product constraint

Linux Doctor cannot guarantee repair of every Linux issue. Physical
hardware faults, unavailable vendor firmware, unsupported devices,
encrypted or damaged storage, external network failures, and unknown
system states may require human or vendor intervention. The application
MUST communicate uncertainty and MUST NOT claim success without
verification.

------------------------------------------------------------------------

# 1. Introduction

## 1.1 Purpose

This SRS defines externally observable behavior, interfaces, data
structures, safety controls, quality attributes, GUI requirements, API
contracts, database schemas, testing requirements, and implementation
work for Linux Doctor.

It converts the product vision into a buildable engineering baseline. It
is intended to support architecture review, implementation estimation,
development, QA, security review, and release acceptance.

## 1.2 Scope

Linux Doctor is a Linux desktop application that: 1. Identifies the host
operating system and capabilities. 2. Collects local hardware, software,
configuration, service, and log evidence. 3. Detects known issues using
deterministic rules and reviewed knowledge. 4. Explains likely causes
and uncertainty. 5. Presents compatible repair plans. 6. Executes
narrowly scoped operations after authorization. 7. Verifies
postconditions and records outcomes. 8. Provides backup, rollback, and
recovery guidance. 9. Optionally connects to a remote
knowledge/community service and AI provider.

The desktop application and privileged agent are the primary scope of
the first product. Remote community services are an optional deployment
component.

## 1.3 Out of scope

-   Guaranteed repair of every possible Linux problem.
-   Unrestricted root shell or arbitrary command execution.
-   Automatic execution of unreviewed community scripts.
-   Autonomous disk formatting, repartitioning, encryption changes, or
    user-data deletion.
-   Replacement of distribution package managers.
-   Full antivirus/EDR functionality.
-   Guaranteed restoration of physically damaged hardware.
-   Cloud dependency for baseline local diagnostics.

## 1.4 Definitions

  -----------------------------------------------------------------------
  Term                                Definition
  ----------------------------------- -----------------------------------
  Host profile                        Normalized description of the
                                      current Linux system

  Evidence                            A collected observation with
                                      source, time, and provenance

  Finding                             A diagnostic conclusion supported
                                      by evidence

  Playbook                            Versioned, reviewed repair
                                      definition

  Operation                           Typed, allowlisted system action
                                      implemented by an adapter

  Repair plan                         Ordered operations with
                                      preconditions, risks, and
                                      verification

  Transaction                         Durable record of one repair
                                      attempt

  Privileged agent                    Small local service exposing
                                      authorized administrative
                                      operations

  Capability                          A function available on the current
                                      host

  Adapter                             Distribution- or subsystem-specific
                                      integration

  Redaction                           Removal or masking of sensitive
                                      diagnostic information
  -----------------------------------------------------------------------

------------------------------------------------------------------------

# 2. Overall Description

## 2.1 Product perspective

Linux Doctor consists of the following logical components:

1.  **Desktop GUI:** user interaction, dashboards, diagnostics, repair
    review, reports, and settings.
2.  **Application core:** orchestration, configuration, state
    management, and local persistence.
3.  **Platform discovery:** distribution, kernel, architecture, desktop,
    package manager, and capability detection.
4.  **Diagnostic engine:** collectors, normalized evidence, rules,
    correlation, and findings.
5.  **Repair engine:** playbook resolution, preflight, plan
    construction, execution, and verification.
6.  **Privileged agent:** narrowly scoped privileged operations
    authorized through Polkit.
7.  **Backup/recovery manager:** backups, snapshots, rollback, and
    recovery instructions.
8.  **Knowledge client:** local cache and optional remote reviewed
    knowledge.
9.  **AI adapter:** optional provider integration for explanation and
    retrieval assistance.
10. **Audit/reporting subsystem:** durable transaction history and
    export.

## 2.2 User classes

  -----------------------------------------------------------------------
  User class              Typical permissions     Primary use
  ----------------------- ----------------------- -----------------------
  Standard desktop user   Read-only and           Scan, understand, and
                          user-scoped actions     resolve user-level
                                                  issues

  Administrator           Authorized system       Package, service,
                          operations              driver, and
                                                  configuration repair

  Expert user             Advanced review and     Inspect evidence,
                          configuration           select repair plans,
                                                  export reports

  Maintainer/reviewer     Remote platform role    Review community
                                                  playbooks and
                                                  compatibility

  Organization            Optional remote role    Manage organization
  administrator                                   policy and reports
  -----------------------------------------------------------------------

The application MUST NOT assume that a user is an administrator simply
because the GUI is running.

## 2.3 Operating environment

-   Linux desktop environments.
-   systemd-based distributions initially; other init systems require
    explicit adapters.
-   X11 and Wayland where supported by the selected GUI framework.
-   x86_64 initially; ARM64 support should be included where
    dependencies and hardware adapters permit.
-   Local SQLite database.
-   D-Bus and Polkit for privileged integration where available.
-   Internet access optional for remote knowledge and AI features.

## 2.4 Constraints

-   Distribution behavior and command-line tools vary.
-   Some hardware sensors are unavailable or permission-restricted.
-   Some diagnostics require optional utilities.
-   Package manager operations may lock or conflict with other package
    operations.
-   Filesystem repair may require unmounted volumes or offline recovery.
-   Bootloader and kernel changes may make a host unbootable if
    misapplied.
-   Remote AI and community services introduce privacy, availability,
    and trust concerns.

## 2.5 Assumptions and dependencies

-   The host provides a supported Linux environment.
-   The application can identify distribution metadata or explicitly
    classify the host as unknown.
-   Privileged operations are mediated by a local authorization
    mechanism.
-   Distribution adapters are independently tested.
-   The remote service is optional.
-   Hardware readings are treated as best-effort and include
    source/availability metadata.

------------------------------------------------------------------------

# 3. System Architecture Requirements

## 3.1 Logical architecture

``` text
+---------------------------------------------------------+
|                    Desktop GUI                          |
| Dashboard | Scan | Findings | Repair | Recovery | Help  |
+---------------------------+-----------------------------+
                            |
                     Application API
                            |
+---------------------------v-----------------------------+
|                    Application Core                     |
| Config | Orchestration | State | Local DB | Reporting   |
+----------+----------------+-------------------+---------+
           |                |                   |
   +-------v------+  +------v-------+   +-------v--------+
   | Diagnostics  |  | Repair Engine|   | Knowledge/AI   |
   | Collectors   |  | Plans/Verify |   | Client         |
   | Rules        |  | Transactions |   | Optional       |
   +-------+------+  +------+-------+   +----------------+
           |                |
   +-------v----------------v-----------------------------+
   |           Platform and subsystem adapters           |
   | APT | DNF | Pacman | Audio | Network | Storage | GPU |
   +---------------------------+--------------------------+
                               |
                      D-Bus / Polkit
                               |
                    +----------v----------+
                    | Privileged Agent    |
                    | Typed allowlisted   |
                    | operations only     |
                    +----------+----------+
                               |
                    Linux OS / services
```

## 3.2 Architectural requirements

-   **ARCH-001:** The application MUST use a modular architecture with
    stable internal interfaces.
-   **ARCH-002:** The GUI MUST run with the logged-in user's privileges.
-   **ARCH-003:** Privileged work MUST be performed only through the
    privileged agent or a documented user-authorized mechanism.
-   **ARCH-004:** The privileged agent MUST expose typed operations, not
    arbitrary command execution.
-   **ARCH-005:** Diagnostic collectors SHOULD be read-only by default.
-   **ARCH-006:** Distribution-specific behavior MUST be isolated behind
    adapters.
-   **ARCH-007:** Core diagnostics MUST operate without a network
    connection.
-   **ARCH-008:** Remote AI and community services MUST be optional.
-   **ARCH-009:** Long-running operations MUST be cancellable where
    cancellation is safe.
-   **ARCH-010:** All repair transactions MUST be durable across
    application restart.

## 3.3 Recommended technology baseline

  -----------------------------------------------------------------------
  Component                           Baseline recommendation
  ----------------------------------- -----------------------------------
  Systems language                    Rust

  GUI                                 Qt 6/QML or GTK 4; select one
                                      before implementation

  Local database                      SQLite

  Privilege authorization             Polkit

  Local IPC                           D-Bus

  Remote API                          HTTPS REST/JSON

  Remote database                     PostgreSQL

  Serialization                       JSON for public APIs; versioned
                                      typed structs internally

  Packaging                           Native distribution packages;
                                      evaluate Flatpak separately

  CI                                  Build, test, lint, dependency
                                      audit, package validation
  -----------------------------------------------------------------------

The GUI framework is an architecture decision that MUST be resolved
before UI implementation. This SRS does not require Qt and GTK to be
used together.

------------------------------------------------------------------------

# 4. Functional Requirements

## 4.1 Application startup and platform discovery

-   **FR-PLAT-001:** On startup, the application MUST discover
    distribution ID, version, and human-readable name where available.
-   **FR-PLAT-002:** It MUST discover kernel release, architecture,
    hostname policy, uptime, and init system where available.
-   **FR-PLAT-003:** It MUST identify available package managers without
    invoking package modifications.
-   **FR-PLAT-004:** It MUST identify desktop environment and display
    server where available.
-   **FR-PLAT-005:** It MUST create a capability matrix for optional
    tools and interfaces.
-   **FR-PLAT-006:** Unknown or unsupported systems MUST be placed in a
    restricted compatibility mode.
-   **FR-PLAT-007:** Discovery results MUST include timestamp, source,
    and availability status.
-   **FR-PLAT-008:** The application MUST refresh platform discovery
    after a kernel or distribution upgrade, and on user request.

## 4.2 Dashboard

-   **FR-DASH-001:** The dashboard MUST display host identity and
    current scan status.
-   **FR-DASH-002:** It MUST summarize open findings by severity.
-   **FR-DASH-003:** It SHOULD display CPU, memory, storage, GPU, and
    network metrics when available.
-   **FR-DASH-004:** Every metric MUST show whether it is current,
    stale, unavailable, or permission-restricted.
-   **FR-DASH-005:** It MUST show recent scans and repair transactions.
-   **FR-DASH-006:** It MUST provide navigation to relevant modules.
-   **FR-DASH-007:** Any aggregate health indicator MUST expose its
    calculation and MUST NOT conceal missing data.

## 4.3 Diagnostic scans

-   **FR-SCAN-001:** Users MUST be able to run a baseline scan.
-   **FR-SCAN-002:** Users MUST be able to select scan categories.
-   **FR-SCAN-003:** The scan engine MUST report progress and current
    task.
-   **FR-SCAN-004:** Scans MUST be read-only unless a separately
    authorized action is initiated.
-   **FR-SCAN-005:** Scans MUST have bounded execution time, output
    size, and resource use.
-   **FR-SCAN-006:** Users MUST be able to cancel a scan.
-   **FR-SCAN-007:** The scan MUST persist results locally.
-   **FR-SCAN-008:** Results MUST distinguish confirmed findings,
    possible findings, and unavailable checks.
-   **FR-SCAN-009:** The user MUST be able to export a redacted report.
-   **FR-SCAN-010:** A failed collector MUST NOT abort unrelated
    collectors unless a dependency requires it.

## 4.4 Evidence and findings

-   **FR-FIND-001:** Each finding MUST have a stable identifier,
    category, severity, title, and description.
-   **FR-FIND-002:** Each finding MUST reference one or more evidence
    records, unless it is explicitly marked as a user-reported symptom.
-   **FR-FIND-003:** Evidence MUST record source, collection time, and
    redaction status.
-   **FR-FIND-004:** The engine MUST distinguish cause hypotheses from
    verified facts.
-   **FR-FIND-005:** Findings MUST identify applicable host
    compatibility constraints.
-   **FR-FIND-006:** The user MUST be able to inspect supporting
    evidence.
-   **FR-FIND-007:** Duplicate findings SHOULD be grouped without
    discarding their underlying evidence.
-   **FR-FIND-008:** Findings MUST support statuses: open, acknowledged,
    resolved, dismissed, and unable_to_verify.

## 4.5 Hardware diagnostics

-   **FR-HW-001:** Inventory CPU, memory, GPU, storage, PCI, USB,
    network, audio, Bluetooth, display, battery, and sensors where
    supported.
-   **FR-HW-002:** Each device record MUST include a source and
    confidence/availability state.
-   **FR-HW-003:** The application MUST distinguish device-not-found
    from permission-denied and collector-unavailable.
-   **FR-HW-004:** SMART/NVMe information MUST be treated as
    vendor/device-reported health indicators, not guarantees.
-   **FR-HW-005:** The application MUST NOT claim physical hardware
    failure without adequate evidence.
-   **FR-HW-006:** Optional hardware stress tests MUST be opt-in and
    disclose resource/thermal impact.

## 4.6 CPU and memory

-   **FR-CPU-001:** Report CPU model, logical CPUs, utilization, load,
    and frequency when available.
-   **FR-CPU-002:** Identify high resource-consuming processes.
-   **FR-CPU-003:** Report thermal throttling only when sensor/kernel
    evidence supports it.
-   **FR-MEM-001:** Report memory, swap, and pressure metrics.
-   **FR-MEM-002:** Identify OOM events from available logs.
-   **FR-MEM-003:** Optional memory tests MUST be user initiated and
    clearly distinguished from passive monitoring.

## 4.7 GPU and display

-   **FR-GPU-001:** Identify supported GPU devices and active drivers.
-   **FR-GPU-002:** Inspect relevant kernel module, firmware, OpenGL,
    and Vulkan status when tools exist.
-   **FR-GPU-003:** Detect likely driver/kernel incompatibility using
    compatibility rules.
-   **FR-GPU-004:** Driver changes MUST require a reviewed playbook and
    explicit approval.
-   **FR-DISP-001:** Detect connected displays and supported modes where
    available.
-   **FR-DISP-002:** Display repair plans MUST preserve the prior
    configuration.
-   **FR-DISP-003:** The application MUST provide recovery instructions
    before changes that may cause a black screen.

## 4.8 Audio

-   **FR-AUDIO-001:** Detect ALSA devices and available audio servers.
-   **FR-AUDIO-002:** Inspect default input/output routes and relevant
    service state.
-   **FR-AUDIO-003:** Detect common service, route, device, and
    permission issues.
-   **FR-AUDIO-004:** Audio service restarts MUST be scoped to the
    correct user session where appropriate.
-   **FR-AUDIO-005:** Post-repair verification MUST check service and
    device availability.
-   **FR-AUDIO-006:** The application MUST NOT claim sound output was
    audibly verified unless an actual test or user confirmation supports
    that statement.

## 4.9 Storage

-   **FR-STOR-001:** Inventory block devices, partitions, filesystems,
    mount points, and free space.
-   **FR-STOR-002:** Detect low space, inode exhaustion, read-only
    mounts, and reported I/O errors.
-   **FR-STOR-003:** Read SMART/NVMe information where supported.
-   **FR-STOR-004:** Recognize LVM, RAID, Btrfs, encryption, and mounted
    system volumes.
-   **FR-STOR-005:** Formatting, partitioning, discard, and destructive
    deletion MUST NOT be automated.
-   **FR-STOR-006:** Filesystem repair MUST enforce tool-specific
    preconditions, including unmounted state where required.
-   **FR-STOR-007:** Risky recovery MUST recommend backup or imaging and
    explain limitations.

## 4.10 Network

-   **FR-NET-001:** Inspect interfaces, addresses, routes, DNS, DHCP,
    link state, and default gateway.
-   **FR-NET-002:** Test local gateway, DNS resolution, and external
    reachability separately.
-   **FR-NET-003:** Report the layer at which a failure is observed.
-   **FR-NET-004:** Network configuration changes MUST require user
    approval.
-   **FR-NET-005:** Diagnostic tests MUST have bounded timeouts and
    request rates.
-   **FR-NET-006:** The application MUST NOT upload network diagnostics
    without consent.

## 4.11 Package and application management

-   **FR-PKG-001:** Detect package manager and package database state.
-   **FR-PKG-002:** Identify interrupted transactions, dependency
    problems, and repository errors where possible.
-   **FR-PKG-003:** Package operations MUST be performed by a
    distribution-specific adapter.
-   **FR-PKG-004:** The application MUST display the complete proposed
    package transaction before approval.
-   **FR-PKG-005:** Downgrade plans MUST check dependency and repository
    compatibility.
-   **FR-PKG-006:** The application MUST NOT remove essential packages
    without explicit review and confirmation.
-   **FR-PKG-007:** Concurrent package-manager locks MUST be respected;
    the application MUST NOT forcibly remove locks.

## 4.12 System configuration

-   **FR-CONF-001:** Inspect only documented configuration targets.
-   **FR-CONF-002:** Validate syntax using authoritative validators
    where available.
-   **FR-CONF-003:** Display before/after diffs for file edits.
-   **FR-CONF-004:** Back up the original file before modifying it.
-   **FR-CONF-005:** Never apply broad recursive permission or ownership
    changes.
-   **FR-CONF-006:** Configuration restoration MUST verify file
    ownership, permissions, and format.

## 4.13 Kernel and boot

-   **FR-BOOT-001:** Inventory installed and running kernels.
-   **FR-BOOT-002:** Inspect module, DKMS, initramfs, firmware, and boot
    logs.
-   **FR-BOOT-003:** Bootloader changes MUST be high-risk operations.
-   **FR-BOOT-004:** Kernel downgrade MUST preserve the current working
    kernel and a viable fallback where supported.
-   **FR-BOOT-005:** The application MUST verify boot configuration
    generation and identify reboot requirements.
-   **FR-BOOT-006:** It MUST provide a recovery path before
    boot-critical changes.
-   **FR-BOOT-007:** The application MUST NOT reboot without a separate
    explicit user action.

## 4.14 Repair lifecycle

-   **FR-REPAIR-001:** A repair plan MUST be generated from a
    compatible, reviewed playbook.
-   **FR-REPAIR-002:** The plan MUST show preconditions, operations,
    expected effects, risks, and rollback.
-   **FR-REPAIR-003:** Preconditions MUST be rechecked immediately
    before execution.
-   **FR-REPAIR-004:** Privileged operations MUST be authorized through
    Polkit or an equivalent approved platform mechanism.
-   **FR-REPAIR-005:** Every operation MUST use a typed allowlisted
    operation ID.
-   **FR-REPAIR-006:** Arbitrary command strings MUST NOT be accepted
    from GUI, AI, or remote knowledge.
-   **FR-REPAIR-007:** The transaction MUST persist each state
    transition.
-   **FR-REPAIR-008:** The user MUST see progress and the current
    operation.
-   **FR-REPAIR-009:** Cancellation MUST stop only at safe boundaries
    and report partial changes.
-   **FR-REPAIR-010:** Postconditions MUST be evaluated after execution.
-   **FR-REPAIR-011:** A repair MUST be marked succeeded only when
    required verification passes.
-   **FR-REPAIR-012:** If verification fails, the application MUST offer
    a tested rollback or manual recovery path.
-   **FR-REPAIR-013:** Every action MUST be auditable.

## 4.15 Backup and recovery

-   **FR-REC-001:** The application MUST identify which backup/snapshot
    methods are available.
-   **FR-REC-002:** Backup scope and exclusions MUST be displayed.
-   **FR-REC-003:** Backup integrity MUST be checked where supported.
-   **FR-REC-004:** Rollback MUST be associated with the transaction
    that created the change.
-   **FR-REC-005:** The application MUST NOT describe a configuration
    backup as a full system backup.
-   **FR-REC-006:** Recovery instructions MUST be available when
    automatic rollback is unavailable.

## 4.16 AI and knowledge

-   **FR-AI-001:** AI features MUST be optional.
-   **FR-AI-002:** AI input MUST be limited to user-authorized, redacted
    context.
-   **FR-AI-003:** AI may explain findings and search approved
    playbooks.
-   **FR-AI-004:** AI MUST NOT directly execute commands or bypass the
    repair engine.
-   **FR-AI-005:** AI-generated plans MUST reference existing playbook
    IDs and be revalidated locally.
-   **FR-KB-001:** Knowledge records MUST include source, version,
    compatibility, review state, and timestamps.
-   **FR-KB-002:** Unreviewed submissions MUST NOT be eligible for
    automated repair.
-   **FR-KB-003:** Stale or deprecated playbooks MUST be blocked or
    clearly marked.
-   **FR-KB-004:** Remote knowledge MUST be cached with expiry and
    signature/integrity validation.

## 4.17 Reporting and privacy

-   **FR-REPORT-001:** Users MUST be able to export a diagnostic report.
-   **FR-REPORT-002:** Reports MUST preview included data before export
    or upload.
-   **FR-REPORT-003:** Redaction MUST cover usernames, home paths, IP
    addresses, serial numbers, tokens, and secrets where detectable.
-   **FR-REPORT-004:** Upload MUST require explicit consent.
-   **FR-REPORT-005:** The user MUST be able to use local diagnostics
    without creating an account.

------------------------------------------------------------------------

# 5. External Interface Requirements

## 5.1 GUI interface

The GUI MUST provide: - Main navigation and global search. - Dashboard
with metric availability states. - Scan configuration and progress. -
Findings list and evidence detail. - Repair plan review and
confirmation. - Transaction progress and outcome. - Recovery center. -
Diagnostic report preview/export. - Settings for privacy, appearance,
scan behavior, and integrations.

## 5.2 D-Bus interface

Suggested service name: `org.linuxdoctor.Agent1`\
Object path: `/org/linuxdoctor/Agent1`\
Interface: `org.linuxdoctor.Agent1`

The agent MUST expose typed methods only. Example method contracts:

  ----------------------------------------------------------------------------
  Method                 Input             Output            Purpose
  ---------------------- ----------------- ----------------- -----------------
  `GetCapabilities`      none              capability JSON   List supported
                                                             operation IDs

  `GetSystemState`       scope enum        state JSON        Read selected
                                                             state

  `ValidateOperation`    operation ID +    validation result Check operation
                         typed args                          preconditions

  `ExecuteOperation`     transaction ID +  operation result  Execute
                         operation ID +                      authorized
                         typed args                          operation

  `CancelOperation`      operation ID      status            Cancel at safe
                                                             boundary

  `GetOperationStatus`   operation ID      status/result     Poll operation

  `GetAuditEvents`       cursor + limit    event page        Read agent audit
                                                             events
  ----------------------------------------------------------------------------

Authorization MUST be enforced for every mutating method. The agent MUST
independently validate arguments; it MUST NOT trust the GUI.

## 5.3 OS integration interfaces

-   D-Bus for service and desktop integration.
-   Polkit for authorization.
-   `/proc`, `/sys`, udev, and standard read-only system interfaces
    where appropriate.
-   Distribution package manager adapters.
-   systemd/journal interfaces only when systemd is present.
-   Hardware utilities only when installed and capability-detected.

## 5.4 Remote HTTP API

Base path: `/api/v1`\
Transport: HTTPS only\
Content type: `application/json`\
Authentication: short-lived bearer token for authenticated endpoints;
anonymous read endpoints may be rate limited.\
All APIs MUST be versioned and documented with OpenAPI.

### 5.4.1 Common response envelope

``` json
{
  "data": {},
  "meta": {
    "request_id": "req_01J...",
    "api_version": "v1"
  },
  "error": null
}
```

Error envelope:

``` json
{
  "data": null,
  "meta": {
    "request_id": "req_01J...",
    "api_version": "v1"
  },
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "The request is invalid.",
    "details": []
  }
}
```

### 5.4.2 Endpoint catalog

  ------------------------------------------------------------------------------------------
  Method            Endpoint                           Auth               Purpose
  ----------------- ---------------------------------- ------------------ ------------------
  GET               `/health`                          No                 Service health

  GET               `/v1/knowledge/search`             Optional           Search reviewed
                                                                          knowledge

  GET               `/v1/knowledge/playbooks/{id}`     Optional           Fetch playbook
                                                                          metadata/content

  GET               `/v1/compatibility`                Optional           Query platform
                                                                          compatibility

  POST              `/v1/issues`                       Required/consent   Submit redacted
                                                                          issue report

  POST              `/v1/solutions/{id}/feedback`      Optional           Submit outcome
                                                                          feedback

  POST              `/v1/community/submissions`        Required           Submit proposed
                                                                          solution

  GET               `/v1/community/submissions/{id}`   Required           Read own
                                                                          submission status

  GET               `/v1/releases`                     Optional           Read signed
                                                                          release metadata
  ------------------------------------------------------------------------------------------

### 5.4.3 Search knowledge

`GET /api/v1/knowledge/search?q=pipewire&distro=fedora&version=...&kernel=...`

Response:

``` json
{
  "data": {
    "items": [
      {
        "playbook_id": "audio.pipewire.session-check",
        "version": "1.2.0",
        "title": "Inspect PipeWire user session",
        "category": "audio",
        "review_status": "verified",
        "compatibility": {
          "distributions": ["fedora"],
          "architectures": ["x86_64"]
        },
        "risk": "low",
        "updated_at": "2026-01-10T10:00:00Z"
      }
    ],
    "next_cursor": null
  },
  "meta": {"api_version": "v1"},
  "error": null
}
```

Search results are metadata, not executable authority. The client MUST
validate signature, compatibility, expiry, and review state before use.

### 5.4.4 Submit issue report

`POST /api/v1/issues`

Request:

``` json
{
  "consent": {
    "diagnostic_upload": true,
    "privacy_notice_version": "1.0"
  },
  "host_summary": {
    "distro_id": "fedora",
    "distro_version": "example",
    "kernel": "example",
    "architecture": "x86_64"
  },
  "finding_ids": ["audio.no-default-output"],
  "redacted_bundle_ref": "upload_opaque_reference"
}
```

The server MUST reject requests without explicit consent and MUST
validate that uploaded bundles are within size and content limits.

### 5.4.5 Submit solution feedback

`POST /api/v1/solutions/{id}/feedback`

``` json
{
  "playbook_version": "1.2.0",
  "outcome": "succeeded",
  "platform": {
    "distro_id": "fedora",
    "distro_version": "example",
    "kernel": "example"
  },
  "user_comment": "Optional redacted text"
}
```

Allowed outcomes: `succeeded`, `failed`, `not_attempted`,
`manual_intervention`.

### 5.4.6 API security and operational requirements

-   **API-001:** All remote endpoints MUST use TLS.
-   **API-002:** Requests MUST be size-limited and schema-validated.
-   **API-003:** Rate limits MUST be applied to public endpoints.
-   **API-004:** Authentication tokens MUST be stored using the
    platform's secure credential facility where available.
-   **API-005:** Logs MUST NOT include bearer tokens or unredacted
    diagnostic payloads.
-   **API-006:** API errors MUST use stable machine-readable codes.
-   **API-007:** Remote playbooks MUST be signed or integrity-verified.
-   **API-008:** The client MUST tolerate service unavailability.
-   **API-009:** No remote endpoint may trigger arbitrary local command
    execution.
-   **API-010:** Pagination MUST use stable cursors for potentially
    large collections.

------------------------------------------------------------------------

# 6. Database Design

## 6.1 Local SQLite design principles

-   Enable foreign keys.
-   Use migrations with a schema version.
-   Use UTC timestamps in ISO 8601 format or integer Unix milliseconds
    consistently.
-   Use UUID/ULID-style stable identifiers.
-   Use transactions for repair state changes.
-   Apply restrictive file permissions to the database and backups.
-   Avoid storing secrets and raw personal logs.
-   Use JSON columns only for versioned, bounded metadata; core
    relational fields remain normalized.

## 6.2 Local schema

The following is a baseline schema. Implementation may adjust types for
the selected Rust SQLite library, but MUST preserve constraints and
semantics.

``` sql
PRAGMA foreign_keys = ON;

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    checksum TEXT NOT NULL
);

CREATE TABLE system_profiles (
    id TEXT PRIMARY KEY,
    distro_id TEXT,
    distro_name TEXT,
    distro_version TEXT,
    kernel_release TEXT,
    architecture TEXT NOT NULL,
    init_system TEXT,
    desktop_environment TEXT,
    display_server TEXT,
    package_manager TEXT,
    bootloader TEXT,
    secure_boot_state TEXT,
    discovered_at TEXT NOT NULL,
    capability_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE hardware_devices (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES system_profiles(id) ON DELETE CASCADE,
    device_class TEXT NOT NULL,
    vendor TEXT,
    model TEXT,
    device_key TEXT,
    driver_name TEXT,
    firmware_state TEXT,
    availability_state TEXT NOT NULL,
    source TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    observed_at TEXT NOT NULL
);

CREATE INDEX idx_hardware_profile_class
ON hardware_devices(profile_id, device_class);

CREATE TABLE diagnostic_scans (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES system_profiles(id),
    scan_type TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    requested_categories_json TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error_code TEXT
);

CREATE TABLE evidence_records (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES diagnostic_scans(id) ON DELETE CASCADE,
    evidence_type TEXT NOT NULL,
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    redaction_state TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    content_hash TEXT
);

CREATE INDEX idx_evidence_scan_type
ON evidence_records(scan_id, evidence_type);

CREATE TABLE diagnostic_findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT REFERENCES diagnostic_scans(id),
    finding_code TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    confidence REAL,
    confidence_method TEXT,
    cause_hypotheses_json TEXT NOT NULL DEFAULT '[]',
    compatibility_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE finding_evidence (
    finding_id TEXT NOT NULL REFERENCES diagnostic_findings(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence_records(id) ON DELETE CASCADE,
    relationship TEXT NOT NULL DEFAULT 'supports',
    PRIMARY KEY (finding_id, evidence_id)
);

CREATE TABLE playbook_cache (
    id TEXT NOT NULL,
    version TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    review_status TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    compatibility_json TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    signature TEXT,
    fetched_at TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (id, version)
);

CREATE TABLE repair_transactions (
    id TEXT PRIMARY KEY,
    finding_id TEXT REFERENCES diagnostic_findings(id),
    playbook_id TEXT NOT NULL,
    playbook_version TEXT NOT NULL,
    status TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    approval_actor TEXT,
    started_at TEXT,
    completed_at TEXT,
    verification_json TEXT,
    failure_code TEXT,
    rollback_status TEXT
);

CREATE INDEX idx_repair_status
ON repair_transactions(status, started_at);

CREATE TABLE repair_steps (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id) ON DELETE CASCADE,
    sequence_no INTEGER NOT NULL,
    operation_id TEXT NOT NULL,
    status TEXT NOT NULL,
    input_summary_json TEXT NOT NULL,
    output_summary_json TEXT,
    started_at TEXT,
    completed_at TEXT,
    error_code TEXT,
    UNIQUE(transaction_id, sequence_no)
);

CREATE TABLE backup_records (
    id TEXT PRIMARY KEY,
    transaction_id TEXT REFERENCES repair_transactions(id),
    backup_type TEXT NOT NULL,
    location_ref TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    integrity_status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verified_at TEXT
);

CREATE TABLE rollback_records (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id),
    status TEXT NOT NULL,
    method TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    result_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    transaction_id TEXT,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    operation_id TEXT,
    authorization_result TEXT,
    event_time TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    previous_hash TEXT,
    event_hash TEXT
);

CREATE INDEX idx_audit_time
ON audit_events(event_time);

CREATE TABLE application_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE notifications (
    id TEXT PRIMARY KEY,
    notification_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    read_at TEXT,
    related_entity_type TEXT,
    related_entity_id TEXT
);

CREATE TABLE knowledge_cache (
    cache_key TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    expires_at TEXT
);
```

## 6.3 Enumerated values

  -----------------------------------------------------------------------
  Field                               Allowed values
  ----------------------------------- -----------------------------------
  Scan status                         `queued`, `running`, `completed`,
                                      `partial`, `failed`, `cancelled`

  Finding severity                    `info`, `low`, `medium`, `high`,
                                      `critical`

  Finding status                      `open`, `acknowledged`, `resolved`,
                                      `dismissed`, `unable_to_verify`

  Availability                        `available`, `unavailable`,
                                      `permission_denied`,
                                      `not_applicable`, `unknown`

  Review status                       `draft`, `submitted`, `testing`,
                                      `verified`, `rejected`,
                                      `deprecated`

  Risk                                `informational`, `low`, `medium`,
                                      `high`, `critical`

  Repair status                       `planned`, `preflight`,
                                      `awaiting_approval`, `approved`,
                                      `executing`, `verifying`,
                                      `succeeded`, `failed`, `cancelled`,
                                      `rolled_back`,
                                      `needs_manual_intervention`
  -----------------------------------------------------------------------

## 6.4 Remote PostgreSQL entities

Remote service schema SHOULD include: - `accounts` - `organizations` -
`organization_members` - `community_submissions` - `playbooks` -
`playbook_versions` - `playbook_reviews` - `compatibility_records` -
`issue_reports` - `solution_feedback` - `moderation_events` -
`release_manifests` - `api_audit_events`

Remote records MUST NOT contain raw host logs or personal files by
default. Uploaded diagnostic bundles require consent, retention policy,
access controls, and deletion workflow.

## 6.5 Retention and deletion

-   Local scan history retention MUST be configurable.
-   Users MUST be able to delete local diagnostic history.
-   Audit records for privileged operations SHOULD be retained according
    to a documented local policy; users must be informed of retention
    behavior.
-   Remote issue reports MUST have a published retention and deletion
    policy.
-   Secrets MUST NOT be stored in ordinary application tables.

------------------------------------------------------------------------

# 7. GUI Screen Specifications

## 7.1 Global shell

**Screen ID:** UI-001\
**Purpose:** Application navigation and global status.

Components: - Sidebar navigation. - Header with host identity and global
search. - Main content area. - Notification center. - Current
scan/repair activity indicator. - User mode selector: beginner or
advanced.

Acceptance: - All primary modules are reachable within two navigation
actions. - Navigation state is preserved during non-destructive view
changes. - Active repair status remains visible across screens.

## 7.2 Dashboard

**Screen ID:** UI-002

Components: - Host summary card. - Scan action. - Severity summary. -
CPU/memory/storage/network cards. - Hardware summary. - Recent
activity. - Recommended next actions.

States: - First run/no scan. - Scan in progress. - Partial scan. -
Findings available. - Unsupported host. - Offline.

Acceptance: - Unavailable readings are labelled, not rendered as zero. -
Metrics show their last update time. - Critical findings link to
evidence.

## 7.3 Scan setup and progress

**Screen ID:** UI-003

Components: - Scan category selector. - Estimated scope and impact. -
Start/cancel controls. - Progress list by collector. - Current operation
and elapsed time.

Acceptance: - Scan setup defaults to read-only. - Cancellation is
available. - Failed collectors are shown individually. - No repair
operation is triggered from this screen.

## 7.4 Findings list

**Screen ID:** UI-004

Components: - Search and filters. - Severity and status filters. -
Category. - Finding title and concise summary. - Evidence count. -
Compatibility indicator. - Recommended action.

Acceptance: - Sort by severity, recency, and category. - Distinguish
confirmed from suspected findings. - Dismissal requires a reason or
confirmation.

## 7.5 Finding detail

**Screen ID:** UI-005

Components: - Problem summary. - Evidence timeline. - Likely causes and
alternatives. - Confidence methodology. - Supported platform details. -
Repair options. - Documentation references.

Acceptance: - Evidence can be inspected. - Hypotheses are not shown as
confirmed facts. - Unsupported repair options are disabled with
explanation.

## 7.6 Repair plan review

**Screen ID:** UI-006

Components: - Playbook name and version. - Preconditions and
compatibility. - Ordered operations. - Risk label and explanation. -
Expected impact. - Backup status. - Rollback plan. - Approval
checkbox/confirmation control.

Acceptance: - The complete plan is visible before execution. - High-risk
actions require a stronger confirmation flow. - The user can cancel
without changes before execution. - The UI never hides destructive side
effects in secondary text.

## 7.7 Repair execution

**Screen ID:** UI-007

Components: - Transaction ID. - Current step. - Progress. - Operation
status. - Logs with secrets redacted. - Cancel control when safe. -
Recovery guidance on failure.

Acceptance: - Progress is based on actual step state. - The application
does not report success prematurely. - Partial execution is clearly
identified.

## 7.8 Repair result

**Screen ID:** UI-008

Components: - Outcome: succeeded, failed, rolled back, or manual
intervention. - Verification results. - Before/after evidence. -
Remaining findings. - Recovery options. - Export report.

Acceptance: - Success requires verification. - Failed verification
cannot be displayed as a successful repair. - Rollback status is
explicit.

## 7.9 Hardware screens

**Screen ID:** UI-009

Tabs: - Overview - CPU - Memory - GPU - Storage devices - Network
devices - Audio - Battery and sensors - USB/PCI

Acceptance: - Device identity and source are visible. - Missing sensor
data is not interpreted as a healthy reading. - Optional stress tests
are opt-in.

## 7.10 Storage screen

**Screen ID:** UI-010

Components: - Device/partition tree. - Mount points and filesystem
types. - Capacity and inode usage. - SMART/NVMe health where
available. - I/O error findings. - Safe cleanup candidates. -
Filesystem-check guidance.

Acceptance: - Destructive controls are not part of ordinary cleanup. -
Filesystem repair preconditions are visible. - Encrypted and RAID/LVM
devices are identified where possible.

## 7.11 Network screen

**Screen ID:** UI-011

Components: - Interface list. - Address and route summary. - DNS
status. - Gateway test. - External reachability test. - Latency/packet
loss. - VPN/proxy status where available.

Acceptance: - Local and external failures are distinguished. - Tests are
time-bounded. - Configuration changes require plan review.

## 7.12 Package manager screen

**Screen ID:** UI-012

Components: - Detected package manager. - Package database status. -
Repository and signature findings. - Proposed transaction. - Package
list and version changes. - Dependency impact. - Approval and execution
state.

Acceptance: - Full transaction is visible. - Package-manager locks are
respected. - Unsupported package managers cannot use another adapter's
commands.

## 7.13 Kernel and boot screen

**Screen ID:** UI-013

Components: - Running and installed kernels. - Bootloader detection. -
Initramfs status. - DKMS/module findings. - Firmware findings. -
Recovery instructions. - Kernel downgrade plan.

Acceptance: - Current kernel preservation is explicit. - Reboot is a
separate user action. - Boot-critical changes require recovery
instructions.

## 7.14 Recovery center

**Screen ID:** UI-014

Components: - Available backups and snapshots. - Backup scope and
integrity. - Restore points. - Transaction-linked rollback. - Offline
recovery guide. - Recovery media instructions.

Acceptance: - Backup limitations are clear. - Restore operations require
confirmation. - The app does not imply a snapshot covers user data
unless verified.

## 7.15 AI assistant

**Screen ID:** UI-015

Components: - Chat interface. - Context-sharing controls. - Evidence
references. - Suggested diagnostic actions. - Linked reviewed
playbooks. - Remote processing disclosure.

Acceptance: - User can inspect what context is shared. - AI cannot
directly execute a command. - Suggested repairs resolve to locally
validated playbooks.

## 7.16 Community knowledge

**Screen ID:** UI-016

Components: - Search and filters. - Distribution/kernel/hardware
compatibility. - Review status. - Source and update date. - Solution
feedback.

Acceptance: - Unreviewed content is clearly marked. - Unreviewed content
cannot be auto-executed. - Deprecated content is blocked from automated
repair.

## 7.17 Reports and settings

**Screen IDs:** UI-017 and UI-018

Reports: - Scan history. - Repair history. - Export preview. - Redaction
preview. - Local save and consent-based upload.

Settings: - Appearance. - Language. - Privacy. - Scan resource limits. -
Retention. - Notifications. - AI provider and consent. - Network
behavior. - Advanced mode.

------------------------------------------------------------------------

# 8. Operation Registry and Playbook Contract

## 8.1 Operation registry

Operations MUST be compiled into or securely registered with the
privileged agent. Example identifiers:

  Operation ID                        Scope                  Risk
  ----------------------------------- ---------------------- -------------
  `service.user.restart`              User service           Low
  `service.system.restart`            System service         Medium
  `package.metadata.refresh`          Package metadata       Medium
  `package.transaction.apply`         Package manager        Medium/High
  `config.file.replace_from_backup`   Specific config file   Medium
  `network.connection.reactivate`     Network profile        Medium
  `boot.initramfs.rebuild`            Boot configuration     High
  `kernel.package.install`            Kernel package         High
  `filesystem.check.readonly`         Filesystem             Low/Medium
  `filesystem.repair.offline`         Filesystem             High
  `storage.cleanup.approved_paths`    Explicit paths         Medium

An operation's implementation MUST define argument types, validation,
authorization, timeout, idempotency behavior, and verification.

## 8.2 Playbook JSON example

This is a declarative example. `operation_id` values map to
compiled/registered operations; the document does not contain shell
commands.

``` json
{
  "schema_version": "1.0",
  "id": "audio.pipewire.inspect-session",
  "version": "1.0.0",
  "title": "Inspect PipeWire user session",
  "category": "audio",
  "review_status": "verified",
  "compatibility": {
    "distro_ids": ["fedora", "ubuntu"],
    "architectures": ["x86_64"],
    "init_systems": ["systemd"]
  },
  "risk": "informational",
  "preconditions": [
    {"capability": "user_session", "equals": true}
  ],
  "steps": [
    {
      "operation_id": "audio.pipewire.inspect",
      "arguments": {"scope": "current_user"},
      "timeout_seconds": 15
    }
  ],
  "verification": [
    {"check_id": "audio.pipewire.session_available"}
  ],
  "rollback": null
}
```

## 8.3 Playbook validation

-   Schema validation.
-   Signature/integrity verification.
-   Compatibility matching.
-   Review status check.
-   Expiry/deprecation check.
-   Operation allowlist check.
-   Argument validation.
-   Risk policy check.
-   Preconditions.
-   Test fixture and integration test status.

------------------------------------------------------------------------

# 9. Non-Functional Requirements

## 9.1 Performance

-   **NFR-PERF-001:** Cold startup target is under 3 seconds on
    reference hardware.
-   **NFR-PERF-002:** Typical local UI interactions SHOULD complete
    within 100 ms.
-   **NFR-PERF-003:** Baseline scan target is under 30 seconds on
    reference hardware.
-   **NFR-PERF-004:** Full scan target is under 5 minutes on reference
    hardware.
-   **NFR-PERF-005:** Idle memory target is under 150 MB, excluding
    optional services.
-   **NFR-PERF-006:** Long-running scans MUST have resource limits and
    cancellation.
-   **NFR-PERF-007:** Metrics refresh intervals MUST be configurable.

Targets MUST be measured and revised using real reference systems.

## 9.2 Reliability

-   **NFR-REL-001:** Repair transaction state MUST survive application
    restart.
-   **NFR-REL-002:** A failed collector MUST NOT corrupt scan state.
-   **NFR-REL-003:** Interrupted repairs MUST be detected on next
    startup.
-   **NFR-REL-004:** The app MUST never infer success from process exit
    alone when a postcondition exists.
-   **NFR-REL-005:** Database migrations MUST be transactional or
    recoverable.

## 9.3 Security

-   **NFR-SEC-001:** GUI MUST NOT run as root by default.
-   **NFR-SEC-002:** Privileged agent MUST expose no arbitrary command
    execution method.
-   **NFR-SEC-003:** Mutating operations MUST be authorized.
-   **NFR-SEC-004:** Every argument MUST be validated in the privileged
    agent.
-   **NFR-SEC-005:** Remote traffic MUST use TLS.
-   **NFR-SEC-006:** Updates and remote playbooks MUST have
    integrity/authenticity verification.
-   **NFR-SEC-007:** Secrets MUST be excluded from logs and reports.
-   **NFR-SEC-008:** Security-sensitive operations MUST be audited.
-   **NFR-SEC-009:** Dependency and supply-chain scanning MUST run in
    CI.
-   **NFR-SEC-010:** Threat modeling and external security review MUST
    precede stable release.

## 9.4 Privacy

-   **NFR-PRIV-001:** Local-first operation MUST be the default.
-   **NFR-PRIV-002:** Remote upload MUST require explicit consent.
-   **NFR-PRIV-003:** Reports MUST support preview and redaction.
-   **NFR-PRIV-004:** No personal file content may be collected by
    default.
-   **NFR-PRIV-005:** Retention and deletion behavior MUST be
    documented.

## 9.5 Accessibility and localization

-   Keyboard-only operation.
-   Screen-reader labels.
-   High contrast and scalable typography.
-   Severity conveyed by text/icon as well as color.
-   UI strings stored in translation resources.
-   Layouts must tolerate longer translated strings.

## 9.6 Maintainability

-   Module interfaces documented.
-   Playbooks versioned independently.
-   Adapters tested independently.
-   Database migrations version-controlled.
-   API contracts published as OpenAPI.
-   Architectural decisions recorded.
-   Supported platform matrix published.

------------------------------------------------------------------------

# 10. Error Handling

## 10.1 Error format

``` json
{
  "code": "PACKAGE_MANAGER_LOCKED",
  "message": "Another package manager transaction is active.",
  "retryable": true,
  "user_action": "Wait for the other transaction to finish, then retry.",
  "correlation_id": "op_01J..."
}
```

## 10.2 Error categories

-   `PLATFORM_UNSUPPORTED`
-   `CAPABILITY_UNAVAILABLE`
-   `PERMISSION_DENIED`
-   `PRECONDITION_FAILED`
-   `VALIDATION_ERROR`
-   `PACKAGE_MANAGER_LOCKED`
-   `DEVICE_NOT_FOUND`
-   `OPERATION_TIMEOUT`
-   `OPERATION_CANCELLED`
-   `AGENT_UNAVAILABLE`
-   `AUTHORIZATION_REQUIRED`
-   `BACKUP_FAILED`
-   `VERIFICATION_FAILED`
-   `ROLLBACK_FAILED`
-   `REMOTE_SERVICE_UNAVAILABLE`
-   `PLAYBOOK_INVALID`
-   `PLAYBOOK_DEPRECATED`
-   `INTERNAL_ERROR`

Errors MUST include a safe user-facing explanation and a stable code.
Raw secrets, environment dumps, and unrestricted command output MUST NOT
be shown or logged.

------------------------------------------------------------------------

# 11. State Machines

## 11.1 Scan state

``` text
queued -> running -> completed
                  -> partial
                  -> failed
                  -> cancelled
```

A partial scan means at least one collector completed and at least one
failed or was unavailable.

## 11.2 Repair transaction state

``` text
planned
  -> preflight
  -> awaiting_approval
  -> approved
  -> executing
  -> verifying
  -> succeeded

executing -> failed
executing -> cancelled
verifying -> failed
failed -> rolled_back
failed -> needs_manual_intervention
```

Invalid state transitions MUST be rejected by the core service.

------------------------------------------------------------------------

# 12. Implementation Plan and Engineering Tasks

## 12.1 Delivery principles

-   Deliver a working, testable vertical slice in each phase.
-   Keep the first release read-only until the security boundary and
    evidence model are stable.
-   Do not implement broad automated repair before the operation
    registry and rollback model are tested.
-   Select one GUI framework and one initial distribution matrix.
-   Track all tasks with owner, estimate, dependency, acceptance
    criteria, and test evidence.

## 12.2 Epic breakdown

### EPIC-01: Product and architecture foundation

-   **TASK-001:** Confirm first-release distributions and architectures.
-   **TASK-002:** Select Qt/QML, GTK, or Tauri.
-   **TASK-003:** Write architecture decision records.
-   **TASK-004:** Threat-model desktop, agent, updater, and remote
    services.
-   **TASK-005:** Establish repository, linting, formatting, and CI.
-   **TASK-006:** Define release/versioning policy.
-   **Acceptance:** approved architecture, threat model, build pipeline,
    and platform support matrix.

### EPIC-02: Application shell and GUI

-   **TASK-010:** Implement application bootstrap.
-   **TASK-011:** Implement global navigation and routing.
-   **TASK-012:** Implement theme and accessibility primitives.
-   **TASK-013:** Implement notifications and activity status.
-   **TASK-014:** Implement global search shell.
-   **TASK-015:** Add GUI automated tests.
-   **Acceptance:** all primary screens are navigable with keyboard and
    screen reader labels.

### EPIC-03: Platform discovery

-   **TASK-020:** Parse distribution metadata.
-   **TASK-021:** Detect kernel and architecture.
-   **TASK-022:** Detect init system and package managers.
-   **TASK-023:** Detect desktop environment and display server.
-   **TASK-024:** Build capability registry.
-   **TASK-025:** Persist system profiles.
-   **Acceptance:** supported test hosts produce normalized profiles and
    unsupported hosts enter restricted mode.

### EPIC-04: Local persistence

-   **TASK-030:** Create SQLite migration framework.
-   **TASK-031:** Implement schema and repository layer.
-   **TASK-032:** Add transaction-safe writes.
-   **TASK-033:** Add local retention and deletion.
-   **TASK-034:** Add database backup and migration tests.
-   **Acceptance:** migrations are repeatable, testable, and
    recoverable.

### EPIC-05: Diagnostic framework

-   **TASK-040:** Define collector interface.
-   **TASK-041:** Define evidence schema.
-   **TASK-042:** Implement scan orchestrator and cancellation.
-   **TASK-043:** Implement bounded process execution for read-only
    collectors.
-   **TASK-044:** Implement rule engine.
-   **TASK-045:** Implement finding model and evidence links.
-   **TASK-046:** Implement scan history and report export.
-   **Acceptance:** a baseline scan produces persisted evidence and
    findings without modifying the host.

### EPIC-06: Core diagnostic adapters

-   **TASK-050:** CPU and memory collectors.
-   **TASK-051:** Storage inventory and free-space collectors.
-   **TASK-052:** Network state and reachability collectors.
-   **TASK-053:** Audio server/device collectors.
-   **TASK-054:** Service and journal collectors.
-   **TASK-055:** Package database read-only collectors.
-   **TASK-056:** GPU and display inventory collectors.
-   **TASK-057:** Hardware device inventory.
-   **Acceptance:** each collector has fixtures, integration tests,
    capability handling, and failure isolation.

### EPIC-07: Privileged agent

-   **TASK-060:** Define D-Bus interface.
-   **TASK-061:** Implement Polkit authorization.
-   **TASK-062:** Implement operation registry.
-   **TASK-063:** Implement typed argument validation.
-   **TASK-064:** Implement agent audit events.
-   **TASK-065:** Add agent sandboxing and service hardening.
-   **TASK-066:** Conduct privilege-boundary security tests.
-   **Acceptance:** no arbitrary command method exists; unauthorized
    requests fail; each mutating operation is audited.

### EPIC-08: Repair orchestration

-   **TASK-070:** Define playbook schema and versioning.
-   **TASK-071:** Implement playbook validator.
-   **TASK-072:** Implement compatibility matcher.
-   **TASK-073:** Implement preflight engine.
-   **TASK-074:** Implement approval flow.
-   **TASK-075:** Implement transaction state machine.
-   **TASK-076:** Implement progress and cancellation boundaries.
-   **TASK-077:** Implement postcondition verification.
-   **Acceptance:** a test playbook executes only through allowlisted
    operations and cannot be marked successful without verification.

### EPIC-09: Backup and recovery

-   **TASK-080:** Define backup provider interface.
-   **TASK-081:** Detect supported snapshot technologies.
-   **TASK-082:** Implement targeted configuration backup.
-   **TASK-083:** Implement transaction-linked rollback.
-   **TASK-084:** Implement integrity checks.
-   **TASK-085:** Implement manual recovery guide framework.
-   **Acceptance:** test repairs can be rolled back in supported test
    environments and failure is clearly reported.

### EPIC-10: Distribution/package adapters

-   **TASK-090:** Implement APT/dpkg read-only adapter.
-   **TASK-091:** Implement DNF/RPM read-only adapter.
-   **TASK-092:** Implement Pacman read-only adapter.
-   **TASK-093:** Implement Zypper adapter.
-   **TASK-094:** Add package transaction preview model.
-   **TASK-095:** Add package lock detection.
-   **TASK-096:** Add package repair playbooks after security gate
    approval.
-   **Acceptance:** adapters are tested on their target distributions
    and never cross-invoke package manager commands.

### EPIC-11: Specialist modules

-   **TASK-100:** Audio module UI and rules.
-   **TASK-101:** Network module UI and rules.
-   **TASK-102:** Storage module UI and rules.
-   **TASK-103:** GPU/display module UI and rules.
-   **TASK-104:** Kernel/boot read-only diagnostics.
-   **TASK-105:** Security and power diagnostics.
-   **Acceptance:** each module meets its functional requirements and
    has documented support limits.

### EPIC-12: Knowledge and AI

-   **TASK-110:** Define knowledge record and signature format.
-   **TASK-111:** Implement local knowledge cache.
-   **TASK-112:** Implement remote search client.
-   **TASK-113:** Implement community submission and moderation
    workflow.
-   **TASK-114:** Implement AI provider abstraction.
-   **TASK-115:** Implement context consent and redaction.
-   **TASK-116:** Enforce playbook-only repair recommendations.
-   **Acceptance:** AI cannot invoke privileged operations; unreviewed
    knowledge cannot be used for automated repair.

### EPIC-13: Reports, privacy, and settings

-   **TASK-120:** Implement report preview.
-   **TASK-121:** Implement redaction pipeline.
-   **TASK-122:** Implement upload consent.
-   **TASK-123:** Implement retention controls.
-   **TASK-124:** Implement settings UI.
-   **Acceptance:** users can inspect exported data and perform core
    tasks offline without an account.

### EPIC-14: QA, release, and operations

-   **TASK-130:** Build distribution test matrix.
-   **TASK-131:** Add VM-based integration test jobs.
-   **TASK-132:** Add hardware test protocol.
-   **TASK-133:** Add security and dependency scanning.
-   **TASK-134:** Add signed packaging and release manifests.
-   **TASK-135:** Add crash-safe update and rollback strategy.
-   **TASK-136:** Publish user and maintainer documentation.
-   **Acceptance:** release gates pass and known limitations are
    published.

## 12.3 Suggested delivery sequence

  Milestone   Deliverable                         Release gate
  ----------- ----------------------------------- ------------------------------------
  M0          Architecture and threat model       Design approval
  M1          GUI shell + platform profile        Startup and discovery tests
  M2          Read-only diagnostics               Evidence and scan tests
  M3          Core modules                        Distribution integration tests
  M4          Privileged agent prototype          Security review
  M5          Repair engine in test environment   Playbook and rollback tests
  M6          Limited safe repairs                Explicit approval and verification
  M7          Recovery and advanced modules       Recovery test matrix
  M8          Optional cloud/AI/community         Privacy and API security review
  M9          Stable release candidate            Full QA and external review

No calendar estimates are assigned until the team, framework, supported
distributions, and release scope are confirmed.

------------------------------------------------------------------------

# 13. Verification and Acceptance Test Plan

## 13.1 Test levels

1.  Unit tests: parsers, rules, schemas, state machines.
2.  Component tests: collectors and adapters with fixtures.
3.  Integration tests: actual distribution tools in disposable VMs.
4.  GUI tests: navigation, state, accessibility, and confirmation flows.
5.  Security tests: D-Bus authorization, Polkit, input validation,
    privilege escalation.
6.  Recovery tests: interrupted operation, rollback, restore.
7.  Performance tests: scan resource use and UI responsiveness.
8.  Hardware tests: representative physical devices.

## 13.2 High-priority test cases

  -----------------------------------------------------------------------
  ID                      Scenario                Expected result
  ----------------------- ----------------------- -----------------------
  TC-001                  Unknown distribution    Restricted mode; no
                                                  incompatible repairs

  TC-002                  Missing optional        Collector marked
                          utility                 unavailable; scan
                                                  continues

  TC-003                  Permission denied       Explicit permission
                                                  result; no false
                                                  negative

  TC-004                  Scan cancelled          Completed evidence
                                                  retained; state is
                                                  cancelled

  TC-005                  One collector crashes   Other independent
                                                  collectors continue

  TC-006                  Package manager locked  No forced lock removal;
                                                  retry guidance

  TC-007                  Unreviewed playbook     Execution blocked

  TC-008                  Invalid operation ID    Agent rejects request

  TC-009                  Unauthorized privileged Polkit denial; audit
                          call                    event

  TC-010                  Preconditions changed   Repair aborts before
                                                  mutation

  TC-011                  Verification fails      Not marked succeeded;
                                                  recovery offered

  TC-012                  Rollback fails          Manual intervention
                                                  state and clear report

  TC-013                  Network unavailable     Local diagnostics
                                                  remain functional

  TC-014                  User declines upload    No diagnostic data
                                                  transmitted

  TC-015                  Sensitive value in log  Redaction before export

  TC-016                  Kernel downgrade        Current kernel/fallback
                          requested               preservation checked

  TC-017                  Mounted filesystem      Unsafe operation
                          repair requested        blocked

  TC-018                  AI proposes arbitrary   Proposal rejected;
                          command                 approved playbook
                                                  required

  TC-019                  Deprecated playbook     Automated execution
                          fetched                 blocked

  TC-020                  App restarts during     Transaction recovered
                          transaction             as interrupted/needs
                                                  review
  -----------------------------------------------------------------------

## 13.3 Release acceptance gates

A stable release MUST NOT ship until: - No known critical
privilege-escalation issue remains open. - No arbitrary root command
interface exists. - All supported distribution adapters pass their
integration matrix. - Repair state survives process restart. - Backup
and rollback behavior is tested for every enabled mutating playbook. -
Redaction and consent tests pass. - Signed release artifacts are
reproducible or have documented provenance. - Accessibility and
documentation reviews are complete. - Known limitations and supported
platform versions are published.

------------------------------------------------------------------------

# 14. Traceability Matrix

  PRD objective                 SRS sections   Primary epics
  ----------------------------- -------------- ------------------------------------
  Universal diagnostics         4.1--4.13      EPIC-03 to EPIC-06
  Hardware monitoring           4.5--4.8       EPIC-06, EPIC-11
  Package management            4.11           EPIC-10
  System recovery               4.14--4.15     EPIC-07 to EPIC-09
  AI assistance                 4.16           EPIC-12
  Community knowledge           4.16           EPIC-12
  GUI development               5, 7           EPIC-02
  Security and privacy          9, 10          EPIC-01, EPIC-07, EPIC-13, EPIC-14
  Performance and reliability   9              EPIC-05, EPIC-14
  Testing and release           13             EPIC-14

------------------------------------------------------------------------

# 15. Open Decisions and Approval Checklist

> **Canonical reconciliation (2026-12-28):** Accepted baseline decisions
> resolving cross-spec conflicts live in `docs/adr/` (`ADR-001`–`ADR-012`).
> Checked items below are resolved; unchecked items remain phase gates.

The following decisions must be approved before implementation is
considered fully baselined:

-   [x] Primary GUI framework selected (Qt 6/QML — `ADR-006`).
-   [x] Initial distribution and version matrix approved (Ubuntu LTS & Fedora baseline — `ADR-012`).
-   [x] Initial architecture (x86_64 and/or ARM64) approved (`x86_64` initial; ARM64 where supported — `ADR-012`).
-   [x] systemd-only first release or multi-init support decided (`systemd` initial — `ADR-012`).
-   [ ] Privileged agent threat model approved (boundary decided in `ADR-002`/`ADR-003`; formal review pending).
-   [ ] D-Bus method and Polkit policy reviewed (canonical D-Bus contract decided in `ADR-011`; Polkit XML review pending Phase 3).
-   [x] Playbook schema and signing model approved (signed YAML + JSON Schema — `ADR-007`).
-   [ ] First mutating repair operations selected.
-   [ ] Backup providers and supported rollback guarantees documented.
-   [x] Local-only versus optional-cloud deployment decided (offline-first v1 — `ADR-012`).
-   [ ] Privacy notice, retention, and consent model approved.
-   [x] Licensing and community governance approved (MIT License decided in `ADR-012`; community governance open before Phase 6).
-   [ ] Reference hardware and VM test matrix available.
-   [ ] Release and security support policy approved.

------------------------------------------------------------------------

# 16. Final Engineering Standard

Linux Doctor MUST follow this sequence for every repair:

**Observe → Collect evidence → Diagnose → Explain uncertainty → Validate
compatibility → Build plan → Assess risk → Obtain authorization → Back
up where required → Execute allowlisted operations → Verify → Record →
Roll back or guide recovery when necessary.**

A safe refusal is preferable to an unsafe repair. A repair is complete
only when its defined postconditions pass. The system MUST preserve user
agency, protect user data, and clearly report what it could not
determine or fix.
