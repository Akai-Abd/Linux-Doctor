# Linux Doctor

# Software Architecture Document (SAD)

**Document ID:** LD-SAD-001\
**Version:** 1.0\
**Status:** Architecture baseline draft\
**Related documents:** Linux Doctor PRD v1.0; Linux Doctor SRS v1.0\
**Audience:** Software architects, Rust engineers, desktop engineers,
security engineers, QA, release engineering, and maintainers

------------------------------------------------------------------------

## Document Control

  -----------------------------------------------------------------------
  Attribute                           Value
  ----------------------------------- -----------------------------------
  Product                             Linux Doctor

  Architecture style                  Modular monolith + isolated
                                      privileged agent

  Primary language                    Rust

  GUI decision                        Qt 6/QML recommended; final
                                      selection is an approval gate

  Local persistence                   SQLite

  Privileged IPC                      D-Bus + Polkit

  Optional remote platform            HTTPS REST + PostgreSQL

  Deployment target                   Linux desktop

  Core design principle               Local-first, least privilege,
                                      evidence-led, recoverable
  -----------------------------------------------------------------------

## 1. Purpose

This document defines the software architecture for Linux Doctor. It
describes the major components, responsibilities, boundaries,
interfaces, Rust workspace organization, data and event flows, security
model, deployment topology, operational model, and architecture
decisions.

The architecture is intended to support broad Linux diagnostics and
carefully controlled repair without granting the GUI or AI assistant
unrestricted root access.

## 2. Architectural Drivers

### 2.1 Primary drivers

1.  **Safety:** diagnostic operations are read-only by default; system
    mutations are narrowly scoped and authorized.
2.  **Distribution diversity:** package managers, service managers,
    filesystems, and drivers vary across Linux distributions.
3.  **Offline capability:** core diagnostics and local history work
    without internet access.
4.  **Extensibility:** new diagnostic modules and adapters can be added
    without destabilizing the core.
5.  **Verifiability:** repairs have preconditions, durable transaction
    state, postconditions, and recovery handling.
6.  **Privacy:** local-first collection and explicit consent for remote
    transfer.
7.  **Maintainability:** clear Rust crate boundaries, typed interfaces,
    and independently testable adapters.
8.  **Accessibility:** GUI state and actions are available to keyboard
    and assistive technology users.

### 2.2 Quality attribute priorities

  ------------------------------------------------------------------------
  Attribute                                 Priority Architectural
                                                     response
  --------------------- ---------------------------- ---------------------
  Security                                  Critical Privileged agent,
                                                     Polkit, typed
                                                     operation registry

  Reliability                               Critical Durable transactions,
                                                     state machines,
                                                     bounded operations

  Data safety                               Critical Preflight, backups,
                                                     rollback,
                                                     destructive-action
                                                     exclusions

  Compatibility                                 High Capability registry
                                                     and distribution
                                                     adapters

  Offline operation                             High Local collectors,
                                                     SQLite, cached
                                                     reviewed knowledge

  Performance                                   High Async orchestration,
                                                     bounded collectors,
                                                     incremental UI
                                                     updates

  Extensibility                                 High Module interfaces and
                                                     versioned playbooks

  Usability                                     High Guided repair plans
                                                     and transparent
                                                     evidence
  ------------------------------------------------------------------------

## 3. Architecture Overview

### 3.1 Logical component diagram

``` mermaid
flowchart TB
    subgraph Desktop["Unprivileged desktop session"]
        UI["GUI: Qt/QML"]
        APP["Application Core"]
        SCAN["Diagnostic Orchestrator"]
        RULES["Rule and Correlation Engine"]
        REPAIR["Repair Orchestrator"]
        STORE["SQLite Repository"]
        REPORT["Report and Redaction"]
        KB["Knowledge Client"]
        AI["Optional AI Adapter"]

        UI <--> APP
        APP --> SCAN
        SCAN --> RULES
        RULES --> STORE
        APP --> REPAIR
        REPAIR --> STORE
        APP --> REPORT
        APP --> KB
        APP --> AI
    end

    subgraph Host["Host interfaces"]
        READ["Read-only OS collectors"]
        DBUS["D-Bus"]
        POLKIT["Polkit authorization"]
        AGENT["Privileged Agent"]
        OPS["Typed Operation Registry"]
        OS["Linux kernel, services, package tools, filesystems"]
    end

    SCAN --> READ
    REPAIR --> DBUS
    DBUS --> POLKIT
    POLKIT --> AGENT
    AGENT --> OPS
    OPS --> OS
    READ --> OS

    subgraph Remote["Optional remote platform"]
        API["HTTPS API"]
        PG[("PostgreSQL")]
        API --> PG
    end

    KB -. optional .-> API
    AI -. optional, consented .-> API
    REPORT -. consented upload .-> API
```

### 3.2 Deployment topology

The initial deployment is a single desktop application plus a separately
installed, small privileged agent.

-   The **GUI process** runs as the logged-in user.
-   The **application core** runs in-process with the GUI or as an
    unprivileged companion process if framework constraints require it.
-   The **privileged agent** runs as a system service and exposes only
    approved D-Bus methods.
-   The **remote platform** is optional and is not required for local
    scanning, local reporting, or locally implemented repair workflows.

Do not start with a fleet of microservices. A modular monolith is easier
to build, test, package, and secure at this product stage.

## 4. Architectural Boundaries

### 4.1 Trust boundaries

  -----------------------------------------------------------------------
  Boundary                Data crossing it        Required controls
  ----------------------- ----------------------- -----------------------
  GUI → application core  User intent, view state Typed internal commands

  Core → collectors       Read-only requests      Timeouts, output
                                                  limits, capability
                                                  checks

  Core → privileged agent Operation ID and        D-Bus, Polkit,
                          validated arguments     agent-side validation

  Agent → operating       Mutating system actions Allowlist,
  system                                          preconditions, audit

  Desktop → remote API    Redacted metadata or    TLS, consent, size
                          consented bundle        limits

  AI provider →           Explanations or         Data minimization, no
  application             suggestions             execution authority

  Community content →     Playbook metadata and   Signature, review
  local cache             definitions             state, compatibility
                                                  validation
  -----------------------------------------------------------------------

### 4.2 Non-negotiable boundaries

-   The GUI MUST NOT run as root.
-   The privileged agent MUST NOT expose `RunCommand`, `ExecuteShell`,
    or equivalent arbitrary command methods.
-   The AI adapter MUST NOT call the privileged agent.
-   Remote API responses MUST NOT directly cause local execution.
-   A playbook MUST reference registered operation IDs; it MUST NOT
    carry arbitrary shell scripts.
-   Every mutating operation MUST be authorized and audited.
-   The agent MUST revalidate preconditions immediately before mutation.

## 5. Component Architecture

### 5.1 Desktop GUI

**Responsibilities** - Render dashboard, module pages, findings,
evidence, repair plans, progress, and reports. - Collect user intent and
explicit approval. - Display unavailable, stale, and
permission-restricted data honestly. - Provide accessibility and
localization. - Never implement privileged system operations.

**Interfaces** - Application service API. - Typed UI state models. -
Event subscription for scan and repair progress.

### 5.2 Application Core

**Responsibilities** - Own application lifecycle and configuration. -
Coordinate scans, repair plans, settings, and reports. - Enforce
user-facing workflow rules. - Route module requests. - Manage
cancellation and progress events. - Coordinate persistence.

The core is the policy and orchestration layer, but it is not a
substitute for security checks inside the privileged agent.

### 5.3 Platform Discovery Service

**Responsibilities** - Read distribution metadata. - Discover kernel and
architecture. - Detect init and package manager capabilities. - Identify
desktop environment and display server. - Build a normalized capability
profile.

**Output** A versioned `SystemProfile` and `CapabilitySet`.

### 5.4 Diagnostic Collectors

Collectors gather observations. They SHOULD be read-only and
independently executable.

Collector interface concept:

``` rust
#[async_trait::async_trait]
pub trait Collector: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> DiagnosticCategory;
    async fn capability_check(
        &self,
        ctx: &CollectorContext,
    ) -> CapabilityStatus;
    async fn collect(
        &self,
        ctx: &CollectorContext,
        cancel: CancellationToken,
    ) -> Result<Vec<EvidenceRecord>, CollectorError>;
}
```

Collectors MUST: - Have bounded timeouts and output sizes. - Return
structured data rather than UI-ready strings only. - Report unavailable
capabilities explicitly. - Avoid mutating the host. - Include provenance
and observation time. - Redact secrets before persistence where
practical.

**Phase 2 read-only probe & network boundaries (`ld-collectors`):**
- Subprocess diagnostics run exclusively through `ProbeRunner` (`crates/ld-collectors/src/probe.rs`) against the fixed absolute-path `READ_ONLY_ALLOWED_BINARIES` allowlist with zero shell execution, per-stream capture caps (`DEFAULT_MAX_PROBE_OUTPUT_BYTES = 64 KiB`), hard timeouts, read-only `apt-get`/`dpkg` argument guards, and `ld_config::redact_text` sanitization. `AppService::build_collectors` injects `SystemProbeRunner` only when `self.root == Path::new("/")` and `NoopProbeRunner` for any custom fixture root.
- Outbound network probing is isolated behind the `NetworkProbe` trait and defaults in production to `DisabledNetworkProbe` (Option A, 2026-12-28: zero hardcoded external targets, zero outbound traffic when `allow_network_probes == false`).

### 5.5 Diagnostic Rule Engine

**Responsibilities** - Evaluate evidence against deterministic rules. -
Create findings and cause hypotheses. - Group duplicate or related
findings. - Assign severity and evidence-based confidence. - Identify
missing evidence.

Rules MUST be versioned and testable using fixture data. Confidence
values MUST be calibrated; a fabricated percentage is prohibited.

### 5.6 Repair Orchestrator

**Responsibilities** - Resolve a finding to compatible reviewed
playbooks. - Build a plan. - Run preflight. - Request approval. -
Execute typed operations through the agent. - Track transaction state. -
Verify postconditions. - Trigger rollback or manual recovery guidance.

The orchestrator MUST persist state before and after each significant
operation.

### 5.7 Privileged Agent

**Responsibilities** - Authenticate caller identity through the platform
IPC and authorization model. - Enforce Polkit authorization for mutating
methods. - Validate operation IDs and typed arguments. - Re-check
preconditions. - Execute registered operations. - Enforce timeouts and
safe cancellation boundaries. - Emit audit records. - Return structured
results.

The agent SHOULD be intentionally small. It MUST NOT contain the GUI, AI
client, remote API client, or general diagnostic knowledge engine.

### 5.8 Operation Registry

Each operation is compiled into or securely registered with the agent.

Operation metadata includes: - Stable operation ID and version. - Typed
argument schema. - Required authorization action. - Risk level. -
Preconditions. - Timeout. - Idempotency behavior. - Execution handler. -
Verification handler. - Audit classification.

Example Rust types:

``` rust
pub struct OperationRequest {
    pub transaction_id: TransactionId,
    pub operation_id: OperationId,
    pub arguments: serde_json::Value,
}

pub struct OperationResult {
    pub operation_id: OperationId,
    pub status: OperationStatus,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub summary: String,
    pub evidence_refs: Vec<EvidenceId>,
}

pub enum OperationStatus {
    Succeeded,
    Failed,
    Cancelled,
    NeedsManualIntervention,
}
```

The JSON value is only a transport representation. Each operation MUST
deserialize into a specific validated argument type before execution.

### 5.9 Backup and Recovery Manager

**Responsibilities** - Discover available backup and snapshot
providers. - Back up targeted configuration and state. - Record scope
and exclusions. - Verify backup integrity where possible. - Associate
backups with repair transactions. - Execute supported rollback
operations. - Provide manual recovery instructions when rollback cannot
be automated.

A backup provider MUST declare exactly what it captures. A configuration
copy MUST NOT be represented as a full system backup.

### 5.10 Knowledge Client

**Responsibilities** - Search reviewed knowledge. - Cache
signed/versioned playbook metadata. - Validate expiry, review state,
compatibility, and integrity. - Provide source attribution. - Work
offline from cached content.

The knowledge client cannot authorize execution. Local playbook
validation and the agent operation registry remain authoritative.

### 5.11 AI Adapter

**Responsibilities** - Convert user descriptions into diagnostic
intent. - Explain findings and evidence. - Search approved knowledge. -
Summarize redacted logs. - Present alternatives and uncertainty.

**Prohibited** - Direct system command execution. - Direct D-Bus
mutation calls. - Bypassing local compatibility checks. - Treating
generated text as an executable playbook. - Uploading host data without
explicit consent.

### 5.12 Persistence and Reporting

SQLite stores profiles, scans, evidence, findings, playbook cache,
repair transactions, steps, backups, audit events, settings, and
notifications.

The report subsystem produces bounded, redacted exports. It MUST preview
content before remote upload.

## 6. Rust Workspace and Crate Structure

Recommended repository:

``` text
linux-doctor/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── README.md
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── docs/
│   ├── PRD.md
│   ├── SRS.md
│   ├── SAD.md
│   ├── adr/
│   ├── api/
│   ├── threat-model/
│   └── operations/
├── crates/
│   ├── ld-domain/
│   ├── ld-contracts/
│   ├── ld-config/
│   ├── ld-platform/
│   ├── ld-capabilities/
│   ├── ld-collectors/
│   ├── ld-diagnostics/
│   ├── ld-rules/
│   ├── ld-playbooks/
│   ├── ld-repair/
│   ├── ld-agent-client/
│   ├── ld-agent-protocol/
│   ├── ld-agent/
│   ├── ld-operation-registry/
│   ├── ld-backup/
│   ├── ld-storage/
│   ├── ld-reporting/
│   ├── ld-knowledge/
│   ├── ld-ai/
│   ├── ld-telemetry-local/
│   └── ld-test-support/
├── apps/
│   └── linux-doctor-desktop/
├── packaging/
│   ├── systemd/
│   ├── polkit/
│   ├── dbus/
│   ├── flatpak/
│   ├── deb/
│   ├── rpm/
│   └── arch/
├── playbooks/
│   ├── schemas/
│   └── reviewed/
└── tests/
    ├── integration/
    ├── security/
    ├── recovery/
    └── compatibility/
```

### 6.1 Crate responsibilities

  -------------------------------------------------------------------------
  Crate                     Responsibility          Must not depend on
  ------------------------- ----------------------- -----------------------
  `ld-domain`               Core entities and value GUI, OS commands,
                            types                   network

  `ld-contracts`            Shared request/response GUI framework
                            contracts               

  `ld-config`               Typed configuration and Privileged agent
                            defaults                

  `ld-platform`             OS and distribution     GUI
                            discovery               

  `ld-capabilities`         Capability detection    Remote service
                            and registry            

  `ld-collectors`           Read-only system        Mutating agent
                            collectors              operations

  `ld-diagnostics`          Scan orchestration and  GUI widgets
                            evidence normalization  

  `ld-rules`                Deterministic finding   OS execution
                            rules                   

  `ld-playbooks`            Playbook schema and     Arbitrary shell
                            validation              

  `ld-repair`               Repair planning and     Direct privileged
                            transaction state       syscalls

  `ld-agent-client`         D-Bus client            GUI rendering

  `ld-agent-protocol`       Agent IPC types         Remote API

  `ld-agent`                Privileged service      GUI, AI, cloud client
                            entry point             

  `ld-operation-registry`   Typed approved          Dynamic untrusted code
                            operation handlers      

  `ld-backup`               Backup provider         UI
                            abstraction             

  `ld-storage`              SQLite repositories and GUI framework
                            migrations              

  `ld-reporting`            Report assembly and     Privileged execution
                            redaction               

  `ld-knowledge`            Local/remote knowledge  Agent mutation
                            retrieval               

  `ld-ai`                   Optional AI provider    Privileged agent
                            abstraction             

  `ld-test-support`         Fixtures and fake       Production runtime
                            adapters                
  -------------------------------------------------------------------------

### 6.2 Dependency rules

-   `ld-domain` is the innermost crate and MUST remain independent.
-   `ld-contracts` may depend on `ld-domain`.
-   Collectors depend on domain and platform abstractions.
-   Rules depend on domain and evidence models.
-   Repair depends on playbook contracts and repository abstractions.
-   Agent code depends on agent protocol and operation registry.
-   GUI depends on application-facing contracts, not on low-level
    command handlers.
-   AI and knowledge crates MUST NOT depend on the privileged agent.
-   No crate other than the agent operation implementation may perform
    privileged mutations.

### 6.3 Workspace manifest sketch

``` toml
[workspace]
resolver = "2"
members = [
  "crates/ld-domain",
  "crates/ld-contracts",
  "crates/ld-platform",
  "crates/ld-capabilities",
  "crates/ld-collectors",
  "crates/ld-diagnostics",
  "crates/ld-rules",
  "crates/ld-playbooks",
  "crates/ld-repair",
  "crates/ld-agent-client",
  "crates/ld-agent-protocol",
  "crates/ld-agent",
  "crates/ld-operation-registry",
  "crates/ld-backup",
  "crates/ld-storage",
  "crates/ld-reporting",
  "crates/ld-knowledge",
  "crates/ld-ai",
  "apps/linux-doctor-desktop"
]

[workspace.package]
edition = "2024"
license = "MIT"
rust-version = "1.85"

[workspace.dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync", "time"] }
tracing = "0.1"
uuid = { version = "1", features = ["v4", "serde"] }
chrono = { version = "0.4", features = ["serde"] }
```

This is a starting manifest, not a final dependency lock. The team MUST
confirm toolchain and crate versions, license compatibility, MSRV, and
vulnerability status before release.

## 7. Core Domain Model

### 7.1 Principal entities

``` mermaid
classDiagram
    SystemProfile "1" --> "*" HardwareDevice
    SystemProfile "1" --> "*" DiagnosticScan
    DiagnosticScan "1" --> "*" EvidenceRecord
    DiagnosticScan "1" --> "*" Finding
    Finding "*" --> "*" EvidenceRecord
    Finding "1" --> "*" RepairTransaction
    RepairTransaction "1" --> "*" RepairStep
    RepairTransaction "1" --> "*" BackupRecord
    RepairTransaction "1" --> "*" AuditEvent
    Playbook "1" --> "*" RepairTransaction
```

### 7.2 Core type examples

``` rust
pub struct SystemProfile {
    pub id: ProfileId,
    pub distro: Option<Distribution>,
    pub kernel_release: Option<String>,
    pub architecture: Architecture,
    pub init_system: InitSystem,
    pub package_managers: Vec<PackageManagerKind>,
    pub capabilities: CapabilitySet,
    pub discovered_at: DateTime<Utc>,
}

pub struct EvidenceRecord {
    pub id: EvidenceId,
    pub source: EvidenceSource,
    pub observed_at: DateTime<Utc>,
    pub availability: Availability,
    pub payload: EvidencePayload,
    pub redaction: RedactionState,
}

pub struct Finding {
    pub id: FindingId,
    pub code: FindingCode,
    pub category: DiagnosticCategory,
    pub severity: Severity,
    pub status: FindingStatus,
    pub evidence_ids: Vec<EvidenceId>,
    pub hypotheses: Vec<CauseHypothesis>,
}
```

Use newtypes for IDs to avoid accidental mixing. Avoid using arbitrary
strings for enum-like values in internal code.

## 8. API and IPC Design

## 8.1 Internal application service API

The GUI should call application services through typed interfaces.
Example:

``` rust
#[async_trait::async_trait]
pub trait DiagnosticService: Send + Sync {
    async fn start_scan(
        &self,
        request: StartScanRequest,
    ) -> Result<ScanId, AppError>;

    async fn get_scan(
        &self,
        scan_id: ScanId,
    ) -> Result<ScanSummary, AppError>;

    async fn cancel_scan(
        &self,
        scan_id: ScanId,
    ) -> Result<(), AppError>;
}

#[async_trait::async_trait]
pub trait RepairService: Send + Sync {
    async fn build_plan(
        &self,
        request: BuildRepairPlanRequest,
    ) -> Result<RepairPlan, AppError>;

    async fn approve_and_start(
        &self,
        request: ApproveRepairRequest,
    ) -> Result<TransactionId, AppError>;

    async fn get_transaction(
        &self,
        id: TransactionId,
    ) -> Result<RepairTransactionView, AppError>;
}
```

The GUI MUST NOT construct privileged D-Bus calls directly. It calls the
application service; the repair orchestrator uses the agent client.

## 8.2 D-Bus agent protocol

Suggested well-known name: `org.linuxdoctor.Agent1`\
Object path: `/org/linuxdoctor/Agent1`\
Interface: `org.linuxdoctor.Agent1`

Methods:

  ----------------------------------------------------------------------------
  Method                 Arguments         Result            Mutating
  ---------------------- ----------------- ----------------- -----------------
  `GetCapabilities`      none              capability map    No

  `GetSystemState`       scope             structured state  No

  `ValidateOperation`    operation ID,     validation report No
                         typed JSON args                     

  `ExecuteOperation`     transaction ID,   operation         Yes
                         operation ID,     handle/result     
                         args                                

  `GetOperationStatus`   operation handle  status            No

  `CancelOperation`      operation handle  cancellation      Potentially
                                           result            

  `GetAuditEvents`       cursor, page size audit page        No
  ----------------------------------------------------------------------------

Signals: -
`OperationProgress(operation_handle, stage, percent, message)` -
`OperationCompleted(operation_handle, result)` -
`AgentHealthChanged(status)`

D-Bus security requirements: - Restrict service ownership and bus
policy. - Obtain caller identity from the bus; do not trust a
caller-supplied username. - Require Polkit authorization for mutating
actions. - Revalidate all arguments and preconditions inside the
agent. - Limit message size and operation concurrency. - Do not put
secrets in signal payloads. - Do not expose generic process execution.

## 8.3 Remote REST API

Base path: `/api/v1`; HTTPS only.

  Method   Path                          Purpose
  -------- ----------------------------- ----------------------------------
  `GET`    `/health`                     Service health
  `GET`    `/knowledge/search`           Search reviewed knowledge
  `GET`    `/knowledge/playbooks/{id}`   Fetch versioned playbook
  `GET`    `/compatibility`              Query platform compatibility
  `POST`   `/issues`                     Submit consented, redacted issue
  `POST`   `/solutions/{id}/feedback`    Submit outcome feedback
  `POST`   `/community/submissions`      Submit proposed solution
  `GET`    `/releases`                   Signed release metadata

Remote APIs are not in the privileged execution path. A remote response
may inform a local plan but cannot execute it.

### 8.3.1 API response envelope

``` json
{
  "data": {},
  "meta": {
    "request_id": "req-example",
    "api_version": "v1"
  },
  "error": null
}
```

### 8.3.2 Error envelope

``` json
{
  "data": null,
  "meta": {"request_id": "req-example", "api_version": "v1"},
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "The request is invalid.",
    "details": []
  }
}
```

### 8.3.3 API interface rules

-   Publish OpenAPI 3.x contracts.
-   Validate request and response schemas.
-   Use stable machine-readable error codes.
-   Apply pagination and rate limits.
-   Use short-lived credentials.
-   Never log authorization headers.
-   Require explicit consent for diagnostic uploads.
-   Sign or integrity-protect playbook and release metadata.
-   Treat remote content as untrusted input until validated.

## 9. Event Architecture

### 9.1 Event principles

-   Events describe facts that have occurred.
-   Commands request an action.
-   Events MUST include event ID, timestamp, schema version, and
    correlation ID.
-   Events MUST NOT contain secrets or unrestricted raw logs.
-   Persisted transaction state is authoritative; in-memory events are
    notifications, not the sole record.
-   Consumers MUST tolerate duplicate delivery where applicable.

### 9.2 Event envelope

``` json
{
  "event_id": "evt-example",
  "event_type": "repair.step.completed",
  "schema_version": 1,
  "occurred_at": "2026-01-01T12:00:00Z",
  "correlation_id": "txn-example",
  "payload": {
    "transaction_id": "txn-example",
    "step_id": "step-example",
    "status": "succeeded"
  }
}
```

### 9.3 Internal event catalog

  ---------------------------------------------------------------------------------
  Event                             Producer                Consumers
  --------------------------------- ----------------------- -----------------------
  `platform.profile.discovered`     Platform service        Dashboard, storage

  `scan.started`                    Diagnostic orchestrator GUI, repository

  `collector.completed`             Collector runner        Scan orchestrator

  `finding.created`                 Rule engine             GUI, repository

  `repair.plan.created`             Repair orchestrator     GUI

  `repair.approval.requested`       Repair orchestrator     GUI

  `repair.transaction.started`      Repair orchestrator     GUI, audit

  `repair.step.progress`            Agent/client            GUI

  `repair.verification.completed`   Repair orchestrator     GUI, repository

  `repair.rollback.completed`       Recovery manager        GUI, audit

  `knowledge.cache.updated`         Knowledge client        Search UI
  ---------------------------------------------------------------------------------

### 9.4 Event delivery

Within the desktop application, use bounded Tokio channels or an
equivalent typed event bus. Do not introduce Kafka or a distributed
message broker for local process coordination.

Persist state changes before publishing user-visible completion events.

## 10. Sequence Diagrams

### 10.1 Startup and platform discovery

``` mermaid
sequenceDiagram
    actor User
    participant GUI
    participant Core
    participant Platform
    participant DB

    User->>GUI: Launch application
    GUI->>Core: Initialize
    Core->>DB: Open database and migrate
    DB-->>Core: Ready
    Core->>Platform: Discover host
    Platform-->>Core: SystemProfile + capabilities
    Core->>DB: Persist profile
    Core-->>GUI: Startup state
    GUI-->>User: Dashboard
```

### 10.2 Read-only diagnostic scan

``` mermaid
sequenceDiagram
    actor User
    participant GUI
    participant Core
    participant Scan
    participant Collector
    participant Rules
    participant DB

    User->>GUI: Start baseline scan
    GUI->>Core: StartScan(categories)
    Core->>DB: Create scan record
    Core->>Scan: Run collectors
    loop Each available collector
        Scan->>Collector: Collect evidence
        Collector-->>Scan: Evidence or capability result
        Scan->>DB: Persist evidence
    end
    Scan->>Rules: Evaluate evidence
    Rules-->>Scan: Findings
    Scan->>DB: Persist findings and scan state
    Scan-->>Core: Scan summary
    Core-->>GUI: Scan completed/partial
    GUI-->>User: Findings and evidence
```

### 10.3 Approved repair transaction

``` mermaid
sequenceDiagram
    actor User
    participant GUI
    participant Core
    participant Repair
    participant Agent as D-Bus Agent
    participant Polkit
    participant OS
    participant DB

    User->>GUI: Select repair
    GUI->>Core: BuildRepairPlan(finding)
    Core->>Repair: Resolve playbook and compatibility
    Repair->>Agent: ValidateOperation
    Agent-->>Repair: Preconditions and capabilities
    Repair-->>GUI: Plan, risk, backup, rollback
    User->>GUI: Approve
    GUI->>Core: ApproveAndStart(plan)
    Core->>DB: Persist approved transaction
    Core->>Agent: ExecuteOperation
    Agent->>Polkit: Authorize caller/action
    Polkit-->>Agent: Authorization result
    Agent->>Agent: Revalidate typed args and preconditions
    Agent->>OS: Execute registered operation
    OS-->>Agent: Operation result
    Agent-->>Repair: Structured result
    Repair->>DB: Persist step result
    Repair->>Agent: Read verification state
    Agent-->>Repair: Verification evidence
    Repair->>DB: Persist verification and final state
    Repair-->>GUI: Outcome
    GUI-->>User: Verified result or recovery guidance
```

### 10.4 Failed verification and rollback

``` mermaid
sequenceDiagram
    participant Repair
    participant DB
    participant Backup
    participant Agent
    participant GUI

    Repair->>DB: Persist verification failure
    Repair->>Backup: Check available rollback
    Backup-->>Repair: Rollback capability and scope
    alt Tested rollback available
        Repair->>Agent: Execute rollback operation
        Agent-->>Repair: Rollback result
        Repair->>DB: Persist rollback state
        Repair-->>GUI: Rolled back / rollback failed
    else No safe rollback
        Repair->>DB: Mark needs_manual_intervention
        Repair-->>GUI: Recovery instructions
    end
```

### 10.5 Optional knowledge lookup

``` mermaid
sequenceDiagram
    actor User
    participant GUI
    participant Knowledge
    participant API
    participant Cache

    User->>GUI: Search known issue
    GUI->>Knowledge: Search(query, host profile)
    Knowledge->>Cache: Check fresh compatible cache
    alt Cache hit
        Cache-->>Knowledge: Results
    else Cache miss and network available
        Knowledge->>API: HTTPS search request
        API-->>Knowledge: Search metadata
        Knowledge->>Knowledge: Validate schema and provenance
        Knowledge->>Cache: Store validated response
    end
    Knowledge-->>GUI: Ranked knowledge results
```

## 11. Repair Transaction Design

### 11.1 State machine

``` mermaid
stateDiagram-v2
    [*] --> Planned
    Planned --> Preflight
    Preflight --> AwaitingApproval
    Preflight --> Failed
    AwaitingApproval --> Approved
    AwaitingApproval --> Cancelled
    Approved --> Executing
    Executing --> Verifying
    Executing --> Failed
    Executing --> Cancelled
    Verifying --> Succeeded
    Verifying --> Failed
    Failed --> RolledBack
    Failed --> NeedsManualIntervention
    [*] <-- Succeeded
    [*] <-- Cancelled
    [*] <-- RolledBack
    [*] <-- NeedsManualIntervention
```

### 11.2 Transaction rules

-   Persist before mutation.
-   Recheck preconditions immediately before each operation.
-   Use idempotent operations where feasible.
-   Define safe cancellation boundaries.
-   Record partial changes.
-   Never assume rollback is possible.
-   Never mark success without required postconditions.
-   On restart, inspect transactions left in executing/verifying states
    and mark them interrupted pending safe reconciliation.

### 11.3 Idempotency

Each operation MUST declare one of: - `idempotent`: repeating the same
request has the same intended state effect. - `deduplicated`: agent
stores operation request ID and prevents duplicate execution. -
`non_idempotent`: retry requires explicit reconciliation and user
approval.

The client MUST NOT blindly retry a timed-out mutation.

## 12. Security Architecture

### 12.1 Threats

-   Malicious or compromised GUI process.
-   Untrusted local user input.
-   Malicious community playbook.
-   Compromised remote knowledge server.
-   AI prompt injection in logs or documentation.
-   D-Bus caller spoofing or confused-deputy behavior.
-   Privilege escalation through argument injection.
-   Symlink/path traversal during file operations.
-   Race conditions between preflight and execution.
-   Malicious update or dependency.

### 12.2 Controls

1.  Least privilege: GUI is unprivileged.
2.  Polkit: authorize mutating operations.
3.  Typed operations: no generic shell execution.
4.  Agent validation: independently validate all arguments.
5.  Path safety: canonicalize and constrain allowed paths; defend
    against symlink and TOCTOU races.
6.  Process safety: use structured process APIs, fixed executable paths,
    argument arrays, controlled environment, and no shell interpolation.
7.  Resource limits: cap output, execution time, concurrency, and file
    size.
8.  Provenance: verify playbook and update signatures.
9.  Audit: record authorization and operation outcomes.
10. Privacy: redact secrets before persistence/export.
11. AI isolation: AI has no privileged capability.
12. Recovery: test rollback and interruption behavior.

### 12.3 Privileged operation review checklist

Every new privileged operation requires: - Threat model. - Typed
argument schema. - Allowlist registration. - Polkit action definition. -
Preconditions. - Path and race-condition analysis. - Timeout and
cancellation policy. - Audit fields. - Unit and integration tests. -
Failure injection. - Rollback or manual recovery statement. - Security
reviewer approval.

## 13. Data Architecture

### 13.1 Local data ownership

  Data                 Owner                   Storage
  -------------------- ----------------------- ----------------------
  System profile       Platform service        SQLite
  Hardware inventory   Collectors              SQLite
  Scan and evidence    Diagnostic engine       SQLite
  Findings             Rule engine             SQLite
  Playbook cache       Knowledge service       SQLite
  Repair transaction   Repair orchestrator     SQLite
  Operation audit      Agent and core          SQLite/agent journal
  Settings             Configuration service   SQLite/config file
  Report export        Reporting service       User-selected path

### 13.2 Database access

-   Use repository interfaces rather than SQL in GUI components.
-   Use migrations and schema version checks.
-   Enable SQLite foreign keys.
-   Use transactions for related state changes.
-   Keep database writes short; do not hold a transaction while a system
    operation runs.
-   Persist transaction state before calling the agent.
-   Use WAL mode only after validating filesystem and packaging
    behavior.
-   Back up the database before schema migration when needed.

### 13.3 Sensitive data

Avoid storing raw command output when structured fields are sufficient.
When raw diagnostic snippets are necessary, apply size limits,
redaction, retention limits, and user-visible export controls.

## 14. Distribution Adapter Architecture

### 14.1 Adapter interface

Implemented in `crates/ld-collectors/src/packages.rs` (Phase 2 scope:
`AptDpkgAdapter` for Debian-family IDs `ubuntu`, `debian`, `linuxmint`,
`pop`; all other `PackageManagerKind` values are declared via
`UnsupportedPackageAdapter` and never executed):

``` rust
#[async_trait]
pub trait PackageManagerAdapter: Send + Sync {
    fn kind(&self) -> PackageManagerKind;
    fn metadata(&self) -> AdapterMetadata;
    async fn detect(&self, os: &OsInfo) -> DetectionResult;
    async fn inspect_health(&self, os: &OsInfo) -> Result<PackageHealth, AppError>;
    async fn preview_transaction(
        &self,
        os: &OsInfo,
        request: &PackageChangeRequest,
    ) -> Result<PackageTransactionPreview, AppError>;
}
```

Mutation methods SHOULD be exposed through the privileged operation
registry rather than directly from the unprivileged adapter.

### 14.2 Adapter registration

Each adapter declares: - Package manager kind. - Supported distribution
IDs and version ranges. - Executable and library capabilities. -
Required permissions. - Supported read-only diagnostics. - Supported
operation IDs. - Known limitations. - Integration test profile.

### 14.3 Initial adapter order

1.  APT/dpkg.
2.  DNF/RPM.
3.  Pacman.
4.  Zypper.
5.  APK, Nix, and Portage after their distinct operational models are
    designed and tested.

## 15. Observability and Diagnostics

### 15.1 Logging

Use structured tracing with: - Timestamp. - Severity. - Component. -
Correlation ID. - Scan or transaction ID. - Stable error code. - Safe
summary.

Do not log: - Passwords or tokens. - Full environment variables. -
Unredacted user paths where avoidable. - Entire raw logs by default. -
Authentication headers.

### 15.2 Metrics

Local operational metrics: - Scan duration. - Collector duration and
failure rate. - Repair step duration. - Verification outcomes. -
Rollback outcomes. - Agent availability. - Database migration status.

Telemetry MUST remain local unless the user explicitly opts into a
clearly described remote program.

### 15.3 Support bundle

A support bundle includes only selected, redacted diagnostic metadata,
application version, relevant error codes, and user-selected logs. The
user MUST preview the bundle before upload.

## 16. Deployment Architecture

### 16.1 Desktop installation

Potential package artifacts: - `.deb` - `.rpm` - Arch package - Flatpak,
subject to host integration constraints

The privileged agent may be packaged separately from the GUI to allow
independent review and update control.

### 16.2 System service

Illustrative systemd unit:

``` ini
[Unit]
Description=Linux Doctor Privileged Agent
After=dbus.service
Requires=dbus.service

[Service]
Type=dbus
BusName=org.linuxdoctor.Agent1
ExecStart=/usr/libexec/linux-doctor/ld-agent
User=root
Group=root
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
# Add only the capabilities and writable paths required by
# the reviewed operation set. Do not copy this unit blindly.

[Install]
WantedBy=multi-user.target
```

This is an illustrative hardening baseline. Actual systemd sandbox
directives and capabilities MUST be validated against the operations
implemented. Some repair functions may require narrowly scoped
exceptions.

### 16.3 Polkit policy

Define one action per meaningful risk/operation group rather than one
broad "Linux Doctor root access" permission. Action IDs should be stable
and documented.

Examples: - `org.linuxdoctor.agent.package-repair` -
`org.linuxdoctor.agent.service-control` -
`org.linuxdoctor.agent.boot-repair` -
`org.linuxdoctor.agent.storage-recovery`

High-risk actions MUST require explicit interactive authorization and a
separate in-application confirmation.

### 16.4 Remote service deployment

Optional services: - API gateway/application. - PostgreSQL. - Object
storage for consented diagnostic bundles, if required. - Background
moderation and playbook validation workers. - Signing service isolated
from ordinary application runtime.

The signing key MUST NOT be stored in the same runtime environment as an
internet-facing API process.

### 16.5 Update architecture

-   Signed application artifacts.
-   Signed playbook manifests.
-   Versioned schemas.
-   Staged release channels.
-   Integrity verification before install.
-   Rollback or recovery plan for failed updates.
-   No automatic privileged playbook activation solely because a remote
    update arrived.

## 17. Performance and Concurrency

-   Use asynchronous I/O for long-running collectors.
-   Bound concurrent collectors by category and host resource limits.
-   Avoid polling high-cost hardware interfaces too frequently.
-   Use cancellation tokens and per-collector deadlines.
-   Stream progress to the GUI without retaining unbounded event
    history.
-   Avoid running multiple package-manager operations concurrently.
-   Serialize conflicting storage, boot, and package operations.
-   Use a global operation lock or resource-lock manager for mutually
    exclusive mutations.
-   Keep the UI responsive while scans and repairs execute.

## 18. Testing Architecture

### 18.1 Test doubles

Provide traits and fakes for: - Platform discovery. - Process
execution. - D-Bus client. - Polkit authorization result. - Package
manager adapters. - Hardware collectors. - Backup providers. - Clock and
filesystem access.

### 18.2 Test layers

  Layer           Purpose
  --------------- ------------------------------------------
  Unit            Domain types, parsers, rules, schemas
  Component       Collector and adapter behavior
  Integration     Real tools in disposable VMs
  Security        Agent authorization and input validation
  Recovery        Interrupted operation and rollback
  GUI             Navigation, state, accessibility
  Compatibility   Distribution and kernel matrix
  Performance     Resource and latency targets

### 18.3 Safety test environments

All mutating tests MUST run in disposable VMs, containers only where
appropriate, or dedicated test hardware. Filesystem, bootloader, kernel,
and package-manager repair tests require environments that faithfully
represent the target system; a generic container is not a substitute for
boot and device integration testing.

## 19. Architecture Decision Records

> **Canonical source of truth (2026-12-28):** All accepted ADRs and
> cross-spec reconciliations (`ADR-001`–`ADR-012`, including workspace
> layout, domain enums/timestamps, SQLite schema, D-Bus/REST contracts,
> and MIT licensing) live in `docs/adr/`. See `docs/adr/README.md` for
> the legacy numbering crosswalk.

### ADR-001: Modular monolith before microservices

**Decision:** Use a modular monolith for desktop orchestration and
optional remote API initially.\
**Reason:** Lower operational complexity and clearer local transaction
boundaries.\
**Consequences:** Enforce crate boundaries and avoid a monolithic
dependency graph.

### ADR-002: Separate privileged agent

**Decision:** Use a separate, small privileged service.\
**Reason:** Reduce the trusted computing base and keep the GUI
unprivileged.\
**Consequences:** Requires D-Bus, Polkit, packaging, protocol
versioning, and agent security tests.

### ADR-003: Typed operation registry

**Decision:** Expose operation IDs and typed arguments, not shell
execution.\
**Reason:** Prevent AI, GUI, or remote content from becoming arbitrary
root commands.\
**Consequences:** New repair capabilities require code review and agent
release.

### ADR-004: Local-first persistence

**Decision:** SQLite is the default local database.\
**Reason:** Offline operation, simple packaging, and local ownership.\
**Consequences:** Schema migrations and local backup must be carefully
managed.

### ADR-005: Optional AI and remote knowledge

**Decision:** AI and cloud knowledge are optional adapters.\
**Reason:** Privacy, resilience, and no-network operation.\
**Consequences:** Local rules and playbooks remain essential.

### ADR-006: One primary GUI framework

**Decision:** Select Qt/QML or GTK before UI implementation; Qt/QML is
the current recommendation.\
**Reason:** Avoid duplicated UI infrastructure and inconsistent
behavior.\
**Consequences:** Framework-specific packaging and accessibility
evaluation is required.

### ADR-007: Playbooks are declarative, operations are compiled

**Decision:** Playbooks reference reviewed operation IDs.\
**Reason:** Keep downloaded content from supplying executable code.\
**Consequences:** Playbook schemas and operation registries require
versioning.

## 20. Implementation Work Breakdown

### Phase A --- Architecture and foundations

-   Finalize GUI framework and supported distribution matrix.
-   Approve threat model and privileged-agent boundary.
-   Create Rust workspace and CI.
-   Implement domain types and shared contracts.
-   Implement SQLite migrations and repository traits.
-   Establish coding standards and architecture tests.

### Phase B --- Read-only vertical slice

-   Implement application shell and dashboard.
-   Implement platform discovery.
-   Implement capability registry.
-   Implement scan orchestrator.
-   Implement CPU, memory, storage, network, audio, and service
    collectors.
-   Implement evidence persistence and finding rules.
-   Implement report preview and redaction.

**Exit gate:** a user can install, scan, inspect evidence, and export a
redacted report without system mutation.

### Phase C --- Privileged agent

-   Define D-Bus protocol.
-   Implement Polkit integration.
-   Implement agent identity and caller checks.
-   Implement typed operation registry.
-   Implement audit logging.
-   Add authorization and malicious-input tests.

**Exit gate:** security review confirms no arbitrary command execution
path.

### Phase D --- Repair framework

-   Implement playbook schema and validator.
-   Implement compatibility matching.
-   Implement repair plan review.
-   Implement transaction state machine.
-   Implement precondition revalidation.
-   Implement progress and cancellation.
-   Implement postcondition verification.

**Exit gate:** test operations execute in disposable VMs and persist
complete transaction history.

### Phase E --- Backup and first repairs

-   Implement targeted configuration backups.
-   Implement supported snapshot detection.
-   Implement rollback interface.
-   Add a small set of low-risk repair playbooks.
-   Validate failure and interruption paths.

**Exit gate:** each enabled mutating playbook has tested preconditions,
audit, verification, and recovery behavior.

### Phase F --- Distribution expansion

-   Add package manager adapters.
-   Add GPU, display, kernel, and boot diagnostics.
-   Expand compatibility test matrix.
-   Add native packaging.

### Phase G --- Optional cloud and AI

-   Implement remote knowledge API.
-   Implement signed playbook distribution.
-   Implement consented issue submission.
-   Implement AI provider abstraction and context redaction.
-   Implement moderation and review workflows.

**Exit gate:** remote failure does not break local functionality; AI
cannot execute operations.

## 21. Architecture Risks and Mitigations

  -----------------------------------------------------------------------
  Risk                    Impact                  Mitigation
  ----------------------- ----------------------- -----------------------
  Excessive               High security exposure  Keep agent small and
  privileged-agent scope                          operation-specific

  Distribution behavior   Incorrect repair        Capability matching and
  differs                                         VM matrix

  Preflight race          Unsafe mutation         Revalidate inside agent
  condition                                       immediately before
                                                  action

  Repair interrupted      Partial system changes  Durable state and
                                                  recovery reconciliation

  Untrusted playbook      Host compromise         Signed reviewed
                                                  metadata; compiled
                                                  operation IDs

  AI prompt injection     Unsafe recommendations  Treat logs/docs as
                                                  untrusted; no execution
                                                  authority

  GUI framework packaging Feature gaps            Framework
  limits                                          proof-of-concept before
                                                  commitment

  Snapshot assumptions    Data loss               Provider-specific scope
  wrong                                           and integrity checks

  Package manager         System inconsistency    Detect locks and
  conflict                                        serialize transactions
  -----------------------------------------------------------------------

## 22. Architecture Acceptance Criteria

The architecture is ready for implementation when: - The primary GUI
framework is selected. - Crate dependency rules are approved. -
Privileged-agent threat model is reviewed. - D-Bus and Polkit contracts
are specified. - No arbitrary root command API exists. - Domain and
evidence schemas are versioned. - Scan and repair state machines are
agreed. - SQLite migration strategy is defined. - Playbook signature and
compatibility rules are defined. - First-release distribution matrix is
approved. - CI includes unit, integration, and security tests. -
Deployment and update design is reviewed.

## 23. Final Architecture Principle

Linux Doctor is a local-first Linux diagnostics and controlled recovery
system. The architecture must make unsafe behavior difficult by
construction.

**The trusted path is:**

`User intent → evidence collection → deterministic diagnosis → compatible reviewed playbook → local preflight → explicit authorization → typed operation → verification → audit and recovery.`

Neither AI output, community content, remote API responses, nor GUI
state may bypass that path.
