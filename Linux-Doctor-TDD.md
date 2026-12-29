# Linux Doctor --- Technical Design Document (TDD)

**Document ID:** LD-TDD-001\
**Version:** 1.0\
**Status:** Engineering baseline\
**Audience:** Rust engineers, GUI engineers, QA, security reviewers,
release engineers\
**Parent documents:** Product Requirements Document (PRD), Software
Requirements Specification (SRS), Software Architecture Document (SAD)

------------------------------------------------------------------------

## 1. Purpose and implementation baseline

This document defines implementation-level contracts for Linux Doctor.
It is intended to be sufficiently precise that engineers can create the
workspace, implement vertical slices, and write contract tests without
inventing core behavior.

### 1.1 Product boundary

Linux Doctor is a Linux desktop diagnostics and guided-repair
application. It discovers system capabilities, gathers bounded evidence,
evaluates deterministic diagnostic rules, explains findings, and offers
approved repair playbooks.

It is not a universal repair guarantee. Some faults are unobservable,
hardware failures cannot be repaired in software, and some repairs
require vendor-specific tools or a reboot. Every result must
distinguish:

-   **Detected:** evidence supports the finding.
-   **Suspected:** evidence is suggestive but incomplete.
-   **Not detected:** checks completed and did not find the condition.
-   **Unknown:** a check could not run or its result is inconclusive.
-   **Repaired and verified:** the repair ran and postconditions passed.
-   **Repair attempted, not verified:** the operation ran but
    verification did not establish success.
-   **Repair failed / rolled back:** execution failed or rollback was
    performed.

### 1.2 Normative language

The words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and
**MAY** are normative requirements.

### 1.3 Baseline technology decisions

  -----------------------------------------------------------------------
  Area                                Baseline
  ----------------------------------- -----------------------------------
  Language                            Stable Rust; pin toolchain in
                                      `rust-toolchain.toml`

  GUI                                 Qt 6 / QML with feature-gated
                                      `cxx-qt` `0.10.0` Rust bridge
                                      (`--features qt`, `Qt 6.10.2`)

  Privilege boundary                  Small root-owned D-Bus agent,
                                      Polkit authorization

  Local persistence                   SQLite, WAL mode, foreign keys
                                      enabled

  Serialization                       Serde; JSON for D-Bus payloads and
                                      remote REST

  Async runtime                       Tokio in backend services; do not
                                      block the GUI thread

  Logging                             `tracing` + structured JSON/file
                                      subscriber

  Configuration                       TOML for local configuration; JSON
                                      for protocol payloads

  Tests                               `cargo test`, property tests,
                                      integration tests in disposable VMs

  Packaging                           Distribution-specific packages;
                                      systemd user/system services as
                                      needed
  -----------------------------------------------------------------------

Qt/QML is the selected GUI baseline for this TDD. GTK is not a parallel
implementation target. If the project later changes GUI framework,
record an architecture decision and preserve the backend contracts.

### 1.4 Repository layout

``` text
linux-doctor/
├── Cargo.toml
├── rust-toolchain.toml
├── rustfmt.toml
├── clippy.toml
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
│   ├── ld-agent-protocol/
│   ├── ld-agent-client/
│   ├── ld-agent/
│   ├── ld-operation-registry/
│   ├── ld-backup/
│   ├── ld-storage/
│   ├── ld-reporting/
│   ├── ld-knowledge/
│   └── ld-app-service/
├── apps/
│   ├── desktop/
│   │   ├── qml/
│   │   └── src/
│   └── privileged-agent/
├── migrations/
├── playbooks/
│   ├── catalog/
│   └── schemas/
├── rules/
│   ├── catalog/
│   └── schemas/
├── packaging/
│   ├── systemd/
│   ├── polkit/
│   └── distro/
├── docs/
└── tests/
    ├── fixtures/
    ├── integration/
    └── vm/
```

### 1.5 Workspace dependency direction

`ld-domain` MUST have no operating-system, GUI, database, or network
dependencies. `ld-contracts` may depend on domain types. Collectors
depend on domain and platform abstractions. Rules depend on domain and
diagnostics evidence. Repair orchestration depends on contracts,
playbooks, and the agent client abstraction. The privileged agent
depends on the operation registry and platform adapters. The GUI depends
only on the app-service facade and generated/validated DTOs.

The privileged agent MUST NOT depend on the GUI crate. The domain crate
MUST NOT depend on the agent crate.

------------------------------------------------------------------------

## 2. Domain model: exact Rust contracts

The following code is the canonical initial contract. Implementations
may add private helper methods, but public field names and serialized
enum values are compatibility-sensitive.

### 2.1 Common identifiers and timestamps

``` rust
// crates/ld-domain/src/ids.rs
use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! uuid_id {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash,
            Serialize, Deserialize
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self { Self(Uuid::new_v4()) }
        }
    };
}

uuid_id!(DeviceId);
uuid_id!(ScanId);
uuid_id!(FindingId);
uuid_id!(EvidenceId);
uuid_id!(RepairPlanId);
uuid_id!(RepairTransactionId);
uuid_id!(RepairStepId);
uuid_id!(BackupId);
uuid_id!(ProfileId);
uuid_id!(NotificationId);

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaVersion(pub u32);
```

IDs are opaque identifiers. Never encode hostnames, usernames, serial
numbers, or other personal data into IDs.

### 2.2 Severity, confidence, and status

``` rust
// crates/ld-domain/src/severity.rs
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Acknowledged,
    Resolved,
    Suppressed,
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Detected,
    Suspected,
    NotDetected,
    Unknown,
    Skipped,
}
```

Severity describes impact, not certainty. Confidence MUST be stored
separately. A high-severity finding with low confidence must not be
presented as a confirmed critical failure.

### 2.3 Platform and device types

``` rust
// crates/ld-domain/src/platform.rs
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub id: String,                 // e.g. "ubuntu", "fedora"
    pub name: String,
    pub version_id: Option<String>,
    pub pretty_name: Option<String>,
    pub kernel_release: String,
    pub architecture: String,
    pub init_system: InitSystem,
    pub package_managers: Vec<PackageManagerKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitSystem { Systemd, OpenRc, SysV, Unknown }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManagerKind { Apt, Dnf, Zypper, Pacman, Apk, Flatpak, Snap, Unknown }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub class: DeviceClass,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub driver: Option<String>,
    pub pci_id: Option<String>,
    pub usb_id: Option<String>,
    pub kernel_path: Option<String>,
    pub attributes: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    Cpu, Memory, Pci, Gpu, Audio, Network, Storage,
    Display, Battery, Usb, Bluetooth, Other,
}
```

Hardware identifiers can be sensitive in combination with other data.
Local collection is allowed, but remote upload MUST be opt-in and
minimize fields.

### 2.4 Evidence and findings

``` rust
// crates/ld-domain/src/finding.rs
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: EvidenceId,
    pub scan_id: ScanId,
    pub collector_id: String,
    pub key: String,
    pub value: Value,
    pub unit: Option<String>,
    pub observed_at: UnixMillis,
    pub source: EvidenceSource,
    pub redaction: RedactionLevel,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource { Procfs, Sysfs, Journal, Command, Dbus, PackageDb, UserInput, RemoteKnowledge }

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionLevel { Public, LocalOnly, Sensitive }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub scan_id: ScanId,
    pub rule_id: String,
    pub rule_version: String,
    pub title: String,
    pub summary: String,
    pub explanation: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: FindingStatus,
    pub result: ResultStatus,
    pub evidence_ids: Vec<EvidenceId>,
    pub remediation_ids: Vec<String>,
    pub detected_at: UnixMillis,
    pub updated_at: UnixMillis,
    pub deduplication_key: String,
    pub limitations: Vec<String>,
}
```

A finding MUST cite the evidence IDs supporting it. Rules must not place
secrets or raw unbounded logs in a finding summary.

### 2.5 Scans

``` rust
// crates/ld-domain/src/scan.rs
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRequest {
    pub profile_id: Option<ProfileId>,
    pub scope: ScanScope,
    pub requested_collectors: Vec<String>,
    pub timeout_ms: u64,
    pub include_sensitive_local_evidence: bool,
    #[serde(default)]
    pub allow_network_probes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanScope {
    pub categories: Vec<DiagnosticCategory>,
    pub device_ids: Vec<DeviceId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCategory {
    System, CpuMemory, GpuDisplay, Audio, Storage, Network,
    Packages, BootKernel, Services, Security, Power, Performance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub id: ScanId,
    pub status: ScanStatus,
    pub started_at: UnixMillis,
    pub completed_at: Option<UnixMillis>,
    pub collectors_total: u32,
    pub collectors_completed: u32,
    pub findings_total: u32,
    pub errors_total: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus { Queued, Running, Completed, CompletedWithErrors, Cancelled, Failed }
```

### 2.6 Repair model

``` rust
// crates/ld-domain/src/repair.rs
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairPlan {
    pub id: RepairPlanId,
    pub playbook_id: String,
    pub playbook_version: String,
    pub finding_ids: Vec<FindingId>,
    pub title: String,
    pub description: String,
    pub risk: RepairRisk,
    pub steps: Vec<RepairStepPreview>,
    pub requires_reboot: bool,
    pub estimated_duration_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairStepPreview {
    pub id: RepairStepId,
    pub title: String,
    pub description: String,
    pub operation_id: String,
    pub risk: RepairRisk,
    pub reversible: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairRisk { ReadOnly, Low, Moderate, High, Destructive }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairApproval {
    pub plan_id: RepairPlanId,
    pub approved_step_ids: Vec<RepairStepId>,
    pub typed_confirmation: Option<String>,
    pub authorization_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairTransaction {
    pub id: RepairTransactionId,
    pub plan_id: RepairPlanId,
    pub state: RepairTransactionState,
    pub created_at: UnixMillis,
    pub updated_at: UnixMillis,
    pub steps: Vec<RepairStepResult>,
    pub audit_correlation_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairTransactionState {
    Draft, AwaitingApproval, Preflight, Running, Verifying,
    Succeeded, PartiallySucceeded, Failed, RollingBack,
    RolledBack, RollbackFailed, Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairStepResult {
    pub step_id: RepairStepId,
    pub state: RepairStepState,
    pub started_at: Option<UnixMillis>,
    pub completed_at: Option<UnixMillis>,
    pub output_summary: Option<String>,
    pub error_code: Option<String>,
    pub verification_passed: Option<bool>,
    pub backup_id: Option<BackupId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairStepState {
    Pending, Checking, Ready, Executing, Verifying,
    Succeeded, Failed, Skipped, RollingBack, RolledBack, RollbackFailed,
}
```

The authorization token is a short-lived opaque capability issued by the
privileged agent after Polkit authorization. It MUST NOT be persisted in
the database or logs.

### 2.7 Errors

``` rust
// crates/ld-domain/src/error.rs
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub correlation_id: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidArgument, UnsupportedPlatform, CapabilityUnavailable,
    PermissionDenied, AuthorizationExpired, NotFound, Conflict,
    Timeout, Cancelled, CollectorFailed, RuleEvaluationFailed,
    UnsafeOperation, PreconditionsFailed, BackupFailed,
    OperationFailed, VerificationFailed, RollbackFailed,
    DatabaseUnavailable, DatabaseMigrationFailed, NetworkUnavailable,
    RateLimited, Internal,
}
```

Public error messages MUST be safe to show to users. Raw stderr,
filesystem paths containing usernames, and command output belong in
restricted diagnostic logs, not UI error strings.

------------------------------------------------------------------------

## 3. Core traits and service interfaces

### 3.1 Platform abstraction

``` rust
// crates/ld-platform/src/lib.rs
use async_trait::async_trait;
use ld_domain::{AppError, Device, OsInfo};

#[async_trait]
pub trait PlatformProvider: Send + Sync {
    async fn os_info(&self) -> Result<OsInfo, AppError>;
    async fn enumerate_devices(&self) -> Result<Vec<Device>, AppError>;
    async fn capabilities(&self) -> Result<PlatformCapabilities, AppError>;
}

#[derive(Debug, Clone)]
pub struct PlatformCapabilities {
    pub can_read_journal: bool,
    pub can_manage_services: bool,
    pub can_manage_packages: bool,
    pub can_manage_network: bool,
    pub supported_package_managers: Vec<String>,
}
```

### 3.2 Collector interface

``` rust
// crates/ld-collectors/src/lib.rs
use async_trait::async_trait;
use ld_domain::{AppError, Evidence, ScanRequest};

#[derive(Debug, Clone)]
pub struct CollectorContext {
    pub scan_id: ld_domain::ScanId,
    pub timeout_ms: u64,
    pub local_sensitive_collection: bool,
    pub allow_network_probes: bool,
}

#[async_trait]
pub trait Collector: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> ld_domain::DiagnosticCategory;
    async fn collect(
        &self,
        request: &ScanRequest,
        context: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError>;
}
```

Collectors MUST have explicit timeouts, bounded output, and cancellation
support. A collector MUST NOT mutate system state. Shelling out is
permitted only through a fixed executable and fixed argument
construction in a reviewed adapter; never interpolate untrusted strings
into a shell command.

**Phase 2 registered collectors (`AppService::build_collectors`, 9 total):**
`system.os` (`OsCollector`), `system.hardware` (`HardwareCollector`),
`system.cpu_memory` (`CpuMemoryCollector`), `system.storage`
(`StorageCollector`), `system.services` (`ServicesCollector`),
`system.audio` (`AudioCollector`), `system.gpu` (`GpuCollector`),
`system.network` (`NetworkCollector`, always wired with
`DisabledNetworkProbe`), and `system.packages` (`PackagesCollector`,
Debian/Ubuntu-only `AptDpkgAdapter` + `UnsupportedPackageAdapter`).
`SystemProbeRunner` is injected only when `self.root == Path::new("/")`;
custom fixture roots always receive `NoopProbeRunner`.

### 3.3 Rule interface

``` rust
// crates/ld-rules/src/lib.rs
use async_trait::async_trait;
use ld_domain::{AppError, Evidence, Finding};

#[derive(Debug, Clone)]
pub struct RuleContext {
    pub scan_id: ld_domain::ScanId,
    pub now: ld_domain::UnixMillis,
    pub platform_id: String,
}

#[async_trait]
pub trait DiagnosticRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn required_evidence_keys(&self) -> &'static [&'static str];
    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError>;
}
```

Rules are deterministic, side-effect-free, and versioned. A rule can
return `Unknown` when evidence is missing or stale; it must not silently
interpret missing data as healthy.

**Phase 2 core rules (`ld_rules::core_rules_for_category`, wired in
`AppService::build_rules`):** `MemorySnapshotDisclaimerRule`
(`system.memory.snapshot_disclaimer`), `AudioNotVerifiedRule`
(`audio.output.unverified`), `MountedFilesystemRepairRefusalRule`
(`storage.fs.mounted_repair_refused`), `StorageHealthRule`
(`storage.health.summary`), `DisabledServiceNotFailureRule`
(`services.systemd.failed_units`), `PackageHealthRule`
(`packages.apt.health`), and `GpuDriverRule` (`gpu.driver.status`).

### 3.4 Repair operation interface

``` rust
// crates/ld-operation-registry/src/lib.rs
use async_trait::async_trait;
use serde_json::Value;
use ld_domain::{AppError, RepairRisk};

#[derive(Debug, Clone)]
pub struct OperationContext {
    pub transaction_id: ld_domain::RepairTransactionId,
    pub step_id: ld_domain::RepairStepId,
    pub correlation_id: String,
}

#[derive(Debug, Clone)]
pub struct PreflightResult {
    pub allowed: bool,
    pub reasons: Vec<String>,
    pub risk: RepairRisk,
    pub requires_backup: bool,
}

#[derive(Debug, Clone)]
pub struct OperationResult {
    pub summary: String,
    pub changed_resources: Vec<String>,
    pub rollback_handle: Option<Value>,
}

#[async_trait]
pub trait RepairOperation: Send + Sync {
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn risk(&self) -> RepairRisk;
    async fn preflight(
        &self, args: &Value, ctx: &OperationContext
    ) -> Result<PreflightResult, AppError>;
    async fn execute(
        &self, args: &Value, ctx: &OperationContext
    ) -> Result<OperationResult, AppError>;
    async fn verify(
        &self, args: &Value, ctx: &OperationContext
    ) -> Result<bool, AppError>;
    async fn rollback(
        &self, handle: &Value, ctx: &OperationContext
    ) -> Result<(), AppError>;
}
```

Every operation implementation MUST declare a static operation ID,
schema-validated arguments, risk level, preflight checks, verification
logic, and rollback behavior or an explicit `rollback_supported = false`
declaration in its registry metadata.

### 3.5 Storage interface

``` rust
// crates/ld-storage/src/repository.rs
use async_trait::async_trait;
use ld_domain::*;

#[async_trait]
pub trait ScanRepository: Send + Sync {
    async fn create_scan(&self, scan: &ScanSummary) -> Result<(), AppError>;
    async fn finish_scan(&self, scan: &ScanSummary) -> Result<(), AppError>;
    async fn save_evidence(&self, evidence: &[Evidence]) -> Result<(), AppError>;
    async fn save_findings(&self, findings: &[Finding]) -> Result<(), AppError>;
    async fn get_scan(&self, id: ScanId) -> Result<Option<ScanSummary>, AppError>;
    async fn list_findings(&self, scan_id: ScanId) -> Result<Vec<Finding>, AppError>;
}
```

Use repository traits to keep SQLite details out of the domain and
service layers. Database transactions must be used when persisting a
scan result and its evidence/findings.

------------------------------------------------------------------------

## 4. API definitions

The desktop process communicates with the privileged agent over a
versioned D-Bus interface. The optional community service uses HTTPS
REST. Local desktop-to-service calls should use Rust interfaces or an
in-process channel; do not add a local unauthenticated HTTP server.

### 4.1 Protocol rules

-   All protocol messages include `protocol_version` and `request_id`.
-   All timestamps are Unix milliseconds UTC.
-   All IDs are opaque UUID strings at JSON boundaries.
-   Unknown optional fields are ignored; unknown enum values must fail
    closed for privileged operations.
-   Request bodies are size-limited. Default maximum: 1 MiB; log/journal
    export endpoints have separate streaming limits.
-   The agent validates every request independently. Client-side
    validation is not a security boundary.
-   D-Bus methods return structured error names mapped to `ErrorCode`.

### 4.2 Shared request/response envelope

``` json
{
  "protocol_version": 1,
  "request_id": "c5b5a11e-4d75-4c2b-b47e-82b6901a7b5f",
  "payload": {}
}
```

Success:

``` json
{
  "protocol_version": 1,
  "request_id": "c5b5a11e-4d75-4c2b-b47e-82b6901a7b5f",
  "ok": true,
  "data": {}
}
```

Failure:

``` json
{
  "protocol_version": 1,
  "request_id": "c5b5a11e-4d75-4c2b-b47e-82b6901a7b5f",
  "ok": false,
  "error": {
    "code": "PERMISSION_DENIED",
    "message": "Authorization is required for this operation.",
    "retryable": false,
    "correlation_id": "2c4d..."
  }
}
```

### 4.3 D-Bus interface

**Bus name:** `org.linuxdoctor.Agent1`\
**Object path:** `/org/linuxdoctor/Agent1`\
**Interface:** `org.linuxdoctor.Agent1`

  ---------------------------------------------------------------------------
  Method                Input             Output            Notes
  --------------------- ----------------- ----------------- -----------------
  `GetAgentInfo`        none              protocol version, Read-only
                                          agent version,    
                                          capabilities      

  `GetSystemSnapshot`   category list     bounded snapshot  Read-only
                                          DTO               

  `CheckOperation`      operation ID,     preflight result  Does not mutate;
                        JSON args                           `AgentDbusInterface::check_operation`
                                                            runs async
                                                            `AgentCore::check_operation_with_preflight`
                                                            (sync `check_operation`
                                                            retained)

  `AuthorizePlan`       plan digest,      short-lived       Triggers Polkit;
                        operation IDs     authorization     in-memory token TTL
                                          capability        scales from `TOKEN_TTL`
                                                            (`60s`) up to
                                                            `MAX_TOKEN_TTL` (`600s`)
                                                            with `TOKEN_ROLLBACK_BUFFER`
                                                            (`60s`)

  `ExecuteOperation`    capability,       operation result  Revalidates
                        operation ID,                       capability and
                        JSON args,                          preconditions
                        transaction ID                      

  `VerifyOperation`     transaction ID,   boolean + details Read-only
                        operation ID,                       verification
                        JSON args                           

  `RollbackOperation`   capability,       rollback result   Authorization
                        transaction ID,                     required
                        operation ID,                       
                        handle                              

  `CancelTransaction`   transaction ID    accepted flag     Cancellation only
                                                            at safe
                                                            boundaries
  ---------------------------------------------------------------------------

Signals:

-   `OperationProgress(transaction_id, step_id, phase, percent)`
-   `OperationCompleted(transaction_id, result_json)`
-   `AgentStateChanged(state)`

Agent D-Bus methods MUST use sender credentials from the bus daemon and
Polkit checks. A caller-provided username or PID is never authoritative.

### 4.4 Rust protocol DTOs

``` rust
// crates/ld-agent-protocol/src/lib.rs
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct RequestEnvelope<T> {
    pub protocol_version: u32,
    pub request_id: String,
    pub payload: T,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ResponseEnvelope<T> {
    pub protocol_version: u32,
    pub request_id: String,
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<ld_domain::AppError>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckOperationRequest {
    pub operation_id: String,
    pub arguments: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckOperationResponse {
    pub allowed: bool,
    pub risk: ld_domain::RepairRisk,
    pub reasons: Vec<String>,
    pub requires_backup: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExecuteOperationRequest {
    pub authorization_token: String,
    pub operation_id: String,
    pub arguments: serde_json::Value,
    pub transaction_id: String,
    pub step_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExecuteOperationResponse {
    pub summary: String,
    pub changed_resources: Vec<String>,
    pub rollback_handle: Option<serde_json::Value>,
}
```

### 4.5 Community REST API

Base path: `/api/v1`. TLS is mandatory. The client MUST validate server
certificates and use explicit user consent before uploading diagnostics.

  -------------------------------------------------------------------------------------
  Method                  Path                                  Purpose
  ----------------------- ------------------------------------- -----------------------
  `GET`                   `/health`                             Service health

  `GET`                   `/knowledge/search`                   Search reviewed
                                                                troubleshooting content

  `GET`                   `/knowledge/articles/{id}`            Retrieve article

  `POST`                  `/diagnostic-reports`                 Upload consented,
                                                                redacted report

  `POST`                  `/diagnostic-reports/{id}/feedback`   Submit user feedback

  `GET`                   `/playbooks/{id}`                     Fetch signed playbook
                                                                metadata/content

  `GET`                   `/playbooks/index`                    Fetch compatible
                                                                playbook index
  -------------------------------------------------------------------------------------

#### Search request

``` json
{
  "query": "PipeWire no output after update",
  "platform": {
    "distribution_id": "fedora",
    "version_id": "42",
    "kernel_release": "6.x",
    "architecture": "x86_64"
  },
  "categories": ["audio"],
  "limit": 10,
  "language": "en"
}
```

#### Search response

``` json
{
  "items": [
    {
      "id": "kb-audio-0042",
      "title": "Diagnosing missing PipeWire output devices",
      "summary": "Checks service state, session manager, and device enumeration.",
      "source": "Linux Doctor Community",
      "review_status": "reviewed",
      "updated_at": 1760000000000,
      "compatibility": {
        "distribution_ids": ["fedora"],
        "min_app_version": "1.0.0"
      }
    }
  ],
  "next_cursor": null
}
```

#### Diagnostic report upload

``` json
{
  "consent_receipt": "opaque-consent-id",
  "report_schema_version": 1,
  "redaction_profile": "strict",
  "platform": {
    "distribution_id": "fedora",
    "version_id": "42",
    "kernel_release_major_minor": "6.x",
    "architecture": "x86_64"
  },
  "findings": [
    {
      "rule_id": "audio.pipewire.service_unavailable",
      "severity": "medium",
      "confidence": "high",
      "evidence": [
        {"key": "service.pipewire.user.active", "value": false}
      ]
    }
  ]
}
```

Response:

``` json
{
  "report_id": "rpt-opaque",
  "accepted": true,
  "retention_days": 90
}
```

Never upload raw journal logs, usernames, home paths, MAC addresses, IP
addresses, device serial numbers, or full command output by default. A
separate, explicit consent step is required for any expanded diagnostic
bundle.

### 4.6 API compatibility and validation

Use JSON Schema files in `crates/ld-contracts/schemas/` for REST DTOs
and playbook arguments. CI MUST validate all checked-in examples against
schemas. D-Bus JSON arguments are parsed into typed DTOs and validated
against operation-specific schemas before execution.

------------------------------------------------------------------------

## 5. Database design and migration files

SQLite file:
`${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db`. Set
permissions to `0600`; parent directory `0700`. Enable
`PRAGMA foreign_keys=ON`, `journal_mode=WAL`, and a bounded busy
timeout.

### 5.1 Migration conventions

-   Files are immutable after release: `0001_initial.sql`,
    `0002_add_playbook_cache.sql`, etc.
-   Each migration runs in a transaction where SQLite permits it.
-   Record applied migrations in
    `schema_migrations(version, checksum, applied_at)`.
-   Verify checksum before startup; mismatch is a fatal integrity
    warning.
-   Never silently drop user data. Destructive schema changes require
    copy-forward migration and backup.

### 5.2 `migrations/0001_initial.sql`

``` sql
PRAGMA foreign_keys = ON;

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_at INTEGER NOT NULL
);

CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0,1)),
    settings_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_profiles_single_default
ON profiles(is_default) WHERE is_default = 1;

CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    class TEXT NOT NULL,
    vendor TEXT,
    model TEXT,
    driver TEXT,
    pci_id TEXT,
    usb_id TEXT,
    kernel_path TEXT,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);

CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    profile_id TEXT REFERENCES profiles(id) ON DELETE SET NULL,
    status TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    completed_at INTEGER,
    collectors_total INTEGER NOT NULL DEFAULT 0,
    collectors_completed INTEGER NOT NULL DEFAULT 0,
    findings_total INTEGER NOT NULL DEFAULT 0,
    errors_total INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    collector_id TEXT NOT NULL,
    evidence_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    unit TEXT,
    observed_at INTEGER NOT NULL,
    source TEXT NOT NULL,
    redaction TEXT NOT NULL
);

CREATE INDEX idx_evidence_scan_key ON evidence(scan_id, evidence_key);
CREATE INDEX idx_evidence_observed_at ON evidence(observed_at);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    explanation TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    remediation_ids_json TEXT NOT NULL,
    detected_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deduplication_key TEXT NOT NULL,
    limitations_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX idx_findings_scan ON findings(scan_id);
CREATE INDEX idx_findings_status_severity ON findings(status, severity);
CREATE INDEX idx_findings_dedupe ON findings(deduplication_key, detected_at);

CREATE TABLE repair_transactions (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    playbook_id TEXT NOT NULL,
    playbook_version TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    audit_correlation_id TEXT NOT NULL
);

CREATE TABLE repair_steps (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    operation_id TEXT NOT NULL,
    state TEXT NOT NULL,
    arguments_redacted_json TEXT NOT NULL,
    started_at INTEGER,
    completed_at INTEGER,
    output_summary TEXT,
    error_code TEXT,
    verification_passed INTEGER,
    backup_id TEXT,
    UNIQUE(transaction_id, ordinal)
);

CREATE TABLE backups (
    id TEXT PRIMARY KEY,
    transaction_id TEXT,
    resource_type TEXT NOT NULL,
    resource_reference_redacted TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    restore_status TEXT NOT NULL DEFAULT 'available'
);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    outcome TEXT NOT NULL,
    details_redacted_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_audit_correlation ON audit_events(correlation_id);
CREATE INDEX idx_audit_created ON audit_events(created_at);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE notifications (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    read_at INTEGER,
    created_at INTEGER NOT NULL
);
```

### 5.3 `migrations/0002_knowledge_cache.sql`

> **Reuse note (2026-12-28):** Option A offline knowledge search reuses `knowledge_cache` and `SqliteStorage::search_knowledge` (parameterized `LIKE` with `ESCAPE '\'`, unexpired `review_status = 'verified'` rows only) as-is with **zero schema migrations** and zero modifications to `migrations/0001_initial.sql`, `migrations/0002_knowledge_cache.sql`, or `migrations/0003_repair_integrity.sql`.

``` sql
CREATE TABLE knowledge_cache (
    id TEXT PRIMARY KEY,
    content_type TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    content_json TEXT NOT NULL,
    source_url TEXT,
    review_status TEXT NOT NULL,
    compatibility_json TEXT NOT NULL DEFAULT '{}',
    content_hash TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER
);

CREATE INDEX idx_knowledge_type_review ON knowledge_cache(content_type, review_status);
CREATE INDEX idx_knowledge_expiry ON knowledge_cache(expires_at);

CREATE TABLE playbook_cache (
    id TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    content_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    compatible_platforms_json TEXT NOT NULL,
    risk TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    UNIQUE(id, version)
);
```

### 5.4 `migrations/0003_repair_integrity.sql`

``` sql
ALTER TABLE repair_steps ADD COLUMN rollback_supported INTEGER NOT NULL DEFAULT 0;
ALTER TABLE repair_steps ADD COLUMN rollback_handle_redacted_json TEXT;
ALTER TABLE repair_steps ADD COLUMN verification_details_json TEXT NOT NULL DEFAULT '{}';

CREATE TABLE repair_approvals (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id) ON DELETE CASCADE,
    plan_digest TEXT NOT NULL,
    approved_steps_json TEXT NOT NULL,
    authorization_method TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
```

Do not store the agent authorization capability in `repair_approvals`;
store only approval metadata and expiry.

### 5.5 Repository transaction behavior

For a completed scan, persist the scan status, evidence, findings, and
counters atomically. If persistence fails, mark the scan failed in a
separate best-effort transaction and preserve the error in logs. For
repair execution, persist each state transition before starting the next
side effect. This makes crash recovery deterministic.

### 5.6 Retention and cleanup

-   Keep scan summaries and findings by default; make raw evidence
    retention configurable.
-   Default raw evidence retention: 30 days.
-   Keep repair audit records for at least 180 days unless local policy
    requires longer.
-   Never delete a backup referenced by a nonterminal repair
    transaction.
-   Cleanup runs only after a successful database integrity check.
-   Exported reports are user-controlled files and are not deleted by
    database cleanup.

------------------------------------------------------------------------

## 6. GUI wireframes and component specifications

### 6.1 Application shell

``` text
┌────────────────────────────────────────────────────────────────────┐
│ Linux Doctor                         [Search] [Notifications] [⚙] │
├──────────────────┬─────────────────────────────────────────────────┤
│ Overview         │ Overview                                         │
│ Diagnostics      │                                                 │
│ Hardware         │  System health                                  │
│ CPU & Memory     │  ┌──────────┐ ┌──────────┐ ┌──────────┐         │
│ GPU & Display    │  │ Findings │ │ Devices  │ │ Last scan│         │
│ Audio            │  │    4     │ │    12    │ │  2h ago  │         │
│ Storage          │  └──────────┘ └──────────┘ └──────────┘         │
│ Network          │                                                 │
│ Packages         │  Attention required                             │
│ Boot & Kernel    │  ┌───────────────────────────────────────────┐  │
│ Repair History   │  │ Medium  Audio service unavailable          │  │
│ Reports          │  │ Evidence · Explain · View repair options    │  │
│ Settings         │  └───────────────────────────────────────────┘  │
│                  │                                                 │
│                  │  [Run diagnostic scan]                          │
└──────────────────┴─────────────────────────────────────────────────┘
```

### 6.2 Screen specifications

  -------------------------------------------------------------------------
  Screen                  Primary components        Required behavior
  ----------------------- ------------------------- -----------------------
  Overview                HealthSummary,            Show last scan age and
                          FindingList, ScanButton,  incomplete checks
                          RecentActivity            

  Diagnostics             CategoryGrid,             Start scoped scans;
                          ScanProgress, ScanHistory cancel safely

  Finding detail          SeverityLabel,            Explain evidence and
                          ConfidenceLabel,          limitations; no
                          EvidenceTable,            one-click repair
                          ExplanationPanel,         without plan review
                          RepairOptions             

  Hardware                DeviceTree, DeviceDetail, Display detected
                          DriverStatus              hardware and collection
                                                    freshness

  CPU & Memory            MetricCards,              Label sampled vs
                          UsageHistory,             instantaneous metrics
                          PressureIndicators        

  GPU & Display           GPUList, DisplayTopology, Clearly indicate
                          DriverInfo                unavailable proprietary
                                                    telemetry

  Audio                   AudioServerStatus,        Avoid changing default
                          DeviceList, TestGuidance  devices automatically

  Storage                 FilesystemTable,          Read-only by default;
                          CapacityChart,            destructive actions
                          SMARTStatus               isolated

  Network                 InterfaceList,            Redact addresses in
                          RouteTable, DNSStatus     shareable reports

  Packages                PackageManagerStatus,     Preview package
                          BrokenDependencyFinding   transaction before
                                                    applying

  Boot & Kernel           KernelInfo,               No bootloader writes
                          BootEntryList,            without backup and
                          ModuleStatus              explicit confirmation

> **Phase 4 DTO note (2026-12-28):** `BootKernelScreenDto` (`crates/ld-app-service/src/dto.rs`, aliased as `BootKernelViewModel` in `apps/desktop`) extends the `Boot & Kernel` contract with `firmware_mode`, `secure_boot`, `dkms_status` (all `MetricDisplay`, mapping absent/`tool_missing`/`permission_denied` states honestly to `"Unavailable"` with reasons), `installed_kernels: Vec<InstalledKernelVm>`, `driver_mismatches: Vec<String>`, `system_file_checks: Vec<SystemFileCheckVm>`, `recovery_guides: Vec<RecoveryGuideVm>` (7 built-in offline guides), and `downgrade_safety_note: String` (computed via `plan_kernel_downgrade(..., false)` with automatic execution disabled). `apps/desktop/qml/pages/BootKernelPage.qml` renders all fields using `Frame` `contentItem:` layouts and `Accessible.*` properties; feature-gated `Qt 6.10.2` / `cxx-qt` `0.10.0` bridge compilation (`--features qt`), offscreen/X11 live smoke tests, and X11 AT-SPI (`NAV_FOUND=16/16`) + 16-screen visual inspection pass, while Wayland/high-DPI QA remains pending.
>
> **Offline knowledge search note (2026-12-28, Option A):**
> - `crates/ld-knowledge/src/offline_articles.rs` exports `OfflineArticle`, `OfflineArticleMatch`, `offline_articles()` (15 reviewed Phase 2/4 articles covering all 21 real rule IDs across `rules/catalog/` and `crates/ld-rules/src/`), `search_offline_articles()`, `OfflineArticle::content_hash()`, and `OfflineArticle::to_cache_entry()`.
> - `crates/ld-app-service` adds workspace-internal edge `ld-knowledge.workspace = true` (zero new external crates) and implements `AppService::search_offline_knowledge(&self, query: &str, limit: usize)` in `src/knowledge.rs` / `src/service.rs` returning `KnowledgeSearchResponseVm` (with `KnowledgeSourceKind` variants `bundled_guide`, `bundled_article`, `local_finding`, `local_cache`, and `KnowledgeSearchResultVm`). Deduplicates repeated ASCII-lowercased terms (`len() >= 2`), validates `<= 256` bytes (`ld_knowledge::protocol::MAX_QUERY_LEN`), clamps `limit` to `50` (`ld_knowledge::protocol::MAX_SEARCH_LIMIT`), redacts `LocalFinding` and `LocalCache` via `ld_config::redact_text` before matching/display, defensively requires `ReviewStatus::Verified`, keeps `match_mode: "substring_like"` (no stemming, BM25, or fuzzy ranking) and `offline_only: true`, and reuses `migrations/0002_knowledge_cache.sql` with zero schema migrations (scans up to the 200 most recent local findings and SQL-pre-filters up to 50 unexpired verified `knowledge_cache` rows on `title`/`summary` only; `id`/`body_markdown` are post-filtered in memory).
> - `apps/desktop/src/main.rs` (`ld-desktop`, binary `linux-doctor-desktop`) adds `--search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]` (default `--limit 10`; `--db` requires a private subdirectory because `SqliteStorage::open` applies `0o700` to the DB parent directory), and `apps/desktop/qml/components/GlobalSearch.qml` updates its placeholder and `Accessible.description`.
>
> **Root-cause correlation note (2026-12-28):**
> - `crates/ld-app-service` (`src/dto.rs`, `src/screens.rs`, `src/service.rs`, `src/lib.rs`) exports redacted `CorrelationRoleVm` (`PrimaryTrigger`, `ContributingFactor`, `DownstreamSymptom`, `SafetyGuard` serialized as `snake_case`), `CorrelationStepVm`, `CorrelationChainVm`, and `CorrelationReportVm`, adds `correlations: CorrelationReportVm` to both `ScanRunDto` and `AppSnapshotDto`, and exposes `AppService::correlate_latest_scan(&self) -> Result<CorrelationReportVm, SafeUiError>` (all text fields scrubbed via `ld_config::redact_text`).
> - `apps/desktop/src/view_models/screens.rs` adds `DesktopShellViewModel.correlations: CorrelationReportVm` while keeping `navigation` at the 16 canonical `TDD §6.2` screens, and `apps/desktop/src/main.rs` adds `linux-doctor-desktop --correlate [--db <path>] [--root <path>] [--json]` (`--db` requires a private subdirectory). Zero schema migrations, zero new external crates, and zero privileged operations.
>
> **Evidence-based recommendations note (2026-12-28):**
> - `crates/ld-app-service` (`src/dto.rs`, `src/recommendations.rs` private module, `src/screens.rs`, `src/service.rs`, `src/lib.rs`) re-exports `RecommendationCompatibility` (`compatible`, `incompatible`, `unknown`), `RecommendationTargetKind` (`correlation_chain`, `finding`), `RecommendedArticleVm`, `RecommendedGuideVm`, `RecommendedPlaybookVm`, `RecommendationBundleVm`, and `RecommendationsReportVm`, adds `recommendations: RecommendationsReportVm` to both `ScanRunDto` and `AppSnapshotDto`, and exposes `pub async fn recommend_for_latest_scan(&self) -> Result<RecommendationsReportVm, SafeUiError>`.
> - `apps/desktop/src/view_models/screens.rs` adds `DesktopShellViewModel.recommendations: RecommendationsReportVm` while keeping `navigation` at the 16 canonical `TDD §6.2` screens, and `apps/desktop/src/main.rs` adds `linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]` (`--db` requires a private subdirectory). Zero schema migrations, zero new external crates, zero network I/O, and zero privileged operations.

  Repair review           PlanSummary, StepList,    Show exact operations,
                          RiskNotice,               risk, backups, reboot
                          ApprovalControls          requirement

  Repair progress         TransactionTimeline,      Show state transitions
                          StepOutputSummary,        and verification
                          CancelControl             

  Repair history          TransactionList,          Immutable audit history
                          TransactionDetail,        
                          RollbackStatus            

  Reports                 ReportPreview,            Preview what leaves the
                          RedactionSummary,         machine
                          ExportControls            

  Settings                PrivacySettings,          Clear consent and reset
                          RetentionSettings,        controls
                          UpdateChannel             
  -------------------------------------------------------------------------

### 6.3 QML component tree

``` text
ApplicationWindow
└── AppShell
    ├── HeaderBar
    │   ├── GlobalSearch
    │   ├── NotificationButton
    │   └── SettingsButton
    ├── NavigationRail
    └── StackView
        ├── OverviewPage
        │   ├── HealthSummary
        │   ├── FindingList
        │   └── RecentActivity
        ├── DiagnosticsPage
        │   ├── CategoryGrid
        │   ├── ScanControls
        │   └── ScanProgress
        ├── FindingDetailPage
        │   ├── FindingHeader
        │   ├── EvidenceTable
        │   ├── ExplanationPanel
        │   └── RepairOptionList
        ├── RepairReviewPage
        │   ├── PlanSummary
        │   ├── RepairStepList
        │   ├── RiskDisclosure
        │   └── ApprovalFooter
        └── RepairProgressPage
            ├── TransactionTimeline
            └── VerificationSummary
```

### 6.4 View-model contract

``` rust
// apps/desktop/src/view_models/overview.rs
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewViewModel {
    pub system_name: String,
    pub last_scan_label: String,
    pub findings_total: u32,
    pub high_or_critical_total: u32,
    pub unknown_checks_total: u32,
    pub scan_running: bool,
    pub recent_findings: Vec<FindingListItemVm>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingListItemVm {
    pub id: String,
    pub title: String,
    pub severity_label: String,
    pub confidence_label: String,
    pub status_label: String,
    pub summary: String,
}
```

View models are presentation DTOs; do not expose SQLite rows or
privileged agent protocol types directly to QML.

> **Feature-gated `Qt 6.10.2` / `cxx-qt` `0.10.0` bridge contract (2026-12-28):**
> - **Feature & pinned crates (`apps/desktop/Cargo.toml`, `Cargo.lock`):** Optional `qt` Cargo feature pins `cxx` `1.0`, `cxx-qt` `0.10.0`, `cxx-qt-lib` `0.10.0` (`qt_gui`, `qt_qml`, `qt_quickcontrols`), and optional build-dependency `cxx-qt-build` `0.10.0` against `Qt 6.10.2` (`qt6-base-dev` `6.10.2+dfsg-7`, `qt6-declarative-dev` `6.10.2+dfsg-3`, `qmake6`, `qmllint`, `rustc`/`cargo` `1.95.0`). Default headless builds (`cargo test --workspace`) require no Qt headers or `qmake6`.
> - **Static QML module (`apps/desktop/build.rs`):** Compiles `apps/desktop/qml/` as `org.linuxdoctor.desktop` `1.0` (`qmlcachegen` AOT across 42 `.qml` files) loaded at `qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml` (no-op when `qt` is unset).
> - **`LinuxDoctorBridge` QObject (`apps/desktop/src/qt_bridge.rs`, exported verbatim in snake_case by `cxx-qt` `0.10`):** Implements `cxx_qt::Threading`; exposes properties `shell_json`, `current_page`, `is_scanning`, `status_message`, `search_results_json`, `report_preview_json`, and `approval_message`, signal `error_occurred`, and invokables `refresh_snapshot`, `navigate`, `select_finding`, `run_scan`, `cancel_scan`, `search_knowledge`, `submit_repair_approval`, and `export_report_preview`. Dispatches `AppService` calls onto dedicated background Tokio worker `ld-desktop-worker`, enforces monotonic per-lane request-ID ordering (`RequestCounters` for `snapshot`, `finding`, `search`, `report`, invalidating in-flight finding lookups on navigation, empty selection, or snapshot replacement), and marshals QObject updates back onto the Qt event loop via `CxxQtThread::queue`.
> - **`ld-app-service` facade additions (`crates/ld-app-service/src/service.rs`):** Added `run_categories_scan` (returning `ErrorCode::InvalidArgument` for unrecognized categories) and `load_finding_detail`.
> - **`unsafe_code` scoping:** Root `Cargo.toml`, all 19 backend crates, and `apps/privileged-agent` retain `unsafe_code = "forbid"`. Only `apps/desktop/Cargo.toml` overrides to `unsafe_code = "deny"`, with `#[allow(unsafe_code)]` scoped strictly to `#[cfg(feature = "qt")] pub mod qt_bridge;` in `apps/desktop/src/lib.rs`.
> - **CLI behavior (`apps/desktop/src/main.rs`):** Without `--features qt`, `linux-doctor-desktop` stays Qt-free (`--gui` exits with failure explaining `--features qt` is required; no mode flag prints `--help`). With `--features qt`, no mode flag or `--gui` launches the native Qt 6/QML window (`--db <path>` and `--root <path>` supported), while all headless flags (`--scan-once`, `--dump-snapshot`, `--correlate`, `--recommend`, `--search`, `--help`) continue working unchanged.
> - **Verified slice checks & remaining gaps:** `cargo build -p ld-desktop --features qt` (exit `0`), `cargo test -p ld-desktop --features qt` (`11` lib + `7` bin passed), `cargo test -p ld-desktop` (`2` lib + `7` bin passed, headless Qt-free), `cargo test --test gui_vertical_slice_tests` (`25` passed), `cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings` (passed), `/usr/lib/qt6/bin/qmllint` on modified `.qml` files (exit `0`; pre-existing `unqualified` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`), and live X11 (`DISPLAY=:0`, Cinnamon/X11, `Qt 6.10.2`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, synthetic Ubuntu 24.04 fixture DB) visual & AT-SPI verification: `NAV_FOUND=16/16`, all 16 screens rendered with unique screenshots, `StackView` margins (`16`/`12`), escaped `&` mnemonics in `NavigationRail.qml`, unclipped `320`px `GlobalSearch` placeholder (`Search offline knowledge and findings...`), persistent bottom status bar (`status_message`), interactive offline search (`memory` -> 6 matches + `limitation_note` + `Close`), redacted report preview panel on `ReportsPage`, non-eager `Inspect` finding transition (`OverviewPage` -> `Finding detail` after lookup), and zero QML runtime errors/warnings on `stderr` beyond the pre-existing Qt AT-SPI `GetApplicationBusAddress` notice (full workspace test suite was not re-run in this slice; prior `ld-app-service` unit/integration check passed `61/61`). **Remaining honest gaps:** Wayland and high-DPI QA; live triggering on the read-only fixture of the `error_occurred` alert banner, `approval_message` inline feedback banner (no repair plan in fixture DB), and `is_scanning` busy/cancel controls during an active long-running scan (all three wired in QML, `qmllint`-clean, and covered by `gui_vertical_slice_tests`); live Ed25519 playbook selection/execution from Repair Review (approval checks fail closed); pre-existing `[unqualified]` `qmllint` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`; and untracked `apps/desktop/.qmlls.ini` generated by `cxx-qt-build`. Split Qt 6/QML `.deb` packaging (`--features ld-desktop/qt`, `org.linuxdoctor.Desktop.desktop`/`.svg`, `packaging/distro/deb/changelog` `0.1.0-2`, `.cargo/config.toml` `rust-lld` fix with `RUSTFLAGS` override caveat) was subsequently wired and verified on host Qt 6.10.2 (`knowledge_and_packaging_tests` `11/11`, `DEB_ARCH=arm64` fail-fast exit `1`) and in Ubuntu 24.04 LTS (`noble`, Qt 6.4.2) QEMU/KVM (`BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh`, `R1`–`R6` PASS in `9m28s`; native per-release builds required because Resolute Qt 6.10.2 emits `qt6-base-private-abi`/`qt6-declarative-private-abi` pins whereas Noble Qt 6.4.2 did not; headless VM `R2` only, `dpkg-buildpackage` not run, full host `cargo test --workspace` with `.cargo/config.toml` subsequently passed `406/406` across `76` targets in `4m59s` on `main` at `44d3566`, `arm64` Qt `.deb` builds pending; `.github/workflows/ci.yml` `qt-desktop-and-deb`, `.github/workflows/release.yml` `build-qt-deb` [`workflow_dispatch.inputs.build_qt_deb`, default `true`], and `x86_64-unknown-linux-gnu`-scoped `-C link-arg=-fuse-ld=lld` in `scripts/build-release-bundles.sh`/`release.yml` were validated locally via `bash -n`, `yaml.safe_load`, `DEB_VERSION` checks, `cargo fmt --check`, and `knowledge_and_packaging_tests` `11/11` [`actionlint` unavailable; not yet executed on GitHub-hosted `ubuntu-24.04` runners]).

### 6.5 GUI interaction rules

-   Every asynchronous action has loading, success, failure, and
    cancellation states.
-   Controls that trigger system changes show a review screen first.
-   Risk is conveyed in text and iconography, not color alone.
-   Unknown or unavailable measurements are displayed as "Unavailable"
    with a reason, never as zero.
-   A progress bar must not imply percentage certainty when the
    underlying task has no measurable progress; use indeterminate
    progress.
-   Destructive operations require a separate confirmation step and
    typed confirmation phrase.
-   Keyboard navigation and screen-reader labels are required for all
    core workflows.

------------------------------------------------------------------------

## 7. Diagnostic engine algorithms

### 7.1 Scan pipeline

``` text
Request
  -> Validate scope and timeout
  -> Resolve platform capabilities
  -> Select compatible collectors
  -> Run collectors concurrently with limits
  -> Normalize and timestamp evidence
  -> Persist evidence
  -> Select rules by evidence requirements
  -> Evaluate deterministic rules
  -> Deduplicate findings
  -> Persist findings and scan summary
  -> Publish progress/completion events
```

### 7.2 Collector scheduling

Use bounded concurrency, initially
`max(4, min(8, available_parallelism))`. Each collector receives a
deadline and cancellation token. A collector timeout produces a
collector error and `Unknown` coverage for dependent rules; it does not
fail the entire scan.

Pseudo-code:

``` rust
async fn run_scan(
    request: ScanRequest,
    collectors: Vec<Arc<dyn Collector>>,
    rules: Vec<Arc<dyn DiagnosticRule>>,
    repo: Arc<dyn ScanRepository>,
) -> Result<ScanSummary, AppError> {
    validate_request(&request)?;
    let scan_id = ScanId::new();
    let started = now_millis();

    let selected = select_collectors(&request, collectors);
    let evidence = run_collectors_bounded(
        scan_id, &request, selected, request.timeout_ms
    ).await;

    repo.save_evidence(&evidence.successful).await?;

    let findings = evaluate_rules_bounded(
        scan_id, &evidence.successful, rules
    ).await;

    let deduped = deduplicate_findings(findings);
    repo.save_findings(&deduped).await?;

    let summary = build_summary(scan_id, started, evidence, deduped);
    repo.finish_scan(&summary).await?;
    Ok(summary)
}
```

Production implementation must persist the initial `Running` scan row
before collectors start and publish incremental progress. The simplified
function above illustrates the data flow, not the full event lifecycle.

### 7.3 Evidence freshness

Every evidence key declares a maximum age. Example defaults:

  Evidence family                  Maximum age
  ------------------------------ -------------
  Kernel release, OS metadata         24 hours
  PCI/USB device inventory          10 minutes
  Service active state              30 seconds
  CPU/memory sample                  5 seconds
  Disk free space                   60 seconds
  SMART health                      15 minutes
  Package database consistency      30 minutes

Rules MUST evaluate timestamps. Stale evidence yields `Unknown` or
triggers a collector refresh; it must not be treated as current.

### 7.4 Rule evaluation

A rule definition includes: - Unique ID and semantic version. - Required
evidence keys and freshness limits. - Supported platform predicates. -
Deterministic predicate. - Severity and confidence calculation. -
Finding template and remediation references. - Test fixtures for
positive, negative, missing, stale, and malformed evidence.

Example rule:

``` yaml
id: audio.pipewire.user_service_inactive
version: 1.0.0
category: audio
platforms:
  init_systems: [systemd]
requires:
  - key: service.user.pipewire.active
    type: boolean
    max_age_seconds: 30
when:
  all:
    - key: service.user.pipewire.active
      equals: false
severity: medium
confidence: high
result: detected
finding:
  title: "PipeWire user service is inactive"
  summary: "The user audio service is not active."
remediation_ids:
  - audio.restart_pipewire_user_service
```

The YAML is declarative data, not executable code. Rule operators are
allowlisted (`equals`, `not_equals`, numeric comparisons, `exists`,
`all`, `any`, `not`, bounded regex if explicitly approved). No arbitrary
scripts or dynamic code loading.

### 7.5 Confidence calculation

Do not use a single opaque machine-learning score. Use explicit evidence
quality:

-   High: direct authoritative evidence, fresh, corroborated where
    practical.
-   Medium: direct but incomplete evidence, or one reliable indirect
    signal.
-   Low: heuristic, stale, or potentially ambiguous evidence.

Rules may define a confidence table. A finding must include
human-readable limitations when confidence is below High.

### 7.6 Deduplication

`deduplication_key = hash(rule_id + normalized_device_id + stable_scope)`.
Repeated scans update the existing logical issue state or create a new
finding record linked to the same key according to product history
policy. Do not deduplicate unrelated devices solely because they trigger
the same rule.

### 7.7 Diagnostic coverage

Track coverage separately from health:

``` rust
pub struct ScanCoverage {
    pub requested_checks: u32,
    pub completed_checks: u32,
    pub skipped_checks: u32,
    pub failed_checks: u32,
    pub unknown_checks: u32,
}
```

The UI must never present "100% healthy" when checks were skipped or
unknown.

### 7.8 Deterministic root-cause correlation

`crates/ld-diagnostics/src/correlation.rs` (re-exported from `ld-diagnostics`) provides deterministic, offline-only correlation (`CORRELATION_ENGINE_MODE = "deterministic_rules_v1"`):

- **Contracts:** `correlate_findings(findings: &[Finding], evidence: &[Evidence]) -> CorrelationReport` produces `CorrelationReport` (`offline_only: true`, `engine_mode`, `causation_disclaimer: CAUSATION_DISCLAIMER`, sorted `chains: Vec<CorrelationChain>`, deduplicated/sorted `uncorrelated_finding_ids: Vec<FindingId>`), where each `CorrelationChain` holds ordered `CorrelationStep` items tagged by `CorrelationRole` (`PrimaryTrigger`, `ContributingFactor`, `DownstreamSymptom`, `SafetyGuard`), `alternative_explanations`, and `limitations`.
- **Deterministic rule IDs (6):** `corr.boot.initramfs_dkms_chain`, `corr.packages.dpkg_boot_interruption`, `corr.storage.readonly_service_package_chain`, `corr.memory.pressure_oom_services`, `corr.gpu.driver_display_chain`, and `corr.audio.pipewire_alsa_chain`.
- **Honesty invariants:** `offline_only: true`; hedged hypothesis language (correlation never proves causation); chain `severity` is `max` and `confidence` is `min` across triggering findings only; safety-guard findings (`boot.bootloader.write_guard`, `storage.fs.mounted_repair_refused`, `system.memory.snapshot_disclaimer`, `audio.output.unverified`) never trigger chains on their own and are excluded from trigger severity/confidence aggregation; non-numeric `memory.oom_killer_events` status values (e.g. `"tool_missing"`) emit an explicit unverifiable-OOM limitation instead of triggering OOM chains; `corr.packages.dpkg_boot_interruption` discloses an explicit `/boot` free-space unmeasured limitation when no direct inode/space exhaustion evidence exists; related `ResultStatus::Unknown` domain rules are surfaced in chain `limitations`; zero SQLite schema migrations, zero new external crates, and zero privileged operations.

### 7.9 Deterministic offline evidence-based recommendations

Private module `crates/ld-app-service/src/recommendations.rs` (`RECOMMENDATIONS_ENGINE_MODE = "deterministic_evidence_links_v1"`, `RECOMMENDATIONS_DISCLAIMER`) implements deterministic, non-AI offline linking (`pub(crate) fn build_recommendations(correlation: &CorrelationReport, findings: &[Finding], os_info: Option<&OsInfo>) -> RecommendationsReportVm`):

- **Catalog totals (`15`, `7`, `3`):** `ld_knowledge::offline_articles()` (`15` bundled articles), `ld_collectors::offline_recovery_guides()` (`7` recovery guides), and `playbooks/catalog/*.yaml` (`3` verified unsigned metadata-only playbooks parsed with `ReviewStatus::Verified && deprecation.is_none()`: `audio.restart_pipewire_user_service`, `network.flush_dns_cache`, `system.backup_resolved_config`).
- **DTO contracts (re-exported from `ld-app-service`):**
  - `RecommendationCompatibility` (`Compatible`, `Incompatible`, `Unknown`; `snake_case`) and `RecommendationTargetKind` (`CorrelationChain`, `Finding`; `snake_case`).
  - `RecommendedArticleVm` (`id`, `title`, `summary`, `matched_rule_ids`, `distro_notes`, `risk_notice`, `review_status_label`, `compatibility`, `compatibility_note`, `content_hash`, `match_basis`).
  - `RecommendedGuideVm` (`id`, `title`, `applies_when`, `risk_notice`, `requires_live_media`, `distro_notes`, `steps`, `do_not_do`, `match_basis`).
  - `RecommendedPlaybookVm` (`id`, `version`, `title`, `description`, `risk: RiskDisplay`, `requires_reboot`, `review_status_label`, `is_signed`, `execution_status_label`, `compatibility`, `compatibility_note`, `supported_distros`, `match_basis`).
  - `RecommendationBundleVm` (`target_kind`, `target_id`, `title`, `rule_ids`, `articles`, `recovery_guides`, `playbooks`, `limitations`).
  - `RecommendationsReportVm` (`offline_only`, `engine_mode`, `disclaimer`, `chain_recommendations`, `finding_recommendations`, `catalog_articles_total`, `catalog_guides_total`, `catalog_playbooks_total`).
- **Service & CLI wiring:** `AppService::recommend_for_latest_scan(&self) -> Result<RecommendationsReportVm, SafeUiError>` (`async fn`), `ScanRunDto.recommendations`, `AppSnapshotDto.recommendations`, `DesktopShellViewModel.recommendations` (preserving 16 canonical screens), and `linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]`.
- **Linking & honesty invariants:** Matches articles by shared rule ID, recovery guides via `GUIDE_LINKS`, and playbooks via explicit `finding.remediation_ids` or `PLAYBOOK_LINKS` (`audio.restart_pipewire_user_service`); attaches `finding_recommendations` only for active (`Detected`/`Suspected`) findings sorted deterministically by `(severity desc, confidence desc, rule_id asc, id asc)` while preserving input `chain_recommendations` order; scrubs text fields via `ld_config::redact_text`; evaluates article distro and playbook distro/arch/init compatibility against `OsInfo` (`Unknown` when absent); sets `is_signed: false` on unsigned catalog playbooks and surfaces explicit metadata-only execution gating notices in `execution_status_label` and bundle `limitations`; enforces `offline_only: true`, non-AI deterministic links, correlation ≠ causation disclaimers, zero automatic execution, zero network I/O, zero SQLite schema migrations, zero new external crates, and zero privileged operations.

------------------------------------------------------------------------

## 8. Repair playbook execution design

### 8.1 Playbook format

Playbooks are signed, versioned declarative documents. They reference
registered operation IDs; they cannot define new executable operations.

``` yaml
id: audio.restart_pipewire_user_service
version: 1.0.0
title: Restart PipeWire user service
description: Restarts the current user's PipeWire service after checking its state.
platforms:
  distributions: ["fedora", "ubuntu", "debian"]
  init_systems: ["systemd"]
risk: low
requires_reboot: false
operations:
  - id: check_service_state
    operation: systemd.user_service.inspect
    arguments:
      service_name: "pipewire"
    preconditions:
      - capability: systemd_user_session
    rollback: none
  - id: restart_service
    operation: systemd.user_service.restart
    arguments:
      service_name: "pipewire"
    preconditions:
      - previous_step_succeeded: check_service_state
    backup: none
    verify:
      operation: systemd.user_service.is_active
      expected: true
    rollback:
      operation: systemd.user_service.restart
      arguments:
        service_name: "pipewire"
```

The agent must independently validate platform compatibility, operation
IDs, schemas, arguments, risk, and preconditions. A playbook file is
untrusted input until signature and schema validation succeed.

### 8.2 Operation registry

Each operation is compiled into the agent and registered at startup:

  ----------------------------------------------------------------------------------------
  Operation ID                       Arguments         Risk              Rollback
  ---------------------------------- ----------------- ----------------- -----------------
  `systemd.user_service.inspect`     service name      ReadOnly          N/A

  `systemd.user_service.restart`     service name      Low               Restart previous
                                                                         state if known

  `systemd.system_service.restart`   service name      Moderate          Restart previous
                                                                         state if known

  `package.apt.refresh_metadata`     none              Low               Not applicable

  `package.dnf.refresh_metadata`     none              Low               Not applicable

  `file.backup_config`               allowlisted       ReadOnly          N/A
                                     config ID                           

  `file.restore_config_backup`       backup ID         Moderate          Backup current
                                                                         version first

  `network.dns.flush_cache`          backend ID        Low               Usually not
                                                                         needed

  `file.apply_config_edit`           `config_id`       Medium            Pre-edit backup
                                     (`EditableConfigId`),               via `BackupStore`;
                                     `proposed_content`,                 `org.linuxdoctor.agent.storage-recovery`
                                     `expected_current_sha256`,          (`30s`, `Deduplicated`)
                                     `source_distro_id`,
                                     `source_version_id`

  `file.apply_fstab_edit`            `proposed_content`, High            Pre-edit backup
                                     `expected_current_sha256`,          via `BackupStore`;
                                     `source_distro_id`,                 `org.linuxdoctor.agent.boot-repair`
                                     `source_version_id`                 (`30s`, `Deduplicated`)

  `boot.initramfs.rebuild`           `kernel_version`  High              Pre-rebuild backup
                                     (`<= 118` chars)                    (up to `256 MiB`)
                                                                         when prior image
                                                                         exists; `None` if
                                                                         `had_prior_image == false`;
                                                                         `org.linuxdoctor.agent.boot-repair`
                                                                         (`120s`, `NonIdempotent`)
  ----------------------------------------------------------------------------------------

> **Phase 4 operation-registry & client contract notes (2026-12-28):**
> - `OperationRegistry::with_default_operations` registers all **11** operations above; `OperationRegistry::with_privileged_offline_operations` (used by `privileged-agent`) registers **7** offline root operations (`file.backup_config`, `file.restore_config_backup`, `file.apply_config_edit`, `file.apply_fstab_edit`, `boot.initramfs.rebuild`, `systemd.system_service.restart`, `network.dns.flush_cache`).
> - `ALLOWED_BINARIES` adds `/usr/sbin/update-initramfs` (Debian/Ubuntu/Linux Mint/Pop!\_OS: `-u -k <ver>` or `-c -k <ver>`), `/usr/bin/dracut` (Fedora/Rocky/AlmaLinux/openSUSE\*: `--force /boot/initramfs-<ver>.img <ver>`), `/usr/bin/lsinitramfs`, and `/usr/bin/lsinitrd` (commits `98b9b57` + `2a7a5e9`). `HostExecutor::run_with_output_limit` / `DirectHostExecutor::run_with_output_limit` bound archive listing output up to `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB` (keeping `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged for normal commands), while `BoundedReadOutput` detects raw-byte stdout overflow before lossy UTF-8 conversion and redaction (`run_with_output_limit` fails closed with `ErrorCode::OperationFailed` on overflow). Arch `mkinitcpio` (`CapabilityUnavailable`) and Fedora/openSUSE `dracut` live VM verification are deferred future plans.
> - `ALLOWLISTED_CONFIG_PATHS` in `ld-collectors::system_files` now includes `/etc/systemd/resolved.conf` (6 paths: `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`, `/etc/systemd/resolved.conf`), and `validate_fstab`, `validate_hosts`, `validate_nsswitch`, `validate_ld_so_conf`, and `validate_resolved_conf` are exported.
> - `AllowlistedConfigId` adds `LdSoConf` (`ld_so_conf`, `etc/ld.so.conf`, `/etc/ld.so.conf`) and `absolute_path()`. `EditableConfigId` (`Hosts`, `NsswitchConf`, `ResolvedConf`) structurally excludes `ld_so_conf`, `fstab` (routed through `file.apply_fstab_edit` under `POLKIT_BOOT_REPAIR`), `/etc/resolv.conf` (read-only diff preview only), and `wireplumber_conf`.
> - `MAX_EDIT_CONTENT_BYTES = 256 KiB`; `validate_safe_strings_for_op` exempts only the top-level string `proposed_content` field for `file.apply_config_edit` and `file.apply_fstab_edit`. `file.apply_fstab_edit` enforces `validate_fstab` plus an active-`/` mount invariant (`has_active_root_mount`). `MAX_SYNTAX_SUMMARY_BYTES = 512`.
> - `boot.initramfs.rebuild` enforces `MAX_KERNEL_VERSION_LEN = 118`, prechecks `ensure_inspector_available` (`/usr/bin/lsinitramfs` or `/usr/bin/lsinitrd`) before creating backups or mutating `/boot` (`CapabilityUnavailable` when missing), verifies regular-file `boot/vmlinuz-<ver>` (nofollow), checks `available_bytes_on_dir(&root.join("boot")) >= max(existing_size * 2, MIN_BOOT_FREE_BYTES)` (`128 MiB`), validates the rebuilt archive via `inspect_initramfs_archive` (bounded `30s` inspect timeout, `16 MiB` listing limit, requiring non-zero `entries`, `.ko` `module_count > 0`, `has_fsck`, and `has_mtab` for `UpdateInitramfs` only; emitting only `{ "entries", "module_count", "has_fsck", "has_mtab" }` in `details`), auto-restores a prior image on executor `Err`, non-zero exit, missing/empty/invalid generated image, archive inspection failure, or SHA-256 mismatch via streaming `ld_backup::sha256_file_nofollow`, binds `rollback()` to `ctx.transaction_id` and `canonical_initramfs_rel_path` for host `os-release`, returns `rollback_handle: None` honestly when `had_prior_image == false`, and inspects archive contents in `BootInitramfsRebuildOp::verify()`.
> - `ld-backup` uses `64 KiB` streaming I/O (`sha256_file_nofollow`, `verify_backup_streaming`) for `create_backup_with_limit` and `restore_backup_with_limit` (preserving `O_NOFOLLOW`, `OFlags::NONBLOCK`, `0600`, `fchown`/`fchmod`, `fsync`, atomic `renameat`, and `verify_backup`/`verify_backup_with_limit` compatibility), and `ld-platform` provides `OFlags::NONBLOCK` regular-file reads in `read_bounded_file` plus canonical-root symlink containment via `read_bounded_file_under_root`. `execute_config_edit` re-checks `pre_edit.checksum_sha256 == req.expected_current_sha256` immediately after backup creation, attaches `pre_edit.id` on post-backup write errors (plus `restore_error_code` on auto-restore failure), and `file.apply_config_edit`, `file.apply_fstab_edit`, and `file.restore_config_backup` bind rollback/pre-restore lookups to `ctx.transaction_id`. `validate_ld_so_conf` rejects `..` traversal segments and restricts library paths and `include` directives to trusted system prefixes (`ALLOWED_LD_SO_LIB_PREFIXES`, `ALLOWED_LD_SO_INCLUDE_PREFIXES`). `run_direct_blocking` and `ld-collectors::probe::run_command_bounded` drain `stdout`/`stderr` concurrently via bounded threads, spawn children in their own process group (`process_group(0)`), and kill the full process group (`kill_process_group`) on timeout with bounded reader waits (`200 ms`).
> - `AgentCore::check_operation_with_preflight` (wired into `AgentDbusInterface::check_operation` with a `5s` `PREFLIGHT_TIMEOUT`; sync `check_operation` retained) runs allowlist + strict schema + non-mutating `op.preflight` with `ld_config::redact_text` on failure reasons. `AgentCore::authorize_plan` scales capability token TTL (`TOKEN_TTL = 60s` floor, sum of planned operation `timeout_seconds` + `TOKEN_ROLLBACK_BUFFER = 60s`, clamped to `MAX_TOKEN_TTL = 600s`). `AgentDbusInterface` enforces `RequestLimiter` per-sender caps (`MAX_IN_FLIGHT_PER_SENDER = 2`, `MAX_IN_FLIGHT_AUTH_PER_SENDER = 1`) and isolated `AuthorizePlan` pooling (`MAX_CONCURRENT_AUTHORIZATIONS = 4`, `MAX_CONCURRENT_REQUESTS = 16`), paired with explicit `send_type="method_call"` rules in `packaging/dbus/org.linuxdoctor.Agent1.conf`. `AgentCore` compacts completed journal entries once the journal reaches `JOURNAL_COMPACT_THRESHOLD_ENTRIES = 2_000` (retaining `JOURNAL_RETAIN_TERMINAL_ENTRIES = 500` most recent terminal entries while preserving active `executing`/`needs_recovery` transactions) and atomically quarantines a torn final line on startup (`journal.torn_tail_quarantined`). `packaging/systemd/linux-doctor-agent.service` sets `ReadWritePaths=/var/lib/linux-doctor /etc -/etc/systemd -/etc/wireplumber -/boot`, `MemoryMax=512M`, `TasksMax=64`, `PrivateDevices=false`, `DevicePolicy=closed`, `DeviceAllow=block-* r` (`CAP_MKNOD` omitted; systemd reports sorted `DeviceAllow=block-* r,char-rtc r` due to `ProtectClock=true`, commit `d9de636`), `ProtectKernelModules=false` (still read-only under `ProtectSystem=strict`, `CAP_SYS_MODULE` omitted), `ProcSubset=all` (keeping `ProtectProc=invisible`), and a separate `SystemCallFilter=~@module` line after `SystemCallFilter=@system-service` (commit `e8d8f88`). `DbusAgentClient::connect_system_with_exec_timeout` (reusing shared `connect_system_bus`) lets `ld-app-service` pass `execution_timeout_for(max_op_timeout)` = `130s` (covering `boot.initramfs.rebuild`'s `120s` timeout).
> - **Live Ubuntu 24.04 LTS QEMU/KVM Polkit VM verification (2026-12-28, PASS):** `tests/vm/run_phase4_mutators_vm_tests.sh` + `tests/vm/phase4_mutators_vm_client.rs` (commits `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, minimal cloud image, kernel `6.8.0-155-generic`, `dbus`/`polkitd`/`systemd-resolved`/`initramfs-tools`) exited `0` in `61s` on **M1–M6 + systemd hardening** (`cargo test --workspace`: `401/401` passed across `76` suites [`56` non-doc targets + `20` doc-test targets, `0` failed, `0` ignored]; `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings` clean):
>   - **M1 (no Polkit rule):** `PermissionDenied` on `file.apply_config_edit`, `file.apply_fstab_edit`, and `boot.initramfs.rebuild`; `3` `authorization.denied` audit events; all file hashes unchanged; `0` backups.
>   - **M2 (preflight):** Real D-Bus `check_operation` rejected `7` invalid requests (stale CAS, bad syntax, cross-distro, `fstab`/`resolv_conf` via `file.apply_config_edit`, active-`/`-dropped `fstab`, `../bad` kernel) and allowed `3` valid requests (`requires_backup: true`, `os=ubuntu/24.04`).
>   - **M3 (Polkit scoping):** Granting only `org.linuxdoctor.agent.storage-recovery` to `ldtest` authorized `file.apply_config_edit` while denying both `org.linuxdoctor.agent.boot-repair` ops (`file.apply_fstab_edit`, `boot.initramfs.rebuild`) with `PermissionDenied`.
>   - **M4 (`file.apply_config_edit`):** Edited `/etc/hosts`, verified, and rolled back to exact baseline `0:0:644` + SHA-256 (`0700` dir / `0600` `.bak` and `.meta.json`).
>   - **M5 (`file.apply_fstab_edit`):** Rejected active-`/` removal (`InvalidArgument`), then edited `/etc/fstab`, verified, and rolled back to exact baseline `0:0:644` + SHA-256 (`0700`/`0600` backup store).
>   - **M6 (`boot.initramfs.rebuild`):** Rebuilt `/boot/initrd.img-6.8.0-155-generic` (`ELAPSED_MS=12976`, `total_elapsed_ms=19866` vs `TOKEN_TTL=60s`, rebuilt size `35967702` vs baseline `35967688` bytes), validated runtime `lsinitramfs` contents inside `phase4_ops.rs` (`entries=567`, `modules=149`, `has_fsck=true`, `has_mtab=true`, matching `567` baseline entries), and rolled back to exact baseline `0:0:644` + SHA-256 (`0700`/`0600` backup store).
>   - **Sandbox defect caught & fixed (`e8d8f88`):** Under original `ProtectKernelModules=true`, `PrivateDevices=true`, and `ProcSubset=pid`, `update-initramfs` exited `0` yet silently dropped `274` entries (`23893199` vs `35967749` bytes in initial run; bisection vs `35967582`-byte/`567`-entry baseline: original sandbox `23893470` bytes/`293` entries [`-274`, `depmod: FATAL` + `fsck` hook warning], `ProtectKernelModules=false` only `35631889`/`558` [`-9`, `fsck` hook warning + missing `etc/mtab`], `+ ProcSubset=all` [`-8`, restores `etc/mtab`], `+ PrivateDevices=false` [`-1`, fixes `fsck` hook], all three [`-0`, zero extra warnings]). Splitting `SystemCallFilter=~@module` onto its own line eliminated systemd's `System call ~@module is not known, ignoring.` warning.
>   - **Verified systemd hardening & cgroup metrics:** `ActiveState=active`/`SubState=running`, `RestrictAddressFamilies=AF_UNIX`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `PrivateDevices=no`, `DevicePolicy=closed`, `DeviceAllow=block-* r,char-rtc r` (`CAP_MKNOD` omitted; `ProtectClock=true` adds `char-rtc r`, commit `d9de636`), `ProtectKernelModules=no`, `ProtectProc=invisible`, `ProcSubset=all`, `MemoryDenyWriteExecute=yes`, `MemoryMax=536870912` (`512.0M`), `MemoryCurrent=77783040` (`74.1M`), `MemoryPeak=139173888` (`132.7M`), `TasksMax=64`, `TasksCurrent=4`, `CapabilityBoundingSet=cap_chown cap_dac_override cap_fowner`, `SystemCallFilter` excluding `init_module`/`finit_module`/`delete_module`, `NETWORK_LISTENERS=none`, and clean `journalctl -u linux-doctor-agent.service` (zero denials, `SIGSYS`, `EROFS`, or unit-parse warnings).
>   - **Re-verified companion VM suites & remaining scope:** After `d9de636`, `tests/vm/run_polkit_vm_tests.sh` (`T1`–`T7` + `DevicePolicy=closed` / `DeviceAllow=block-* r,char-rtc r` hardening PASS in `34s`, `MemoryCurrent=2510848` [`2.3M`, peak `2.6M`], `TasksCurrent=3`, `AF_UNIX`-only, zero listeners/denials) and `tests/vm/run_release_vm_tests.sh` (`R1`–`R6` + `DevicePolicy=closed` / `DeviceAllow=block-* r,char-rtc r` hardening PASS in `53s` on rebuilt `x86_64-unknown-linux-gnu` release binaries, `capabilities=7`, `tcp_udp_sockets=0`) passed live on Ubuntu 24.04 LTS QEMU/KVM. On branch `feat/deb-qt-packaging`, `BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh` (`VM_RAM_MB=4096`, `VM_CPUS=min(nproc,4)`, `20G` resized overlay, `.cargo/config.toml` `rust-lld` fix) re-verified Qt 6.4.2 split `.deb` packaging (`--features ld-desktop/qt`, `.desktop`/`.svg` `0644`, zero missing `ldd` libraries, zero overlap) with `R1`–`R6` PASS in `9m28s` (headless VM; live GUI rendering, `dpkg-buildpackage`, and `arm64` Qt `.deb` builds not run; full host `cargo test --workspace` with `.cargo/config.toml` subsequently passed `406/406` across `76` test/doc-test targets in `4m59s` on `main` at `44d3566`). On branch `feat/ci-qt-deb-rust-lld` (commit `2efc9c5`), `scripts/build-release-bundles.sh` and `.github/workflows/release.yml` `build-artifacts` preserve `-C link-arg=-fuse-ld=lld` strictly for `x86_64-unknown-linux-gnu`, `.github/workflows/ci.yml` adds `qt-desktop-and-deb` (`ubuntu-24.04`, `RUSTFLAGS="-D warnings -C link-arg=-fuse-ld=lld"`, Qt 6 `clippy`/`test`/release build, `build-deb-packages.sh`, `dpkg-deb -I`/`-c` `.desktop`/`.svg` checks, 7-day `deb-ubuntu-24.04-amd64` artifact), `.github/workflows/release.yml` adds optional `build-qt-deb` (`workflow_dispatch.inputs.build_qt_deb` default `true`, automatic on `v*.*.*` tags, `SHA256SUMS-deb-ubuntu24.04-amd64.txt`, provenance attestation, secret-gated GPG signing, `release-deb-ubuntu24.04-amd64` artifact, `publish-draft-release` `needs: [build-artifacts, build-qt-deb]`, stale pending-Qt note removed), and `tests/integration/knowledge_and_packaging_tests.rs` passed `11/11` (workflows validated locally for YAML/Bash/contract checks only; `actionlint` not installed, not yet executed on GitHub-hosted runners). Fedora/openSUSE `dracut` live VM verification and Arch `mkinitcpio` (`CapabilityUnavailable`) are deferred future plans outside the Ubuntu/Debian v1.0 target scope; kernel downgrade, driver, and bootloader mutations, live Ed25519 playbook selection/execution, and Wayland/high-DPI QA remain pending (X11 AT-SPI `NAV_FOUND=16/16` and 16-screen visual inspection verified).

Never provide an operation such as `shell.run`, `command.execute`,
`write_arbitrary_file`, or `delete_path`.

### 8.3 Transaction state machine

``` text
Draft
  -> AwaitingApproval
  -> Preflight
  -> Running
  -> Verifying
  -> Succeeded

Failure before side effects -> Failed
Failure after reversible side effect -> RollingBack -> RolledBack
Rollback failure -> RollbackFailed
User cancellation -> Cancelled (only at safe step boundary)
Mixed optional step outcomes -> PartiallySucceeded
```

Terminal states are immutable except for an appended recovery/audit
event. A new retry creates a new transaction linked to the prior
transaction.

### 8.4 Execution algorithm

1.  Load playbook by exact ID and version.
2.  Verify signature, signer trust, schema, platform compatibility, and
    app/agent compatibility.
3.  Build immutable plan digest over normalized playbook, arguments,
    selected steps, and target resource identifiers.
4.  Display complete plan and risk disclosure to user.
5.  Run non-mutating preflight for every selected step.
6.  Create a repair transaction and persist state `AwaitingApproval`.
7.  Obtain Polkit authorization from the agent for the plan digest and
    selected operation set.
8.  Persist approval metadata; keep the capability token only in memory.
9.  Before each side effect, re-check preconditions and authorization
    expiry.
10. Create required backup and verify backup checksum.
11. Persist step state `Executing`.
12. Execute one registered operation.
13. Persist redacted result and rollback handle.
14. Run postcondition verification.
15. If verification passes, mark step succeeded; otherwise stop
    dependent steps and start rollback where supported.
16. Persist final transaction state and audit event.
17. Refresh affected diagnostics and show the verified outcome.

### 8.5 Idempotency and crash recovery

-   Every operation declares whether it is idempotent.
-   Retrying a non-idempotent operation requires a fresh preflight and
    explicit user approval.
-   The agent writes a durable operation journal before a side effect.
-   On agent restart, transactions in `Executing` are marked
    `NeedsRecovery`; they are not automatically replayed.
-   Recovery checks actual system state, determines whether the step
    ran, and asks the user before any corrective mutation.
-   A rollback handle must contain only the minimum information needed
    for rollback and must be redacted before persistence.

### 8.6 Risk policy

  -----------------------------------------------------------------------
  Risk                                Policy
  ----------------------------------- -----------------------------------
  ReadOnly                            No authorization prompt

  Low                                 User confirms plan; agent policy
                                      may allow standard Polkit

  Moderate                            Explicit authorization and clear
                                      impact disclosure

  High                                Explicit authorization, backup,
                                      typed confirmation, recovery
                                      guidance

  Destructive                         Disabled by default; require
                                      specialist workflow and stronger
                                      safeguards
  -----------------------------------------------------------------------

High-risk and destructive operations must not be offered as automatic
"fix all" actions. A global repair button may only execute individually
approved low-risk steps after presenting the full plan.

### 8.7 Backup contract

Backups must be: - Created before mutation. - Stored under an
application-owned directory with restrictive permissions. - Checksummed
using SHA-256. - Bound to a resource identifier and transaction ID. -
Tested for readability before the mutation. - Retained until transaction
is terminal and retention policy permits deletion.

A backup is not a rollback guarantee. The UI must explain limitations
such as external state, hardware faults, package repository changes, and
files that cannot be safely restored while in use.

> **`ld-backup` Phase 4 additions (2026-12-28):** Alongside `MAX_BACKUP_BYTES = 16 MiB`, `ld-backup` defines `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, size-bounded `BackupStore::{read_safe_file_with_limit,create_backup_with_limit,verify_backup_with_limit,restore_backup_with_limit}`, atomic nofollow `write_safe_file_preserving_stat`, and `available_bytes_on_dir` (via `rustix::fs::fstatvfs`). `validate_resource_id` permits `b'+'` (128-byte cap) for kernel version identifiers.

------------------------------------------------------------------------

## 9. Error handling, logging, and observability

### 9.1 Error-handling policy

-   Use typed `AppError` across crate boundaries.
-   Add context at boundaries; do not replace a useful error with a
    generic string.
-   UI receives safe messages, error code, retryability, and correlation
    ID.
-   Logs receive structured diagnostic context after redaction.
-   Never log authorization tokens, passwords, secret environment
    variables, full home paths, or unredacted network identifiers.
-   A timeout is distinct from a permission error.
-   Partial scan failure is represented as `CompletedWithErrors`, not
    total failure.
-   Repair verification failure is not reported as successful repair.

### 9.2 Logging fields

Every structured event SHOULD include:

``` json
{
  "timestamp": "2026-01-01T12:00:00.000Z",
  "level": "INFO",
  "service": "linux-doctor-agent",
  "version": "1.0.0",
  "component": "repair_orchestrator",
  "event": "operation_completed",
  "correlation_id": "opaque-id",
  "transaction_id": "opaque-id",
  "operation_id": "systemd.user_service.restart",
  "duration_ms": 1240,
  "outcome": "success"
}
```

Do not log raw command output by default. If a reviewed adapter needs
stderr for debugging, cap output, redact it, and store it only in a
local restricted diagnostic record.

### 9.3 Correlation

A scan ID correlates collector, rule, and finding events. A repair
correlation ID links GUI approval, agent authorization, operation
execution, verification, backup, rollback, and audit events. Correlation
IDs are not secrets.

### 9.4 User-facing recovery messages

Every recoverable error should provide: 1. What failed. 2. Whether
system state may have changed. 3. What Linux Doctor verified. 4. What
the user can safely do next. 5. A link to relevant local help or
reviewed knowledge, if available.

Example:

> The service restart request was accepted, but the service did not
> become active during verification. No success is claimed. Linux Doctor
> did not continue dependent steps. Review the service status and logs
> before retrying.

### 9.5 Crash handling

-   Catch panics at process boundaries only to preserve diagnostics; do
    not continue after a potentially corrupted invariant.
-   The desktop app may restart without replaying privileged operations.
-   The agent must recover its durable transaction journal before
    accepting new mutations.
-   Database corruption triggers read-only mode and a recovery/export
    prompt; never silently recreate the database.

------------------------------------------------------------------------

## 10. Security implementation requirements

1.  Root agent has a minimal dependency set and no network access by
    default.
2.  Desktop GUI runs unprivileged.
3.  Polkit authorizes each privileged plan or narrowly scoped operation
    set.
4.  Authorization tokens are short-lived, in-memory, single-use where
    practical, and bound to a plan digest.
5.  Agent validates every argument against a strict schema and
    operation-specific allowlist.
6.  Filesystem operations use directory file descriptors and safe path
    resolution; reject traversal and symlink escapes.
7.  No shell interpolation. Prefer direct system APIs or fixed
    executable plus fixed argument vector.
8.  Package operations display exact package and transaction previews
    before execution.
9.  Playbooks are signed and signature-verified before use.
10. AI-generated content is explanatory only. AI cannot mint operation
    IDs, authorization tokens, or invoke repair operations directly.
11. Remote knowledge is treated as untrusted content and cannot change
    local operation registry.
12. Security-sensitive audit events are append-only from the application
    perspective.

Threat-model review is required before enabling each new privileged
operation.

------------------------------------------------------------------------

## 11. Module-by-module coding instructions

### Phase 0 --- Build and quality foundation

**Modules:** workspace, CI, formatting, linting, test fixtures.

Tasks: 1. Create workspace and pin stable toolchain. 2. Configure
`cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test`. 3.
Add dependency audit and license checks. 4. Define minimum supported
Rust version and distribution matrix. 5. Add CI jobs for x86_64 and
aarch64 where supported. 6. Establish code owners for privileged agent
and operation registry.

Exit criteria: clean reproducible build, CI blocks formatting/lint/test
regressions.

### Phase 1 --- Domain and contracts

**Modules:** `ld-domain`, `ld-contracts`, `ld-config`.

Tasks: 1. Implement identifiers, enums, domain structs, and
serialization tests. 2. Add JSON schemas for all external DTOs. 3. Add
protocol version negotiation and compatibility tests. 4. Implement
configuration parsing with safe defaults. 5. Add redaction primitives
and tests.

Exit criteria: domain has no OS/GUI/database dependencies; all DTO
examples round-trip.

### Phase 2 --- Platform discovery and collectors

**Modules:** `ld-platform`, `ld-capabilities`, `ld-collectors`.

Tasks: 1. Parse `/etc/os-release` with robust fallback behavior. 2.
Detect kernel, architecture, init system, and package manager
availability. 3. Enumerate devices using sysfs and reviewed system APIs.
4. Implement read-only collectors for OS, CPU, memory, storage capacity,
services, audio, GPU, and network. 5. Apply output limits, timeouts, and
cancellation. 6. Build fixtures for missing files, permission denial,
malformed data, and unsupported platforms.

Exit criteria: collectors do not mutate state; all collector errors are
typed; tests run without requiring real hardware.

> **Verification note (2026-12-28):** Read-only `ProbeRunner` collectors (`dpkg --audit`, `dpkg-query`, `apt-cache policy`, `apt-get -s --no-download check`, `apt-get -s upgrade`, `systemctl`, `journalctl`, and `smartctl`) are smoke-tested live in a disposable Ubuntu 24.04 LTS QEMU/KVM VM via `tests/vm/run_phase2_vm_tests.sh` and `tests/vm/phase2_probes_vm_client.rs` (`P1`–`P4` PASS in `59s` across `C.UTF-8` and `de_DE.UTF-8`, `226/226` workspace tests across `49` non-doc targets / `60/60` `ld-collectors`): verified `dpkg-query` `284/284` 3-column tab rows after escaping `\\t`/`\\n`, `preview_would_upgrade_count: 23` and `preview_limitations: []` after dropping `--no-download` from `build_apt_simulation_args` (preserving `-s`; offline safety verified via `Debug::Acquire::http`/`https` and `unshare -rn apt-get -s upgrade` exit `0`), `smart_probes: ["storage.smart.vda", "storage.smart.vdb"]` after excluding `fd<digits>`/`sr<digits>` via `is_indexed_device`/`is_non_smart_device` in both `read_block_devices` and `merge_lsblk_devices` (retained in `storage.block_devices` inventory), exact EN/DE parity (including `preview_limitations`, `4/6` raw CLI diffs), `local_only` redaction on journal/repo warnings, honest `smart_status: "failed"` on virtio `vda`/`vdb` without false `hardware_failure`, and unchanged `/var/lib/dpkg/status` SHA-256 and `/var/lib/dpkg/updates`. Remaining limitations: virtual `vda`/`vdb` disks lack physical SMART hardware sensors, and non-APT package adapters remain unsupported declarations.
>
> **Phase 4 read-only & planning note (2026-12-28):** `READ_ONLY_ALLOWED_BINARIES` in `crates/ld-collectors/src/probe.rs` additionally allowlists `/usr/sbin/dkms` | `/usr/bin/dkms` (`["status"]`, `--version`; `/usr/sbin/dkms` added in `b07d2ae` after live VM testing), `/usr/bin/bootctl` (`["status", "--no-pager"]` / `["list", "--no-pager"]`), `/usr/bin/efibootmgr` (`[]` / `["-v"]`), `/usr/bin/mokutil` (`["--sb-state"]`), and `/usr/sbin/ldconfig` | `/usr/bin/ldconfig` (`["-p"]`). `SystemFilesCollector` (`system.files`) and `KernelBootCollector` (`system.boot_kernel`, decoding Linux ABI taint bits 0–18 and keeping `boot.bootloader_write_performed: false`) are wired into `AppService::build_collectors` alongside the 9 Phase 2 collectors (`11` total in `ScanProfile::FullReadOnly`), with `core_rules_for_category(DiagnosticCategory::System | DiagnosticCategory::BootKernel)` wired into `AppService::build_rules` (`293/293` workspace tests at initial Phase 4 slice; `probe_allowlist_phase4_tests` `5/5`, `kernel_boot_tests` `26/26`, and `probe_runner_tests` `10/10` verified after `b07d2ae` and `21189d1`). Live Ubuntu 24.04 LTS QEMU/KVM VM smoke tests `Q1`–`Q4` passed in `38s` via `tests/vm/run_phase4_vm_tests.sh` and `tests/vm/phase4_probes_vm_client.rs` (kernel `6.8.0-155-generic`, Legacy BIOS, `bootctl` absent, `/boot` mode `755` with no `initrd.img-6.8.0-155-generic` so `missing_initramfs=1` accurately reflected disk state; `ldconfig` `ok`/`0`, `dkms` `tool_missing` → `ok`/`0` with `dkms=available:0`, `efibootmgr` `non_zero_exit`/`2`, `mokutil` `non_zero_exit`/`1`, `ldtest` `grub:permission_denied` vs `root` `grub:available:4`; `linux-doctor-desktop --scan-once --scope all` `findings=12`, `chains=2`, `uncorrelated=1`, `system_file_checks=8`, `recovery_guides=7`; read-only `dpkg`/`/etc`/`/boot` integrity preserved). Live UEFI / Secure Boot / `systemd-boot` / DKMS VM smoke tests `U1`–`U2` passed in `88s` (`tests/vm/run_phase4_uefi_vm_tests.sh`, commit `89afb04`, exit `0`, `/usr/share/OVMF/`): `probe_bootctl` fix `21189d1` classifies untruncated `bootctl status`/`bootctl list` `NonZeroExit` (`1`) with `Permission denied` stderr (Ubuntu 24.04 ESP `fmask=0077,dmask=0077`) as `systemd-boot` + `permission_denied` instead of falling back to `efibootmgr_only:available:9`. **`U1`** (`OVMF_CODE_4M.secboot.fd` + `OVMF_VARS_4M.ms.fd`, Secure Boot enabled, GRUB, DKMS `ld-smoke/0.1.0` built/installed with disposable unenrolled key, not `insmod`ed): `firmware=uefi`, `secure_boot=enabled` (`SecureBoot-*` `644 root:root`, 5 bytes), `dkms=available:1` (`driver_mismatches=0`, `ok`/`0`), `efibootmgr` `ok`/`0`, `ldconfig` `ok`/`0` (`161` libs), direct `/usr/bin/mokutil --sb-state` exit `0` (`enabled`) for `ldtest` and `root`, `grub:permission_denied:None` (`ldtest`) vs `grub:available:4` (`root`), CLI `findings=11`/`system_file_checks=8`/`recovery_guides=7`, read-only SHA-256 unchanged. **`U2`** (`OVMF_CODE_4M.secboot.fd` + blank `OVMF_VARS_4M.fd`, Secure Boot disabled [Setup Mode] `06 00 00 00 00`, `systemd-boot 255.4-1ubuntu8.19`, DKMS `ld-smoke/0.1.0`): `firmware=uefi`, `secure_boot=disabled`, direct `mokutil --sb-state` exit `0` (`disabled`) for `ldtest` and `root`, `efibootmgr` `ok`/`0`, `dkms` `ok`/`0` (`available:1`, `driver_mismatches=0`), `missing_initramfs=0`, `ldtest` `bootctl_status`/`bootctl_list` `non_zero_exit`/`1` → `systemd-boot:permission_denied:None` vs `root` `ok`/`0` → `systemd-boot:available:3` (`<machine-id>-6.8.0-155-generic.conf`, `linux-doctor-test.conf`, `auto-reboot-to-firmware-setup`), CLI `--scan-once --scope all --json` + `--correlate --json` + `--recommend --json` (`findings=10`, `chains=0`, `uncorrelated=3`, `chain_bundles=0`, `finding_bundles=3`, `boot_entries="systemd-boot (permission denied)"`), read-only SHA-256 unchanged. Non-secboot `OVMF_CODE_4M.fd` + `OVMF_VARS_4M.fd` diagnostic omitted `SecureBoot-*`, `mokutil` exited `255`, and `KernelBootCollector` reported `secure_boot=unavailable`. Remaining limitations: `KernelBootCollector`'s direct `mokutil` fallback was not invoked inside `U1`/`U2` because `SecureBoot-*` was `644`; `efibootmgr_only` fallback was not exercised under real UEFI without GRUB/`systemd-boot`; for the Phase 4 mutating recovery operations added later, see §8.2 and §8.7 (live QEMU/KVM Polkit VM verification remains pending).

### Phase 3 --- Diagnostic engine

**Modules:** `ld-diagnostics`, `ld-rules`.

Tasks: 1. Implement scan lifecycle and bounded scheduler. 2. Implement
evidence freshness and schema validation. 3. Add declarative rule parser
with allowlisted operators. 4. Implement rule registry and platform
predicates. 5. Implement finding generation, confidence, limitations,
and deduplication. 6. Add golden tests for each rule.

Exit criteria: deterministic output for identical evidence;
missing/stale evidence becomes unknown.

### Phase 4 --- Persistence and reporting

**Modules:** `ld-storage`, `ld-reporting`.

Tasks: 1. Implement migration runner with checksum verification. 2.
Implement SQLite connection pool and repository traits. 3. Persist
scan/evidence/finding data transactionally. 4. Implement retention and
backup behavior. 5. Build redacted report preview and export. 6. Add
migration upgrade tests from every released schema version.

Exit criteria: crash-safe persistence; migrations tested; report export
has automated redaction tests.

### Phase 5 --- Privileged agent foundation

**Modules:** `ld-agent-protocol`, `ld-agent-client`, `ld-agent`.

Tasks: 1. Implement D-Bus service and typed DTO decoding. 2. Add agent
capability discovery and protocol version negotiation. 3. Integrate
Polkit authorization using sender credentials. 4. Add request size
limits, timeouts, and structured error mapping. 5. Implement durable
transaction journal. 6. Add integration tests using a test D-Bus session
and isolated VM.

Exit criteria: no privileged method can mutate state without agent-side
authorization and schema validation.

### Phase 6 --- Operation registry and repair engine

**Modules:** `ld-operation-registry`, `ld-playbooks`, `ld-repair`,
`ld-backup`.

Tasks: 1. Implement compiled operation registry. 2. Define JSON schemas
for each operation argument set. 3. Implement preflight, execute,
verify, rollback contracts. 4. Implement signed playbook validation and
plan digest. 5. Implement transaction state machine and crash recovery.
6. Implement backup creation, checksum, and restore tests. 7. Add fault
injection at every transition.

Exit criteria: each operation has a threat review, preflight tests,
verification tests, and rollback tests or documented non-reversibility.

### Phase 7 --- Desktop GUI

**Modules:** `apps/desktop`, QML components, app-service facade.

Tasks: 1. Build application shell and navigation. 2. Implement typed
view models and event bridge. 3. Build overview, diagnostics, finding
detail, hardware, and settings pages. 4. Build repair review and
progress flows. 5. Add accessible labels, keyboard navigation, and
screen-reader testing. 6. Add loading, empty, stale, unavailable, error,
and cancellation states. 7. Test at common display scales and high-DPI
settings.

Exit criteria: all core user flows work without blocking UI; privileged
changes always pass through plan review.

### Phase 8 --- Knowledge, updates, and release

**Modules:** `ld-knowledge`, packaging, update client.

> **Local search, correlation & recommendations baseline (2026-12-28):** Offline-only 4-source substring search (`ld-knowledge::offline_articles` + `AppService::search_offline_knowledge` + `linux-doctor-desktop --search`), deterministic offline root-cause correlation (`ld-diagnostics::correlation` + `AppService::correlate_latest_scan` + `linux-doctor-desktop --correlate`), and deterministic offline evidence-based recommendations (`crates/ld-app-service/src/recommendations.rs` + `AppService::recommend_for_latest_scan` + `linux-doctor-desktop --recommend`, `15` articles / `7` guides / `3` unsigned metadata-only catalog playbooks) are implemented over existing SQLite tables with zero schema migrations and zero new external crates (`361/361` workspace tests passing at Phase 8 baseline; see current count in README.md; across `54` non-doc targets, `0` failed, `0` ignored; `20` doc-test targets, `0` doc-tests, including Phase 4 `/usr/sbin/dkms` and `probe_bootctl` `Permission denied` test coverage). Optional AI assistant, Wayland/high-DPI QA (X11 AT-SPI `NAV_FOUND=16/16` and 16-screen visual inspection verified), `.deb` `--features qt` packaging, live TLS HTTP transport, and release signing keys remain pending.

Tasks: 1. Implement HTTPS client and reviewed knowledge search. 2.
Validate remote content schemas and signatures. 3. Implement opt-in
redacted diagnostic upload. 4. Build distro packages and systemd/Polkit
policy files. 5. Add SBOM, signing, reproducible-build checks, and
release notes. 6. Run upgrade, uninstall, rollback, and offline tests.

Exit criteria: packages install/uninstall cleanly; no network upload
without consent; release artifacts are signed.

------------------------------------------------------------------------

## 12. Testing strategy and acceptance criteria

### 12.1 Test layers

  -----------------------------------------------------------------------
  Layer                   Test style              Examples
  ----------------------- ----------------------- -----------------------
  Domain                  Unit/property           Serialization, state
                                                  transitions, invariants

  Collectors              Fixture/unit            Missing sysfs,
                                                  malformed procfs,
                                                  timeout

  Rules                   Golden/property         Positive, negative,
                                                  stale, unknown evidence

  Storage                 Integration             Migrations, transaction
                                                  rollback, corruption

  Agent                   D-Bus integration       Polkit denial, invalid
                                                  DTO, expired token

  Operations              VM integration          Preflight, execution,
                                                  verify, rollback

  GUI                     Component/UI            Navigation, error
                                                  states, accessibility

  Release                 VM/system               Install, upgrade,
                                                  uninstall, offline
                                                  startup
  -----------------------------------------------------------------------

### 12.2 Mandatory repair fault-injection cases

For every mutating operation, inject failure: - Before preflight. -
After preflight but before authorization. - After authorization but
before backup. - During backup. - Immediately before mutation. -
Immediately after mutation. - During verification. - During rollback. -
During agent shutdown/restart.

Expected behavior must be explicit for each point. The agent must never
blindly replay a mutation after restart.

### 12.3 Initial release acceptance

-   No arbitrary command execution interface exists.
-   Every finding links to evidence and indicates confidence.
-   Every scan indicates completed, skipped, failed, and unknown checks.
-   No collector can block the GUI thread.
-   Every privileged operation has schema validation, preflight,
    authorization, audit, and verification.
-   Reversible operations have tested rollback.
-   Database migrations are checksum-verified and upgrade-tested.
-   Reports are previewed and redacted before export/upload.
-   User consent is required for remote diagnostics upload.
-   UI never labels an unverified operation as repaired.

------------------------------------------------------------------------

## 13. Initial implementation backlog

  ------------------------------------------------------------------------
  ID               Work item                     Priority Depends on
  ---------------- ---------------- --------------------- ----------------
  TDD-001          Workspace and CI                    P0 ---
                   baseline                               

  TDD-002          Domain contracts                    P0 001
                   and                                    
                   serialization                          

  TDD-003          SQLite                              P0 002
                   migrations and                         
                   repository                             

  TDD-004          Platform                            P0 002
                   discovery                              

  TDD-005          Read-only system                    P0 004
                   collectors                             

  TDD-006          Scan scheduler                      P0 003, 005
                   and lifecycle                          

  TDD-007          Rule engine and                     P0 006
                   first 10 rules                         

  TDD-008          D-Bus agent                         P0 002
                   read-only API                          

  TDD-009          Qt/QML shell and                    P0 002
                   overview                               

  TDD-010          Finding detail                      P0 007, 009
                   and evidence UI                        

  TDD-011          Polkit                              P0 008
                   authorization                          
                   foundation                             

  TDD-012          Operation                           P1 011
                   registry and one                       
                   low-risk                               
                   operation                              

  TDD-013          Repair plan                         P1 012
                   review and                             
                   transaction UI                         

  TDD-014          Backup and                          P1 012
                   rollback                               
                   framework                              

  TDD-015          Signed playbook                     P1 012
                   validation                             

  TDD-016          Community                           P2 007
                   knowledge client                       

  TDD-017          Redacted report                     P2 003, 016
                   export/upload                          

  TDD-018          Distribution                        P1 009, 011
                   packaging and                          
                   release pipeline                       
  ------------------------------------------------------------------------

Recommended first vertical slice: OS discovery → one read-only collector
→ one deterministic rule → persisted finding → QML finding detail. Do
not begin with a broad repair catalog. Prove evidence quality and
end-to-end observability before adding privileged mutations.

------------------------------------------------------------------------

## 14. Open decisions requiring explicit ADRs

> **Canonical reconciliation (2026-12-28):** The legacy `ADR-001`–`ADR-008`
> numbering below collided with `Linux-Doctor-SAD.md` §19. All accepted
> decisions and exact contract resolutions (workspace layout, enums,
> `UnixMillis`, SQLite schema, D-Bus/REST, and MIT licensing) are now
> canonically numbered `ADR-001`–`ADR-012` in `docs/adr/README.md`.

  -----------------------------------------------------------------------
  ADR                     Decision                Default proposal
  ----------------------- ----------------------- -----------------------
  ADR-001                 Minimum supported       Start with Ubuntu LTS
                          distributions           and Fedora current
                                                  supported release

  ADR-002                 GUI bridge              Pinned `cxx-qt` `0.10.0` /
                          implementation          `cxx-qt-lib` `0.10.0` /
                                                  `cxx-qt-build` `0.10.0` + `cxx`
                                                  `1.0` behind `--features qt`
                                                  (`Qt 6.10.2`, `ADR-006`)

  ADR-003                 D-Bus serialization     Typed D-Bus structs
                                                  where practical; JSON
                                                  only for extensible
                                                  payloads

  ADR-004                 Agent activation        D-Bus/systemd
                                                  activation; no
                                                  always-running daemon
                                                  unless required

  ADR-005                 Playbook signing trust  Embedded release trust
                          root                    key with rotation
                                                  mechanism

  ADR-006                 Remote knowledge        Reviewed and signed
                          governance              content; community
                                                  submissions are
                                                  untrusted

  ADR-007                 Telemetry               Disabled by default;
                                                  explicit opt-in only

  ADR-008                 Backup location and     Application state
                          retention               directory with
                                                  user-visible storage
                                                  controls
  -----------------------------------------------------------------------

No open decision may be silently resolved in code if it changes security
boundaries, supported distributions, data retention, or compatibility
guarantees.

------------------------------------------------------------------------

## 15. Definition of done for an engineering module

A module is complete only when: - Public types and behavior are
documented. - Errors are typed and safe. - Unit and integration tests
cover success and failure paths. - Timeouts, cancellation, and resource
bounds are implemented where applicable. - Logs are structured and
redacted. - Security review is completed if the module crosses a trust
boundary or changes system state. - Compatibility and migration
implications are documented. - UI-facing behavior has loading,
unavailable, error, and success states. - CI passes on the supported
build matrix.

------------------------------------------------------------------------

## Appendix A --- Initial Cargo workspace manifest

``` toml
[workspace]
resolver = "2"
members = [
  "crates/ld-domain",
  "crates/ld-contracts",
  "crates/ld-config",
  "crates/ld-platform",
  "crates/ld-capabilities",
  "crates/ld-collectors",
  "crates/ld-diagnostics",
  "crates/ld-rules",
  "crates/ld-playbooks",
  "crates/ld-repair",
  "crates/ld-agent-protocol",
  "crates/ld-agent-client",
  "crates/ld-agent",
  "crates/ld-operation-registry",
  "crates/ld-backup",
  "crates/ld-storage",
  "crates/ld-reporting",
  "crates/ld-knowledge",
  "crates/ld-app-service",
  "apps/desktop",
  "apps/privileged-agent",
]

[workspace.package]
edition = "2024"
license = "MIT"

[workspace.dependencies]
anyhow = "1"
async-trait = "0.1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time", "sync", "process", "fs"] }
tracing = "0.1"
uuid = { version = "1", features = ["v4", "serde"] }
```

Pin exact dependency versions in `Cargo.lock` for application builds.
Review crate licenses, maintenance status, and supply-chain risk before
adding dependencies.

## Appendix B --- First vertical slice checklist

-   [x] Create workspace and CI.
-   [x] Implement `OsInfo`, `Evidence`, `Finding`, and `ScanSummary`.
-   [x] Parse `/etc/os-release` and kernel release without shelling out.
-   [x] Collect total memory and CPU model from bounded procfs/sysfs
    reads.
-   [x] Persist scan, evidence, and finding in SQLite.
-   [x] Add rule `system.os.unsupported_distribution` with explicit
    supported-platform policy.
-   [x] Add rule `system.memory.low_available` using a documented
    threshold and confidence.
-   [ ] Render findings in QML with severity, confidence, evidence, and
    timestamp.
-   [x] Add tests for missing files, malformed content, stale evidence,
    and database failure.
-   [ ] Confirm the application starts and scans without root
    privileges.

**End of document.**
