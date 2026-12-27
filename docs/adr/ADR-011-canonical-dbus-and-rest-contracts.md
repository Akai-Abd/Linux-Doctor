# ADR-011: Canonical D-Bus & Remote REST API Contracts

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SRS §5.2 & §5.4, SAD §8.2–§8.3, TDD §4 & `ADR-003`

## Decision

### 1. D-Bus Privileged Agent (`org.linuxdoctor.Agent1`)
- Bus name: `org.linuxdoctor.Agent1` | Object path: `/org/linuxdoctor/Agent1` | Interface: `org.linuxdoctor.Agent1`.
- **Serialization:** Typed D-Bus structs for fixed control headers (`protocol_version`, `request_id`, IDs, status codes); schema-validated JSON strings (`<= 1 MiB` default cap) only for extensible operation arguments and structured snapshots.
- **Canonical methods (union resolving SAD/SRS vs TDD):**
  1. `GetAgentInfo` — protocol version, agent version, supported capabilities/operation IDs (supersedes `GetCapabilities`)
  2. `GetSystemSnapshot` — bounded read-only state by category scope (supersedes `GetSystemState`)
  3. `CheckOperation` — non-mutating precondition & risk validation (supersedes `ValidateOperation`)
  4. `AuthorizePlan` — triggers Polkit for plan digest + op IDs; returns short-lived in-memory capability token
  5. `ExecuteOperation` — revalidates capability, args, and preconditions; executes one allowlisted operation
  6. `VerifyOperation` — read-only postcondition verification for a completed step
  7. `RollbackOperation` — authorized rollback using redacted handle
  8. `GetOperationStatus` — read current state/result of an operation/transaction
  9. `CancelTransaction` — safe-boundary cancellation (supersedes `CancelOperation`)
  10. `GetAuditEvents` — cursor-paginated agent audit log
- **Canonical signals:**
  - `OperationProgress(transaction_id, step_id, phase, percent)`
  - `OperationCompleted(transaction_id, result_json)`
  - `AgentStateChanged(state)`

### 2. Optional Remote HTTPS REST API (`/api/v1`)
- Single base path prefix: **`/api/v1`** (fixes SRS §5.4.2 double-`/v1` typo). HTTPS/TLS mandatory.
- **Canonical response envelope:**
  ```json
  {
    "data": {},
    "meta": { "request_id": "req_...", "api_version": "v1", "protocol_version": 1 },
    "error": null
  }
  ```
  On failure: `"data": null` and `"error": { "code": "...", "message": "...", "retryable": false, "user_action": "...", "correlation_id": "...", "details": [] }`.
- **Canonical endpoints:**
  - `GET /api/v1/health`
  - `GET /api/v1/knowledge/search`
  - `GET /api/v1/knowledge/articles/{id}`
  - `GET /api/v1/playbooks/index`
  - `GET /api/v1/playbooks/{id}`
  - `GET /api/v1/compatibility`
  - `GET /api/v1/releases`
  - `POST /api/v1/diagnostic-reports` (consented, redacted upload; replaces `/issues`)
  - `POST /api/v1/diagnostic-reports/{id}/feedback` (replaces `/solutions/{id}/feedback`)
  - `POST /api/v1/community/submissions`
  - `GET /api/v1/community/submissions/{id}`

## Consequences

- Preserves TDD's `AuthorizePlan` capability token, `VerifyOperation`, and `RollbackOperation` security strengths plus SAD/SRS's `GetOperationStatus` and `GetAuditEvents` observability.
- One consistent OpenAPI 3.x contract (`docs/api/openapi.yaml`) and one envelope format across client and optional server.
