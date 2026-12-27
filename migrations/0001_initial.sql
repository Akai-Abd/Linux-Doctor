-- Canonical initial SQLite schema for Linux Doctor (ADR-004, ADR-009, ADR-010).
-- Timestamps are UTC Unix milliseconds (INTEGER).
-- NEVER modify this file after release; add additive migrations (0002+) instead.

PRAGMA foreign_keys = ON;

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_at INTEGER NOT NULL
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
    capability_json TEXT NOT NULL DEFAULT '{}',
    discovered_at INTEGER NOT NULL
);

CREATE TABLE hardware_devices (
    id TEXT PRIMARY KEY,
    profile_id TEXT REFERENCES system_profiles(id) ON DELETE CASCADE,
    device_class TEXT NOT NULL,
    vendor TEXT,
    model TEXT,
    driver TEXT,
    pci_id TEXT,
    usb_id TEXT,
    kernel_path TEXT,
    availability_state TEXT NOT NULL,
    source TEXT NOT NULL,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);

CREATE INDEX idx_hardware_profile_class
    ON hardware_devices(profile_id, device_class);

CREATE TABLE diagnostic_scans (
    id TEXT PRIMARY KEY,
    profile_id TEXT REFERENCES system_profiles(id) ON DELETE SET NULL,
    status TEXT NOT NULL,
    scope_json TEXT NOT NULL DEFAULT '{}',
    started_at INTEGER NOT NULL,
    completed_at INTEGER,
    collectors_total INTEGER NOT NULL DEFAULT 0,
    collectors_completed INTEGER NOT NULL DEFAULT 0,
    findings_total INTEGER NOT NULL DEFAULT 0,
    errors_total INTEGER NOT NULL DEFAULT 0,
    error_code TEXT
);

CREATE TABLE evidence_records (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES diagnostic_scans(id) ON DELETE CASCADE,
    collector_id TEXT NOT NULL,
    evidence_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    unit TEXT,
    observed_at INTEGER NOT NULL,
    source TEXT NOT NULL,
    redaction TEXT NOT NULL
);

CREATE INDEX idx_evidence_scan_key
    ON evidence_records(scan_id, evidence_key);
CREATE INDEX idx_evidence_observed_at
    ON evidence_records(observed_at);

CREATE TABLE diagnostic_findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES diagnostic_scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    explanation TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT NOT NULL,
    remediation_ids_json TEXT NOT NULL DEFAULT '[]',
    detected_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deduplication_key TEXT NOT NULL,
    limitations_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX idx_findings_scan
    ON diagnostic_findings(scan_id);
CREATE INDEX idx_findings_status_severity
    ON diagnostic_findings(status, severity);
CREATE INDEX idx_findings_dedupe
    ON diagnostic_findings(deduplication_key, detected_at);

CREATE TABLE finding_evidence (
    finding_id TEXT NOT NULL REFERENCES diagnostic_findings(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence_records(id) ON DELETE CASCADE,
    relationship TEXT NOT NULL DEFAULT 'supports',
    PRIMARY KEY (finding_id, evidence_id)
);

CREATE TABLE repair_transactions (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    finding_id TEXT REFERENCES diagnostic_findings(id) ON DELETE SET NULL,
    playbook_id TEXT NOT NULL,
    playbook_version TEXT NOT NULL,
    state TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    plan_json TEXT NOT NULL DEFAULT '{}',
    approval_actor TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    audit_correlation_id TEXT NOT NULL,
    failure_code TEXT
);

CREATE INDEX idx_repair_status
    ON repair_transactions(state, created_at);

CREATE TABLE repair_steps (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    operation_id TEXT NOT NULL,
    state TEXT NOT NULL,
    arguments_redacted_json TEXT NOT NULL DEFAULT '{}',
    output_summary TEXT,
    started_at INTEGER,
    completed_at INTEGER,
    error_code TEXT,
    verification_passed INTEGER,
    verification_details_json TEXT NOT NULL DEFAULT '{}',
    backup_id TEXT,
    rollback_supported INTEGER NOT NULL DEFAULT 0,
    rollback_handle_redacted_json TEXT,
    UNIQUE(transaction_id, ordinal)
);

-- Stores approval metadata ONLY; never store in-memory authorization_token (ADR-010).
CREATE TABLE repair_approvals (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id) ON DELETE CASCADE,
    plan_digest TEXT NOT NULL,
    approved_steps_json TEXT NOT NULL,
    authorization_method TEXT NOT NULL,
    approved_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE backup_records (
    id TEXT PRIMARY KEY,
    transaction_id TEXT REFERENCES repair_transactions(id) ON DELETE SET NULL,
    backup_type TEXT NOT NULL,
    resource_reference_redacted TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    scope_json TEXT NOT NULL DEFAULT '{}',
    checksum_sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    integrity_status TEXT NOT NULL,
    restore_status TEXT NOT NULL DEFAULT 'available',
    created_at INTEGER NOT NULL,
    verified_at INTEGER,
    expires_at INTEGER
);

CREATE TABLE rollback_records (
    id TEXT PRIMARY KEY,
    transaction_id TEXT NOT NULL REFERENCES repair_transactions(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    method TEXT NOT NULL,
    started_at INTEGER,
    completed_at INTEGER,
    result_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    transaction_id TEXT REFERENCES repair_transactions(id) ON DELETE SET NULL,
    correlation_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    operation_id TEXT,
    authorization_result TEXT,
    outcome TEXT NOT NULL,
    details_redacted_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    previous_hash TEXT,
    event_hash TEXT
);

CREATE INDEX idx_audit_correlation
    ON audit_events(correlation_id);
CREATE INDEX idx_audit_created
    ON audit_events(created_at);

CREATE TABLE application_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE notifications (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    related_entity_type TEXT,
    related_entity_id TEXT,
    read_at INTEGER,
    created_at INTEGER NOT NULL
);
