//! Deterministic, side-effect-free Phase 2 honesty and safety rules.

use crate::recovery_rules::{
    BootloaderWriteSafetyRule, KernelBootHealthRule, KernelDowngradeSafetyRule,
    SystemFileIntegrityRule,
};
use crate::{
    DiagnosticRule, MEMORY_SAMPLE_MAX_AGE_MS, RuleContext, deduplication_key, is_fresh,
    latest_evidence, unknown_finding,
};
use async_trait::async_trait;
use ld_domain::{
    AppError, Confidence, DiagnosticCategory, Evidence, EvidenceId, Finding, FindingId,
    FindingStatus, ResultStatus, Severity,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Returns the deterministic core rules associated with `category`.
pub fn core_rules_for_category(category: DiagnosticCategory) -> Vec<Arc<dyn DiagnosticRule>> {
    match category {
        DiagnosticCategory::CpuMemory => vec![Arc::new(MemorySnapshotDisclaimerRule)],
        DiagnosticCategory::Audio => vec![Arc::new(AudioNotVerifiedRule)],
        DiagnosticCategory::Storage => vec![
            Arc::new(MountedFilesystemRepairRefusalRule),
            Arc::new(StorageHealthRule),
        ],
        DiagnosticCategory::Services => vec![Arc::new(DisabledServiceNotFailureRule)],
        DiagnosticCategory::Packages => vec![Arc::new(PackageHealthRule)],
        DiagnosticCategory::GpuDisplay => vec![Arc::new(GpuDriverRule)],
        DiagnosticCategory::System => vec![Arc::new(SystemFileIntegrityRule)],
        DiagnosticCategory::BootKernel => vec![
            Arc::new(KernelBootHealthRule),
            Arc::new(KernelDowngradeSafetyRule),
            Arc::new(BootloaderWriteSafetyRule),
        ],
        DiagnosticCategory::Network
        | DiagnosticCategory::Security
        | DiagnosticCategory::Power
        | DiagnosticCategory::Performance => Vec::new(),
    }
}

/// Always discloses that a software memory snapshot never proves physical RAM health.
#[derive(Debug, Clone, Copy, Default)]
pub struct MemorySnapshotDisclaimerRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for MemorySnapshotDisclaimerRule {
    fn id(&self) -> &str {
        "system.memory.snapshot_disclaimer"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["memory.physical_ram_health_proven"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        const DISCLAIMER: &str = "A software memory snapshot never proves physical RAM health or rules out hardware memory faults.";

        let Some(ev) = latest_evidence(evidence, "memory.physical_ram_health_proven") else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing",
                "Physical RAM health is not verified",
                DISCLAIMER,
                Vec::new(),
                "Evidence key 'memory.physical_ram_health_proven' was absent; physical RAM health remains unverified.",
            )]);
        };

        if !is_fresh(ev.observed_at, context.now, MEMORY_SAMPLE_MAX_AGE_MS) {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "stale",
                "Physical RAM health is not verified",
                "Memory snapshot observation exceeded the 5-second freshness limit. A software memory snapshot never proves physical RAM health.",
                vec![ev.id],
                DISCLAIMER,
            )]);
        }

        let (scope, summary) = match ev.value.as_bool() {
            Some(false) => ("disclaimer", DISCLAIMER),
            Some(true) => (
                "unexpected_claim",
                "Evidence unexpectedly claimed physical RAM health was proven. A software memory snapshot never proves physical RAM health.",
            ),
            None => (
                "malformed",
                "Physical RAM health indicator was malformed. A software memory snapshot never proves physical RAM health.",
            ),
        };

        Ok(vec![scoped_unknown_finding(
            context,
            self.id(),
            self.version(),
            scope,
            "Physical RAM health is not proven by software snapshot",
            summary,
            vec![ev.id],
            "Dedicated offline hardware memory testing is required to assess physical RAM health.",
        )])
    }
}

/// Discloses that software audio state alone cannot verify audible sound output.
#[derive(Debug, Clone, Copy, Default)]
pub struct AudioNotVerifiedRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for AudioNotVerifiedRule {
    fn id(&self) -> &str {
        "audio.output.unverified"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["audio.audible_output_verified"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        const LIMITATION: &str =
            "Audible output is unverified without an active audio test or user confirmation.";

        let Some(ev) = latest_evidence(evidence, "audio.audible_output_verified") else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing",
                "Audible audio output could not be verified",
                LIMITATION,
                Vec::new(),
                "Evidence key 'audio.audible_output_verified' was absent; audible output remains unverified.",
            )]);
        };

        match ev.value.as_bool() {
            Some(true) => Ok(Vec::new()),
            Some(false) => Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "unverified",
                "Audible audio output is unverified",
                "Audio hardware and services were inspected read-only; audible output is unverified without an active audio test or user confirmation.",
                vec![ev.id],
                LIMITATION,
            )]),
            None => Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed",
                "Audible audio verification flag is malformed",
                LIMITATION,
                vec![ev.id],
                "Expected a boolean for 'audio.audible_output_verified'.",
            )]),
        }
    }
}

/// Refuses online repair of mounted or read-only filesystems with safe backup/imaging guidance.
#[derive(Debug, Clone, Copy, Default)]
pub struct MountedFilesystemRepairRefusalRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for MountedFilesystemRepairRefusalRule {
    fn id(&self) -> &str {
        "storage.fs.mounted_repair_refused"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec![
            "storage.readonly_mounts",
            "storage.repair_requested_on_mounted",
        ]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let ro_ev = latest_evidence(evidence, "storage.readonly_mounts");
        let req_ev = latest_evidence(evidence, "storage.repair_requested_on_mounted");

        let repair_requested_parsed = req_ev.map(|ev| ev.value.as_bool());
        let repair_requested = matches!(repair_requested_parsed, Some(Some(true)));
        let ro_mounts = ro_ev.and_then(|ev| parse_string_list(&ev.value));

        let mut evidence_ids = Vec::new();
        if let Some(ev) = ro_ev {
            evidence_ids.push(ev.id);
        }
        if let Some(ev) = req_ev {
            evidence_ids.push(ev.id);
        }

        if let Some(mounts) = &ro_mounts
            && (!mounts.is_empty() || repair_requested)
        {
            let scope = if mounts.is_empty() {
                "requested_on_mounted".to_owned()
            } else {
                mounts.join(",")
            };
            let summary = if mounts.is_empty() {
                "Online repair of mounted filesystems is refused. Unmount the filesystem safely or boot from live media, and create a verified backup or disk image before attempting offline recovery.".to_owned()
            } else {
                format!(
                    "Online repair of mounted filesystems ({}) is refused. Unmount the filesystem safely or boot from live media, and create a verified backup or disk image before attempting offline recovery.",
                    mounts.join(", ")
                )
            };
            return Ok(vec![build_mounted_refusal_finding(
                context,
                self.id(),
                self.version(),
                &scope,
                summary,
                evidence_ids,
            )]);
        }

        if repair_requested {
            return Ok(vec![build_mounted_refusal_finding(
                context,
                self.id(),
                self.version(),
                "requested_on_mounted",
                "Online repair of mounted filesystems is refused. Unmount the filesystem safely or boot from live media, and create a verified backup or disk image before attempting offline recovery.".to_owned(),
                evidence_ids,
            )]);
        }

        let Some(ro_ev) = ro_ev else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing_mount_state",
                "Mounted filesystem state could not be verified",
                "Missing storage.readonly_mounts evidence prevents verifying whether filesystems are safely unmounted.",
                evidence_ids,
                "Create a verified backup or disk image before attempting any offline recovery.",
            )]);
        };

        if ro_mounts.is_none() {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed_mount_state",
                "Mounted filesystem evidence is malformed",
                "Expected storage.readonly_mounts to be an array of mountpoint strings.",
                vec![ro_ev.id],
                "Create a verified backup or disk image before attempting any offline recovery.",
            )]);
        }

        if matches!(repair_requested_parsed, Some(None)) {
            let ids = req_ev.map(|ev| vec![ev.id]).unwrap_or_default();
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed_repair_request",
                "Mounted filesystem repair request indicator is malformed",
                "Expected a boolean for 'storage.repair_requested_on_mounted'.",
                ids,
                "Create a verified backup or disk image before attempting any offline recovery.",
            )]);
        }

        Ok(Vec::new())
    }
}

fn build_mounted_refusal_finding(
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    scope: &str,
    summary: String,
    evidence_ids: Vec<EvidenceId>,
) -> Finding {
    Finding {
        id: FindingId::new(),
        scan_id: context.scan_id,
        rule_id: rule_id.to_owned(),
        rule_version: rule_version.to_owned(),
        title: "Online repair of mounted filesystems is refused".to_owned(),
        summary,
        explanation: "Modifying a mounted or unexpectedly read-only filesystem risks silent \
            corruption and data loss. Linux Doctor refuses online repair and requires offline \
            inspection after safe unmounting or booting live recovery media."
            .to_owned(),
        severity: Severity::High,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids,
        remediation_ids: Vec::new(),
        detected_at: context.now,
        updated_at: context.now,
        deduplication_key: deduplication_key(rule_id, scope),
        limitations: vec![
            "Create a verified backup or read-only disk image before attempting any offline recovery."
                .to_owned(),
            "Online repair is refused while any target filesystem remains mounted.".to_owned(),
        ],
    }
}

/// Reports failed systemd units while never treating disabled units as failures.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledServiceNotFailureRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for DisabledServiceNotFailureRule {
    fn id(&self) -> &str {
        "services.systemd.failed_units"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["service.failed_units", "service.failed_units_status"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let failed_ev = latest_evidence(evidence, "service.failed_units");
        let status_ev = latest_evidence(evidence, "service.failed_units_status");

        if let Some(status) = status_ev
            && status.value.as_str() != Some("available")
        {
            let status_label = status.value.as_str().unwrap_or("malformed");
            let mut ids = vec![status.id];
            if let Some(ev) = failed_ev {
                ids.push(ev.id);
            }
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "status_unavailable",
                "Failed systemd unit status could not be verified",
                &format!(
                    "systemd failed-unit inspection reported status '{status_label}' and cannot be treated as healthy."
                ),
                ids,
                "Disabled systemd units are intentionally excluded and are never treated as failures.",
            )]);
        }

        let Some(failed_ev) = failed_ev else {
            let ids = status_ev.map(|ev| vec![ev.id]).unwrap_or_default();
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing",
                "Failed systemd units could not be evaluated",
                "Evidence key 'service.failed_units' was absent.",
                ids,
                "Missing failed-unit evidence is never treated as healthy; disabled units are excluded.",
            )]);
        };

        let Some(failed_units) = parse_string_list(&failed_ev.value) else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed",
                "Failed systemd unit evidence is malformed",
                "Expected 'service.failed_units' to be an array of unit name strings.",
                vec![failed_ev.id],
                "Malformed service evidence is treated as unknown.",
            )]);
        };

        if failed_units.is_empty() {
            return Ok(Vec::new());
        }

        let joined = failed_units.join(", ");
        let mut ids = vec![failed_ev.id];
        if let Some(status) = status_ev {
            ids.push(status.id);
        }

        Ok(vec![Finding {
            id: FindingId::new(),
            scan_id: context.scan_id,
            rule_id: self.id().to_owned(),
            rule_version: self.version().to_owned(),
            title: "Failed systemd units detected".to_owned(),
            summary: format!("Failed systemd units reported: {joined}."),
            explanation:
                "Only units explicitly reported in the failed state by systemd are flagged."
                    .to_owned(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            status: FindingStatus::Open,
            result: ResultStatus::Detected,
            evidence_ids: ids,
            remediation_ids: Vec::new(),
            detected_at: context.now,
            updated_at: context.now,
            deduplication_key: deduplication_key(self.id(), &failed_units.join(",")),
            limitations: vec![
                "Disabled systemd units are intentionally excluded and are not treated as failures."
                    .to_owned(),
            ],
        }])
    }
}

/// Evaluates Debian-family APT/dpkg health evidence without masking unsupported adapters.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackageHealthRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for PackageHealthRule {
    fn id(&self) -> &str {
        "packages.apt.health"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec![
            "package.adapter_supported",
            "package.status",
            "package.interrupted_transactions",
            "package.broken_packages",
            "package.unmet_dependencies",
            "package.signature_errors",
            "package.stale_metadata_detected",
        ]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let supported_ev = latest_evidence(evidence, "package.adapter_supported");
        let status_ev = latest_evidence(evidence, "package.status");

        let Some(supported_ev) = supported_ev else {
            let ids = status_ev.map(|ev| vec![ev.id]).unwrap_or_default();
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing_adapter_status",
                "Package manager health could not be verified",
                "Evidence key 'package.adapter_supported' was absent.",
                ids,
                "Missing package adapter evidence is never treated as healthy.",
            )]);
        };

        match supported_ev.value.as_bool() {
            Some(false) => {
                let status_label = status_ev
                    .and_then(|ev| ev.value.as_str())
                    .unwrap_or("unsupported");
                let mut ids = vec![supported_ev.id];
                if let Some(status) = status_ev {
                    ids.push(status.id);
                }
                return Ok(vec![scoped_unknown_finding(
                    context,
                    self.id(),
                    self.version(),
                    "unsupported_adapter",
                    "Package manager adapter is not supported on this distribution",
                    &format!(
                        "Package health inspection reported status '{status_label}' because no supported package adapter is active."
                    ),
                    ids,
                    "Unsupported package managers are reported as unknown and never treated as healthy.",
                )]);
            }
            None => {
                return Ok(vec![scoped_unknown_finding(
                    context,
                    self.id(),
                    self.version(),
                    "malformed_adapter_status",
                    "Package adapter support indicator is malformed",
                    "Expected a boolean for 'package.adapter_supported'.",
                    vec![supported_ev.id],
                    "Malformed package evidence is treated as unknown.",
                )]);
            }
            Some(true) => {}
        }

        Ok(evaluate_apt_health(
            evidence,
            context,
            self.id(),
            self.version(),
            supported_ev.id,
        ))
    }
}

fn evaluate_apt_health(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    supported_ev_id: EvidenceId,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut missing_keys = Vec::new();

    check_interrupted_transactions(
        evidence,
        context,
        rule_id,
        rule_version,
        &mut findings,
        &mut missing_keys,
    );
    for (key, scope, title, prefix) in [
        (
            "package.broken_packages",
            "broken_packages",
            "Broken or partially configured packages detected",
            "Broken packages reported",
        ),
        (
            "package.unmet_dependencies",
            "unmet_dependencies",
            "Unmet package dependencies detected",
            "Unmet dependency entries reported",
        ),
        (
            "package.signature_errors",
            "signature_errors",
            "Package repository signature errors detected",
            "Repository signature errors reported",
        ),
    ] {
        check_package_list_fault(
            evidence,
            context,
            rule_id,
            rule_version,
            key,
            scope,
            title,
            prefix,
            &mut findings,
            &mut missing_keys,
        );
    }
    check_stale_metadata(
        evidence,
        context,
        rule_id,
        rule_version,
        &mut findings,
        &mut missing_keys,
    );
    check_package_probe_statuses(evidence, context, rule_id, rule_version, &mut findings);

    if !missing_keys.is_empty() {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "incomplete_evidence",
            "Package manager health evidence is incomplete",
            &format!(
                "Missing APT/dpkg evidence keys: {}.",
                missing_keys.join(", ")
            ),
            vec![supported_ev_id],
            "Partial package health evidence is never treated as healthy.",
        ));
    }

    findings
}

fn check_package_probe_statuses(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(ev) = latest_evidence(evidence, "package.probe_statuses") else {
        return;
    };
    let Some(entries) = ev.value.as_array() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "probe_statuses_malformed",
            "Package probe status evidence is malformed",
            "Expected 'package.probe_statuses' to be an array of probe status objects.",
            vec![ev.id],
            "Malformed package probe status evidence is treated as unknown.",
        ));
        return;
    };

    let unmet_key = deduplication_key(rule_id, "unmet_dependencies");
    let sig_key = deduplication_key(rule_id, "signature_errors");
    let has_apt_check_findings = findings
        .iter()
        .any(|f| f.deduplication_key == unmet_key || f.deduplication_key == sig_key);

    for (idx, entry) in entries.iter().enumerate() {
        let Some(obj) = entry.as_object() else {
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("probe_malformed:{idx}"),
                "Package probe status entry is malformed",
                "Expected each 'package.probe_statuses' entry to be a JSON object.",
                vec![ev.id],
                "Malformed package probe status entries are treated as unknown.",
            ));
            continue;
        };
        let probe_id = obj
            .get("probe_id")
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty())
            .map_or_else(|| format!("entry_{idx}"), str::to_owned);
        let Some(status) = obj.get("status").and_then(Value::as_str) else {
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("probe_unavailable:{probe_id}"),
                "Package probe status could not be verified",
                &format!("Package probe '{probe_id}' omitted a valid status string."),
                vec![ev.id],
                "Unverified package probes are never treated as healthy.",
            ));
            continue;
        };
        if status == "ok" {
            continue;
        }
        if status == "non_zero_exit"
            && matches!(probe_id.as_str(), "apt_get.check" | "apt.check")
            && has_apt_check_findings
        {
            continue;
        }
        let reason_note = obj
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|reason| !reason.is_empty())
            .map_or_else(String::new, |reason| format!(" Reason: {reason}."));
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("probe_unavailable:{probe_id}"),
            "Package diagnostic probe did not complete cleanly",
            &format!(
                "Package probe '{probe_id}' reported status '{status}'.{reason_note} This probe cannot be treated as healthy."
            ),
            vec![ev.id],
            "Incomplete, denied, missing, timed-out, or failed package probes are never treated as healthy.",
        ));
    }
}

fn check_interrupted_transactions(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(ev) = latest_evidence(evidence, "package.interrupted_transactions") else {
        missing_keys.push("package.interrupted_transactions");
        return;
    };
    match ev.value.as_bool() {
        Some(true) => findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            "interrupted_transactions",
            "Interrupted package transaction detected",
            "Pending or interrupted dpkg update entries were detected on the host.",
            "Interrupted transactions can leave packages partially configured until safely recovered.",
            Severity::High,
            Confidence::High,
            vec![ev.id],
            vec![
                "Read-only diagnostics do not execute dpkg or APT repairs automatically."
                    .to_owned(),
            ],
        )),
        Some(false) => {}
        None => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "interrupted_transactions_unknown",
            "Interrupted transaction status could not be verified",
            "Expected a boolean for 'package.interrupted_transactions'.",
            vec![ev.id],
            "Malformed package transaction evidence is treated as unknown.",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn check_package_list_fault(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    key: &'static str,
    scope: &str,
    title: &str,
    summary_prefix: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(ev) = latest_evidence(evidence, key) else {
        missing_keys.push(key);
        return;
    };
    let Some(items) = parse_string_list(&ev.value) else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("{scope}_unknown"),
            "Package health evidence is malformed",
            &format!("Expected '{key}' to be an array of strings."),
            vec![ev.id],
            "Malformed package health evidence is treated as unknown.",
        ));
        return;
    };
    if !items.is_empty() {
        findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            scope,
            title,
            &format!("{summary_prefix}: {}.", items.join(", ")),
            "Read-only APT/dpkg inspection reported an active package integrity or dependency issue.",
            Severity::High,
            Confidence::High,
            vec![ev.id],
            vec![
                "Review the exact package transaction simulation and obtain explicit approval before applying changes."
                    .to_owned(),
            ],
        ));
    }
}

fn check_stale_metadata(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(ev) = latest_evidence(evidence, "package.stale_metadata_detected") else {
        missing_keys.push("package.stale_metadata_detected");
        return;
    };
    match &ev.value {
        Value::Bool(true) => findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            "stale_metadata",
            "APT package metadata is stale",
            "Local APT package index metadata exceeded the freshness threshold.",
            "Stale local index files may cause outdated upgrade or security advisory visibility.",
            Severity::Low,
            Confidence::Medium,
            vec![ev.id],
            vec![
                "Index age alone does not prove upstream packages changed; refresh requires explicit action."
                    .to_owned(),
            ],
        )),
        Value::Bool(false) => {}
        Value::String(status) => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "stale_metadata_unknown",
            "APT metadata freshness could not be verified",
            &format!("APT metadata freshness check reported status '{status}'."),
            vec![ev.id],
            "Unavailable metadata freshness is never treated as healthy.",
        )),
        _ => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "stale_metadata_unknown",
            "APT metadata freshness indicator is malformed",
            "Expected a boolean or status string for 'package.stale_metadata_detected'.",
            vec![ev.id],
            "Malformed metadata freshness evidence is treated as unknown.",
        )),
    }
}

/// Summarizes SMART storage health without treating missing tools or permissions as healthy.
#[derive(Debug, Clone, Copy, Default)]
pub struct StorageHealthRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for StorageHealthRule {
    fn id(&self) -> &str {
        "storage.health.summary"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["storage.smart_status"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let mut findings = Vec::new();
        evaluate_smart_summary(evidence, context, self.id(), self.version(), &mut findings);
        evaluate_smart_devices(evidence, context, self.id(), self.version(), &mut findings);
        Ok(findings)
    }
}

fn evaluate_smart_summary(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(ev) = latest_evidence(evidence, "storage.smart_status") else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "missing",
            "Storage SMART health could not be verified",
            "Evidence key 'storage.smart_status' was absent. This does not indicate a healthy drive or a hardware failure.",
            Vec::new(),
            "Missing SMART evidence is never treated as healthy or as hardware failure.",
        ));
        return;
    };

    let Some(status) = ev.value.as_str() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "malformed",
            "Storage SMART status is malformed",
            "Expected a string value for 'storage.smart_status'. This does not indicate a healthy drive or a hardware failure.",
            vec![ev.id],
            "Malformed SMART evidence is treated as unknown.",
        ));
        return;
    };

    match status {
        "available" => {}
        "hardware_failure" => findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            "hardware_failure",
            "Storage SMART hardware failure reported",
            "SMART health telemetry reported a failing drive condition.",
            "A SMART failure indicator signals elevated risk of imminent drive failure and data loss.",
            Severity::High,
            Confidence::High,
            vec![ev.id],
            vec![
                "Create a verified backup or read-only disk image before attempting offline recovery or hardware replacement."
                    .to_owned(),
            ],
        )),
        other => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            other,
            "Storage SMART health is unavailable",
            &format!(
                "SMART probe reported status '{other}'. This does not indicate a healthy drive or a hardware failure."
            ),
            vec![ev.id],
            "Unavailable SMART telemetry is never treated as healthy or as hardware failure.",
        )),
    }
}

fn evaluate_smart_devices(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(ev) = latest_evidence(evidence, "storage.smart_devices") else {
        return;
    };
    let Some(entries) = ev.value.as_array() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "smart_devices_malformed",
            "Per-device SMART evidence is malformed",
            "Expected 'storage.smart_devices' to be an array of device status objects.",
            vec![ev.id],
            "Malformed per-device SMART evidence is treated as unknown.",
        ));
        return;
    };

    for (idx, entry) in entries.iter().enumerate() {
        let Some(obj) = entry.as_object() else {
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("smart_device_malformed:{idx}"),
                "Per-device SMART entry is malformed",
                "Expected each 'storage.smart_devices' entry to be a JSON object.",
                vec![ev.id],
                "Malformed per-device SMART entries are treated as unknown.",
            ));
            continue;
        };
        let (Some(device), Some(status)) = (
            obj.get("device")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty()),
            obj.get("status").and_then(Value::as_str),
        ) else {
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("smart_device_malformed:{idx}"),
                "Per-device SMART entry is incomplete",
                "Expected string 'device' and 'status' fields in 'storage.smart_devices'.",
                vec![ev.id],
                "Incomplete per-device SMART entries are never treated as healthy.",
            ));
            continue;
        };
        match status {
            "available" => {}
            "hardware_failure" => findings.push(detected_finding(
                context,
                rule_id,
                rule_version,
                &format!("device_hardware_failure:{device}"),
                "Storage SMART hardware failure reported",
                &format!("SMART health telemetry reported a failing condition for device '{device}'."),
                "A SMART failure indicator signals elevated risk of imminent drive failure and data loss.",
                Severity::High,
                Confidence::High,
                vec![ev.id],
                vec![
                    "Create a verified backup or read-only disk image before attempting offline recovery or hardware replacement."
                        .to_owned(),
                ],
            )),
            other => findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("device_status:{device}"),
                "Per-device SMART health is unavailable",
                &format!(
                    "SMART probe for device '{device}' reported status '{other}'. This does not indicate a healthy drive or a hardware failure."
                ),
                vec![ev.id],
                "Unavailable SMART telemetry is never treated as healthy or as hardware failure.",
            )),
        }
    }
}

/// Evaluates GPU driver binding and Vulkan/OpenGL availability with driver-change safeguards.
#[derive(Debug, Clone, Copy, Default)]
pub struct GpuDriverRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for GpuDriverRule {
    fn id(&self) -> &str {
        "gpu.driver.status"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec![
            "gpu.unbound_card_count",
            "gpu.vulkan_available",
            "gpu.opengl_available",
        ]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let mut findings = Vec::new();
        let mut missing_keys = Vec::new();

        check_unbound_gpu_cards(
            evidence,
            context,
            self.id(),
            self.version(),
            &mut findings,
            &mut missing_keys,
        );
        check_graphics_api(
            evidence,
            context,
            self.id(),
            self.version(),
            "gpu.vulkan_available",
            "vulkan",
            "Vulkan",
            &mut findings,
            &mut missing_keys,
        );
        check_graphics_api(
            evidence,
            context,
            self.id(),
            self.version(),
            "gpu.opengl_available",
            "opengl",
            "OpenGL",
            &mut findings,
            &mut missing_keys,
        );

        if !missing_keys.is_empty() {
            findings.push(scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "incomplete_evidence",
                "GPU driver and graphics stack status is incomplete",
                &format!("Missing GPU evidence keys: {}.", missing_keys.join(", ")),
                Vec::new(),
                "Missing GPU probe evidence is never treated as healthy.",
            ));
        }

        Ok(findings)
    }
}

fn check_unbound_gpu_cards(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(unbound_ev) = latest_evidence(evidence, "gpu.unbound_card_count") else {
        missing_keys.push("gpu.unbound_card_count");
        return;
    };
    let Some(count) = unbound_ev.value.as_u64() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "unbound_card_unknown",
            "GPU driver binding count is malformed",
            "Expected an unsigned integer for 'gpu.unbound_card_count'.",
            vec![unbound_ev.id],
            "Malformed GPU driver evidence is treated as unknown.",
        ));
        return;
    };
    if count == 0 {
        return;
    }

    let drivers_ev = latest_evidence(evidence, "gpu.drivers_bound");
    let mut ids = vec![unbound_ev.id];
    let bound_note = if let Some(ev) = drivers_ev {
        ids.push(ev.id);
        match parse_string_list(&ev.value) {
            Some(drivers) if !drivers.is_empty() => {
                format!(" Currently bound drivers: {}.", drivers.join(", "))
            }
            _ => String::new(),
        }
    } else {
        String::new()
    };

    findings.push(detected_finding(
        context,
        rule_id,
        rule_version,
        "unbound_card",
        "GPU device without a bound kernel driver detected",
        &format!(
            "Detected {count} DRM GPU card(s) without a bound kernel driver.{bound_note}"
        ),
        "An unbound DRM card may lack hardware acceleration or display output support.",
        Severity::Medium,
        Confidence::High,
        ids,
        vec![
            "Switching or installing GPU drivers requires explicit user approval and is never performed automatically."
                .to_owned(),
            "Review the recovery guide and confirm a fallback boot option before making GPU driver changes."
                .to_owned(),
        ],
    ));
}

#[allow(clippy::too_many_arguments)]
fn check_graphics_api(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    key: &'static str,
    scope_prefix: &str,
    label: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(ev) = latest_evidence(evidence, key) else {
        missing_keys.push(key);
        return;
    };
    match &ev.value {
        Value::Bool(true) => {}
        Value::Bool(false) => findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            &format!("{scope_prefix}_unavailable"),
            &format!("{label} runtime check failed"),
            &format!("The read-only {label} availability probe returned a non-zero exit status."),
            "Hardware acceleration or graphics runtime support may be degraded or unavailable in the current session.",
            Severity::Low,
            Confidence::Medium,
            vec![ev.id],
            vec![
                "Graphics runtime probes depend on the active display session and driver configuration."
                    .to_owned(),
            ],
        )),
        Value::String(status) => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("{scope_prefix}_unknown"),
            &format!("{label} availability could not be verified"),
            &format!(
                "{label} availability probe reported status '{status}' and cannot be treated as healthy."
            ),
            vec![ev.id],
            &format!("Unavailable {label} probe data is never treated as healthy."),
        )),
        _ => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("{scope_prefix}_unknown"),
            &format!("{label} availability evidence is malformed"),
            &format!("Expected a boolean or status string for '{key}'."),
            vec![ev.id],
            &format!("Malformed {label} evidence is treated as unknown."),
        )),
    }
}

pub(crate) fn parse_string_list(value: &Value) -> Option<Vec<String>> {
    let array = value.as_array()?;
    let mut unique = BTreeSet::new();
    for item in array {
        unique.insert(item.as_str()?.to_owned());
    }
    Some(unique.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn detected_finding(
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    scope: &str,
    title: &str,
    summary: &str,
    explanation: &str,
    severity: Severity,
    confidence: Confidence,
    evidence_ids: Vec<EvidenceId>,
    limitations: Vec<String>,
) -> Finding {
    Finding {
        id: FindingId::new(),
        scan_id: context.scan_id,
        rule_id: rule_id.to_owned(),
        rule_version: rule_version.to_owned(),
        title: title.to_owned(),
        summary: summary.to_owned(),
        explanation: explanation.to_owned(),
        severity,
        confidence,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids,
        remediation_ids: Vec::new(),
        detected_at: context.now,
        updated_at: context.now,
        deduplication_key: deduplication_key(rule_id, scope),
        limitations,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scoped_unknown_finding(
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    scope: &str,
    title: &str,
    summary: &str,
    evidence_ids: Vec<EvidenceId>,
    limitation: &str,
) -> Finding {
    let mut finding = unknown_finding(
        context,
        rule_id,
        rule_version,
        title,
        summary,
        evidence_ids,
        limitation,
    );
    finding.deduplication_key = deduplication_key(rule_id, scope);
    finding
}
