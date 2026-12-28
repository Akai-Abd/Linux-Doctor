//! Deterministic, side-effect-free Phase 4 system file and kernel/boot safety rules.

use crate::core_rules::{detected_finding, parse_string_list, scoped_unknown_finding};
use crate::{DiagnosticRule, RuleContext, latest_evidence};
use async_trait::async_trait;
use ld_domain::{AppError, Confidence, Evidence, Finding, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

/// Evaluates inspected `/etc` system files, symlinks, and permissions without guessing missing state.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemFileIntegrityRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for SystemFileIntegrityRule {
    fn id(&self) -> &str {
        "system.files.integrity"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec![
            "system.files.checks",
            "system.files.issue_count",
            "system.files.broken_symlink_count",
            "system.files.permission_anomaly_count",
            "system.files.recursive_permission_changes_allowed",
        ]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let mut findings = Vec::new();
        check_recursive_permission_guard(
            evidence,
            context,
            self.id(),
            self.version(),
            &mut findings,
        );

        let Some(checks_ev) = latest_evidence(evidence, "system.files.checks") else {
            findings.push(scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing",
                "System file integrity could not be verified",
                "Evidence key 'system.files.checks' was absent.",
                Vec::new(),
                "Missing system file inspection evidence is never treated as healthy.",
            ));
            return Ok(findings);
        };

        let Some(entries) = checks_ev.value.as_array() else {
            findings.push(scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed",
                "System file integrity evidence is malformed",
                "Expected 'system.files.checks' to be an array of per-file check records.",
                vec![checks_ev.id],
                "Malformed system file inspection evidence is treated as unknown.",
            ));
            return Ok(findings);
        };

        let mut any_finding_from_checks = false;
        for (idx, entry) in entries.iter().enumerate() {
            if evaluate_file_check_entry(
                entry,
                idx,
                checks_ev.id,
                context,
                self.id(),
                self.version(),
                &mut findings,
            ) {
                any_finding_from_checks = true;
            }
        }

        if !any_finding_from_checks {
            check_aggregate_file_counts(
                evidence,
                context,
                self.id(),
                self.version(),
                &mut findings,
            );
        }

        Ok(findings)
    }
}

fn check_recursive_permission_guard(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(ev) = latest_evidence(
        evidence,
        "system.files.recursive_permission_changes_allowed",
    ) else {
        return;
    };

    match ev.value.as_bool() {
        Some(false) => {}
        Some(true) => findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            "recursive_permission_guard",
            "Recursive system permission changes are disallowed",
            "Evidence reported recursive permission changes as allowed, violating the system file safety guard.",
            "Recursive chmod/chown across /etc or system directories can break OS security boundaries and bootability.",
            Severity::High,
            Confidence::High,
            vec![ev.id],
            vec![
                "Recursive permission changes across system directories are never performed."
                    .to_owned(),
            ],
        )),
        None => findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "recursive_permission_guard_malformed",
            "Recursive permission guard flag is malformed",
            "Expected a boolean for 'system.files.recursive_permission_changes_allowed'.",
            vec![ev.id],
            "Malformed system file safety guard evidence is treated as unknown.",
        )),
    }
}

struct ParsedFileCheck<'a> {
    path: &'a str,
    status: &'a str,
    issue_count: u64,
    detail: &'a str,
    backup_required: bool,
}

fn parse_file_check_entry<'a>(
    entry: &'a Value,
    idx: usize,
    checks_ev_id: ld_domain::EvidenceId,
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
) -> Result<ParsedFileCheck<'a>, Box<Finding>> {
    let Some(obj) = entry.as_object() else {
        return Err(Box::new(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("malformed_entry:{idx}"),
            "System file check record is malformed",
            "Expected each 'system.files.checks' entry to be a JSON object.",
            vec![checks_ev_id],
            "Malformed system file check entries are treated as unknown.",
        )));
    };

    let Some(path) = obj
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Err(Box::new(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("malformed_entry:{idx}"),
            "System file check record is missing a valid path",
            "Expected a non-empty string 'path' field in 'system.files.checks'.",
            vec![checks_ev_id],
            "Incomplete system file check entries are treated as unknown.",
        )));
    };

    let Some(status) = obj.get("status").and_then(Value::as_str) else {
        return Err(Box::new(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("malformed_status:{path}"),
            "System file check record is missing status",
            &format!("Expected a string 'status' field for '{path}'."),
            vec![checks_ev_id],
            "Incomplete system file check entries are treated as unknown.",
        )));
    };

    let Some(issue_count) = obj.get("issue_count").and_then(Value::as_u64) else {
        return Err(Box::new(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            &format!("malformed_issue_count:{path}"),
            "System file check record is missing issue_count",
            &format!("Expected an unsigned integer 'issue_count' field for '{path}'."),
            vec![checks_ev_id],
            "Incomplete system file check entries are treated as unknown.",
        )));
    };

    let detail = obj
        .get("summary")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("No detail provided.");
    let backup_required = obj
        .get("backup_required")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    Ok(ParsedFileCheck {
        path,
        status,
        issue_count,
        detail,
        backup_required,
    })
}

fn detected_file_check_spec(
    path: &str,
    status: &str,
    issue_count: u64,
    detail: &str,
) -> Option<(&'static str, String, String, &'static str, Severity)> {
    match status {
        "ok" | "issues" => Some((
            "issues",
            format!("System configuration issues detected in {path}"),
            format!("{path} reported {issue_count} issue(s): {detail}"),
            "Malformed or invalid system configuration files can impair networking, name resolution, mounting, or dynamic linking.",
            Severity::Medium,
        )),
        "broken_symlink" => Some((
            "broken_symlink",
            format!("Broken system symlink detected at {path}"),
            format!("{path} is a broken symlink: {detail}"),
            "A dangling symlink on a core /etc file can break service startup or name resolution.",
            Severity::Medium,
        )),
        "insecure_permissions" => Some((
            "insecure_permissions",
            format!("Insecure file permissions detected on {path}"),
            format!("{path} has insecure permissions ({issue_count} issue(s)): {detail}"),
            "Overly permissive permissions on core /etc files allow unauthorized local modification.",
            Severity::High,
        )),
        "missing" => Some((
            "missing_file",
            format!("Expected system configuration file missing: {path}"),
            format!("{path} was not found: {detail}"),
            "Missing baseline /etc configuration files can disrupt mount handling, DNS, or service behavior.",
            Severity::Medium,
        )),
        _ => None,
    }
}

fn evaluate_file_check_entry(
    entry: &Value,
    idx: usize,
    checks_ev_id: ld_domain::EvidenceId,
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    let check =
        match parse_file_check_entry(entry, idx, checks_ev_id, context, rule_id, rule_version) {
            Ok(parsed) => parsed,
            Err(finding) => {
                findings.push(*finding);
                return true;
            }
        };

    let ParsedFileCheck {
        path,
        status,
        issue_count,
        detail,
        backup_required,
    } = check;

    if status == "ok" && issue_count == 0 {
        return false;
    }

    let mut limitations = vec![
        if backup_required {
            format!("A verified backup of '{path}' is required before any edit or replacement.")
        } else {
            format!("A verified backup of '{path}' is recommended before any edit.")
        },
        "Recursive permission changes across system directories are never performed.".to_owned(),
    ];

    if let Some((scope_prefix, title, summary, explanation, severity)) =
        detected_file_check_spec(path, status, issue_count, detail)
    {
        findings.push(detected_finding(
            context,
            rule_id,
            rule_version,
            &format!("{scope_prefix}:{path}"),
            &title,
            &summary,
            explanation,
            severity,
            Confidence::High,
            vec![checks_ev_id],
            limitations,
        ));
        return true;
    }

    match status {
        "permission_denied" | "unreadable" => {
            limitations.insert(
                0,
                "Unreadable or permission-denied system files are never treated as healthy."
                    .to_owned(),
            );
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("{status}:{path}"),
                &format!("System file {path} could not be verified"),
                &format!("Inspection of {path} reported status '{status}': {detail}"),
                vec![checks_ev_id],
                &limitations.join(" "),
            ));
        }
        other => {
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("unknown_status:{path}"),
                &format!("System file {path} reported unrecognized status"),
                &format!("Inspection of {path} reported unrecognized status '{other}'."),
                vec![checks_ev_id],
                "Unrecognized system file check statuses are treated as unknown.",
            ));
        }
    }
    true
}

fn check_aggregate_file_counts(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
) {
    for (key, scope, title, severity) in [
        (
            "system.files.permission_anomaly_count",
            "aggregate_permission_anomalies",
            "System file permission anomalies detected",
            Severity::High,
        ),
        (
            "system.files.broken_symlink_count",
            "aggregate_broken_symlinks",
            "Broken system symlinks detected",
            Severity::Medium,
        ),
        (
            "system.files.issue_count",
            "aggregate_issues",
            "System file configuration issues detected",
            Severity::Medium,
        ),
    ] {
        let Some(ev) = latest_evidence(evidence, key) else {
            continue;
        };
        let Some(count) = ev.value.as_u64() else {
            findings.push(scoped_unknown_finding(
                context,
                rule_id,
                rule_version,
                &format!("{scope}_malformed"),
                "System file aggregate counter is malformed",
                &format!("Expected an unsigned integer for '{key}'."),
                vec![ev.id],
                "Malformed system file count evidence is treated as unknown.",
            ));
            continue;
        };
        if count > 0 {
            findings.push(detected_finding(
                context,
                rule_id,
                rule_version,
                scope,
                title,
                &format!("Aggregate counter '{key}' reported {count} issue(s)."),
                "Aggregate system file metrics indicated issues even though per-file check entries did not enumerate them.",
                severity,
                Confidence::Medium,
                vec![ev.id],
                vec![
                    "A verified backup is required before any single-file configuration edit."
                        .to_owned(),
                    "Recursive permission changes across system directories are never performed."
                        .to_owned(),
                ],
            ));
            break;
        }
    }
}

/// Evaluates missing initramfs images, DKMS driver mismatches, and kernel taint flags.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelBootHealthRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for KernelBootHealthRule {
    fn id(&self) -> &str {
        "boot.kernel.health"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec![
            "boot.kernels.missing_initramfs_count",
            "boot.kernels.installed",
            "boot.driver_mismatch_count",
            "boot.driver_mismatches",
            "boot.kernel.taint_value",
            "boot.kernel.taint_flags",
        ]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let mut findings = Vec::new();
        let mut missing_keys = Vec::new();

        if let Some(status_ev) = latest_evidence(evidence, "boot.kernel.status")
            && status_ev.value.as_str() != Some("available")
        {
            let status_label = status_ev.value.as_str().unwrap_or("malformed");
            findings.push(scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "kernel_status_unavailable",
                "Kernel runtime status could not be verified",
                &format!("Kernel inspection reported status '{status_label}'."),
                vec![status_ev.id],
                "Unavailable kernel inspection state is never treated as healthy.",
            ));
        }

        check_missing_initramfs(
            evidence,
            context,
            self.id(),
            self.version(),
            &mut findings,
            &mut missing_keys,
        );
        check_driver_mismatches(
            evidence,
            context,
            self.id(),
            self.version(),
            &mut findings,
            &mut missing_keys,
        );
        check_kernel_taint(
            evidence,
            context,
            self.id(),
            self.version(),
            &mut findings,
            &mut missing_keys,
        );

        if !missing_keys.is_empty() {
            findings.push(scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "incomplete_evidence",
                "Kernel and boot health evidence is incomplete",
                &format!(
                    "Missing kernel/boot evidence keys: {}.",
                    missing_keys.join(", ")
                ),
                Vec::new(),
                "Missing kernel or boot evidence is never treated as healthy.",
            ));
        }

        Ok(findings)
    }
}

fn check_boot_kernels_status(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    limitation: &str,
) -> Option<Finding> {
    let status_ev = latest_evidence(evidence, "boot.kernels.status")?;
    if status_ev.value.as_str() == Some("available") {
        return None;
    }
    let status_label = status_ev.value.as_str().unwrap_or("malformed");
    Some(scoped_unknown_finding(
        context,
        rule_id,
        rule_version,
        "kernels_status_unavailable",
        "Installed kernel inventory could not be verified",
        &format!("Kernel directory inspection reported status '{status_label}'."),
        vec![status_ev.id],
        limitation,
    ))
}

fn check_missing_initramfs(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    if let Some(finding) = check_boot_kernels_status(
        evidence,
        context,
        rule_id,
        rule_version,
        "Unavailable or permission-denied /boot kernel inventory is never treated as healthy or complete.",
    ) {
        findings.push(finding);
        return;
    }

    let Some(count_ev) = latest_evidence(evidence, "boot.kernels.missing_initramfs_count") else {
        missing_keys.push("boot.kernels.missing_initramfs_count");
        return;
    };
    let Some(count) = count_ev.value.as_u64() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "missing_initramfs_malformed",
            "Missing initramfs count is malformed",
            "Expected an unsigned integer for 'boot.kernels.missing_initramfs_count'.",
            vec![count_ev.id],
            "Malformed initramfs evidence is treated as unknown.",
        ));
        return;
    };
    if count == 0 {
        return;
    }

    let mut ids = vec![count_ev.id];
    let mut missing_versions = Vec::new();
    if let Some(installed_ev) = latest_evidence(evidence, "boot.kernels.installed") {
        ids.push(installed_ev.id);
        if let Some(entries) = installed_ev.value.as_array() {
            for entry in entries {
                if entry.get("has_initramfs").and_then(Value::as_bool) == Some(false)
                    && let Some(ver) = entry.get("version").and_then(Value::as_str)
                {
                    missing_versions.push(ver.to_owned());
                }
            }
        }
    }

    let version_detail = if missing_versions.is_empty() {
        String::new()
    } else {
        format!(" Affected kernel(s): {}.", missing_versions.join(", "))
    };

    findings.push(detected_finding(
        context,
        rule_id,
        rule_version,
        "missing_initramfs",
        "Installed kernel missing an initramfs image",
        &format!(
            "Detected {count} installed kernel(s) without a matching initramfs image.{version_detail}"
        ),
        "A kernel without an initramfs image frequently fails to mount the root filesystem during boot.",
        Severity::High,
        Confidence::High,
        ids,
        vec![
            "Regenerating initramfs requires explicit approval, a verified backup, and preserving a working fallback kernel."
                .to_owned(),
        ],
    ));
}

fn check_driver_mismatches(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(count_ev) = latest_evidence(evidence, "boot.driver_mismatch_count") else {
        missing_keys.push("boot.driver_mismatch_count");
        return;
    };
    let Some(count) = count_ev.value.as_u64() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "driver_mismatch_malformed",
            "DKMS driver mismatch count is malformed",
            "Expected an unsigned integer for 'boot.driver_mismatch_count'.",
            vec![count_ev.id],
            "Malformed DKMS driver mismatch evidence is treated as unknown.",
        ));
        return;
    };
    if count == 0 {
        return;
    }

    let mut ids = vec![count_ev.id];
    let detail = if let Some(list_ev) = latest_evidence(evidence, "boot.driver_mismatches") {
        ids.push(list_ev.id);
        match parse_string_list(&list_ev.value) {
            Some(items) if !items.is_empty() => format!(" Mismatches: {}.", items.join(", ")),
            _ => String::new(),
        }
    } else {
        String::new()
    };

    findings.push(detected_finding(
        context,
        rule_id,
        rule_version,
        "driver_mismatch",
        "DKMS kernel driver mismatch detected",
        &format!(
            "Detected {count} DKMS module/driver mismatch(es) against the running kernel.{detail}"
        ),
        "Out-of-tree DKMS modules missing an installed build for the running kernel can cause missing hardware or display support.",
        Severity::Medium,
        Confidence::High,
        ids,
        vec![
            "Rebuilding DKMS modules requires explicit approval and post-action verification."
                .to_owned(),
        ],
    ));
}

fn check_kernel_taint(
    evidence: &[Evidence],
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    findings: &mut Vec<Finding>,
    missing_keys: &mut Vec<&'static str>,
) {
    let Some(taint_ev) = latest_evidence(evidence, "boot.kernel.taint_value") else {
        missing_keys.push("boot.kernel.taint_value");
        return;
    };
    let Some(taint_value) = taint_ev.value.as_u64() else {
        findings.push(scoped_unknown_finding(
            context,
            rule_id,
            rule_version,
            "kernel_taint_malformed",
            "Kernel taint value is malformed",
            "Expected an unsigned integer for 'boot.kernel.taint_value'.",
            vec![taint_ev.id],
            "Malformed kernel taint evidence is treated as unknown.",
        ));
        return;
    };
    if taint_value == 0 {
        return;
    }

    let mut ids = vec![taint_ev.id];
    let flags_detail = if let Some(flags_ev) = latest_evidence(evidence, "boot.kernel.taint_flags")
    {
        ids.push(flags_ev.id);
        match parse_string_list(&flags_ev.value) {
            Some(flags) if !flags.is_empty() => format!(" Flags: {}.", flags.join(", ")),
            _ => String::new(),
        }
    } else {
        String::new()
    };

    findings.push(detected_finding(
        context,
        rule_id,
        rule_version,
        "kernel_taint",
        "Running kernel has non-zero taint flags",
        &format!("Kernel taint bitmask is {taint_value}.{flags_detail}"),
        "The Linux kernel records taint flags for conditions such as proprietary or out-of-tree modules, firmware workarounds, or prior kernel warnings.",
        Severity::Info,
        Confidence::High,
        ids,
        vec![
            "Non-zero kernel taint flags are informational and do not by themselves prove a kernel or hardware failure."
                .to_owned(),
        ],
    ));
}

/// Warns when fewer than two distinct viable kernels with initramfs are available as a fallback.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelDowngradeSafetyRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for KernelDowngradeSafetyRule {
    fn id(&self) -> &str {
        "boot.kernel.downgrade_safety"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["boot.kernels.installed"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        if let Some(finding) = check_boot_kernels_status(
            evidence,
            context,
            self.id(),
            self.version(),
            "Unavailable or permission-denied /boot kernel inventory is never treated as having zero fallback kernels.",
        ) {
            return Ok(vec![finding]);
        }

        let Some(installed_ev) = latest_evidence(evidence, "boot.kernels.installed") else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing",
                "Fallback kernel availability could not be verified",
                "Evidence key 'boot.kernels.installed' was absent.",
                Vec::new(),
                "Missing kernel inventory is never treated as having a safe fallback kernel.",
            )]);
        };

        let Some(entries) = installed_ev.value.as_array() else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed",
                "Installed kernel inventory is malformed",
                "Expected 'boot.kernels.installed' to be an array of kernel records.",
                vec![installed_ev.id],
                "Malformed kernel inventory is treated as unknown.",
            )]);
        };

        let mut viable_versions = BTreeSet::new();
        for entry in entries {
            let Some(obj) = entry.as_object() else {
                return Ok(vec![scoped_unknown_finding(
                    context,
                    self.id(),
                    self.version(),
                    "malformed_entry",
                    "Installed kernel record is malformed",
                    "Expected each 'boot.kernels.installed' entry to be a JSON object.",
                    vec![installed_ev.id],
                    "Malformed kernel inventory entries are treated as unknown.",
                )]);
            };
            let (Some(version), Some(has_initramfs)) = (
                obj.get("version")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|v| !v.is_empty()),
                obj.get("has_initramfs").and_then(Value::as_bool),
            ) else {
                return Ok(vec![scoped_unknown_finding(
                    context,
                    self.id(),
                    self.version(),
                    "malformed_entry",
                    "Installed kernel record is incomplete",
                    "Expected non-empty string 'version' and boolean 'has_initramfs' in 'boot.kernels.installed'.",
                    vec![installed_ev.id],
                    "Incomplete kernel inventory entries are treated as unknown.",
                )]);
            };
            if has_initramfs {
                viable_versions.insert(version.to_owned());
            }
        }

        if viable_versions.len() >= 2 {
            return Ok(Vec::new());
        }

        let summary = match viable_versions.len() {
            0 => "Found 0 distinct viable kernels with an initramfs image; no fallback bootable kernel is available.".to_owned(),
            1 => {
                let only = viable_versions.iter().next().map_or("", String::as_str);
                format!(
                    "Found only 1 distinct viable kernel with an initramfs image ({only}); no fallback kernel is available if a kernel or driver change fails to boot."
                )
            }
            _ => unreachable!("checked viable_versions.len() >= 2 above"),
        };

        Ok(vec![detected_finding(
            context,
            self.id(),
            self.version(),
            "insufficient_fallback_kernels",
            "No fallback viable kernel available for safe kernel changes",
            &summary,
            "At least two distinct kernels with valid initramfs images are needed before removing, downgrading, or rebuilding the active kernel.",
            Severity::Medium,
            Confidence::High,
            vec![installed_ev.id],
            vec![
                "Do not remove or downgrade the sole viable kernel without a verified backup and live recovery media."
                    .to_owned(),
            ],
        )])
    }
}

/// Confirms read-only diagnostics performed no bootloader writes and states write-guard requirements.
#[derive(Debug, Clone, Copy, Default)]
pub struct BootloaderWriteSafetyRule;

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for BootloaderWriteSafetyRule {
    fn id(&self) -> &str {
        "boot.bootloader.write_guard"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["boot.bootloader_write_performed"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let Some(ev) = latest_evidence(evidence, "boot.bootloader_write_performed") else {
            return Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "missing",
                "Bootloader write-guard status could not be verified",
                "Evidence key 'boot.bootloader_write_performed' was absent; read-only diagnostics cannot confirm whether bootloader writes occurred.",
                Vec::new(),
                "Any bootloader modification requires a verified backup, typed confirmation, and recovery guidance.",
            )]);
        };

        match ev.value.as_bool() {
            Some(false) => Ok(vec![detected_finding(
                context,
                self.id(),
                self.version(),
                "no_writes_performed",
                "Bootloader write guard active: no bootloader writes performed",
                "Read-only kernel and boot inspection confirmed that no bootloader writes were performed.",
                "Bootloader changes are blocked during diagnostic scans; any future bootloader change requires a verified backup, typed confirmation, and recovery guidance.",
                Severity::Info,
                Confidence::High,
                vec![ev.id],
                vec![
                    "Any bootloader modification requires a verified backup, typed confirmation, and recovery guidance."
                        .to_owned(),
                ],
            )]),
            Some(true) => Ok(vec![detected_finding(
                context,
                self.id(),
                self.version(),
                "unexpected_write",
                "Unexpected bootloader write flag reported",
                "Evidence reported 'boot.bootloader_write_performed = true', violating the read-only bootloader write guard.",
                "Diagnostic scans must never perform bootloader writes. Inspect bootloader configuration and prepare recovery media before rebooting.",
                Severity::High,
                Confidence::High,
                vec![ev.id],
                vec![
                    "Any bootloader modification requires a verified backup, typed confirmation, and recovery guidance."
                        .to_owned(),
                ],
            )]),
            None => Ok(vec![scoped_unknown_finding(
                context,
                self.id(),
                self.version(),
                "malformed",
                "Bootloader write-guard indicator is malformed",
                "Expected a boolean for 'boot.bootloader_write_performed'.",
                vec![ev.id],
                "Any bootloader modification requires a verified backup, typed confirmation, and recovery guidance.",
            )]),
        }
    }
}
