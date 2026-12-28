//! Unit tests for deterministic Phase 2 core honesty and safety rules (`ld-rules::core_rules`).

use ld_domain::{
    Confidence, DiagnosticCategory, Evidence, EvidenceId, EvidenceSource, FindingStatus,
    RedactionLevel, ResultStatus, ScanId, Severity, UnixMillis,
};
use ld_rules::{
    AudioNotVerifiedRule, DiagnosticRule, DisabledServiceNotFailureRule, GpuDriverRule,
    MemorySnapshotDisclaimerRule, MountedFilesystemRepairRefusalRule, PackageHealthRule,
    RuleContext, StorageHealthRule, core_rules_for_category,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn evidence(scan_id: ScanId, key: &str, value: Value, observed_at: i64) -> Evidence {
    Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "test".to_owned(),
        key: key.to_owned(),
        value,
        unit: None,
        observed_at: UnixMillis(observed_at),
        source: EvidenceSource::Procfs,
        redaction: RedactionLevel::Public,
    }
}

fn ctx(scan_id: ScanId, now: i64) -> RuleContext {
    RuleContext {
        scan_id,
        now: UnixMillis(now),
        platform_id: "ubuntu".to_owned(),
    }
}

fn clean_apt_evidence(scan_id: ScanId, now: i64) -> Vec<Evidence> {
    vec![
        evidence(scan_id, "package.adapter_supported", json!(true), now),
        evidence(
            scan_id,
            "package.interrupted_transactions",
            json!(false),
            now,
        ),
        evidence(scan_id, "package.broken_packages", json!([]), now),
        evidence(scan_id, "package.unmet_dependencies", json!([]), now),
        evidence(scan_id, "package.signature_errors", json!([]), now),
        evidence(
            scan_id,
            "package.stale_metadata_detected",
            json!(false),
            now,
        ),
    ]
}

fn finding_text(finding: &ld_domain::Finding) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        finding.title,
        finding.summary,
        finding.explanation,
        finding.limitations.join("\n")
    )
    .to_ascii_lowercase()
}

#[tokio::test]
async fn memory_snapshot_disclaimer_rule_never_claims_physical_ram_health() {
    let rule = MemorySnapshotDisclaimerRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    let ev = evidence(
        scan_id,
        "memory.physical_ram_health_proven",
        json!(false),
        now - 1_000,
    );
    let ev_id = ev.id;
    let findings = rule.evaluate(&[ev], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "system.memory.snapshot_disclaimer");
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(findings[0].result, ResultStatus::Unknown);
    assert_eq!(findings[0].status, FindingStatus::UnableToVerify);
    assert_eq!(findings[0].evidence_ids, vec![ev_id]);
    let text = finding_text(&findings[0]);
    assert!(
        text.contains("software memory snapshot") && text.contains("physical ram health"),
        "expected explicit disclaimer in finding text: {text}"
    );

    // Missing evidence -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].severity, Severity::Info);
    assert_eq!(missing[0].result, ResultStatus::Unknown);
    assert_eq!(missing[0].confidence, Confidence::Low);

    // Stale (> 5s) -> Unknown with disclaimer preserved
    let stale = rule
        .evaluate(
            &[evidence(
                scan_id,
                "memory.physical_ram_health_proven",
                json!(false),
                now - 10_000,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].result, ResultStatus::Unknown);
    assert!(finding_text(&stale[0]).contains("physical ram health"));

    // Unexpected true value is still not accepted as physical RAM proof
    let unexpected = rule
        .evaluate(
            &[evidence(
                scan_id,
                "memory.physical_ram_health_proven",
                json!(true),
                now - 1_000,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(unexpected.len(), 1);
    assert_eq!(unexpected[0].result, ResultStatus::Unknown);
}

#[tokio::test]
async fn audio_not_verified_rule_emits_honesty_limitation() {
    let rule = AudioNotVerifiedRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    let ev = evidence(scan_id, "audio.audible_output_verified", json!(false), now);
    let ev_id = ev.id;
    let findings = rule.evaluate(&[ev], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "audio.output.unverified");
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(findings[0].result, ResultStatus::Unknown);
    assert_eq!(findings[0].status, FindingStatus::UnableToVerify);
    assert_eq!(findings[0].evidence_ids, vec![ev_id]);
    let text = finding_text(&findings[0]);
    assert!(
        text.contains("unverified")
            && text.contains("active")
            && text.contains("user confirmation"),
        "expected unverified active test/user confirmation wording: {text}"
    );

    // Missing -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);

    // Explicitly verified -> no findings
    let verified = rule
        .evaluate(
            &[evidence(
                scan_id,
                "audio.audible_output_verified",
                json!(true),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(verified.is_empty());
}

#[tokio::test]
async fn mounted_filesystem_repair_refusal_rule_blocks_online_repair_safely() {
    let rule = MountedFilesystemRepairRefusalRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    // Non-empty readonly_mounts -> refusal finding without destructive wording
    let ro_ev = evidence(
        scan_id,
        "storage.readonly_mounts",
        json!(["/", "/data"]),
        now,
    );
    let ro_id = ro_ev.id;
    let ro_findings = rule.evaluate(&[ro_ev], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(ro_findings.len(), 1);
    assert_eq!(ro_findings[0].rule_id, "storage.fs.mounted_repair_refused");
    assert_eq!(ro_findings[0].result, ResultStatus::Detected);
    assert_eq!(ro_findings[0].severity, Severity::High);
    assert_eq!(ro_findings[0].evidence_ids, vec![ro_id]);
    let ro_text = finding_text(&ro_findings[0]);
    assert!(ro_text.contains("refused") && ro_text.contains("backup") && ro_text.contains("image"));
    for forbidden in ["format", "repartition", "discard", "delete"] {
        assert!(
            !ro_text.contains(forbidden),
            "refusal finding must not mention '{forbidden}': {ro_text}"
        );
    }

    // Explicit repair_requested_on_mounted trigger -> refusal finding
    let req_ev = evidence(
        scan_id,
        "storage.repair_requested_on_mounted",
        json!(true),
        now,
    );
    let req_findings = rule
        .evaluate(
            &[
                evidence(scan_id, "storage.readonly_mounts", json!([]), now),
                req_ev,
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(req_findings.len(), 1);
    assert_eq!(req_findings[0].result, ResultStatus::Detected);
    let req_text = finding_text(&req_findings[0]);
    assert!(req_text.contains("refused") && req_text.contains("backup"));
    for forbidden in ["format", "repartition", "discard", "delete"] {
        assert!(
            !req_text.contains(forbidden),
            "refusal finding must not mention '{forbidden}': {req_text}"
        );
    }

    // Empty readonly_mounts and no request -> zero findings
    let clean = rule
        .evaluate(
            &[evidence(scan_id, "storage.readonly_mounts", json!([]), now)],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(clean.is_empty());

    // Missing mount evidence -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);

    // Malformed repair_requested_on_mounted with empty mounts -> Unknown
    let malformed = rule
        .evaluate(
            &[
                evidence(scan_id, "storage.readonly_mounts", json!([]), now),
                evidence(
                    scan_id,
                    "storage.repair_requested_on_mounted",
                    json!("yes"),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(malformed.len(), 1);
    assert_eq!(malformed[0].result, ResultStatus::Unknown);
}

#[tokio::test]
async fn disabled_service_not_failure_rule_ignores_disabled_units() {
    let rule = DisabledServiceNotFailureRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    // Disabled unit + empty failed_units -> zero findings
    let clean = rule
        .evaluate(
            &[
                evidence(
                    scan_id,
                    "service.disabled_units",
                    json!(["cups.service"]),
                    now,
                ),
                evidence(scan_id, "service.failed_units", json!([]), now),
                evidence(
                    scan_id,
                    "service.failed_units_status",
                    json!("available"),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(clean.is_empty());

    // Failed unit + disabled unit -> references only foo.service, never cups.service
    let failed_ev = evidence(scan_id, "service.failed_units", json!(["foo.service"]), now);
    let failed_id = failed_ev.id;
    let findings = rule
        .evaluate(
            &[
                evidence(
                    scan_id,
                    "service.disabled_units",
                    json!(["cups.service"]),
                    now,
                ),
                failed_ev,
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "services.systemd.failed_units");
    assert_eq!(findings[0].result, ResultStatus::Detected);
    assert_eq!(findings[0].evidence_ids, vec![failed_id]);
    let text = finding_text(&findings[0]);
    assert!(text.contains("foo.service"));
    assert!(!text.contains("cups.service"));

    // Missing service.failed_units -> Unknown
    let missing = rule
        .evaluate(
            &[
                evidence(
                    scan_id,
                    "service.disabled_units",
                    json!(["cups.service"]),
                    now,
                ),
                evidence(
                    scan_id,
                    "service.failed_units_status",
                    json!("permission_denied"),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);
    assert!(finding_text(&missing[0]).contains("permission_denied"));
}

#[tokio::test]
async fn package_health_rule_handles_unsupported_faults_stale_and_clean() {
    let rule = PackageHealthRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    // Unsupported distro -> Unknown (never healthy)
    let unsupported = rule
        .evaluate(
            &[
                evidence(scan_id, "package.adapter_supported", json!(false), now),
                evidence(scan_id, "package.status", json!("unsupported"), now),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(unsupported.len(), 1);
    assert_eq!(unsupported[0].rule_id, "packages.apt.health");
    assert_eq!(unsupported[0].result, ResultStatus::Unknown);

    // Clean fresh APT evidence -> zero findings
    let clean = rule
        .evaluate(&clean_apt_evidence(scan_id, now), &ctx(scan_id, now))
        .await
        .unwrap();
    assert!(clean.is_empty());

    // All faults + stale metadata -> distinct Detected findings with unique deduplication keys
    let all_faults = vec![
        evidence(scan_id, "package.adapter_supported", json!(true), now),
        evidence(
            scan_id,
            "package.interrupted_transactions",
            json!(true),
            now,
        ),
        evidence(scan_id, "package.broken_packages", json!(["nginx"]), now),
        evidence(
            scan_id,
            "package.unmet_dependencies",
            json!(["foo depends bar"]),
            now,
        ),
        evidence(
            scan_id,
            "package.signature_errors",
            json!(["NO_PUBKEY ABC123"]),
            now,
        ),
        evidence(scan_id, "package.stale_metadata_detected", json!(true), now),
    ];
    let fault_findings = rule
        .evaluate(&all_faults, &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(fault_findings.len(), 5);
    assert!(
        fault_findings
            .iter()
            .all(|f| f.result == ResultStatus::Detected)
    );
    let keys: BTreeSet<&str> = fault_findings
        .iter()
        .map(|f| f.deduplication_key.as_str())
        .collect();
    assert_eq!(keys.len(), 5, "each package fault needs a unique dedup key");

    let stale_finding = fault_findings
        .iter()
        .find(|f| finding_text(f).contains("stale"))
        .expect("expected stale metadata finding");
    assert!(matches!(
        stale_finding.severity,
        Severity::Low | Severity::Medium
    ));

    // Unavailable stale metadata with otherwise clean APT evidence -> Unknown (never healthy)
    let mut partial = clean_apt_evidence(scan_id, now);
    partial.retain(|ev| ev.key != "package.stale_metadata_detected");
    partial.push(evidence(
        scan_id,
        "package.stale_metadata_detected",
        json!("unavailable"),
        now,
    ));
    let unknown_meta = rule.evaluate(&partial, &ctx(scan_id, now)).await.unwrap();
    assert_eq!(unknown_meta.len(), 1);
    assert_eq!(unknown_meta[0].result, ResultStatus::Unknown);

    // Missing adapter_supported -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);
}

#[tokio::test]
async fn package_health_rule_surfaces_partial_evidence_and_probe_blind_spots() {
    let rule = PackageHealthRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    // Partial fault (broken_packages set, signature_errors missing) -> BOTH Detected and Unknown
    let mut partial_fault = clean_apt_evidence(scan_id, now);
    partial_fault
        .retain(|ev| ev.key != "package.broken_packages" && ev.key != "package.signature_errors");
    partial_fault.push(evidence(
        scan_id,
        "package.broken_packages",
        json!(["nginx"]),
        now,
    ));
    let partial_findings = rule
        .evaluate(&partial_fault, &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(partial_findings.len(), 2);
    assert!(
        partial_findings
            .iter()
            .any(|f| f.result == ResultStatus::Detected && finding_text(f).contains("nginx"))
    );
    assert!(
        partial_findings
            .iter()
            .any(|f| f.result == ResultStatus::Unknown
                && finding_text(f).contains("package.signature_errors"))
    );

    // Probe blind spots with empty package lists -> Unknown per non-ok probe
    let mut probe_blind = clean_apt_evidence(scan_id, now);
    probe_blind.push(evidence(
        scan_id,
        "package.probe_statuses",
        json!([
            { "probe_id": "dpkg.audit", "status": "permission_denied", "exit_code": null, "tool_version": null, "reason": "denied" },
            { "probe_id": "dpkg_query.status", "status": "tool_missing", "exit_code": null, "tool_version": null, "reason": null },
            { "probe_id": "apt_cache.policy", "status": "timed_out", "exit_code": null, "tool_version": null, "reason": null },
            { "probe_id": "apt_get.check", "status": "failed", "exit_code": null, "tool_version": null, "reason": "spawn failed" }
        ]),
        now,
    ));
    let probe_findings = rule
        .evaluate(&probe_blind, &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(probe_findings.len(), 4);
    assert!(
        probe_findings
            .iter()
            .all(|f| f.result == ResultStatus::Unknown)
    );
    let probe_keys: BTreeSet<&str> = probe_findings
        .iter()
        .map(|f| f.deduplication_key.as_str())
        .collect();
    assert_eq!(probe_keys.len(), 4);

    // Expected apt_get.check non_zero_exit when unmet_dependencies are parsed is not duplicated
    let mut expected_nonzero = clean_apt_evidence(scan_id, now);
    expected_nonzero.retain(|ev| ev.key != "package.unmet_dependencies");
    expected_nonzero.push(evidence(
        scan_id,
        "package.unmet_dependencies",
        json!(["foo depends bar"]),
        now,
    ));
    expected_nonzero.push(evidence(
        scan_id,
        "package.probe_statuses",
        json!([
            { "probe_id": "dpkg.audit", "status": "ok", "exit_code": 0, "tool_version": null, "reason": null },
            { "probe_id": "apt_get.check", "status": "non_zero_exit", "exit_code": 100, "tool_version": null, "reason": null }
        ]),
        now,
    ));
    let nonzero_findings = rule
        .evaluate(&expected_nonzero, &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(nonzero_findings.len(), 1);
    assert_eq!(nonzero_findings[0].result, ResultStatus::Detected);
}

#[tokio::test]
async fn storage_health_rule_preserves_unknown_for_missing_permission_and_tool() {
    let rule = StorageHealthRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    for status in [
        "permission_denied",
        "tool_missing",
        "timed_out",
        "failed",
        "not_detected",
    ] {
        let findings = rule
            .evaluate(
                &[evidence(
                    scan_id,
                    "storage.smart_status",
                    json!(status),
                    now,
                )],
                &ctx(scan_id, now),
            )
            .await
            .unwrap();
        assert_eq!(findings.len(), 1, "expected Unknown for {status}");
        assert_eq!(findings[0].rule_id, "storage.health.summary");
        assert_eq!(findings[0].result, ResultStatus::Unknown);
        assert_ne!(findings[0].severity, Severity::High);
    }

    // Hardware failure -> High Detected
    let fail_ev = evidence(
        scan_id,
        "storage.smart_status",
        json!("hardware_failure"),
        now,
    );
    let fail_id = fail_ev.id;
    let failed = rule.evaluate(&[fail_ev], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].result, ResultStatus::Detected);
    assert_eq!(failed[0].severity, Severity::High);
    assert_eq!(failed[0].evidence_ids, vec![fail_id]);

    // Available -> no findings
    let healthy = rule
        .evaluate(
            &[evidence(
                scan_id,
                "storage.smart_status",
                json!("available"),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(healthy.is_empty());

    // Aggregate available with unverified secondary drive -> Unknown for nvme0n1
    let secondary_denied = rule
        .evaluate(
            &[
                evidence(scan_id, "storage.smart_status", json!("available"), now),
                evidence(
                    scan_id,
                    "storage.smart_devices",
                    json!([
                        { "device": "sda", "status": "available" },
                        { "device": "nvme0n1", "status": "permission_denied" }
                    ]),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(secondary_denied.len(), 1);
    assert_eq!(secondary_denied[0].result, ResultStatus::Unknown);
    let sec_text = finding_text(&secondary_denied[0]);
    assert!(sec_text.contains("nvme0n1") && sec_text.contains("permission_denied"));

    // Aggregate available with per-device hardware_failure -> High Detected for sdb
    let secondary_fail = rule
        .evaluate(
            &[
                evidence(scan_id, "storage.smart_status", json!("available"), now),
                evidence(
                    scan_id,
                    "storage.smart_devices",
                    json!([
                        { "device": "sda", "status": "available" },
                        { "device": "sdb", "status": "hardware_failure" }
                    ]),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(secondary_fail.len(), 1);
    assert_eq!(secondary_fail[0].result, ResultStatus::Detected);
    assert_eq!(secondary_fail[0].severity, Severity::High);
    assert!(finding_text(&secondary_fail[0]).contains("sdb"));

    // Missing -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);
}

#[tokio::test]
async fn gpu_driver_rule_requires_approval_and_recovery_limitations() {
    let rule = GpuDriverRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    // Unbound card with healthy probes -> Detected with approval + recovery limitations
    let unbound_ev = evidence(scan_id, "gpu.unbound_card_count", json!(1), now);
    let unbound_id = unbound_ev.id;
    let unbound = rule
        .evaluate(
            &[
                unbound_ev,
                evidence(scan_id, "gpu.drivers_bound", json!(["i915"]), now),
                evidence(scan_id, "gpu.vulkan_available", json!(true), now),
                evidence(scan_id, "gpu.opengl_available", json!(true), now),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(unbound.len(), 1);
    assert_eq!(unbound[0].rule_id, "gpu.driver.status");
    assert_eq!(unbound[0].result, ResultStatus::Detected);
    assert!(unbound[0].evidence_ids.contains(&unbound_id));
    let lims = unbound[0].limitations.join(" ").to_ascii_lowercase();
    assert!(
        lims.contains("approval") && lims.contains("recovery"),
        "expected approval + recovery limitations: {lims}"
    );

    // Unbound card with missing vulkan/opengl probes -> BOTH Detected and incomplete_evidence Unknown
    let unbound_incomplete = rule
        .evaluate(
            &[evidence(scan_id, "gpu.unbound_card_count", json!(1), now)],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(unbound_incomplete.len(), 2);
    assert!(
        unbound_incomplete
            .iter()
            .any(|f| f.result == ResultStatus::Detected && finding_text(f).contains("unbound"))
    );
    assert!(unbound_incomplete.iter().any(|f| {
        f.result == ResultStatus::Unknown
            && finding_text(f).contains("gpu.vulkan_available")
            && finding_text(f).contains("gpu.opengl_available")
    }));

    // vulkan_available == "tool_missing" -> Unknown (never healthy)
    let vulkan_unknown = rule
        .evaluate(
            &[
                evidence(scan_id, "gpu.unbound_card_count", json!(0), now),
                evidence(scan_id, "gpu.vulkan_available", json!("tool_missing"), now),
                evidence(scan_id, "gpu.opengl_available", json!(true), now),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(vulkan_unknown.len(), 1);
    assert_eq!(vulkan_unknown[0].result, ResultStatus::Unknown);

    // Both unbound and vulkan/opengl tool_missing emit distinct findings with unique dedup keys
    let combined = rule
        .evaluate(
            &[
                evidence(scan_id, "gpu.unbound_card_count", json!(1), now),
                evidence(scan_id, "gpu.vulkan_available", json!("tool_missing"), now),
                evidence(scan_id, "gpu.opengl_available", json!(false), now),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(combined.len(), 3);
    let keys: BTreeSet<&str> = combined
        .iter()
        .map(|f| f.deduplication_key.as_str())
        .collect();
    assert_eq!(keys.len(), 3);

    // Clean GPU evidence -> no findings
    let clean = rule
        .evaluate(
            &[
                evidence(scan_id, "gpu.unbound_card_count", json!(0), now),
                evidence(scan_id, "gpu.vulkan_available", json!(true), now),
                evidence(scan_id, "gpu.opengl_available", json!(true), now),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(clean.is_empty());

    // Partial clean (missing probes) -> Unknown
    let partial = rule
        .evaluate(
            &[evidence(scan_id, "gpu.unbound_card_count", json!(0), now)],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(partial.len(), 1);
    assert_eq!(partial[0].result, ResultStatus::Unknown);
}

#[test]
fn core_rules_for_category_maps_expected_categories_and_unique_rule_ids() {
    let mut ids = BTreeSet::new();
    for (category, expected_count) in [
        (DiagnosticCategory::CpuMemory, 1),
        (DiagnosticCategory::Audio, 1),
        (DiagnosticCategory::Storage, 2),
        (DiagnosticCategory::Services, 1),
        (DiagnosticCategory::Packages, 1),
        (DiagnosticCategory::GpuDisplay, 1),
        (DiagnosticCategory::Network, 0),
    ] {
        let rules = core_rules_for_category(category);
        assert_eq!(rules.len(), expected_count, "category {category:?}");
        for rule in rules {
            assert!(ids.insert(rule.id().to_owned()));
        }
    }
    assert_eq!(ids.len(), 7);
}
