//! Contract tests verifying canonical ADR-009 serialization, redaction, and invariants.

use ld_domain::{
    AppError, Availability, Confidence, DeviceClass, DiagnosticCategory, ErrorCode, EvidenceSource,
    FindingStatus, InitSystem, PackageManagerKind, RedactionLevel, RepairApproval, RepairPlanId,
    RepairRisk, RepairStepId, RepairStepState, RepairTransactionState, ResultStatus, ReviewStatus,
    ScanRequest, ScanStatus, Severity, UnixMillis,
};

#[test]
fn canonical_enums_serialize_to_expected_wire_values() {
    assert_eq!(
        serde_json::to_string(&Severity::Critical).unwrap(),
        "\"critical\""
    );
    assert_eq!(
        serde_json::to_string(&Confidence::High).unwrap(),
        "\"high\""
    );
    assert_eq!(
        serde_json::to_string(&FindingStatus::UnableToVerify).unwrap(),
        "\"unable_to_verify\""
    );
    assert_eq!(
        serde_json::to_string(&FindingStatus::Stale).unwrap(),
        "\"stale\""
    );
    assert_eq!(
        serde_json::to_string(&ResultStatus::NotDetected).unwrap(),
        "\"not_detected\""
    );
    assert_eq!(
        serde_json::to_string(&Availability::PermissionDenied).unwrap(),
        "\"permission_denied\""
    );
    assert_eq!(
        serde_json::to_string(&ScanStatus::Partial).unwrap(),
        "\"partial\""
    );
    assert_eq!(
        serde_json::to_string(&RepairRisk::Informational).unwrap(),
        "\"informational\""
    );
    assert_eq!(
        serde_json::to_string(&ReviewStatus::MaintainerReview).unwrap(),
        "\"maintainer_review\""
    );
    assert_eq!(
        serde_json::to_string(&RepairTransactionState::NeedsRecovery).unwrap(),
        "\"needs_recovery\""
    );
    assert_eq!(
        serde_json::to_string(&RepairTransactionState::NeedsManualIntervention).unwrap(),
        "\"needs_manual_intervention\""
    );
    assert_eq!(
        serde_json::to_string(&RepairStepState::RollingBack).unwrap(),
        "\"rolling_back\""
    );
    assert_eq!(
        serde_json::to_string(&InitSystem::OpenRc).unwrap(),
        "\"open_rc\""
    );
    assert_eq!(
        serde_json::to_string(&PackageManagerKind::AppImage).unwrap(),
        "\"app_image\""
    );
    assert_eq!(
        serde_json::to_string(&PackageManagerKind::Nix).unwrap(),
        "\"nix\""
    );
    assert_eq!(
        serde_json::to_string(&PackageManagerKind::Portage).unwrap(),
        "\"portage\""
    );
    assert_eq!(
        serde_json::to_string(&DeviceClass::Bluetooth).unwrap(),
        "\"bluetooth\""
    );
    assert_eq!(
        serde_json::to_string(&EvidenceSource::PackageDb).unwrap(),
        "\"package_db\""
    );
    assert_eq!(
        serde_json::to_string(&RedactionLevel::LocalOnly).unwrap(),
        "\"local_only\""
    );
    assert_eq!(
        serde_json::to_string(&DiagnosticCategory::BootKernel).unwrap(),
        "\"boot_kernel\""
    );
    assert_eq!(
        serde_json::to_string(&ErrorCode::PackageManagerLocked).unwrap(),
        "\"PACKAGE_MANAGER_LOCKED\""
    );
    assert_eq!(
        serde_json::to_string(&ErrorCode::AuthorizationExpired).unwrap(),
        "\"AUTHORIZATION_EXPIRED\""
    );
}

#[test]
fn unknown_enum_variants_fail_closed() {
    assert!(serde_json::from_str::<RepairRisk>("\"shell_exec\"").is_err());
    assert!(serde_json::from_str::<ErrorCode>("\"UNKNOWN_CUSTOM\"").is_err());
    assert!(serde_json::from_str::<RepairTransactionState>("\"completed_magic\"").is_err());
}

#[test]
fn repair_approval_redacts_authorization_token_in_debug() {
    let secret = "cap_token_super_secret_12345";
    let approval = RepairApproval {
        plan_id: RepairPlanId::new(),
        approved_step_ids: vec![RepairStepId::new()],
        typed_confirmation: None,
        authorization_token: secret.to_owned(),
    };
    let debug = format!("{approval:?}");
    assert!(!debug.contains(secret));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn unix_millis_and_app_error_round_trip() {
    let ts = UnixMillis(1_766_877_600_000);
    let ts_json = serde_json::to_string(&ts).unwrap();
    assert_eq!(ts_json, "1766877600000");
    assert_eq!(serde_json::from_str::<UnixMillis>(&ts_json).unwrap(), ts);

    let err = AppError {
        code: ErrorCode::PackageManagerLocked,
        message: "Another package manager transaction is active.".to_owned(),
        retryable: true,
        user_action: Some("Wait for the other transaction to finish, then retry.".to_owned()),
        correlation_id: "op_test_001".to_owned(),
        details: None,
    };
    let round_tripped: AppError =
        serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
    assert_eq!(round_tripped, err);
}

#[test]
fn repair_risk_ordering_is_monotonic() {
    assert!(RepairRisk::Informational < RepairRisk::Low);
    assert!(RepairRisk::Low < RepairRisk::Medium);
    assert!(RepairRisk::Medium < RepairRisk::High);
    assert!(RepairRisk::High < RepairRisk::Critical);
}

#[test]
fn scan_request_defaults_allow_network_probes_to_false() {
    let legacy_json = r#"{
        "profile_id": null,
        "scope": { "categories": ["network"], "device_ids": [] },
        "requested_collectors": [],
        "timeout_ms": 5000,
        "include_sensitive_local_evidence": false
    }"#;
    let request: ScanRequest = serde_json::from_str(legacy_json).unwrap();
    assert!(!request.allow_network_probes);
}
