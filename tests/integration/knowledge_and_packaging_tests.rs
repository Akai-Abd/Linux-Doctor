//! Integration tests for `ld-knowledge`, consent-gated redacted uploads, signature verification,
//! HTTPS transport boundaries, offline resilience, cache expiry, distro packaging, and release CI.

use async_trait::async_trait;
use ld_config::AppConfig;
use ld_domain::{
    AppError, Confidence, ErrorCode, Evidence, EvidenceId, EvidenceSource, Finding, FindingId,
    FindingStatus, RedactionLevel, RepairRisk, ResultStatus, ReviewStatus, ScanId, ScanStatus,
    ScanSummary, Severity, UnixMillis,
};
use ld_knowledge::{
    API_VERSION, ApiMeta, ApiResponse, ConsentReceipt, ContentSignature, ContentTrustStore,
    DEFAULT_MAX_BODY_BYTES, DenyAllSignatureVerifier, DeprecationNotice, DiagnosticReportPayload,
    DiagnosticReportResponse, FeedbackRequest, FeedbackResponse, HealthStatus, HttpMethod,
    InMemoryKnowledgeCache, KnowledgeArticle, KnowledgeCacheStore, KnowledgeClient,
    KnowledgeClientConfig, KnowledgeSearchItem, KnowledgeSearchRequest, KnowledgeSearchResponse,
    KnowledgeTransport, OfflineTransport, PROTOCOL_VERSION, PlatformQuery, PlaybookIndexEntry,
    PlaybookIndexResponse, ReportPlatform, SignatureVerifier, SignedPlaybookEnvelope,
    TransportRequest, TransportResponse, TrustedKey, canonical_playbook_digest, sha256_hex,
    validate_api_id, validate_transport_request,
};
use ld_reporting::build_redacted_report;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Mutex;

const NOW: UnixMillis = UnixMillis(1_760_000_000_000);
const VALID_PLAYBOOK_YAML: &str = "\
id: audio.restart_pipewire_user_service
version: 1.0.0
title: Restart PipeWire user service
description: Restarts PipeWire after inspection.
risk: low
requires_reboot: false
operations:
  - id: inspect_pipewire
    operation_id: systemd.user_service.inspect
    arguments:
      service_name: pipewire
";

struct TestOnlySignatureVerifier;

impl SignatureVerifier for TestOnlySignatureVerifier {
    fn verify(
        &self,
        key: &TrustedKey,
        content_hash_hex: &str,
        signature: &ContentSignature,
    ) -> Result<(), AppError> {
        let expected = format!("test-sig:{}:{content_hash_hex}", key.key_id);
        if signature.signature_b64 == expected {
            Ok(())
        } else {
            Err(AppError {
                code: ErrorCode::PlaybookInvalid,
                message: "Signature verification failed.".to_owned(),
                retryable: false,
                user_action: None,
                correlation_id: "test-verify".to_owned(),
                details: None,
            })
        }
    }
}

enum MockBody {
    JsonTemplate(u16, serde_json::Value),
    Raw(Result<TransportResponse, AppError>),
}

#[derive(Clone, Default)]
struct MockTransport {
    routes: Arc<Mutex<HashMap<String, MockBody>>>,
    calls: Arc<AtomicUsize>,
    last_request: Arc<Mutex<Option<TransportRequest>>>,
}

impl MockTransport {
    async fn set_json<T: serde::Serialize>(&self, key: &str, status: u16, data: &T) {
        let envelope = json!({
            "data": data,
            "meta": {
                "request_id": "",
                "api_version": API_VERSION,
                "protocol_version": PROTOCOL_VERSION,
            },
            "error": Value::Null,
        });
        self.routes
            .lock()
            .await
            .insert(key.to_owned(), MockBody::JsonTemplate(status, envelope));
    }

    async fn set_raw(&self, key: &str, result: Result<TransportResponse, AppError>) {
        self.routes
            .lock()
            .await
            .insert(key.to_owned(), MockBody::Raw(result));
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    async fn last_req(&self) -> Option<TransportRequest> {
        self.last_request.lock().await.clone()
    }
}

#[async_trait]
impl KnowledgeTransport for MockTransport {
    async fn execute(&self, request: TransportRequest) -> Result<TransportResponse, AppError> {
        validate_transport_request(&request)?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        let key = format!("{} {}", request.method.as_str(), request.path);
        let req_id = request
            .headers
            .get("X-Request-Id")
            .cloned()
            .unwrap_or_default();
        *self.last_request.lock().await = Some(request);
        match self.routes.lock().await.remove(&key) {
            Some(MockBody::JsonTemplate(status, mut envelope)) => {
                if let Some(meta) = envelope["meta"].as_object_mut() {
                    meta.insert("request_id".to_owned(), Value::String(req_id));
                }
                let body = serde_json::to_vec(&envelope).expect("serialize envelope");
                Ok(TransportResponse {
                    status,
                    body,
                    headers: HashMap::new(),
                })
            }
            Some(MockBody::Raw(result)) => result,
            None => Err(AppError {
                code: ErrorCode::RemoteServiceUnavailable,
                message: format!("No mock route for {key}"),
                retryable: true,
                user_action: None,
                correlation_id: "mock".to_owned(),
                details: None,
            }),
        }
    }
}

fn sample_trust_store() -> ContentTrustStore {
    let mut store = ContentTrustStore::new();
    store
        .add_key(TrustedKey {
            key_id: "release-key-2026".to_owned(),
            algorithm: "ed25519".to_owned(),
            public_key_bytes: vec![1_u8; 32],
            not_before: UnixMillis(1_700_000_000_000),
            not_after: Some(UnixMillis(1_900_000_000_000)),
            revoked: false,
        })
        .expect("valid sample trust store key");
    store
}

fn sample_signed_playbook(yaml: &str, review_status: ReviewStatus) -> SignedPlaybookEnvelope {
    let hash = sha256_hex(yaml.as_bytes());
    let mut envelope = SignedPlaybookEnvelope {
        id: "audio.restart_pipewire_user_service".to_owned(),
        version: "1.0.0".to_owned(),
        content_yaml: yaml.to_owned(),
        content_hash: hash,
        review_status,
        deprecation: None,
        risk: RepairRisk::Low,
        compatible_platforms: vec!["fedora".to_owned(), "ubuntu".to_owned()],
        signature: ContentSignature {
            algorithm: "ed25519".to_owned(),
            key_id: "release-key-2026".to_owned(),
            signature_b64: String::new(),
            signed_at: UnixMillis(1_750_000_000_000),
            expires_at: Some(UnixMillis(1_850_000_000_000)),
        },
        fetched_at: NOW,
        expires_at: Some(UnixMillis(NOW.0 + 3_600_000)),
    };
    let signing_digest = canonical_playbook_digest(&envelope);
    envelope.signature.signature_b64 = format!("test-sig:release-key-2026:{signing_digest}");
    envelope
}

#[allow(clippy::too_many_lines)]
fn sample_preview_with_sensitive_data() -> ld_reporting::ReportPreview {
    let scan_id = ScanId::new();
    let summary = ScanSummary {
        id: scan_id,
        status: ScanStatus::Completed,
        started_at: NOW,
        completed_at: Some(NOW),
        collectors_total: 2,
        collectors_completed: 2,
        findings_total: 1,
        errors_total: 0,
    };

    let safe_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "services".to_owned(),
        key: "service.user.pipewire.active".to_owned(),
        value: json!(false),
        unit: None,
        observed_at: NOW,
        source: EvidenceSource::Dbus,
        redaction: RedactionLevel::Public,
    };
    let safe_text_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "audio".to_owned(),
        key: "audio.alsa.card_note".to_owned(),
        value: json!(
            "path /home/alice/.config ip 192.168.1.10 mac aa:bb:cc:dd:ee:ff token=secret123"
        ),
        unit: None,
        observed_at: NOW,
        source: EvidenceSource::Sysfs,
        redaction: RedactionLevel::Public,
    };
    let journal_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "journal".to_owned(),
        key: "audio.journal.entry".to_owned(),
        value: json!("raw journal line for alice"),
        unit: None,
        observed_at: NOW,
        source: EvidenceSource::Journal,
        redaction: RedactionLevel::Public,
    };
    let cmd_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "command".to_owned(),
        key: "audio.cmd.result".to_owned(),
        value: json!("raw command output"),
        unit: None,
        observed_at: NOW,
        source: EvidenceSource::Command,
        redaction: RedactionLevel::Public,
    };
    let local_only_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "sys".to_owned(),
        key: "system.note".to_owned(),
        value: json!("local only data"),
        unit: None,
        observed_at: NOW,
        source: EvidenceSource::Sysfs,
        redaction: RedactionLevel::LocalOnly,
    };
    let sensitive_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "sys".to_owned(),
        key: "system.credentials".to_owned(),
        value: json!("super-secret"),
        unit: None,
        observed_at: NOW,
        source: EvidenceSource::Sysfs,
        redaction: RedactionLevel::Sensitive,
    };
    let forbidden_keys = [
        ("device.serial", "SN-999888777"),
        ("host.hostname", "alice-laptop"),
        ("session.username", "alice"),
        ("session.user", "alice"),
        ("network.mac", "aa:bb:cc:dd:ee:ff"),
        ("network.ip", "10.0.0.42"),
        ("env.home", "/home/alice"),
        ("diag.command", "ls -la"),
        ("diag.output", "secret stdout"),
        ("diag.stderr", "raw stderr"),
        ("diag.stdout", "raw stdout"),
    ];
    let mut all_ev = vec![
        safe_ev,
        safe_text_ev,
        journal_ev,
        cmd_ev,
        local_only_ev,
        sensitive_ev,
    ];
    for (k, v) in forbidden_keys {
        all_ev.push(Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "sys".to_owned(),
            key: k.to_owned(),
            value: json!(v),
            unit: None,
            observed_at: NOW,
            source: EvidenceSource::Sysfs,
            redaction: RedactionLevel::Public,
        });
    }

    let finding = Finding {
        id: FindingId::new(),
        scan_id,
        rule_id: "audio.pipewire.service_unavailable".to_owned(),
        rule_version: "1.0.0".to_owned(),
        title: "PipeWire inactive".to_owned(),
        summary: "PipeWire service inactive".to_owned(),
        explanation: "Service reported inactive".to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids: all_ev.iter().map(|e| e.id).collect(),
        remediation_ids: vec![],
        detected_at: NOW,
        updated_at: NOW,
        deduplication_key: "audio.pipewire".to_owned(),
        limitations: vec![],
    };

    build_redacted_report(&summary, &[finding], &all_ev, NOW)
}

fn valid_consent() -> ConsentReceipt {
    ConsentReceipt {
        receipt_id: "consent-0194-opaque".to_owned(),
        granted_at: NOW,
        scope: vec!["diagnostic_report_upload".to_owned()],
        redaction_profile: "strict".to_owned(),
    }
}

fn sample_platform() -> ReportPlatform {
    ReportPlatform {
        distribution_id: "fedora".to_owned(),
        version_id: "42".to_owned(),
        kernel_release_major_minor: "6.11.4-201.fc42.x86_64".to_owned(),
        architecture: "x86_64".to_owned(),
    }
}

fn enabled_config() -> KnowledgeClientConfig {
    KnowledgeClientConfig {
        base_url: "https://knowledge.linuxdoctor.example".to_owned(),
        remote_knowledge_enabled: true,
        timeout_ms: 5_000,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        app_version: "0.1.0".to_owned(),
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[tokio::test]
async fn strict_payload_scrubs_journals_usernames_paths_mac_ip_serials_and_command_output() {
    let preview = sample_preview_with_sensitive_data();
    let payload =
        DiagnosticReportPayload::from_preview(&valid_consent(), &sample_platform(), &preview)
            .expect("valid consent and strict preview should produce payload");

    assert_eq!(payload.report_schema_version, 1);
    assert_eq!(payload.redaction_profile, "strict");
    assert_eq!(payload.platform.kernel_release_major_minor, "6.11");

    let serialized = serde_json::to_string(&payload).expect("serialize payload");
    for forbidden in [
        "alice",
        "/home/",
        "192.168.1.10",
        "10.0.0.42",
        "aa:bb:cc:dd:ee:ff",
        "SN-999888777",
        "secret123",
        "raw journal",
        "raw command output",
        "local only data",
        "super-secret",
        "raw stderr",
        "raw stdout",
        "device.serial",
        "host.hostname",
        "session.username",
        "session.user",
        "network.mac",
        "network.ip",
        "env.home",
        "diag.command",
        "diag.output",
        "diag.stderr",
        "diag.stdout",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "forbidden token leaked into payload: {forbidden} in {serialized}"
        );
    }

    assert_eq!(payload.findings.len(), 1);
    let keys: Vec<&str> = payload.findings[0]
        .evidence
        .iter()
        .map(|e| e.key.as_str())
        .collect();
    assert!(keys.contains(&"service.user.pipewire.active"));
    assert!(keys.contains(&"audio.alsa.card_note"));
    assert!(!keys.contains(&"session.user"));
    assert!(!keys.contains(&"session.username"));
}

#[tokio::test]
async fn upload_blocked_without_valid_consent_receipt_and_makes_no_transport_call() {
    let transport = MockTransport::default();
    let client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        InMemoryKnowledgeCache::new(),
    )
    .expect("client init");

    let preview = sample_preview_with_sensitive_data();
    for bad_consent in [
        ConsentReceipt {
            receipt_id: String::new(),
            granted_at: NOW,
            scope: vec!["diagnostic_report_upload".to_owned()],
            redaction_profile: "strict".to_owned(),
        },
        ConsentReceipt {
            receipt_id: "consent bad space".to_owned(),
            granted_at: NOW,
            scope: vec!["diagnostic_report_upload".to_owned()],
            redaction_profile: "strict".to_owned(),
        },
        ConsentReceipt {
            receipt_id: "consent-wrong-scope".to_owned(),
            granted_at: NOW,
            scope: vec!["other_scope".to_owned()],
            redaction_profile: "strict".to_owned(),
        },
        ConsentReceipt {
            receipt_id: "consent-non-strict".to_owned(),
            granted_at: NOW,
            scope: vec!["diagnostic_report_upload".to_owned()],
            redaction_profile: "relaxed".to_owned(),
        },
    ] {
        let err = DiagnosticReportPayload::from_preview(&bad_consent, &sample_platform(), &preview)
            .expect_err("invalid consent must fail");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    let mut unconsented_payload =
        DiagnosticReportPayload::from_preview(&valid_consent(), &sample_platform(), &preview)
            .expect("valid payload");
    unconsented_payload.consent_receipt = String::new();
    let err = client
        .upload_diagnostic_report(&unconsented_payload)
        .await
        .expect_err("empty consent receipt must block upload");
    assert_eq!(err.code, ErrorCode::AuthorizationRequired);
    assert_eq!(transport.call_count(), 0);

    // Manually poisoned payload must be caught before transport.
    let mut poisoned =
        DiagnosticReportPayload::from_preview(&valid_consent(), &sample_platform(), &preview)
            .expect("valid payload");
    poisoned.findings[0].evidence[0].value = json!("leaked /home/bob/secret token=xyz987");
    let err = client
        .upload_diagnostic_report(&poisoned)
        .await
        .expect_err("unredacted payload must be rejected");
    assert_eq!(err.code, ErrorCode::UnsafeOperation);
    assert_eq!(transport.call_count(), 0);

    // Valid upload succeeds once transport enabled and consent present.
    transport
        .set_json(
            "POST /api/v1/diagnostic-reports",
            200,
            &DiagnosticReportResponse {
                report_id: "rpt-opaque-1".to_owned(),
                accepted: true,
                retention_days: 90,
            },
        )
        .await;
    let valid_payload =
        DiagnosticReportPayload::from_preview(&valid_consent(), &sample_platform(), &preview)
            .expect("valid payload");
    let resp = client
        .upload_diagnostic_report(&valid_payload)
        .await
        .expect("consented upload succeeds");
    assert!(resp.accepted);
    assert_eq!(resp.retention_days, 90);
    assert_eq!(transport.call_count(), 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tampered_unsigned_expired_revoked_unverified_and_deprecated_playbooks_are_rejected() {
    // 1. Default DenyAllSignatureVerifier fails closed even for valid signatures.
    let transport = MockTransport::default();
    let valid_pb = sample_signed_playbook(VALID_PLAYBOOK_YAML, ReviewStatus::Verified);
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &valid_pb,
        )
        .await;
    let strict_client = KnowledgeClient::new(
        enabled_config(),
        transport,
        DenyAllSignatureVerifier,
        sample_trust_store(),
        InMemoryKnowledgeCache::new(),
    )
    .expect("client init");
    let err = strict_client
        .fetch_playbook("audio.restart_pipewire_user_service", NOW)
        .await
        .expect_err("DenyAllSignatureVerifier must fail closed");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);

    // 2. Test verifier accepts valid signed verified playbook and caches disabled by default.
    let transport = MockTransport::default();
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &valid_pb,
        )
        .await;
    let cache = InMemoryKnowledgeCache::new();
    let client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        cache.clone(),
    )
    .expect("client init");
    let accepted = client
        .fetch_playbook("audio.restart_pipewire_user_service", NOW)
        .await
        .expect("valid playbook should succeed");
    assert_eq!(accepted.id, "audio.restart_pipewire_user_service");
    let cached = cache
        .get_playbook("audio.restart_pipewire_user_service", "1.0.0", NOW)
        .await
        .expect("cached playbook");
    assert!(!cached.enabled, "cached playbooks must default to disabled");

    // 3. Tampered content (hash mismatch)
    let mut tampered = valid_pb.clone();
    tampered.content_yaml.push_str("# tampered\n");
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &tampered,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("tampered must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // 4. Unsigned / empty signature
    let mut unsigned = valid_pb.clone();
    unsigned.signature.signature_b64.clear();
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &unsigned,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("unsigned must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // 5. Unsupported algorithm
    let mut bad_alg = valid_pb.clone();
    bad_alg.signature.algorithm = "sha256".to_owned();
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &bad_alg,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("weak algorithm must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // 6. Expired signature
    let mut expired = valid_pb.clone();
    expired.signature.expires_at = Some(UnixMillis(NOW.0 - 1));
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &expired,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("expired signature must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // 7. Unverified review status
    let unverified = sample_signed_playbook(VALID_PLAYBOOK_YAML, ReviewStatus::Submitted);
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &unverified,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("unverified must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // 8. Deprecated status or deprecation notice
    let deprecated = sample_signed_playbook(VALID_PLAYBOOK_YAML, ReviewStatus::Deprecated);
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &deprecated,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("deprecated must fail")
            .code,
        ErrorCode::PlaybookDeprecated
    );

    let mut noticed_dep = valid_pb.clone();
    noticed_dep.deprecation = Some(DeprecationNotice {
        reason: "Superseded".to_owned(),
        replacement_id: Some("audio.restart_pipewire.v2".to_owned()),
        deprecated_at: NOW,
    });
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &noticed_dep,
        )
        .await;
    assert_eq!(
        client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("deprecation notice must block")
            .code,
        ErrorCode::PlaybookDeprecated
    );

    // 9. Revoked signing key
    let mut revoked_store = sample_trust_store();
    revoked_store.revoke_key("release-key-2026");
    let revoked_client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        revoked_store,
        InMemoryKnowledgeCache::new(),
    )
    .expect("client init");
    transport
        .set_json(
            "GET /api/v1/playbooks/audio.restart_pipewire_user_service",
            200,
            &valid_pb,
        )
        .await;
    assert_eq!(
        revoked_client
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("revoked key must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );
}

#[tokio::test]
async fn transport_enforces_https_no_userinfo_api_prefix_id_validation_and_body_cap() {
    for bad_url in [
        "http://knowledge.linuxdoctor.example",
        "https://user:pass@knowledge.linuxdoctor.example",
        "file:///etc/passwd",
        "https://knowledge.linuxdoctor.example\r\nX-Injected: 1",
        "https://knowledge.linuxdoctor.example/",
    ] {
        let mut cfg = enabled_config();
        cfg.base_url = bad_url.to_owned();
        assert!(
            KnowledgeClient::new(
                cfg,
                OfflineTransport,
                DenyAllSignatureVerifier,
                ContentTrustStore::new(),
                InMemoryKnowledgeCache::new(),
            )
            .is_err(),
            "base URL must be rejected: {bad_url}"
        );
    }

    for bad_req in [
        TransportRequest {
            method: HttpMethod::Get,
            base_url: "https://knowledge.linuxdoctor.example".to_owned(),
            path: "/v2/health".to_owned(),
            query: vec![],
            headers: HashMap::new(),
            body: None,
            timeout_ms: 5_000,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        },
        TransportRequest {
            method: HttpMethod::Get,
            base_url: "https://knowledge.linuxdoctor.example".to_owned(),
            path: "/api/v1/../secret".to_owned(),
            query: vec![],
            headers: HashMap::new(),
            body: None,
            timeout_ms: 5_000,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        },
        TransportRequest {
            method: HttpMethod::Get,
            base_url: "https://knowledge.linuxdoctor.example".to_owned(),
            path: "/api/v1/health".to_owned(),
            query: vec![],
            headers: HashMap::new(),
            body: None,
            timeout_ms: 0,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        },
    ] {
        assert!(validate_transport_request(&bad_req).is_err());
    }

    for bad_id in [
        "",
        ".",
        "../etc/passwd",
        "a/b",
        "id with space",
        "id\nctrl",
        "a\\b",
    ] {
        assert!(validate_api_id(bad_id).is_err(), "id must fail: {bad_id:?}");
    }
    assert!(validate_api_id("kb-audio-0042").is_ok());
    assert!(validate_api_id("audio.restart_pipewire_user_service").is_ok());

    // Oversized response body (> 1 MiB) fails closed.
    let transport = MockTransport::default();
    transport
        .set_raw(
            "GET /api/v1/health",
            Ok(TransportResponse {
                status: 200,
                body: vec![b'a'; DEFAULT_MAX_BODY_BYTES + 1],
                headers: HashMap::new(),
            }),
        )
        .await;
    let client = KnowledgeClient::new(
        enabled_config(),
        transport,
        DenyAllSignatureVerifier,
        ContentTrustStore::new(),
        InMemoryKnowledgeCache::new(),
    )
    .expect("client init");
    let err = client.health().await.expect_err("oversized body must fail");
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn offline_startup_and_remote_outages_work_across_all_seven_endpoints() {
    assert!(!AppConfig::default().remote_knowledge_enabled);
    let offline = KnowledgeClient::offline();
    assert_eq!(
        offline.health().await.expect_err("offline health").code,
        ErrorCode::NetworkUnavailable
    );
    let req = KnowledgeSearchRequest {
        query: "PipeWire no output".to_owned(),
        platform: PlatformQuery {
            distribution_id: "fedora".to_owned(),
            version_id: "42".to_owned(),
            kernel_release: "6.x".to_owned(),
            architecture: "x86_64".to_owned(),
        },
        categories: vec!["audio".to_owned()],
        limit: 10,
        language: "en".to_owned(),
        cursor: None,
    };
    assert_eq!(
        offline
            .search_knowledge(&req, NOW)
            .await
            .expect_err("offline search")
            .code,
        ErrorCode::NetworkUnavailable
    );
    assert_eq!(
        offline
            .get_article("kb-audio-0042", NOW)
            .await
            .expect_err("offline article")
            .code,
        ErrorCode::NetworkUnavailable
    );
    assert_eq!(
        offline
            .fetch_playbook_index(&req.platform)
            .await
            .expect_err("offline index")
            .code,
        ErrorCode::NetworkUnavailable
    );
    assert_eq!(
        offline
            .fetch_playbook("audio.restart_pipewire_user_service", NOW)
            .await
            .expect_err("offline playbook")
            .code,
        ErrorCode::NetworkUnavailable
    );

    // Exercise all 7 endpoints with mock transport + verify unreviewed filtering & cache fallback.
    let transport = MockTransport::default();
    let cache = InMemoryKnowledgeCache::new();
    let client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        cache,
    )
    .expect("client init");

    transport
        .set_json(
            "GET /api/v1/health",
            200,
            &HealthStatus {
                status: "ok".to_owned(),
                api_version: API_VERSION.to_owned(),
                protocol_version: PROTOCOL_VERSION,
            },
        )
        .await;
    assert_eq!(client.health().await.expect("health").status, "ok");

    let verified_item = KnowledgeSearchItem {
        id: "kb-audio-0042".to_owned(),
        title: "Diagnosing PipeWire".to_owned(),
        summary: "Checks service state.".to_owned(),
        source: "Linux Doctor".to_owned(),
        review_status: ReviewStatus::Verified,
        updated_at: NOW,
        compatibility: json!({"distribution_ids": ["fedora"]}),
        content_hash: sha256_hex(b"article-body"),
    };
    let unreviewed_item = KnowledgeSearchItem {
        id: "kb-unreviewed".to_owned(),
        review_status: ReviewStatus::Submitted,
        ..verified_item.clone()
    };
    transport
        .set_json(
            "GET /api/v1/knowledge/search",
            200,
            &KnowledgeSearchResponse {
                items: vec![verified_item, unreviewed_item],
                next_cursor: None,
            },
        )
        .await;
    let search_resp = client.search_knowledge(&req, NOW).await.expect("search");
    assert_eq!(search_resp.items.len(), 1);
    assert_eq!(search_resp.items[0].id, "kb-audio-0042");

    // Simulate outage: fallback returns cached verified entry cleanly.
    let fallback = client
        .search_knowledge_with_fallback(&req, NOW)
        .await
        .expect("cache fallback survives outage");
    assert!(fallback.1, "should indicate cached fallback");
    assert_eq!(fallback.0.items.len(), 1);

    let article_body = "Check PipeWire service status.";
    let mut article_payload = KnowledgeArticle {
        id: "kb-audio-0042".to_owned(),
        title: "Diagnosing PipeWire".to_owned(),
        summary: "Checks service state.".to_owned(),
        body_markdown: article_body.to_owned(),
        source: "Linux Doctor".to_owned(),
        source_url: Some("https://knowledge.linuxdoctor.example/articles/42".to_owned()),
        license: Some("CC-BY-SA-4.0".to_owned()),
        review_status: ReviewStatus::Verified,
        updated_at: NOW,
        compatibility: json!({"distribution_ids": ["fedora"]}),
        content_hash: sha256_hex(article_body.as_bytes()),
        signature: None,
    };
    let mut article_sig = ContentSignature {
        algorithm: "ed25519".to_owned(),
        key_id: "release-key-2026".to_owned(),
        signature_b64: String::new(),
        signed_at: UnixMillis(1_750_000_000_000),
        expires_at: Some(UnixMillis(1_850_000_000_000)),
    };
    let article_digest =
        ld_knowledge::trust::canonical_article_digest(&article_payload, &article_sig);
    article_sig.signature_b64 = format!("test-sig:release-key-2026:{article_digest}");
    article_payload.signature = Some(article_sig);
    transport
        .set_json(
            "GET /api/v1/knowledge/articles/kb-audio-0042",
            200,
            &article_payload,
        )
        .await;
    let article = client
        .get_article("kb-audio-0042", NOW)
        .await
        .expect("article");
    assert_eq!(article.id, "kb-audio-0042");

    transport
        .set_json(
            "GET /api/v1/playbooks/index",
            200,
            &PlaybookIndexResponse {
                items: vec![
                    PlaybookIndexEntry {
                        id: "audio.restart_pipewire_user_service".to_owned(),
                        version: "1.0.0".to_owned(),
                        title: "Restart PipeWire".to_owned(),
                        review_status: ReviewStatus::Verified,
                        risk: RepairRisk::Low,
                        compatible_platforms: vec!["fedora".to_owned()],
                    },
                    PlaybookIndexEntry {
                        id: "deprecated.example".to_owned(),
                        version: "0.9.0".to_owned(),
                        title: "Old".to_owned(),
                        review_status: ReviewStatus::Deprecated,
                        risk: RepairRisk::Low,
                        compatible_platforms: vec!["fedora".to_owned()],
                    },
                ],
                next_cursor: None,
            },
        )
        .await;
    let idx = client
        .fetch_playbook_index(&req.platform)
        .await
        .expect("playbook index");
    assert_eq!(idx.items.len(), 1);

    transport
        .set_json(
            "POST /api/v1/diagnostic-reports/rpt-opaque-1/feedback",
            200,
            &FeedbackResponse {
                accepted: true,
                report_id: "rpt-opaque-1".to_owned(),
            },
        )
        .await;
    let fb = client
        .submit_feedback(
            "rpt-opaque-1",
            &FeedbackRequest {
                helpful: true,
                resolved: false,
                comment: Some("Failed at /home/alice/test".to_owned()),
            },
        )
        .await
        .expect("feedback");
    assert!(fb.accepted);
    let sent = transport.last_req().await.expect("captured request");
    let body_str = String::from_utf8(sent.body.expect("body")).expect("utf8");
    assert!(!body_str.contains("/home/alice"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn distro_packaging_and_release_workflow_meet_security_and_honesty_requirements() {
    let root = repo_root();
    let required = [
        "packaging/distro/deb/control",
        "packaging/distro/deb/rules",
        "packaging/distro/deb/postinst",
        "packaging/distro/deb/prerm",
        "packaging/distro/deb/postrm",
        "packaging/distro/deb/changelog",
        "packaging/desktop/org.linuxdoctor.Desktop.desktop",
        "packaging/icons/org.linuxdoctor.Desktop.svg",
        "packaging/distro/rpm/linux-doctor.spec",
        "packaging/distro/arch/PKGBUILD",
        "packaging/distro/arch/linux-doctor.install",
        "packaging/distro/flatpak/org.linuxdoctor.Desktop.yml",
        "packaging/distro/flatpak/README.md",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "scripts/build-release-bundles.sh",
        "scripts/build-deb-packages.sh",
        "playbooks/trusted-keys.json",
    ];
    for rel in required {
        assert!(root.join(rel).is_file(), "missing required file: {rel}");
    }
    assert!(
        !root.join("packaging/distro/deb/install").exists(),
        "deb/install must not coexist with override_dh_auto_install"
    );

    let deb_control = std::fs::read_to_string(root.join("packaging/distro/deb/control"))
        .expect("read deb control");
    let deb_rules =
        std::fs::read_to_string(root.join("packaging/distro/deb/rules")).expect("read deb rules");
    let deb_changelog = std::fs::read_to_string(root.join("packaging/distro/deb/changelog"))
        .expect("read deb changelog");
    assert!(deb_control.contains("Package: linux-doctor"));
    assert!(!deb_control.contains("Package: linux-doctor-agent"));
    assert!(!deb_control.contains("Package: linux-doctor-desktop"));
    assert!(!deb_control.contains("Recommends: linux-doctor-agent"));
    assert!(deb_control.contains("Conflicts: linux-doctor-agent, linux-doctor-desktop"));
    assert!(deb_control.contains("Replaces: linux-doctor-agent, linux-doctor-desktop"));
    assert!(deb_control.contains("Provides: linux-doctor-agent, linux-doctor-desktop"));
    assert!(deb_control.contains("dbus"));
    assert!(deb_control.contains("polkitd | policykit-1"));
    assert!(deb_control.contains("qt6-base-dev"));
    assert!(deb_control.contains("qt6-declarative-dev"));
    assert!(deb_control.contains("qml6-module-qtquick"));
    assert!(deb_control.contains("qml6-module-qtquick-controls"));
    assert!(deb_control.contains("qml6-module-qtquick-layouts"));
    assert!(!deb_control.contains("pending Qt 6 development headers"));
    assert!(deb_rules.contains("--package privileged-agent --package ld-desktop"));
    assert!(deb_rules.contains("--features ld-desktop/qt"));
    assert!(deb_rules.contains("org.linuxdoctor.Desktop.desktop"));
    assert!(deb_rules.contains("org.linuxdoctor.Desktop.svg"));
    assert!(deb_rules.contains("debian/linux-doctor/usr/libexec/linux-doctor/privileged-agent"));
    assert!(deb_rules.contains("debian/linux-doctor/usr/bin/linux-doctor-desktop"));
    assert!(deb_rules.contains("debian/linux-doctor/usr/share/linux-doctor/qml"));
    assert!(deb_rules.contains("debian/linux-doctor/usr/share/linux-doctor/rules"));
    assert!(deb_rules.contains("install -Dm0644 playbooks/trusted-keys.json"));
    assert!(deb_rules.contains("debian/linux-doctor/usr/share/linux-doctor/trusted-keys.json"));
    assert!(!deb_rules.contains("debian/linux-doctor-agent"));
    assert!(!deb_rules.contains("debian/linux-doctor-desktop"));
    assert!(!deb_rules.contains("ld-playbook-signer"));

    let rpm_spec = std::fs::read_to_string(root.join("packaging/distro/rpm/linux-doctor.spec"))
        .expect("read rpm spec");
    assert!(rpm_spec.contains("%autosetup -n Linux-Doctor-%{version}"));
    assert!(rpm_spec.contains("archive/refs/tags/v%{version}.tar.gz"));
    assert!(rpm_spec.contains("%package -n linux-doctor-desktop"));
    assert!(rpm_spec.contains("%files -n linux-doctor-desktop"));
    assert!(rpm_spec.contains("--package privileged-agent --package ld-desktop"));
    assert!(rpm_spec.contains("%{_bindir}/linux-doctor-desktop"));
    assert!(rpm_spec.contains("%{_datadir}/linux-doctor/qml/"));
    let rpm_postun = rpm_spec
        .split("%postun")
        .nth(1)
        .and_then(|rest| rest.split("%files").next())
        .expect("rpm %postun section");
    assert!(
        rpm_postun.contains("busctl call org.freedesktop.DBus"),
        "rpm %postun must reload D-Bus config via busctl"
    );

    let pkgbuild = std::fs::read_to_string(root.join("packaging/distro/arch/PKGBUILD"))
        .expect("read PKGBUILD");
    assert!(pkgbuild.contains("pkgbase=linux-doctor"));
    assert!(pkgbuild.contains("pkgname=('linux-doctor-agent' 'linux-doctor-desktop')"));
    assert!(pkgbuild.contains("package_linux-doctor-agent()"));
    assert!(pkgbuild.contains("package_linux-doctor-desktop()"));
    assert!(pkgbuild.contains("install=linux-doctor.install"));
    assert!(pkgbuild.contains("--package privileged-agent --package ld-desktop"));
    let arch_install =
        std::fs::read_to_string(root.join("packaging/distro/arch/linux-doctor.install"))
            .expect("read arch install script");
    let arch_post_remove = arch_install
        .split("post_remove()")
        .nth(1)
        .expect("arch post_remove() function");
    assert!(
        arch_post_remove.contains("busctl call org.freedesktop.DBus"),
        "arch post_remove() must reload D-Bus config via busctl"
    );

    let flatpak_manifest =
        std::fs::read_to_string(root.join("packaging/distro/flatpak/org.linuxdoctor.Desktop.yml"))
            .expect("read flatpak manifest");
    assert!(flatpak_manifest.contains("--system-talk-name=org.linuxdoctor.Agent1"));
    assert!(!flatpak_manifest.contains("--filesystem=host"));
    assert!(!flatpak_manifest.contains("--share=network"));
    assert!(
        !flatpak_manifest.contains("cargo build --release --locked --package privileged-agent")
    );
    assert!(flatpak_manifest.contains("--package ld-desktop"));
    assert!(flatpak_manifest.contains("/app/bin/linux-doctor-desktop"));
    assert!(flatpak_manifest.contains("/app/share/linux-doctor/qml"));

    let ci_yml =
        std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    let release_yml = std::fs::read_to_string(root.join(".github/workflows/release.yml"))
        .expect("read release.yml");
    let bundle_script = std::fs::read_to_string(root.join("scripts/build-release-bundles.sh"))
        .expect("read scripts/build-release-bundles.sh");
    let deb_script = std::fs::read_to_string(root.join("scripts/build-deb-packages.sh"))
        .expect("read scripts/build-deb-packages.sh");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in [
            "scripts/build-release-bundles.sh",
            "scripts/build-deb-packages.sh",
        ] {
            let mode = std::fs::metadata(root.join(rel))
                .expect("stat script")
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "{rel} must be executable");
        }
    }

    assert!(!ci_yml.contains("curl | sh"));
    let qt_ci_job = ci_yml
        .split("  qt-desktop-and-deb:")
        .nth(1)
        .expect("ci.yml must define qt-desktop-and-deb job");
    assert!(
        !qt_ci_job.contains("dtolnay/rust-toolchain@master"),
        "qt-desktop-and-deb must pin dtolnay/rust-toolchain by SHA"
    );
    for needle in [
        "ubuntu-24.04",
        "dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31",
        "1.95.0",
        "-C link-arg=-fuse-ld=lld",
        "--features qt",
        "--features ld-desktop/qt",
        "./scripts/build-deb-packages.sh",
        "linux-doctor_0.1.0_amd64.deb",
        "dpkg-deb -I",
        "dpkg-deb -c",
        "/usr/libexec/linux-doctor/privileged-agent",
        "/usr/bin/linux-doctor-desktop",
        "/usr/share/polkit-1/actions/org.linuxdoctor.agent.policy",
        "/usr/share/applications/org.linuxdoctor.Desktop.desktop",
        "/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg",
        "/usr/share/linux-doctor/trusted-keys.json",
        "ld-playbook-signer",
        "cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json",
        "deb-ubuntu-24.04-amd64",
    ] {
        assert!(
            qt_ci_job.contains(needle),
            "qt-desktop-and-deb job in ci.yml missing required token: {needle}"
        );
    }

    assert!(!release_yml.contains("curl | sh"));
    assert!(!release_yml.contains("curl -fsSL") || !release_yml.contains("| sh"));
    assert!(!release_yml.contains("dtolnay/rust-toolchain@master"));
    assert!(!release_yml.contains("--passphrase \""));
    assert!(
        !release_yml.contains("pending Qt 6 development headers"),
        "release.yml still contains stale pending Qt 6 development headers note"
    );
    for needle in [
        "permissions:",
        "contents: read",
        "1.95.0",
        "--locked",
        "--package privileged-agent --package ld-desktop",
        "SOURCE_DATE_EPOCH",
        "SHA256SUMS",
        "attest-build-provenance",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31",
        "--passphrase-fd 0",
        "GNUPGHOME=",
        "allow_unsigned",
        "build_qt_deb",
        "build-qt-deb",
        "ubuntu-24.04",
        "-C link-arg=-fuse-ld=lld",
        "--features ld-desktop/qt",
        "./scripts/build-deb-packages.sh",
        "SHA256SUMS-deb-ubuntu24.04-amd64.txt",
        "release-deb-ubuntu24.04-amd64",
        "needs: [build-artifacts, build-qt-deb]",
        "--remap-path-prefix=${GITHUB_WORKSPACE}=/build",
        "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo",
        "./scripts/build-release-bundles.sh",
        "SKIP_BUILD: \"1\"",
    ] {
        assert!(
            release_yml.contains(needle),
            "release.yml missing required token: {needle}"
        );
    }
    let build_artifacts_job = release_yml
        .split("  build-artifacts:")
        .nth(1)
        .and_then(|rest| rest.split("  build-qt-deb:").next())
        .expect("release.yml build-artifacts job section");
    assert!(
        build_artifacts_job
            .contains("if [ \"${{ matrix.target }}\" = \"x86_64-unknown-linux-gnu\" ]; then")
            && build_artifacts_job.contains("-C link-arg=-fuse-ld=lld"),
        "build-artifacts must scope -C link-arg=-fuse-ld=lld strictly to x86_64-unknown-linux-gnu"
    );
    assert!(
        !release_yml.contains("meta[\"resolve\"][\"nodes\"]"),
        "release.yml should delegate SBOM generation to scripts/build-release-bundles.sh"
    );
    let build_qt_deb_job = release_yml
        .split("  build-qt-deb:")
        .nth(1)
        .and_then(|rest| rest.split("  publish-draft-release:").next())
        .expect("release.yml build-qt-deb job section");
    for needle in [
        "ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json",
        "--require-signed",
        "ALLOW_UNSIGNED",
        "linux-doctor_${DEB_VERSION}_amd64.deb",
        "/usr/share/linux-doctor/trusted-keys.json",
        "/usr/bin/linux-doctor-desktop",
        "/usr/libexec/linux-doctor/privileged-agent",
    ] {
        assert!(
            build_qt_deb_job.contains(needle),
            "build-qt-deb job in release.yml missing required token: {needle}"
        );
    }
    let verify_step = build_qt_deb_job
        .split("- name: Verify playbook trust store and signatures")
        .nth(1)
        .and_then(|rest| rest.split("- name:").next())
        .expect("build-qt-deb must define Verify playbook trust store and signatures step");
    let after_if = verify_step
        .split(
            "if [ \"${GITHUB_EVENT_NAME}\" = \"workflow_dispatch\" ] && [ \"${ALLOW_UNSIGNED}\" = \"true\" ]; then",
        )
        .nth(1)
        .expect("verify step must gate non-strict verify on workflow_dispatch + ALLOW_UNSIGNED=true");
    let (then_branch, after_else) = after_if
        .split_once("\n          else\n")
        .expect("verify step must include else branch");
    let else_branch = after_else
        .split("\n          fi")
        .next()
        .expect("verify step must terminate if/else with fi");
    let base_verify_cmd = "cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json";
    assert!(
        then_branch.contains(base_verify_cmd) && !then_branch.contains("--require-signed"),
        "workflow_dispatch allow_unsigned=true branch must run verify without --require-signed"
    );
    assert!(
        else_branch.contains(&format!("{base_verify_cmd} --require-signed")),
        "else branch must run verify with --require-signed"
    );

    assert!(!bundle_script.contains("curl | sh"));
    assert!(!bundle_script.contains("chmod 777"));
    for needle in [
        "set -euo pipefail",
        "SOURCE_DATE_EPOCH",
        "--locked",
        "--package privileged-agent --package ld-desktop",
        "LINK_RUSTFLAGS",
        "-C link-arg=-fuse-ld=lld",
        "x86_64-unknown-linux-gnu",
        "--remap-path-prefix=",
        "tar --sort=name --mtime=\"@${SOURCE_DATE_EPOCH}\" --owner=0 --group=0 --numeric-owner",
        "gzip -n",
        "SHA256SUMS-${TARGET}.txt",
        "sha256sum -c",
        "meta[\"resolve\"][\"nodes\"]",
        "(\"privileged-agent\", \"linux-doctor-agent\")",
        "(\"ld-desktop\", \"linux-doctor-desktop\")",
        "f\"{component_name}-{version}-{target}.cdx.json\"",
        "linux-doctor-agent-${VERSION}-${TARGET}",
        "linux-doctor-desktop-${VERSION}-${TARGET}",
        "\"--filter-platform\", target",
        "share/linux-doctor/playbooks",
        "cp -r playbooks/catalog playbooks/schemas \"${DESKTOP_STAGE}/share/linux-doctor/playbooks/\"",
        "playbooks/trusted-keys.json",
        "install -m0644 playbooks/trusted-keys.json",
        "\"${DESKTOP_STAGE}/share/linux-doctor/trusted-keys.json\"",
    ] {
        assert!(
            bundle_script.contains(needle),
            "scripts/build-release-bundles.sh missing required token: {needle}"
        );
    }

    assert!(!deb_script.contains("curl | sh"));
    assert!(!deb_script.contains("chmod 777"));
    for needle in [
        "set -euo pipefail",
        "SOURCE_DATE_EPOCH",
        "linux-doctor_${VERSION}_${DEB_ARCH}.deb",
        "dpkg-deb",
        "--root-owner-group --build",
        "install -m0755 packaging/distro/deb/postinst",
        "install -m0755 packaging/distro/deb/prerm",
        "install -m0755 packaging/distro/deb/postrm",
        "if \"${\" in rendered:",
        "\"${misc:Depends}\"",
        "\"${shlibs:Depends}\"",
        "\"Conflicts\"",
        "\"Replaces\"",
        "\"Provides\"",
        "resolve_shlibs_depends",
        "readelf -d",
        "(NEEDED)",
        "dpkg-shlibdeps -O",
        "Unexpected NEEDED shared library",
        "libQt6Core.so.6",
        "libQt6Gui.so.6",
        "libQt6Qml.so.6",
        "libstdc++.so.6",
        "org.linuxdoctor.Desktop.desktop",
        "org.linuxdoctor.Desktop.svg",
        "playbooks/trusted-keys.json",
        "install -m0644 playbooks/trusted-keys.json",
        "/usr/share/linux-doctor/trusted-keys.json",
        "ld-playbook-signer",
    ] {
        assert!(
            deb_script.contains(needle),
            "scripts/build-deb-packages.sh missing required token: {needle}"
        );
    }
    assert!(
        !deb_script.contains("linux-doctor-agent_${VERSION}_${DEB_ARCH}.deb"),
        "scripts/build-deb-packages.sh must not emit split agent .deb"
    );
    assert!(
        !deb_script.contains("linux-doctor-desktop_${VERSION}_${DEB_ARCH}.deb"),
        "scripts/build-deb-packages.sh must not emit split desktop .deb"
    );
    assert!(
        !deb_script.contains("comm -12"),
        "scripts/build-deb-packages.sh must not keep two-package comm -12 overlap check"
    );
    assert!(
        !deb_script.contains("write_deb_control \"linux-doctor\" \"${PKG_STAGE}\" \"libc6"),
        "scripts/build-deb-packages.sh must resolve shlibs from ELF instead of hardcoding deps"
    );
    let deb_script_exec_lines: Vec<&str> = deb_script
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with('#') && !line.starts_with("echo "))
        .collect();
    assert!(
        !deb_script_exec_lines
            .iter()
            .any(|line| line.contains("cargo run") || line.contains("cargo build")),
        "scripts/build-deb-packages.sh must not invoke cargo"
    );

    let deb_postinst =
        std::fs::read_to_string(root.join("packaging/distro/deb/postinst")).expect("read postinst");
    assert!(deb_postinst.contains("set -e"));
    assert!(deb_postinst.contains("linux-doctor-agent.service"));
    assert!(!deb_postinst.contains("chmod 777"));

    let flatpak_readme = std::fs::read_to_string(root.join("packaging/distro/flatpak/README.md"))
        .expect("read flatpak readme");
    assert!(flatpak_readme.contains("org.linuxdoctor.Agent1"));

    for (name, content) in [
        ("deb/control", deb_control.as_str()),
        ("deb/rules", deb_rules.as_str()),
        ("deb/changelog", deb_changelog.as_str()),
        ("rpm/linux-doctor.spec", rpm_spec.as_str()),
        ("arch/PKGBUILD", pkgbuild.as_str()),
        (
            "flatpak/org.linuxdoctor.Desktop.yml",
            flatpak_manifest.as_str(),
        ),
        ("flatpak/README.md", flatpak_readme.as_str()),
        (".github/workflows/ci.yml", ci_yml.as_str()),
        (".github/workflows/release.yml", release_yml.as_str()),
        ("scripts/build-release-bundles.sh", bundle_script.as_str()),
        ("scripts/build-deb-packages.sh", deb_script.as_str()),
    ] {
        let lower = content.to_ascii_lowercase();
        assert!(
            !lower.contains("pending task 8") && !lower.contains("pending merge of task 8"),
            "{name} still contains stale Task 8 pending wording"
        );
    }
}

#[test]
fn cache_rejects_unverified_and_respects_expiry() {
    let rt = tokio::runtime::Runtime::new().expect("rt");
    rt.block_on(async {
        let cache = InMemoryKnowledgeCache::new();
        let entry = ld_knowledge::KnowledgeCacheEntry {
            id: "kb-1".to_owned(),
            content_type: "article".to_owned(),
            title: "T".to_owned(),
            summary: "S".to_owned(),
            content_json: Value::String("body".to_owned()),
            source_url: None,
            review_status: ReviewStatus::Submitted,
            compatibility_json: json!({}),
            content_hash: sha256_hex(b"body"),
            fetched_at: NOW,
            expires_at: Some(UnixMillis(NOW.0 + 1000)),
        };
        assert!(cache.put_knowledge(entry.clone()).await.is_err());

        let mut verified = entry;
        verified.review_status = ReviewStatus::Verified;
        cache.put_knowledge(verified).await.expect("cache verified");
        assert!(cache.get_knowledge("kb-1", NOW).await.is_some());
        assert!(
            cache
                .get_knowledge("kb-1", UnixMillis(NOW.0 + 1001))
                .await
                .is_none()
        );
        // Empty or 1-char query must not dump all cached entries.
        assert!(cache.search_knowledge("", 10, NOW).await.is_empty());
        assert!(cache.search_knowledge("a", 10, NOW).await.is_empty());
    });
}

#[tokio::test]
async fn playbook_signature_binds_envelope_metadata_and_enforces_adr007_operation_fields() {
    let valid_pb = sample_signed_playbook(VALID_PLAYBOOK_YAML, ReviewStatus::Verified);
    let trust = sample_trust_store();
    let verifier = TestOnlySignatureVerifier;

    // 1. Tampering with risk, compatible_platforms, or expires_at invalidates the signature.
    let mut risk_downgrade = valid_pb.clone();
    risk_downgrade.risk = RepairRisk::High;
    assert_eq!(
        ld_knowledge::verify_playbook_envelope(
            &risk_downgrade,
            &valid_pb.id,
            &trust,
            &verifier,
            NOW
        )
        .expect_err("risk tampering must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );

    let mut platform_tamper = valid_pb.clone();
    platform_tamper.compatible_platforms.push("arch".to_owned());
    assert_eq!(
        ld_knowledge::verify_playbook_envelope(
            &platform_tamper,
            &valid_pb.id,
            &trust,
            &verifier,
            NOW
        )
        .expect_err("compatible_platforms tampering must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );

    let mut expiry_extend = valid_pb.clone();
    expiry_extend.expires_at = Some(UnixMillis(NOW.0 + 999_999_999));
    assert_eq!(
        ld_knowledge::verify_playbook_envelope(
            &expiry_extend,
            &valid_pb.id,
            &trust,
            &verifier,
            NOW
        )
        .expect_err("expires_at tampering must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // 2. ADR-007 requires `operation_id` (not `operation`) and forbids shell fields.
    let legacy_op_yaml = "\
id: audio.restart_pipewire_user_service
version: 1.0.0
risk: low
operations:
  - id: inspect_pipewire
    operation: systemd.user_service.inspect
";
    let legacy_pb = sample_signed_playbook(legacy_op_yaml, ReviewStatus::Verified);
    assert_eq!(
        ld_knowledge::verify_playbook_envelope(&legacy_pb, &legacy_pb.id, &trust, &verifier, NOW)
            .expect_err("operation field without operation_id must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    let shell_yaml = "\
id: audio.restart_pipewire_user_service
version: 1.0.0
risk: low
operations:
  - id: bad_step
    operation_id: systemd.user_service.inspect
    shell: rm -rf /
";
    let shell_pb = sample_signed_playbook(shell_yaml, ReviewStatus::Verified);
    assert_eq!(
        ld_knowledge::verify_playbook_envelope(&shell_pb, &shell_pb.id, &trust, &verifier, NOW)
            .expect_err("arbitrary shell field must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // 3. YAML risk mismatch against envelope risk fails even if re-signed.
    let mut mismatch_pb = sample_signed_playbook(VALID_PLAYBOOK_YAML, ReviewStatus::Verified);
    mismatch_pb.risk = RepairRisk::Medium;
    let digest = canonical_playbook_digest(&mismatch_pb);
    mismatch_pb.signature.signature_b64 = format!("test-sig:release-key-2026:{digest}");
    assert_eq!(
        ld_knowledge::verify_playbook_envelope(
            &mismatch_pb,
            &mismatch_pb.id,
            &trust,
            &verifier,
            NOW
        )
        .expect_err("YAML vs envelope risk mismatch must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );
}

#[tokio::test]
async fn search_fallback_propagates_invalid_argument_instead_of_dumping_cache() {
    let cache = InMemoryKnowledgeCache::new();
    cache
        .put_knowledge(ld_knowledge::KnowledgeCacheEntry {
            id: "kb-cached-1".to_owned(),
            content_type: "article".to_owned(),
            title: "PipeWire guide".to_owned(),
            summary: "Troubleshooting PipeWire audio".to_owned(),
            content_json: json!({}),
            source_url: None,
            review_status: ReviewStatus::Verified,
            compatibility_json: json!({}),
            content_hash: sha256_hex(b"pipewire"),
            fetched_at: NOW,
            expires_at: Some(UnixMillis(NOW.0 + 60_000)),
        })
        .await
        .expect("seed cache");

    let client = KnowledgeClient::new(
        enabled_config(),
        MockTransport::default(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        cache,
    )
    .expect("client init");

    let platform = PlatformQuery {
        distribution_id: "fedora".to_owned(),
        version_id: "42".to_owned(),
        kernel_release: "6.x".to_owned(),
        architecture: "x86_64".to_owned(),
    };
    let empty_req = KnowledgeSearchRequest {
        query: String::new(),
        platform: platform.clone(),
        categories: vec![],
        limit: 10,
        language: "en".to_owned(),
        cursor: None,
    };
    assert_eq!(
        client
            .search_knowledge_with_fallback(&empty_req, NOW)
            .await
            .expect_err("empty query must return InvalidArgument")
            .code,
        ErrorCode::InvalidArgument
    );

    let zero_limit_req = KnowledgeSearchRequest {
        query: "PipeWire".to_owned(),
        platform,
        categories: vec![],
        limit: 0,
        language: "en".to_owned(),
        cursor: None,
    };
    assert_eq!(
        client
            .search_knowledge_with_fallback(&zero_limit_req, NOW)
            .await
            .expect_err("limit 0 must return InvalidArgument")
            .code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn verify_safe_for_upload_validates_platform_rule_id_keys_and_nested_object_keys() {
    let transport = MockTransport::default();
    let client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        InMemoryKnowledgeCache::new(),
    )
    .expect("client init");

    let preview = sample_preview_with_sensitive_data();
    let base =
        DiagnosticReportPayload::from_preview(&valid_consent(), &sample_platform(), &preview)
            .expect("valid base payload");

    let mut bad_distro = base.clone();
    bad_distro.platform.distribution_id = "fedora /home/alice".to_owned();
    assert_eq!(
        client
            .upload_diagnostic_report(&bad_distro)
            .await
            .expect_err("bad distribution_id must fail")
            .code,
        ErrorCode::InvalidArgument
    );

    let mut bad_version = base.clone();
    bad_version.platform.version_id = "42;rm".to_owned();
    assert_eq!(
        client
            .upload_diagnostic_report(&bad_version)
            .await
            .expect_err("bad version_id must fail")
            .code,
        ErrorCode::InvalidArgument
    );

    let mut bad_arch = base.clone();
    bad_arch.platform.architecture = "x86_64 token=abc".to_owned();
    assert_eq!(
        client
            .upload_diagnostic_report(&bad_arch)
            .await
            .expect_err("bad architecture must fail")
            .code,
        ErrorCode::InvalidArgument
    );

    let mut bad_rule_id = base.clone();
    bad_rule_id.findings[0].rule_id = "audio.rule./home/alice".to_owned();
    assert_eq!(
        client
            .upload_diagnostic_report(&bad_rule_id)
            .await
            .expect_err("unredacted rule_id must fail")
            .code,
        ErrorCode::UnsafeOperation
    );

    let mut bad_ev_key = base.clone();
    bad_ev_key.findings[0].evidence[0].key = "audio.192.168.1.5.status".to_owned();
    assert_eq!(
        client
            .upload_diagnostic_report(&bad_ev_key)
            .await
            .expect_err("unredacted evidence key must fail")
            .code,
        ErrorCode::UnsafeOperation
    );

    let mut bad_nested_key = base.clone();
    bad_nested_key.findings[0].evidence[0].value = json!({"/home/alice/path": true});
    assert_eq!(
        client
            .upload_diagnostic_report(&bad_nested_key)
            .await
            .expect_err("unredacted nested object key must fail")
            .code,
        ErrorCode::UnsafeOperation
    );

    // Explicitly allowlisted non-PII user-service keys are accepted, while arbitrary user keys fail.
    let mut allowed_user_key = base.clone();
    allowed_user_key.findings[0].evidence[0].key = "service.user.pipewire.active".to_owned();
    assert!(allowed_user_key.verify_safe_for_upload().is_ok());

    let mut tdd_user_key = base.clone();
    tdd_user_key.findings[0].evidence[0].key = "service.pipewire.user.active".to_owned();
    assert!(tdd_user_key.verify_safe_for_upload().is_ok());

    let mut denied_user_key = base;
    denied_user_key.findings[0].evidence[0].key = "service.user.alice.active".to_owned();
    assert_eq!(
        denied_user_key
            .verify_safe_for_upload()
            .expect_err("arbitrary service.user.<name> key must stay blocked")
            .code,
        ErrorCode::UnsafeOperation
    );
    assert_eq!(transport.call_count(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn final_review_guards_cover_request_id_cache_validation_trust_and_offline_ordering() {
    // 1. Mismatched envelope.meta.request_id is rejected.
    let transport = MockTransport::default();
    let mismatch_body = serde_json::to_vec(&ApiResponse {
        data: Some(HealthStatus {
            status: "ok".to_owned(),
            api_version: API_VERSION.to_owned(),
            protocol_version: PROTOCOL_VERSION,
        }),
        meta: ApiMeta {
            request_id: "req-wrong".to_owned(),
            api_version: API_VERSION.to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        error: None,
    })
    .expect("serialize mismatch envelope");
    transport
        .set_raw(
            "GET /api/v1/health",
            Ok(TransportResponse {
                status: 200,
                body: mismatch_body,
                headers: HashMap::new(),
            }),
        )
        .await;
    let client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        InMemoryKnowledgeCache::new(),
    )
    .expect("client init");
    assert_eq!(
        client
            .health()
            .await
            .expect_err("mismatched request_id must fail")
            .code,
        ErrorCode::RemoteServiceUnavailable
    );

    // 2. Malformed content_hash in search_knowledge is skipped instead of cached.
    let cache = InMemoryKnowledgeCache::new();
    let search_client = KnowledgeClient::new(
        enabled_config(),
        transport.clone(),
        TestOnlySignatureVerifier,
        sample_trust_store(),
        cache.clone(),
    )
    .expect("client init");
    let platform = PlatformQuery {
        distribution_id: "fedora".to_owned(),
        version_id: "42".to_owned(),
        kernel_release: "6.x".to_owned(),
        architecture: "x86_64".to_owned(),
    };
    let req = KnowledgeSearchRequest {
        query: "PipeWire".to_owned(),
        platform,
        categories: vec![],
        limit: 10,
        language: "en".to_owned(),
        cursor: None,
    };
    let valid_item = KnowledgeSearchItem {
        id: "kb-valid-hash".to_owned(),
        title: "Valid PipeWire".to_owned(),
        summary: "Good hash.".to_owned(),
        source: "Linux Doctor".to_owned(),
        review_status: ReviewStatus::Verified,
        updated_at: NOW,
        compatibility: json!({}),
        content_hash: sha256_hex(b"valid"),
    };
    let bad_hash_item = KnowledgeSearchItem {
        id: "kb-bad-hash".to_owned(),
        content_hash: "not-a-64-char-hex-hash".to_owned(),
        ..valid_item.clone()
    };
    transport
        .set_json(
            "GET /api/v1/knowledge/search",
            200,
            &KnowledgeSearchResponse {
                items: vec![valid_item, bad_hash_item],
                next_cursor: None,
            },
        )
        .await;
    let search_resp = search_client
        .search_knowledge(&req, NOW)
        .await
        .expect("search succeeds");
    assert_eq!(search_resp.items.len(), 2);
    assert!(cache.get_knowledge("kb-valid-hash", NOW).await.is_some());
    assert!(cache.get_knowledge("kb-bad-hash", NOW).await.is_none());

    // 3. Offline client validates search_knowledge and submit_feedback inputs before NetworkUnavailable.
    let offline = KnowledgeClient::offline();
    let empty_req = KnowledgeSearchRequest {
        query: "   ".to_owned(),
        ..req.clone()
    };
    assert_eq!(
        offline
            .search_knowledge(&empty_req, NOW)
            .await
            .expect_err("empty query must return InvalidArgument offline")
            .code,
        ErrorCode::InvalidArgument
    );
    let zero_limit = KnowledgeSearchRequest { limit: 0, ..req };
    assert_eq!(
        offline
            .search_knowledge(&zero_limit, NOW)
            .await
            .expect_err("limit 0 must return InvalidArgument offline")
            .code,
        ErrorCode::InvalidArgument
    );
    let fb = FeedbackRequest {
        helpful: true,
        resolved: false,
        comment: None,
    };
    assert_eq!(
        offline
            .submit_feedback(".", &fb)
            .await
            .expect_err("dot report_id must return InvalidArgument offline")
            .code,
        ErrorCode::InvalidArgument
    );

    // 4. InMemoryKnowledgeCache::put_playbook rejects empty/whitespace required fields.
    let valid_pb_cache = ld_knowledge::PlaybookCacheEntry {
        id: "audio.pb".to_owned(),
        version: "1.0.0".to_owned(),
        content_json: json!({}),
        signature: "sig".to_owned(),
        signer_id: "key-1".to_owned(),
        compatible_platforms_json: json!(["fedora"]),
        risk: RepairRisk::Low,
        content_hash: sha256_hex(b"pb"),
        fetched_at: NOW,
        expires_at: None,
        enabled: true,
    };
    for bad in [
        ld_knowledge::PlaybookCacheEntry {
            id: "  ".to_owned(),
            ..valid_pb_cache.clone()
        },
        ld_knowledge::PlaybookCacheEntry {
            version: String::new(),
            ..valid_pb_cache.clone()
        },
        ld_knowledge::PlaybookCacheEntry {
            signature: " ".to_owned(),
            ..valid_pb_cache.clone()
        },
        ld_knowledge::PlaybookCacheEntry {
            signer_id: String::new(),
            ..valid_pb_cache.clone()
        },
        ld_knowledge::PlaybookCacheEntry {
            content_hash: "\t".to_owned(),
            ..valid_pb_cache.clone()
        },
    ] {
        assert_eq!(
            cache
                .put_playbook(bad)
                .await
                .expect_err("blank playbook cache field must fail")
                .code,
            ErrorCode::InvalidArgument
        );
    }

    // 5. verify_article_trust rejects non-https:// source_url.
    let body = "Body text.";
    for bad_source in [
        "http://knowledge.linuxdoctor.example/article",
        "javascript:alert(1)",
    ] {
        let article = KnowledgeArticle {
            id: "kb-1".to_owned(),
            title: "Title".to_owned(),
            summary: "Summary".to_owned(),
            body_markdown: body.to_owned(),
            source: "Docs".to_owned(),
            source_url: Some(bad_source.to_owned()),
            license: None,
            review_status: ReviewStatus::Verified,
            updated_at: NOW,
            compatibility: json!({}),
            content_hash: sha256_hex(body.as_bytes()),
            signature: None,
        };
        assert_eq!(
            ld_knowledge::verify_article_trust(
                &article,
                "kb-1",
                &sample_trust_store(),
                &TestOnlySignatureVerifier,
                NOW,
            )
            .expect_err("non-https source_url must be rejected")
            .code,
            ErrorCode::PlaybookInvalid
        );
    }

    // 6. canonical_playbook_digest changes when deprecation changes.
    let base_pb = sample_signed_playbook(VALID_PLAYBOOK_YAML, ReviewStatus::Verified);
    let mut dep_pb = base_pb.clone();
    dep_pb.deprecation = Some(DeprecationNotice {
        reason: "Superseded".to_owned(),
        replacement_id: Some("audio.pb.v2".to_owned()),
        deprecated_at: NOW,
    });
    assert_ne!(
        canonical_playbook_digest(&base_pb),
        canonical_playbook_digest(&dep_pb)
    );

    // 7. Mixed-case and uppercase shell fields are rejected.
    for field_name in ["Shell", "SHELL"] {
        let yaml = format!(
            "id: audio.restart_pipewire_user_service\nversion: 1.0.0\nrisk: low\noperations:\n  - id: bad_step\n    operation_id: systemd.user_service.inspect\n    {field_name}: id\n"
        );
        let pb = sample_signed_playbook(&yaml, ReviewStatus::Verified);
        assert_eq!(
            ld_knowledge::verify_playbook_envelope(
                &pb,
                &pb.id,
                &sample_trust_store(),
                &TestOnlySignatureVerifier,
                NOW,
            )
            .expect_err("case-variant shell field must be rejected")
            .code,
            ErrorCode::PlaybookInvalid
        );
    }
}
