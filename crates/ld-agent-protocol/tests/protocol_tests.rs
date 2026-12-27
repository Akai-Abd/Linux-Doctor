//! Protocol validation, redaction, and fail-closed tests for `ld-agent-protocol`.

use ld_agent_protocol::{
    AuthorizePlanResponse, CheckOperationRequest, ExecuteOperationRequest, MAX_PAYLOAD_BYTES,
    MAX_REQUEST_ID_LEN, PROTOCOL_VERSION, RollbackOperationRequest, decode_request,
};
use ld_domain::{ErrorCode, RepairRisk};
use serde_json::json;

#[test]
fn decodes_valid_request_and_rejects_oversized_bad_version_or_bad_request_id() {
    let ok = format!(
        r#"{{"protocol_version":{PROTOCOL_VERSION},"request_id":"req-1","payload":{{"operation_id":"systemd.user_service.inspect","arguments":{{}}}}}}"#
    );
    let parsed = decode_request::<CheckOperationRequest>(&ok, MAX_PAYLOAD_BYTES).unwrap();
    assert_eq!(parsed.request_id, "req-1");
    assert_eq!(parsed.payload.operation_id, "systemd.user_service.inspect");

    assert_eq!(
        decode_request::<CheckOperationRequest>(&ok, 16)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    let bad_ver =
        r#"{"protocol_version":9,"request_id":"r","payload":{"operation_id":"x","arguments":{}}}"#;
    assert_eq!(
        decode_request::<CheckOperationRequest>(bad_ver, MAX_PAYLOAD_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    let long_id = "x".repeat(MAX_REQUEST_ID_LEN + 1);
    let bad_id = format!(
        r#"{{"protocol_version":1,"request_id":"{long_id}","payload":{{"operation_id":"x","arguments":{{}}}}}}"#
    );
    assert_eq!(
        decode_request::<CheckOperationRequest>(&bad_id, MAX_PAYLOAD_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    let empty_id = r#"{"protocol_version":1,"request_id":"   ","payload":{"operation_id":"x","arguments":{}}}"#;
    assert_eq!(
        decode_request::<CheckOperationRequest>(empty_id, MAX_PAYLOAD_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn blocks_request_id_log_injection_and_oversized_reflection_on_bad_version() {
    let injected = r#"{"protocol_version":1,"request_id":"req-1\nFAKE_AUDIT","payload":{"operation_id":"x","arguments":{}}}"#;
    let err = decode_request::<CheckOperationRequest>(injected, MAX_PAYLOAD_BYTES).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(err.correlation_id, "unknown");

    let huge_id = "z".repeat(4096);
    let bad_ver_huge = format!(
        r#"{{"protocol_version":99,"request_id":"{huge_id}","payload":{{"operation_id":"x","arguments":{{}}}}}}"#
    );
    let err =
        decode_request::<CheckOperationRequest>(&bad_ver_huge, MAX_PAYLOAD_BYTES).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert_eq!(err.correlation_id, "unknown");
}

#[test]
fn unknown_enum_variants_fail_closed_and_tokens_are_redacted_in_debug() {
    assert!(serde_json::from_str::<RepairRisk>("\"shell_exec\"").is_err());

    let secret = "opaque_secret_capability_987";
    let auth_resp = AuthorizePlanResponse {
        authorization_token: secret.to_owned(),
        expires_at_ms: 1_000,
    };
    let exec_req = ExecuteOperationRequest {
        authorization_token: secret.to_owned(),
        plan_digest: "sha256:abc".to_owned(),
        operation_id: "op.test".to_owned(),
        arguments: json!({}),
        transaction_id: "tx-1".to_owned(),
        step_id: "step-1".to_owned(),
    };
    let rb_req = RollbackOperationRequest {
        authorization_token: secret.to_owned(),
        plan_digest: "sha256:abc".to_owned(),
        transaction_id: "tx-1".to_owned(),
        operation_id: "op.test".to_owned(),
        handle: json!({}),
    };

    for dbg in [
        format!("{auth_resp:?}"),
        format!("{exec_req:?}"),
        format!("{rb_req:?}"),
    ] {
        assert!(!dbg.contains(secret), "token leaked in debug: {dbg}");
        assert!(dbg.contains("[REDACTED]"));
    }
}
