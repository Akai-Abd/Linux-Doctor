//! Contract tests for `ld-contracts` envelopes and protocol validation.

use ld_contracts::{
    ApiResponseEnvelope, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, RequestEnvelope, ResponseMeta,
    validate_request_envelope,
};
use ld_domain::ErrorCode;
use serde_json::json;

#[test]
fn validates_protocol_version_and_message_size_limit() {
    let ok = RequestEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id: "req-1".to_owned(),
        payload: json!({ "scope": "system" }),
    };
    assert!(validate_request_envelope(&ok, MAX_MESSAGE_BYTES).is_ok());

    let bad_version = RequestEnvelope {
        protocol_version: 99,
        request_id: "req-2".to_owned(),
        payload: json!({}),
    };
    assert_eq!(
        validate_request_envelope(&bad_version, MAX_MESSAGE_BYTES)
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );

    let too_large = RequestEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id: "req-3".to_owned(),
        payload: json!({ "blob": "a".repeat(200) }),
    };
    assert_eq!(
        validate_request_envelope(&too_large, 64).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn api_response_envelope_round_trips() {
    let env = ApiResponseEnvelope {
        data: Some(json!({ "status": "ok" })),
        meta: ResponseMeta {
            request_id: "req-1".to_owned(),
            api_version: "v1".to_owned(),
            protocol_version: PROTOCOL_VERSION,
        },
        error: None,
    };
    let round_tripped: ApiResponseEnvelope<serde_json::Value> =
        serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
    assert_eq!(round_tripped, env);
}
