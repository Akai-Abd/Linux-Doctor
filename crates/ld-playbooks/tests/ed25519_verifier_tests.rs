//! Integration tests for `ld_playbooks::Ed25519SignatureVerifier`.

use std::fmt::Write as _;

use ed25519_dalek::{Signer as _, SigningKey};
use ld_domain::{ErrorCode, InitSystem, RepairRisk, ReviewStatus, UnixMillis};
use ld_playbooks::{
    BackupRequirement, DenyAllSignatureVerifier, Ed25519SignatureVerifier, PlatformTarget,
    Playbook, PlaybookPlatforms, PlaybookSignature, PlaybookStep, SignatureVerifier, TrustStore,
    TrustedKey, canonical_playbook_payload, validate_playbook,
};
use serde_json::json;

const NOW: UnixMillis = UnixMillis(1_766_880_000_000);
const EXPIRES: UnixMillis = UnixMillis(1_766_966_400_000);
const ALLOWED_OPS: &[&str] = &["systemd.user_service.restart"];

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sample_platform() -> PlatformTarget {
    PlatformTarget {
        distro_id: "ubuntu".to_owned(),
        architecture: "x86_64".to_owned(),
        init_system: InitSystem::Systemd,
        kernel_version: Some("6.8.0".to_owned()),
    }
}

fn sample_playbook() -> Playbook {
    Playbook {
        id: "audio.wireplumber.restart".to_owned(),
        version: "1.0.0".to_owned(),
        title: "Restart WirePlumber".to_owned(),
        description: "Restarts the user WirePlumber session service.".to_owned(),
        platforms: PlaybookPlatforms {
            distro_ids: vec!["ubuntu".to_owned()],
            architectures: vec!["x86_64".to_owned()],
            init_systems: vec![InitSystem::Systemd],
            min_kernel: None,
            max_kernel: None,
        },
        risk: RepairRisk::Low,
        requires_reboot: false,
        review_status: ReviewStatus::Verified,
        deprecation: None,
        evidence_requirements: Vec::new(),
        operations: vec![PlaybookStep {
            id: "step-1".to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            arguments: json!({ "unit": "wireplumber.service" }),
            timeout_seconds: 30,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        }],
        signature: None,
    }
}

fn signing_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn trusted_key(
    key_id: &str,
    key: &SigningKey,
    revoked: bool,
    expires_at: UnixMillis,
) -> TrustedKey {
    TrustedKey {
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_hex: encode_hex(key.verifying_key().as_bytes()),
        revoked,
        expires_at,
    }
}

fn sign_playbook(playbook: &Playbook, key_id: &str, key: &SigningKey) -> PlaybookSignature {
    let payload = canonical_playbook_payload(playbook).expect("canonical payload");
    let sig = key.sign(&payload);
    PlaybookSignature {
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        signature_hex: encode_hex(&sig.to_bytes()),
        signed_at: NOW,
    }
}

fn add_ed25519_order_l_to_s(sig_bytes: &[u8; 64]) -> [u8; 64] {
    // Curve25519 group order L in little-endian bytes.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut out = *sig_bytes;
    let mut carry: u16 = 0;
    for (idx, order_byte) in ORDER_L.iter().enumerate() {
        let sum = u16::from(out[32 + idx]) + u16::from(*order_byte) + carry;
        out[32 + idx] = u8::try_from(sum & 0xff).expect("masked byte fits u8");
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L must fit in 32 bytes for malleability test");
    out
}

#[test]
fn valid_ed25519_playbook_signature_passes_validate_playbook() {
    let key = signing_key(0x11);
    let trust_store = TrustStore::new([trusted_key("rel-2026", &key, false, EXPIRES)]).unwrap();
    let mut playbook = sample_playbook();
    playbook.signature = Some(sign_playbook(&playbook, "rel-2026", &key));

    let validated = validate_playbook(
        &playbook,
        &sample_platform(),
        ALLOWED_OPS,
        &Ed25519SignatureVerifier,
        &trust_store,
        NOW,
    )
    .expect("valid Ed25519 playbook signature must verify");
    assert!(validated.plan_digest.starts_with("sha256:"));
    assert_eq!(validated.step_ids, vec!["step-1"]);

    // Existing DenyAllSignatureVerifier must remain fail-closed even for a valid signature.
    let err = validate_playbook(
        &playbook,
        &sample_platform(),
        ALLOWED_OPS,
        &DenyAllSignatureVerifier,
        &trust_store,
        NOW,
    )
    .expect_err("DenyAllSignatureVerifier must remain fail-closed");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);
}

#[test]
fn rejects_tampered_payload_wrong_key_revoked_expired_empty_trust_store() {
    let key = signing_key(0x22);
    let other_key = signing_key(0x33);
    let mut playbook = sample_playbook();
    playbook.signature = Some(sign_playbook(&playbook, "rel-2026", &key));

    let valid_store = TrustStore::new([trusted_key("rel-2026", &key, false, EXPIRES)]).unwrap();
    let wrong_key_store =
        TrustStore::new([trusted_key("rel-2026", &other_key, false, EXPIRES)]).unwrap();
    let revoked_store = TrustStore::new([trusted_key("rel-2026", &key, true, EXPIRES)]).unwrap();
    let expired_store = TrustStore::new([trusted_key("rel-2026", &key, false, NOW)]).unwrap();
    let empty_store = TrustStore::default();

    let mut tampered = playbook.clone();
    tampered.title = "Tampered title".to_owned();

    for (label, pb, store) in [
        ("tampered payload", &tampered, &valid_store),
        ("wrong key", &playbook, &wrong_key_store),
        ("revoked key", &playbook, &revoked_store),
        ("expired key", &playbook, &expired_store),
        ("empty trust store", &playbook, &empty_store),
    ] {
        let err = validate_playbook(
            pb,
            &sample_platform(),
            ALLOWED_OPS,
            &Ed25519SignatureVerifier,
            store,
            NOW,
        )
        .expect_err(label);
        assert_eq!(err.code, ErrorCode::PlaybookInvalid, "{label}");
    }
}

#[test]
fn rejects_uppercase_hex_wrong_lengths_and_non_ed25519_algorithm() {
    let key = signing_key(0x44);
    let payload = canonical_playbook_payload(&sample_playbook()).expect("canonical payload");
    let sig_bytes = key.sign(&payload).to_bytes();
    let valid_sig = PlaybookSignature {
        key_id: "rel-2026".to_owned(),
        algorithm: "ed25519".to_owned(),
        signature_hex: encode_hex(&sig_bytes),
        signed_at: NOW,
    };

    let valid_store = TrustStore::new([trusted_key("rel-2026", &key, false, EXPIRES)]).unwrap();

    // Uppercase hex in signature
    let mut upper_sig = valid_sig.clone();
    upper_sig.signature_hex = upper_sig.signature_hex.to_ascii_uppercase();
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &upper_sig, &valid_store, NOW)
            .expect_err("uppercase signature hex must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Uppercase hex in trusted public key
    let mut upper_pk = trusted_key("rel-2026", &key, false, EXPIRES);
    upper_pk.public_key_hex = upper_pk.public_key_hex.to_ascii_uppercase();
    let upper_pk_store = TrustStore::new([upper_pk]).unwrap();
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &valid_sig, &upper_pk_store, NOW)
            .expect_err("uppercase public key hex must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Embedded whitespace in signature hex
    let mut ws_sig = valid_sig.clone();
    ws_sig.signature_hex.push(' ');
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &ws_sig, &valid_store, NOW)
            .expect_err("whitespace in signature hex must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Wrong signature byte length (63 bytes)
    let mut short_sig = valid_sig.clone();
    short_sig.signature_hex = encode_hex(&sig_bytes[..63]);
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &short_sig, &valid_store, NOW)
            .expect_err("short signature must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Wrong public key byte length (31 bytes)
    let mut short_pk = trusted_key("rel-2026", &key, false, EXPIRES);
    short_pk.public_key_hex = encode_hex(&key.verifying_key().as_bytes()[..31]);
    let short_pk_store = TrustStore::new([short_pk]).unwrap();
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &valid_sig, &short_pk_store, NOW)
            .expect_err("short public key must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Non-ed25519 algorithm (even when key and signature metadata match)
    let other_alg_key = TrustedKey {
        key_id: "rel-2026".to_owned(),
        algorithm: "ed448".to_owned(),
        public_key_hex: encode_hex(key.verifying_key().as_bytes()),
        revoked: false,
        expires_at: EXPIRES,
    };
    let other_alg_store = TrustStore::new([other_alg_key]).unwrap();
    let mut other_alg_sig = valid_sig.clone();
    other_alg_sig.algorithm = "ed448".to_owned();
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &other_alg_sig, &other_alg_store, NOW)
            .expect_err("non-ed25519 algorithm must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Malleable signature (S + L) must be rejected by verify_strict
    let malleable = add_ed25519_order_l_to_s(&sig_bytes);
    let mut malleable_sig = valid_sig;
    malleable_sig.signature_hex = encode_hex(&malleable);
    assert_eq!(
        Ed25519SignatureVerifier
            .verify_signature(&payload, &malleable_sig, &valid_store, NOW)
            .expect_err("malleable signature must fail verify_strict")
            .code,
        ErrorCode::PlaybookInvalid
    );
}

#[test]
fn rejects_duplicate_key_id_and_aliased_public_key() {
    let key = signing_key(0xAB);

    // Duplicate key_id must be rejected instead of overwriting a revoked key.
    let dup_err = TrustStore::new([
        trusted_key("rel-2026", &key, true, EXPIRES),
        trusted_key("rel-2026", &key, false, EXPIRES),
    ])
    .expect_err("duplicate key_id must be rejected");
    assert_eq!(dup_err.code, ErrorCode::PlaybookInvalid);

    // Same public key bytes under a second key_id must be rejected.
    let alias_err = TrustStore::new([
        trusted_key("rel-2026", &key, true, EXPIRES),
        trusted_key("rel-2026-alias", &key, false, EXPIRES),
    ])
    .expect_err("aliased public key must be rejected");
    assert_eq!(alias_err.code, ErrorCode::PlaybookInvalid);
}
