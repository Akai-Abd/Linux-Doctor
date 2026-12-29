//! Integration tests for `ld_knowledge::trust::Ed25519SignatureVerifier`.

use ed25519_dalek::{Signer as _, SigningKey};
use ld_domain::{ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use ld_knowledge::trust::{
    ContentSignature, ContentTrustStore, DenyAllSignatureVerifier, DeprecationNotice,
    Ed25519SignatureVerifier, SignatureVerifier, SignedPlaybookEnvelope, TrustedKey,
    canonical_playbook_digest, sha256_hex, verify_playbook_envelope,
};

const NOW: UnixMillis = UnixMillis(1_766_880_000_000);
const EXPIRES: UnixMillis = UnixMillis(1_766_966_400_000);
const SAMPLE_YAML: &str = "\
id: audio.wireplumber.restart
version: \"1.0.0\"
risk: low
operations:
  - id: step-1
    operation_id: systemd.user_service.restart
";

fn encode_base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[usize::from(b0 >> 2)] as char);
        out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[usize::from(b2 & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn signing_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn trusted_key(key_id: &str, key: &SigningKey) -> TrustedKey {
    TrustedKey {
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_bytes: key.verifying_key().to_bytes().to_vec(),
        not_before: UnixMillis(NOW.0 - 1_000),
        not_after: Some(EXPIRES),
        revoked: false,
    }
}

fn build_signed_envelope(key_id: &str, key: &SigningKey) -> SignedPlaybookEnvelope {
    let mut envelope = SignedPlaybookEnvelope {
        id: "audio.wireplumber.restart".to_owned(),
        version: "1.0.0".to_owned(),
        content_yaml: SAMPLE_YAML.to_owned(),
        content_hash: sha256_hex(SAMPLE_YAML.as_bytes()),
        review_status: ReviewStatus::Verified,
        deprecation: None,
        risk: RepairRisk::Low,
        compatible_platforms: vec!["ubuntu".to_owned()],
        signature: ContentSignature {
            algorithm: "ed25519".to_owned(),
            key_id: key_id.to_owned(),
            signature_b64: String::new(),
            signed_at: NOW,
            expires_at: Some(EXPIRES),
        },
        fetched_at: NOW,
        expires_at: Some(EXPIRES),
    };
    let digest = canonical_playbook_digest(&envelope);
    let sig = key.sign(digest.as_bytes());
    envelope.signature.signature_b64 = encode_base64_std(&sig.to_bytes());
    envelope
}

fn add_ed25519_order_l_to_s(sig_bytes: &[u8; 64]) -> [u8; 64] {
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
fn valid_ed25519_envelope_passes_verify_playbook_trust() {
    let key = signing_key(0x55);
    let mut trust = ContentTrustStore::new();
    trust.add_key(trusted_key("rel-2026", &key)).unwrap();
    let envelope = build_signed_envelope("rel-2026", &key);

    verify_playbook_envelope(
        &envelope,
        &envelope.id,
        &trust,
        &Ed25519SignatureVerifier,
        NOW,
    )
    .expect("valid Ed25519 envelope must pass verification");

    // Existing DenyAllSignatureVerifier must remain fail-closed.
    let err = verify_playbook_envelope(
        &envelope,
        &envelope.id,
        &trust,
        &DenyAllSignatureVerifier,
        NOW,
    )
    .expect_err("DenyAllSignatureVerifier must remain fail-closed");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);
}

#[test]
fn rejects_tampered_yaml_tampered_risk_tampered_deprecation_and_wrong_key() {
    let key = signing_key(0x66);
    let other = signing_key(0x77);
    let envelope = build_signed_envelope("rel-2026", &key);

    let mut valid_trust = ContentTrustStore::new();
    valid_trust.add_key(trusted_key("rel-2026", &key)).unwrap();

    let mut wrong_trust = ContentTrustStore::new();
    wrong_trust
        .add_key(trusted_key("rel-2026", &other))
        .unwrap();

    // Tampered YAML (with content_hash updated so the signature check is what catches it)
    let mut tampered_yaml = envelope.clone();
    tampered_yaml.content_yaml.push_str("# tampered\n");
    tampered_yaml.content_hash = sha256_hex(tampered_yaml.content_yaml.as_bytes());
    assert_eq!(
        verify_playbook_envelope(
            &tampered_yaml,
            &tampered_yaml.id,
            &valid_trust,
            &Ed25519SignatureVerifier,
            NOW,
        )
        .expect_err("tampered YAML must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Tampered risk
    let mut tampered_risk = envelope.clone();
    tampered_risk.risk = RepairRisk::High;
    assert_eq!(
        verify_playbook_envelope(
            &tampered_risk,
            &tampered_risk.id,
            &valid_trust,
            &Ed25519SignatureVerifier,
            NOW,
        )
        .expect_err("tampered risk must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Tampered deprecation: verify direct Ed25519 verifier rejects modified digest
    let mut tampered_deprecation = envelope.clone();
    tampered_deprecation.deprecation = Some(DeprecationNotice {
        reason: "superseded".to_owned(),
        replacement_id: None,
        deprecated_at: NOW,
    });
    let tampered_digest = canonical_playbook_digest(&tampered_deprecation);
    assert_eq!(
        Ed25519SignatureVerifier
            .verify(
                &trusted_key("rel-2026", &key),
                &tampered_digest,
                &tampered_deprecation.signature,
            )
            .expect_err("tampered deprecation digest must fail signature verification")
            .code,
        ErrorCode::PlaybookInvalid
    );
    // And envelope verification also rejects deprecated playbooks.
    assert_eq!(
        verify_playbook_envelope(
            &tampered_deprecation,
            &tampered_deprecation.id,
            &valid_trust,
            &Ed25519SignatureVerifier,
            NOW,
        )
        .expect_err("deprecated envelope must fail")
        .code,
        ErrorCode::PlaybookDeprecated
    );

    // Wrong key
    assert_eq!(
        verify_playbook_envelope(
            &envelope,
            &envelope.id,
            &wrong_trust,
            &Ed25519SignatureVerifier,
            NOW,
        )
        .expect_err("wrong key must fail")
        .code,
        ErrorCode::PlaybookInvalid
    );
}

#[test]
fn rejects_malformed_base64_whitespace_non_canonical_padding_and_wrong_len() {
    let key = signing_key(0x88);
    let tk = trusted_key("rel-2026", &key);
    let envelope = build_signed_envelope("rel-2026", &key);
    let digest = canonical_playbook_digest(&envelope);
    let raw_sig = key.sign(digest.as_bytes()).to_bytes();
    let valid_b64 = encode_base64_std(&raw_sig);
    assert_eq!(valid_b64.len(), 88);
    assert!(valid_b64.ends_with("=="));

    // Unpadded base64
    let unpadded = valid_b64.trim_end_matches('=').to_owned();
    // Embedded / surrounding whitespace
    let embedded_ws = format!("{}\n{}", &valid_b64[..40], &valid_b64[40..]);
    let leading_ws = format!(" {valid_b64}");
    let trailing_ws = format!("{valid_b64} ");
    // Non-canonical padding: flip a low unused bit (LSB of char 85, index 85 before "==")
    let b64_alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut non_canonical_bytes = valid_b64.as_bytes().to_vec();
    let idx = b64_alphabet
        .iter()
        .position(|c| *c == non_canonical_bytes[85])
        .expect("valid base64 char");
    non_canonical_bytes[85] = b64_alphabet[idx | 0x01];
    let non_canonical = String::from_utf8(non_canonical_bytes).expect("ascii");
    // Wrong decoded length (63 bytes)
    let wrong_len = encode_base64_std(&raw_sig[..63]);
    // Malleable signature (S + L)
    let malleable = encode_base64_std(&add_ed25519_order_l_to_s(&raw_sig));
    // Malformed alphabet / URL-safe
    let bad_char = format!("{}@{}", &valid_b64[..10], &valid_b64[11..]);

    for (label, b64) in [
        ("unpadded", unpadded),
        ("embedded whitespace", embedded_ws),
        ("leading whitespace", leading_ws),
        ("trailing whitespace", trailing_ws),
        ("non-canonical padding", non_canonical),
        ("wrong length", wrong_len),
        ("malleable signature", malleable),
        ("bad character", bad_char),
    ] {
        let mut sig = envelope.signature.clone();
        sig.signature_b64 = b64;
        assert_eq!(
            Ed25519SignatureVerifier
                .verify(&tk, &digest, &sig)
                .expect_err(label)
                .code,
            ErrorCode::PlaybookInvalid,
            "{label}"
        );
    }

    // Wrong public key length (31 bytes)
    let mut short_key = tk.clone();
    short_key.public_key_bytes.pop();
    assert_eq!(
        Ed25519SignatureVerifier
            .verify(&short_key, &digest, &envelope.signature)
            .expect_err("short public key must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );

    // Non-ed25519 algorithm
    let mut other_alg_key = tk;
    other_alg_key.algorithm = "ed448".to_owned();
    let mut other_alg_sig = envelope.signature;
    other_alg_sig.algorithm = "ed448".to_owned();
    assert_eq!(
        Ed25519SignatureVerifier
            .verify(&other_alg_key, &digest, &other_alg_sig)
            .expect_err("non-ed25519 algorithm must fail")
            .code,
        ErrorCode::PlaybookInvalid
    );
}

#[test]
fn empty_trust_store_fails_closed() {
    let key = signing_key(0x99);
    let envelope = build_signed_envelope("rel-2026", &key);
    let empty = ContentTrustStore::new();

    let err = verify_playbook_envelope(
        &envelope,
        &envelope.id,
        &empty,
        &Ed25519SignatureVerifier,
        NOW,
    )
    .expect_err("empty trust store must fail closed");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);
}

fn build_article(key_id: &str, key: &SigningKey, signed: bool) -> ld_knowledge::KnowledgeArticle {
    let body = "# Fix audio\nRestart PipeWire.\n".to_owned();
    let content_hash = sha256_hex(body.as_bytes());
    let mut article = ld_knowledge::KnowledgeArticle {
        id: "audio.pipewire.guide".to_owned(),
        title: "PipeWire Guide".to_owned(),
        summary: "Safe restart steps".to_owned(),
        body_markdown: body,
        source: "linux-doctor".to_owned(),
        source_url: Some("https://docs.example.org/pipewire".to_owned()),
        license: Some("CC-BY-SA-4.0".to_owned()),
        review_status: ReviewStatus::Verified,
        updated_at: NOW,
        compatibility: serde_json::json!({ "distro": "ubuntu" }),
        content_hash,
        signature: None,
    };
    if signed {
        let mut sig_meta = ContentSignature {
            algorithm: "ed25519".to_owned(),
            key_id: key_id.to_owned(),
            signature_b64: String::new(),
            signed_at: NOW,
            expires_at: Some(EXPIRES),
        };
        let digest = ld_knowledge::trust::canonical_article_digest(&article, &sig_meta);
        let sig = key.sign(digest.as_bytes());
        sig_meta.signature_b64 = encode_base64_std(&sig.to_bytes());
        article.signature = Some(sig_meta);
    }
    article
}

#[test]
fn rejects_unsigned_verified_article() {
    let key = signing_key(0x41);
    let mut trust = ContentTrustStore::new();
    trust.add_key(trusted_key("rel-2026", &key)).unwrap();
    let unsigned = build_article("rel-2026", &key, false);

    let err = ld_knowledge::trust::verify_article_trust(
        &unsigned,
        &unsigned.id,
        &trust,
        &Ed25519SignatureVerifier,
        NOW,
    )
    .expect_err("unsigned verified article must be rejected");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);
}

#[test]
fn rejects_article_with_tampered_title_or_source_url() {
    let key = signing_key(0x42);
    let mut trust = ContentTrustStore::new();
    trust.add_key(trusted_key("rel-2026", &key)).unwrap();
    let valid = build_article("rel-2026", &key, true);
    ld_knowledge::trust::verify_article_trust(
        &valid,
        &valid.id,
        &trust,
        &Ed25519SignatureVerifier,
        NOW,
    )
    .expect("valid signed article must verify");

    let mut article = valid;
    article.title = "Fake phishing title".to_owned();
    article.source_url = Some("https://evil.example.net/login".to_owned());

    let err = ld_knowledge::trust::verify_article_trust(
        &article,
        &article.id,
        &trust,
        &Ed25519SignatureVerifier,
        NOW,
    )
    .expect_err("article with tampered title/URL must fail verification");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);
}

#[test]
fn rejects_duplicate_key_id_and_aliased_public_key_in_content_trust_store() {
    let key = signing_key(0x43);
    let mut trust = ContentTrustStore::new();
    let mut revoked = trusted_key("rel-2026", &key);
    revoked.revoked = true;
    trust.add_key(revoked).unwrap();

    let dup_err = trust
        .add_key(trusted_key("rel-2026", &key))
        .expect_err("duplicate key_id must be rejected");
    assert_eq!(dup_err.code, ErrorCode::PlaybookInvalid);

    let alias_err = trust
        .add_key(trusted_key("rel-2026-alias", &key))
        .expect_err("aliased public key must be rejected");
    assert_eq!(alias_err.code, ErrorCode::PlaybookInvalid);
}
