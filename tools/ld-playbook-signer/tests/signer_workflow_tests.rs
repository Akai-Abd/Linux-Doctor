//! End-to-end integration tests for `ld-playbook-signer` operations, CLI, and `ld-app-service` compatibility.

use ld_app_service::validate_trust_override_files;
use ld_domain::UnixMillis;
use ld_playbook_signer::trust_file::{load_trust_file, save_trust_file, to_playbooks_trust_store};
use ld_playbook_signer::{cli, keygen, revoke_key, sign_playbooks, verify_catalog};
use ld_playbooks::{
    Ed25519SignatureVerifier, Playbook, SignatureVerifier, canonical_playbook_payload,
};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const SIGNED_AT_MS: i64 = 1_767_225_600_000;
const EXPIRES_AT_MS: i64 = 1_798_761_600_000;

const SAMPLE_PLAYBOOK_YAML: &str = r#"id: network.flush_dns_cache
version: "1.0.0"
title: "Flush systemd-resolved DNS cache"
description: "Flushes the local DNS resolver cache via systemd-resolved."
platforms:
  distro_ids: ["ubuntu", "debian"]
  architectures: ["x86_64"]
  init_systems: ["systemd"]
risk: low
requires_reboot: false
review_status: verified
evidence_requirements:
  - key: network.dns.status
    max_age_seconds: 60
operations:
  - id: flush_cache
    operation_id: network.dns.flush_cache
    arguments:
      backend_id: systemd-resolved
    timeout_seconds: 20
    preconditions:
      - capability: systemd_resolved
    backup: none
"#;

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ld-playbook-signer-wf-{prefix}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli(args: &[&str]) -> (ExitCode, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let code = cli::run(owned, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).expect("stdout utf-8"),
        String::from_utf8(err).expect("stderr utf-8"),
    )
}

fn write_sample_playbook(catalog_dir: &Path, filename: &str, id: &str) -> PathBuf {
    fs::create_dir_all(catalog_dir).expect("create catalog dir");
    let path = catalog_dir.join(filename);
    let yaml = SAMPLE_PLAYBOOK_YAML.replace("network.flush_dns_cache", id);
    fs::write(&path, yaml).expect("write sample playbook");
    path
}

fn assert_sign_fails_unchanged(
    key_id: &str,
    key_path: &Path,
    trust_path: &Path,
    playbooks: &[PathBuf],
    signed_at: i64,
    expected: &[(PathBuf, String)],
) {
    assert!(
        sign_playbooks(
            key_id,
            key_path,
            trust_path,
            playbooks,
            UnixMillis(signed_at)
        )
        .is_err()
    );
    for (path, original) in expected {
        assert_eq!(&fs::read_to_string(path).expect("read unchanged"), original);
    }
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

#[test]
fn keygen_sign_verify_and_ld_app_service_roundtrip() {
    let dir = unique_temp_dir("roundtrip");
    let key_path = dir.join("release-2027-01.key");
    let trust_path = dir.join("trusted-keys.json");
    let catalog_dir = dir.join("catalog");
    let playbook_path = write_sample_playbook(
        &catalog_dir,
        "network.flush_dns_cache.yaml",
        "network.flush_dns_cache",
    );

    let (code, stdout, stderr) = run_cli(&[
        "keygen",
        "--key-id",
        "release-2027-01",
        "--private-key-out",
        path_str(&key_path),
        "--trusted-keys",
        path_str(&trust_path),
        "--expires-at",
        &EXPIRES_AT_MS.to_string(),
    ]);
    assert_eq!(code, ExitCode::SUCCESS, "keygen stderr: {stderr}");
    assert!(stderr.is_empty(), "unexpected keygen stderr: {stderr}");
    assert_eq!(
        fs::metadata(&key_path)
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let private_hex = fs::read_to_string(&key_path)
        .expect("read private key")
        .trim()
        .to_owned();
    assert_eq!(private_hex.len(), 64);

    let entries = load_trust_file(&trust_path).expect("load trust file");
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.key_id, "release-2027-01");
    assert_eq!(entry.algorithm, "ed25519");
    assert!(!entry.revoked);
    assert_eq!(entry.expires_at, UnixMillis(EXPIRES_AT_MS));
    assert!(stdout.contains("release-2027-01") && stdout.contains(&entry.public_key_hex));
    assert!(!stdout.contains(&private_hex) && !stderr.contains(&private_hex));

    let (code, stdout, stderr) = run_cli(&[
        "sign",
        "--key-id",
        "release-2027-01",
        "--private-key",
        path_str(&key_path),
        "--trusted-keys",
        path_str(&trust_path),
        "--playbook",
        path_str(&playbook_path),
        "--signed-at",
        &SIGNED_AT_MS.to_string(),
    ]);
    assert_eq!(code, ExitCode::SUCCESS, "sign stderr: {stderr}");
    assert!(!stdout.contains(&private_hex) && !stderr.contains(&private_hex));

    let verify_now = SIGNED_AT_MS + 1_000;
    let (code, _stdout, stderr) = run_cli(&[
        "verify",
        "--catalog",
        path_str(&catalog_dir),
        "--trusted-keys",
        path_str(&trust_path),
        "--require-signed",
        "--now",
        &verify_now.to_string(),
    ]);
    assert_eq!(code, ExitCode::SUCCESS, "verify stderr: {stderr}");

    let summary = verify_catalog(&catalog_dir, &trust_path, true, UnixMillis(verify_now))
        .expect("verify summary");
    assert_eq!(summary.verified_signed, 1);
    assert!(summary.unsigned_ids.is_empty());
    assert!(validate_trust_override_files(Some(&trust_path), None).is_empty());

    let signed_yaml = fs::read_to_string(&playbook_path).expect("read signed yaml");
    let playbook = Playbook::from_yaml(&signed_yaml).expect("parse signed yaml");
    let sig = playbook.signature.as_ref().expect("signature attached");
    assert_eq!(sig.key_id, "release-2027-01");
    assert_eq!(sig.algorithm, "ed25519");
    assert_eq!(sig.signed_at, UnixMillis(SIGNED_AT_MS));
    let payload = canonical_playbook_payload(&playbook).expect("canonical payload");
    let trust_store = to_playbooks_trust_store(&entries).expect("valid trust store");
    Ed25519SignatureVerifier
        .verify_signature(&payload, sig, &trust_store, UnixMillis(verify_now))
        .expect("ed25519 verify_strict succeeds");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keygen_warns_when_private_key_inside_git_worktree_and_rejects_duplicates() {
    let dir = unique_temp_dir("git-dup");
    fs::create_dir(dir.join(".git")).expect("create .git marker");
    let key_path = dir.join("release.key");
    let trust_path = dir.join("trusted-keys.json");

    let (code, _stdout, stderr) = run_cli(&[
        "keygen",
        "--key-id",
        "release-2027-01",
        "--private-key-out",
        key_path.to_str().expect("utf8 path"),
        "--trusted-keys",
        trust_path.to_str().expect("utf8 path"),
        "--expires-at",
        &EXPIRES_AT_MS.to_string(),
    ]);
    assert_eq!(code, ExitCode::SUCCESS, "keygen stderr: {stderr}");
    assert!(
        stderr.to_ascii_lowercase().contains("warning")
            && stderr.to_ascii_lowercase().contains("git"),
        "expected git worktree warning on stderr, got: {stderr}"
    );

    let key_before = fs::read(&key_path).expect("read original key");
    let trust_before = fs::read(&trust_path).expect("read original trust");

    // Duplicate key_id must fail without changing either file.
    let key_path_2 = dir.join("release-dup.key");
    let (code, _stdout, stderr) = run_cli(&[
        "keygen",
        "--key-id",
        "release-2027-01",
        "--private-key-out",
        key_path_2.to_str().expect("utf8 path"),
        "--trusted-keys",
        trust_path.to_str().expect("utf8 path"),
        "--expires-at",
        &EXPIRES_AT_MS.to_string(),
    ]);
    assert_ne!(code, ExitCode::SUCCESS);
    assert!(!stderr.is_empty());
    assert!(!key_path_2.exists(), "duplicate keygen must not write key");
    assert_eq!(fs::read(&key_path).expect("key unchanged"), key_before);
    assert_eq!(
        fs::read(&trust_path).expect("trust unchanged"),
        trust_before
    );

    // Existing private key file must not be overwritten even with a new key_id.
    let err = keygen(
        "release-2027-02",
        &key_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect_err("must refuse overwrite");
    let private_hex = String::from_utf8(key_before.clone()).expect("utf8");
    assert!(!err.contains(private_hex.trim()));
    assert_eq!(fs::read(&key_path).expect("key unchanged"), key_before);

    // Dangling symlink for --private-key-out must also be refused.
    let dangling_target = dir.join("dangling-target.key");
    let dangling_link = dir.join("dangling-link.key");
    symlink(&dangling_target, &dangling_link).expect("create dangling symlink");
    assert!(
        keygen(
            "release-2027-03",
            &dangling_link,
            &trust_path,
            UnixMillis(EXPIRES_AT_MS),
        )
        .is_err()
    );
    assert!(!dangling_target.exists());

    // Dangling symlink for --trusted-keys must fail rather than being treated as missing.
    let dangling_trust_target = dir.join("dangling-trust.json");
    let dangling_trust_link = dir.join("dangling-trust-link.json");
    symlink(&dangling_trust_target, &dangling_trust_link).expect("create dangling trust symlink");
    assert!(
        keygen(
            "release-2027-04",
            &dir.join("new-key.key"),
            &dangling_trust_link,
            UnixMillis(EXPIRES_AT_MS),
        )
        .is_err()
    );
    assert!(!dangling_trust_target.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_rejects_unsafe_perms_mismatched_key_unverified_deprecated_and_revoked() {
    let dir = unique_temp_dir("sign-reject");
    let key1_path = dir.join("k1.key");
    let key2_path = dir.join("k2.key");
    let trust_path = dir.join("trusted-keys.json");
    let catalog_dir = dir.join("catalog");
    let playbook_path = write_sample_playbook(
        &catalog_dir,
        "network.flush_dns_cache.yaml",
        "network.flush_dns_cache",
    );
    let original_yaml = fs::read_to_string(&playbook_path).expect("read original yaml");
    let expected_pb = [(playbook_path.clone(), original_yaml.clone())];

    keygen(
        "release-k1",
        &key1_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen k1");
    keygen(
        "release-k2",
        &key2_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen k2");

    // Unsafe permissions (0644).
    fs::set_permissions(&key1_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert_sign_fails_unchanged(
        "release-k1",
        &key1_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        SIGNED_AT_MS,
        &expected_pb,
    );
    fs::set_permissions(&key1_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");

    // Symlinked private key.
    let key_link = dir.join("k1-link.key");
    symlink(&key1_path, &key_link).expect("symlink key");
    assert_sign_fails_unchanged(
        "release-k1",
        &key_link,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        SIGNED_AT_MS,
        &expected_pb,
    );

    // Mismatched seed (k2 private key paired with k1 key_id).
    assert_sign_fails_unchanged(
        "release-k1",
        &key2_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        SIGNED_AT_MS,
        &expected_pb,
    );

    // Non-verified playbook (review_status: draft); valid sibling must also stay untouched.
    let draft_path = catalog_dir.join("draft.yaml");
    let draft_yaml =
        SAMPLE_PLAYBOOK_YAML.replace("review_status: verified", "review_status: draft");
    fs::write(&draft_path, &draft_yaml).expect("write draft");
    assert_sign_fails_unchanged(
        "release-k1",
        &key1_path,
        &trust_path,
        &[playbook_path.clone(), draft_path.clone()],
        SIGNED_AT_MS,
        &[
            (playbook_path.clone(), original_yaml.clone()),
            (draft_path, draft_yaml),
        ],
    );

    // Deprecated playbook (deprecation set).
    let dep_path = catalog_dir.join("deprecated.yaml");
    let dep_yaml = format!(
        "{SAMPLE_PLAYBOOK_YAML}deprecation:\n  reason: \"Superseded\"\n  deprecated_at: {SIGNED_AT_MS}\n"
    );
    fs::write(&dep_path, &dep_yaml).expect("write deprecated");
    assert_sign_fails_unchanged(
        "release-k1",
        &key1_path,
        &trust_path,
        std::slice::from_ref(&dep_path),
        SIGNED_AT_MS,
        &[(dep_path.clone(), dep_yaml)],
    );

    // Expired key (signed_at >= expires_at).
    assert_sign_fails_unchanged(
        "release-k1",
        &key1_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        EXPIRES_AT_MS,
        &expected_pb,
    );

    // Revoked key.
    assert!(revoke_key("release-k1", &trust_path).expect("revoke k1"));
    assert_sign_fails_unchanged(
        "release-k1",
        &key1_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        SIGNED_AT_MS,
        &expected_pb,
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_rejects_tampered_unknown_mismatched_key_id_expired_revoked_and_empty_store() {
    let dir = unique_temp_dir("verify-reject");
    let (key1_path, key2_path) = (dir.join("k1.key"), dir.join("k2.key"));
    let trust_path = dir.join("trusted-keys.json");
    let empty_trust_path = dir.join("empty-trust.json");
    fs::write(&empty_trust_path, "[]\n").expect("write empty trust");

    let catalog_dir = dir.join("catalog");
    let playbook_path = write_sample_playbook(
        &catalog_dir,
        "network.flush_dns_cache.yaml",
        "network.flush_dns_cache",
    );

    let (code, stdout, _stderr) = run_cli(&[
        "verify",
        "--catalog",
        path_str(&catalog_dir),
        "--trusted-keys",
        path_str(&empty_trust_path),
        "--now",
        &SIGNED_AT_MS.to_string(),
    ]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(stdout.contains('1'));

    let (code, _stdout, stderr) = run_cli(&[
        "verify",
        "--catalog",
        path_str(&catalog_dir),
        "--trusted-keys",
        path_str(&empty_trust_path),
        "--require-signed",
        "--now",
        &SIGNED_AT_MS.to_string(),
    ]);
    assert_ne!(code, ExitCode::SUCCESS);
    assert!(stderr.contains("network.flush_dns_cache"));

    keygen(
        "release-k1",
        &key1_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen k1");
    keygen(
        "release-k2",
        &key2_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen k2");
    sign_playbooks(
        "release-k1",
        &key1_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        UnixMillis(SIGNED_AT_MS),
    )
    .expect("sign k1");
    let signed_yaml = fs::read_to_string(&playbook_path).expect("read signed");

    // Unknown key_id (empty trust store) fails even without --require-signed.
    let err = verify_catalog(
        &catalog_dir,
        &empty_trust_path,
        false,
        UnixMillis(SIGNED_AT_MS),
    )
    .expect_err("unknown key");
    assert!(!err.contains(&signed_yaml));

    // Single-field tamper fails even without --require-signed.
    let tampered = signed_yaml.replace(
        "Flush systemd-resolved DNS cache",
        "Tampered DNS cache title",
    );
    fs::write(&playbook_path, &tampered).expect("write tampered");
    let err = verify_catalog(&catalog_dir, &trust_path, false, UnixMillis(SIGNED_AT_MS))
        .expect_err("tampered");
    assert!(!err.contains("Tampered DNS cache title"));

    // Claiming a different key_id fails verification.
    fs::write(
        &playbook_path,
        signed_yaml.replace("key_id: release-k1", "key_id: release-k2"),
    )
    .expect("write mismatched");
    assert!(verify_catalog(&catalog_dir, &trust_path, false, UnixMillis(SIGNED_AT_MS)).is_err());

    // Restore valid signed YAML and check expiry and revocation.
    fs::write(&playbook_path, &signed_yaml).expect("restore signed");
    assert!(verify_catalog(&catalog_dir, &trust_path, true, UnixMillis(EXPIRES_AT_MS)).is_err());
    assert!(verify_catalog(&catalog_dir, &trust_path, false, UnixMillis(EXPIRES_AT_MS)).is_err());

    let mut entries = load_trust_file(&trust_path).expect("load trust");
    entries[0].revoked = true;
    let revoked_trust = dir.join("revoked-trust.json");
    save_trust_file(&revoked_trust, &entries).expect("save revoked trust");
    assert!(verify_catalog(&catalog_dir, &revoked_trust, true, UnixMillis(SIGNED_AT_MS)).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_rejects_same_public_key_hex_key_id_aliasing() {
    let dir = unique_temp_dir("verify-alias");
    let key_path = dir.join("k1.key");
    let trust_path = dir.join("trusted-keys.json");
    let catalog_dir = dir.join("catalog");
    let playbook_path = write_sample_playbook(
        &catalog_dir,
        "network.flush_dns_cache.yaml",
        "network.flush_dns_cache",
    );

    keygen(
        "release-k1",
        &key_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen k1");
    sign_playbooks(
        "release-k1",
        &key_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        UnixMillis(SIGNED_AT_MS),
    )
    .expect("sign k1");

    let pub_hex = load_trust_file(&trust_path).expect("load trust")[0]
        .public_key_hex
        .clone();
    let aliased_trust = dir.join("aliased-trusted-keys.json");
    fs::write(
        &aliased_trust,
        format!(
            r#"[
                {{"key_id":"release-k1","algorithm":"ed25519","public_key_hex":"{pub_hex}","revoked":true,"expires_at":{EXPIRES_AT_MS}}},
                {{"key_id":"release-alias","algorithm":"ed25519","public_key_hex":"{pub_hex}","revoked":false,"expires_at":{EXPIRES_AT_MS}}}
            ]"#
        ),
    )
    .expect("write aliased trust store");

    let signed_yaml = fs::read_to_string(&playbook_path).expect("read signed");
    fs::write(
        &playbook_path,
        signed_yaml.replace("key_id: release-k1", "key_id: release-alias"),
    )
    .expect("relabel signature key_id");

    let err = verify_catalog(&catalog_dir, &aliased_trust, true, UnixMillis(SIGNED_AT_MS))
        .expect_err("aliased trust store must fail strict verify");
    assert!(!err.contains(&pub_hex), "error must not echo key hex");

    let err = verify_catalog(
        &catalog_dir,
        &aliased_trust,
        false,
        UnixMillis(SIGNED_AT_MS),
    )
    .expect_err("aliased trust store must fail non-strict verify");
    assert!(!err.contains(&pub_hex), "error must not echo key hex");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_rejects_duplicate_symlink_and_oversized_yaml() {
    let dir = unique_temp_dir("verify-hygiene");
    let trust_path = dir.join("trusted-keys.json");
    fs::write(&trust_path, "[]\n").expect("write empty trust");
    let catalog_dir = dir.join("catalog");
    let playbook_path = write_sample_playbook(
        &catalog_dir,
        "network.flush_dns_cache.yaml",
        "network.flush_dns_cache",
    );

    let dup_dir = dir.join("dup-catalog");
    let _ = write_sample_playbook(&dup_dir, "a.yaml", "network.flush_dns_cache");
    let _ = write_sample_playbook(&dup_dir, "b.yaml", "network.flush_dns_cache");
    assert!(verify_catalog(&dup_dir, &trust_path, false, UnixMillis(SIGNED_AT_MS)).is_err());

    let sym_dir = dir.join("sym-catalog");
    fs::create_dir_all(&sym_dir).expect("create sym catalog");
    symlink(&playbook_path, sym_dir.join("link.yaml")).expect("symlink yaml");
    assert!(verify_catalog(&sym_dir, &trust_path, false, UnixMillis(SIGNED_AT_MS)).is_err());

    let big_dir = dir.join("big-catalog");
    fs::create_dir_all(&big_dir).expect("create big catalog");
    fs::write(
        big_dir.join("big.yaml"),
        format!("{SAMPLE_PLAYBOOK_YAML}# {}\n", "a".repeat(130 * 1024)),
    )
    .expect("write big");
    assert!(verify_catalog(&big_dir, &trust_path, false, UnixMillis(SIGNED_AT_MS)).is_err());

    // Playbook id containing ".." must be rejected by both sign_playbooks and verify_catalog.
    let key_path = dir.join("release-dotdot.key");
    let dotdot_trust = dir.join("dotdot-trusted-keys.json");
    keygen(
        "release-dotdot",
        &key_path,
        &dotdot_trust,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen dotdot");
    let dotdot_dir = dir.join("dotdot-catalog");
    let dotdot_pb = write_sample_playbook(&dotdot_dir, "dotdot.yaml", "foo..bar");
    let dotdot_yaml = fs::read_to_string(&dotdot_pb).expect("read dotdot yaml");
    assert_sign_fails_unchanged(
        "release-dotdot",
        &key_path,
        &dotdot_trust,
        &[dotdot_pb],
        SIGNED_AT_MS,
        &[(dotdot_dir.join("dotdot.yaml"), dotdot_yaml)],
    );
    assert!(verify_catalog(&dotdot_dir, &dotdot_trust, false, UnixMillis(SIGNED_AT_MS)).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn revoke_is_idempotent_and_errors_on_unknown_key_without_clobbering() {
    let dir = unique_temp_dir("revoke");
    let key_path = dir.join("release.key");
    let trust_path = dir.join("trusted-keys.json");
    let catalog_dir = dir.join("catalog");
    let playbook_path = write_sample_playbook(
        &catalog_dir,
        "network.flush_dns_cache.yaml",
        "network.flush_dns_cache",
    );

    keygen(
        "release-2027-01",
        &key_path,
        &trust_path,
        UnixMillis(EXPIRES_AT_MS),
    )
    .expect("keygen");
    sign_playbooks(
        "release-2027-01",
        &key_path,
        &trust_path,
        std::slice::from_ref(&playbook_path),
        UnixMillis(SIGNED_AT_MS),
    )
    .expect("sign");

    // First revoke sets revoked: true and invalidates verify.
    let (code, _stdout, stderr) = run_cli(&[
        "revoke",
        "--key-id",
        "release-2027-01",
        "--trusted-keys",
        trust_path.to_str().expect("utf8 path"),
    ]);
    assert_eq!(code, ExitCode::SUCCESS, "revoke stderr: {stderr}");
    assert!(load_trust_file(&trust_path).expect("reload")[0].revoked);
    assert!(verify_catalog(&catalog_dir, &trust_path, false, UnixMillis(SIGNED_AT_MS)).is_err());

    // Second revoke is idempotent.
    let newly_revoked = revoke_key("release-2027-01", &trust_path).expect("idempotent revoke");
    assert!(!newly_revoked);
    assert!(load_trust_file(&trust_path).expect("reload")[0].revoked);

    // Revoking an unknown key fails and leaves file bytes unchanged.
    let before_bytes = fs::read(&trust_path).expect("read before unknown revoke");
    let (code, _stdout, stderr) = run_cli(&[
        "revoke",
        "--key-id",
        "unknown-key",
        "--trusted-keys",
        trust_path.to_str().expect("utf8 path"),
    ]);
    assert_ne!(code, ExitCode::SUCCESS);
    assert!(!stderr.is_empty());
    assert_eq!(
        fs::read(&trust_path).expect("read after unknown revoke"),
        before_bytes
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_rejects_invalid_args_and_mutually_exclusive_expiry() {
    let cases: &[&[&str]] = &[
        &[
            "keygen",
            "--key-id",
            "k1",
            "--private-key-out",
            "/tmp/k1.key",
            "--trusted-keys",
            "/tmp/t.json",
            "--expires-in-days",
            "0",
        ],
        &[
            "keygen",
            "--key-id",
            "k1",
            "--private-key-out",
            "/tmp/k1.key",
            "--trusted-keys",
            "/tmp/t.json",
            "--expires-in-days",
            "1826",
        ],
        &[
            "keygen",
            "--key-id",
            "k1",
            "--private-key-out",
            "/tmp/k1.key",
            "--trusted-keys",
            "/tmp/t.json",
            "--expires-in-days",
            "30",
            "--expires-at",
            "1798761600000",
        ],
        &[
            "sign",
            "--key-id",
            "k1",
            "--private-key",
            "/tmp/k1.key",
            "--trusted-keys",
            "/tmp/t.json",
        ],
        &[
            "verify",
            "--catalog",
            "/tmp/c",
            "--trusted-keys",
            "/tmp/t.json",
            "--bogus",
        ],
        &["unknown-subcommand"],
    ];

    for args in cases {
        let (code, _stdout, stderr) = run_cli(args);
        assert_ne!(code, ExitCode::SUCCESS, "expected failure for {args:?}");
        assert!(!stderr.is_empty(), "expected stderr message for {args:?}");
    }
}
