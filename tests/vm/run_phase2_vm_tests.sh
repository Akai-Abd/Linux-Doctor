#!/usr/bin/env bash
set -euo pipefail

START_TS="$(date +%s)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm"
IMAGE_NAME="ubuntu-24.04-minimal-cloudimg-amd64.img"
IMAGE_BASE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
BASE_IMAGE="$CACHE_DIR/$IMAGE_NAME"

CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/debug/examples/phase2_probes_vm_client}"

QEMU_BIN="$(command -v qemu-system-x86_64 || true)"
QEMU_IMG="${QEMU_IMG:-$(command -v qemu-img || true)}"
ISO_TOOL="$(command -v genisoimage || command -v xorriso || command -v mkisofs || true)"

if [[ -z "$QEMU_BIN" || -z "$ISO_TOOL" ]]; then
  echo "ERROR: Missing required VM tool (qemu-system-x86_64 or genisoimage/xorriso)." >&2
  exit 1
fi
if [[ -z "$QEMU_IMG" || ! -x "$QEMU_IMG" ]]; then
  echo "ERROR: qemu-img not found or not executable (${QEMU_IMG:-unset})." >&2
  echo "Install qemu-img or pass QEMU_IMG=/path/to/qemu-img." >&2
  exit 1
fi
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  echo "ERROR: /dev/kvm is not accessible." >&2
  exit 1
fi
if [[ ! -x "$CLIENT_BIN" ]]; then
  echo "ERROR: VM client binary not found or not executable: $CLIENT_BIN" >&2
  echo "Build with: cargo build --locked --package ld-collectors --example phase2_probes_vm_client" >&2
  exit 1
fi

mkdir -p "$CACHE_DIR"
if [[ ! -f "$BASE_IMAGE" ]]; then
  echo "==> Downloading Ubuntu 24.04 LTS minimal cloud image into $CACHE_DIR ..."
  curl -fL --retry 3 -o "$CACHE_DIR/SHA256SUMS" "$IMAGE_BASE_URL/SHA256SUMS"
  EXPECTED_SHA="$(awk -v name="$IMAGE_NAME" '$2 == "*"name || $2 == name { print $1 }' "$CACHE_DIR/SHA256SUMS")"
  if [[ -z "$EXPECTED_SHA" ]]; then
    echo "ERROR: Could not find $IMAGE_NAME in SHA256SUMS." >&2
    exit 1
  fi
  curl -fL --retry 3 -o "$BASE_IMAGE.part" "$IMAGE_BASE_URL/$IMAGE_NAME"
  ACTUAL_SHA="$(sha256sum "$BASE_IMAGE.part" | awk '{ print $1 }')"
  if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
    rm -f "$BASE_IMAGE.part"
    echo "ERROR: SHA-256 mismatch for $IMAGE_NAME (expected $EXPECTED_SHA, got $ACTUAL_SHA)." >&2
    exit 1
  fi
  mv "$BASE_IMAGE.part" "$BASE_IMAGE"
  echo "==> Verified $IMAGE_NAME SHA-256: $ACTUAL_SHA"
else
  echo "==> Reusing cached base image: $BASE_IMAGE"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/linux-doctor-vm-XXXXXX")"
QEMU_PID=""
cleanup() {
  local rc=$?
  if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill "$QEMU_PID" 2>/dev/null || true
    for _ in $(seq 1 20); do
      kill -0 "$QEMU_PID" 2>/dev/null || break
      sleep 0.2
    done
    kill -9 "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

OVERLAY="$WORK_DIR/overlay.qcow2"
SEED_ISO="$WORK_DIR/seed.iso"
SSH_KEY="$WORK_DIR/id_ed25519"
CONSOLE_LOG="$WORK_DIR/console.log"

ssh-keygen -q -t ed25519 -N "" -f "$SSH_KEY"
PUB_KEY="$(cat "$SSH_KEY.pub")"

SSH_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

"$QEMU_IMG" create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$OVERLAY" >/dev/null

cat > "$WORK_DIR/meta-data" <<EOF
instance-id: linux-doctor-phase2-vm-test
local-hostname: ld-phase2-vm
EOF

cat > "$WORK_DIR/user-data" <<EOF
#cloud-config
users:
  - name: ldadmin
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - $PUB_KEY
  - name: ldtest
    uid: 1001
    shell: /bin/bash
    lock_passwd: true
package_update: false
EOF

if [[ "$(basename "$ISO_TOOL")" == "xorriso" ]]; then
  "$ISO_TOOL" -as mkisofs -output "$SEED_ISO" -volid cidata -joliet -rock "$WORK_DIR/user-data" "$WORK_DIR/meta-data" >/dev/null 2>&1
else
  "$ISO_TOOL" -output "$SEED_ISO" -volid cidata -joliet -rock "$WORK_DIR/user-data" "$WORK_DIR/meta-data" >/dev/null 2>&1
fi

echo "==> Booting disposable Ubuntu 24.04 LTS QEMU/KVM VM (SSH 127.0.0.1:$SSH_PORT) ..."
"$QEMU_BIN" \
  -enable-kvm \
  -cpu host \
  -smp 2 \
  -m 2048 \
  -nographic \
  -serial "file:$CONSOLE_LOG" \
  -monitor none \
  -drive "file=$OVERLAY,if=virtio,format=qcow2" \
  -drive "file=$SEED_ISO,if=virtio,format=raw,readonly=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
  -device "virtio-net-pci,netdev=net0" &
QEMU_PID=$!

SSH_OPTS=(
  -i "$SSH_KEY"
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=5
)

ssh_vm() {
  ssh "${SSH_OPTS[@]}" -p "$SSH_PORT" ldadmin@127.0.0.1 "$@"
}

scp_vm() {
  scp "${SSH_OPTS[@]}" -P "$SSH_PORT" "$@"
}

capture_dpkg_state() {
  ssh_vm bash -s <<'DPKG_STATE'
set -euo pipefail
STATUS_SHA="$(sha256sum /var/lib/dpkg/status | awk '{print $1}')"
if [[ -d /var/lib/dpkg/updates ]]; then
  UPDATES_LIST="$(find /var/lib/dpkg/updates -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)"
  if [[ -n "$UPDATES_LIST" ]]; then
    UPDATES_COUNT="$(printf '%s\n' "$UPDATES_LIST" | wc -l)"
  else
    UPDATES_COUNT=0
  fi
else
  UPDATES_LIST=""
  UPDATES_COUNT=0
fi
printf 'STATUS_SHA=%s\n' "$STATUS_SHA"
printf 'UPDATES_COUNT=%s\n' "$UPDATES_COUNT"
printf 'UPDATES_ENTRIES=%s\n' "$(printf '%s' "$UPDATES_LIST" | paste -sd',' -)"
DPKG_STATE
}

echo "==> Waiting for SSH and cloud-init ..."
READY=0
for _ in $(seq 1 90); do
  if ! kill -0 "$QEMU_PID" 2>/dev/null; then
    echo "ERROR: QEMU exited unexpectedly. Console tail:" >&2
    tail -n 60 "$CONSOLE_LOG" >&2 || true
    exit 1
  fi
  if ssh_vm "cloud-init status --wait >/dev/null 2>&1 || test -f /var/lib/cloud/instance/boot-finished"; then
    READY=1
    break
  fi
  sleep 2
done
if [[ "$READY" -ne 1 ]]; then
  echo "ERROR: Timed out waiting for VM cloud-init. Console tail:" >&2
  tail -n 60 "$CONSOLE_LOG" >&2 || true
  exit 1
fi

echo "==> Staging and uploading phase2_probes_vm_client ..."
STAGE_DIR="$WORK_DIR/stage"
mkdir -p "$STAGE_DIR"
cp "$CLIENT_BIN" "$STAGE_DIR/phase2_probes_vm_client"
if command -v strip >/dev/null 2>&1; then
  strip "$STAGE_DIR/phase2_probes_vm_client" || true
fi
scp_vm "$STAGE_DIR/phase2_probes_vm_client" ldadmin@127.0.0.1:/tmp/
ssh_vm bash -s <<'VM_INSTALL'
set -euo pipefail
sudo install -D -m 0755 -o root -g root /tmp/phase2_probes_vm_client /usr/local/bin/phase2_probes_vm_client
rm -f /tmp/phase2_probes_vm_client
echo "VM_INSTALL ok: $(ls -l /usr/local/bin/phase2_probes_vm_client)"
VM_INSTALL

echo "==> Checking preinstalled smartctl/nvme availability before P1 ..."
PREINSTALL_INFO="$(ssh_vm bash -s <<'PRECHECK'
set -euo pipefail
SMARTCTL_PATH="$(command -v smartctl || echo missing)"
NVME_PATH="$(command -v nvme || echo missing)"
echo "PREINSTALL_SMARTCTL=$SMARTCTL_PATH"
echo "PREINSTALL_NVME=$NVME_PATH"
PRECHECK
)"
echo "$PREINSTALL_INFO"
PREINSTALL_SMARTCTL="$(awk -F= '/^PREINSTALL_SMARTCTL=/{print $2}' <<<"$PREINSTALL_INFO")"
PREINSTALL_NVME="$(awk -F= '/^PREINSTALL_NVME=/{print $2}' <<<"$PREINSTALL_INFO")"
EXPECT_TOOL_MISSING="true"
if [[ "$PREINSTALL_SMARTCTL" != "missing" || "$PREINSTALL_NVME" != "missing" ]]; then
  EXPECT_TOOL_MISSING="false"
  echo "NOTE: smartctl or nvme is preinstalled in the minimal image; skipping strict tool_missing assertion in P1."
fi

echo "==> Recording pre-P1 dpkg baseline ..."
P1_BASELINE="$(capture_dpkg_state)"
echo "$P1_BASELINE"

echo "==> Running P1 (C.UTF-8, unprivileged ldtest, before smartmontools) ..."
ssh_vm "sudo -u ldtest python3 -" <<'PY_DPKG_QUERY_FMT'
import subprocess, sys

proc = subprocess.run(
    ["/usr/bin/dpkg-query", "-W", r"-f=${Package}\t${db:Status-Want}\t${db:Status-Status}\n"],
    capture_output=True,
    text=True,
    errors="replace",
)
assert proc.returncode == 0, f"dpkg-query rc={proc.returncode} stderr={proc.stderr!r}"
lines = proc.stdout.splitlines()
assert len(lines) > 0, "dpkg-query returned zero rows"
literal_escapes = sum(1 for line in lines if r"\t" in line or r"\n" in line)
valid_three_col = sum(1 for line in lines if len(line.split("\t")) == 3 and all(part.strip() for part in line.split("\t")))
print(
    f"DPKG_QUERY_FORMAT ok: total_rows={len(lines)} "
    f"valid_three_col_tab_rows={valid_three_col} literal_escape_rows={literal_escapes}"
)
assert literal_escapes == 0, f"dpkg-query emitted literal escape sequences in {literal_escapes} rows"
assert valid_three_col == len(lines), f"dpkg-query expected all {len(lines)} rows to have 3 tab-separated fields, got {valid_three_col}"
PY_DPKG_QUERY_FMT
P1_JSON="$WORK_DIR/p1-en-unpriv-no-smart.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase2_probes_vm_client p1-en-unpriv-no-smart" > "$P1_JSON"
echo "P1_JSON=$(cat "$P1_JSON")"

P1_AFTER="$(capture_dpkg_state)"
if [[ "$P1_BASELINE" != "$P1_AFTER" ]]; then
  echo "ERROR: P1 mutated dpkg state!" >&2
  echo "--- before ---" >&2
  echo "$P1_BASELINE" >&2
  echo "--- after ---" >&2
  echo "$P1_AFTER" >&2
  exit 1
fi
echo "P1_DPKG_READONLY ok"

python3 - "$P1_JSON" "$EXPECT_TOOL_MISSING" <<'PY_P1'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
expect_tool_missing = sys.argv[2] == "true"

assert data["label"] == "p1-en-unpriv-no-smart", f"unexpected label: {data['label']}"
env_loc = data["env_locale"]
assert env_loc["LC_ALL"] == "C.UTF-8", f"P1 env_locale.LC_ALL={env_loc!r}"
assert env_loc["LANG"] == "C.UTF-8", f"P1 env_locale.LANG={env_loc!r}"

pkg = data["packages"]
for probe_id in ("dpkg.audit", "dpkg_query.status", "apt_cache.policy", "apt_get.check"):
    status = pkg["probe_statuses"][probe_id]["status"]
    assert status == "ok", f"P1 {probe_id} status={status!r}, expected 'ok'"
assert pkg["preview_supported"] is True, f"P1 preview_supported={pkg['preview_supported']!r}"
assert pkg["preview_limitations"] == [], f"P1 preview_limitations={pkg['preview_limitations']!r}"

svc = data["services"]
assert svc["failed_units_status"] == "available", f"P1 failed_units_status={svc['failed_units_status']!r}"
assert svc["disabled_units_status"] == "available", f"P1 disabled_units_status={svc['disabled_units_status']!r}"

sto = data["storage"]
if expect_tool_missing:
    assert sto["smart_status"] == "tool_missing", f"P1 smart_status={sto['smart_status']!r}, expected 'tool_missing'"
else:
    assert sto["smart_status"] != "hardware_failure", f"P1 smart_status unexpectedly reported hardware_failure"

print(
    f"P1_ASSERT ok: smart_status={sto['smart_status']} "
    f"journal_status={svc['journal_status']} "
    f"disabled_units_count={svc['disabled_units_count']} "
    f"preview_would_upgrade_count={pkg['preview_would_upgrade_count']} "
    f"preview_limitations={pkg['preview_limitations']}"
)
PY_P1

echo "==> Installing smartmontools, locales, and language-pack-de inside VM ..."
ssh_vm bash -s <<'VM_PKGS'
set -euo pipefail
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends smartmontools locales language-pack-de
sudo locale-gen de_DE.UTF-8
DE_LOCALE="$(locale -a | grep -iE '^de_DE\.utf-?8$' || true)"
if [[ -z "$DE_LOCALE" ]]; then
  echo "ERROR: de_DE.UTF-8 locale not present after locale-gen!" >&2
  locale -a >&2 || true
  exit 1
fi
echo "DE_LOCALE=$DE_LOCALE"
echo "SMARTCTL_PATH=$(command -v smartctl || echo missing)"
echo "NVME_PATH=$(command -v nvme || echo missing)"
echo "SMARTCTL_VERSION=$(smartctl --version | head -n 1 || true)"
echo "BLOCK_DEVICES=$(lsblk -dn -o NAME,TYPE | paste -sd',' - || true)"
VM_PKGS

echo "==> Recording post-install dpkg baseline (for P2-P4 read-only integrity check) ..."
POST_INSTALL_BASELINE="$(capture_dpkg_state)"
echo "$POST_INSTALL_BASELINE"

echo "==> Capturing direct raw smartctl -H -j inspection on guest disk ..."
ssh_vm bash -s <<'RAW_SMART'
set -euo pipefail
DISK="/dev/vda"
if [[ ! -b "$DISK" ]]; then
  DISK="$(lsblk -dn -p -o NAME,TYPE | awk '$2 == "disk" { print $1; exit }')"
fi
echo "RAW_SMART_DEVICE=$DISK"
OUT_FILE="$(mktemp)"
ERR_FILE="$(mktemp)"
set +e
sudo smartctl -H -j "$DISK" >"$OUT_FILE" 2>"$ERR_FILE"
SMART_RC=$?
set -e
echo "RAW_SMART_EXIT_CODE=$SMART_RC"
python3 - "$OUT_FILE" "$ERR_FILE" <<'PY_RAW_SMART'
import json, sys

stdout_text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
stderr_text = open(sys.argv[2], "r", encoding="utf-8", errors="replace").read()
try:
    doc = json.loads(stdout_text)
    summary = {
        "top_keys": sorted(doc.keys()),
        "smartctl": doc.get("smartctl"),
        "device": doc.get("device"),
        "smart_status": doc.get("smart_status"),
        "local_time": doc.get("local_time"),
    }
    print("RAW_SMART_JSON_SUMMARY=" + json.dumps(summary, sort_keys=True))
except Exception as exc:
    print(f"RAW_SMART_NON_JSON={exc}")
    print("RAW_SMART_STDOUT_HEAD=" + " | ".join(stdout_text.splitlines()[:10]))
if stderr_text.strip():
    print("RAW_SMART_STDERR_HEAD=" + " | ".join(stderr_text.splitlines()[:10]))
PY_RAW_SMART
rm -f "$OUT_FILE" "$ERR_FILE"
RAW_SMART

echo "==> Running P2 (C.UTF-8, unprivileged ldtest and root, with smartmontools) ..."
P2_UNPRIV_JSON="$WORK_DIR/p2-en-unpriv.json"
P2_ROOT_JSON="$WORK_DIR/p2-en-root.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase2_probes_vm_client p2-en-unpriv" > "$P2_UNPRIV_JSON"
echo "P2_UNPRIV_JSON=$(cat "$P2_UNPRIV_JSON")"
ssh_vm "sudo env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase2_probes_vm_client p2-en-root" > "$P2_ROOT_JSON"
echo "P2_ROOT_JSON=$(cat "$P2_ROOT_JSON")"

python3 - "$P2_UNPRIV_JSON" "$P2_ROOT_JSON" <<'PY_P2'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    unpriv = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    root = json.load(f)

allowed_smart_statuses = {"available", "unavailable", "failed", "permission_denied", "timed_out"}

for name, data in (("p2-en-unpriv", unpriv), ("p2-en-root", root)):
    assert data["label"] == name, f"unexpected label: {data['label']}"
    env_loc = data["env_locale"]
    assert env_loc["LC_ALL"] == "C.UTF-8", f"{name} env_locale.LC_ALL={env_loc!r}"
    assert env_loc["LANG"] == "C.UTF-8", f"{name} env_locale.LANG={env_loc!r}"

    pkg = data["packages"]
    for probe_id in ("dpkg.audit", "dpkg_query.status", "apt_cache.policy", "apt_get.check"):
        status = pkg["probe_statuses"][probe_id]["status"]
        assert status == "ok", f"{name} {probe_id} status={status!r}, expected 'ok'"
    assert pkg["preview_supported"] is True, f"{name} preview_supported={pkg['preview_supported']!r}"
    assert pkg["preview_limitations"] == [], f"{name} preview_limitations={pkg['preview_limitations']!r}"

    sto = data["storage"]
    smart_probes = sorted(k for k in sto["probes"] if k.startswith("storage.smart."))
    assert smart_probes, f"{name} expected storage.smart.* probe, got probes={sorted(sto['probes'])}"
    assert not any(p.startswith(("storage.smart.fd", "storage.smart.sr")) for p in smart_probes), (
        f"{name} unexpectedly probed floppy/optical device: smart_probes={smart_probes}"
    )
    assert sto["smart_status"] != "hardware_failure", (
        f"{name} FALSE POSITIVE hardware_failure on virtual disk! smart_devices={sto['smart_devices']}"
    )
    assert sto["smart_status"] != "tool_missing", f"{name} reported tool_missing after smartmontools install"
    assert sto["smart_status"] in allowed_smart_statuses, (
        f"{name} unexpected smart_status={sto['smart_status']!r}"
    )

    svc = data["services"]
    assert svc["failed_units_status"] == "available", f"{name} failed_units_status={svc['failed_units_status']!r}"
    assert svc["disabled_units_status"] == "available", f"{name} disabled_units_status={svc['disabled_units_status']!r}"
    if svc["journal_warnings_count"] is not None:
        assert svc["journal_warnings_redaction"] == "local_only", (
            f"{name} journal_warnings_redaction={svc['journal_warnings_redaction']!r}"
        )

assert unpriv["services"]["journal_status"] in ("permission_denied", "available"), (
    f"p2-en-unpriv unexpected journal_status={unpriv['services']['journal_status']!r}"
)
assert root["services"]["journal_status"] == "available", (
    f"p2-en-root journal_status={root['services']['journal_status']!r}, expected 'available'"
)
if root["services"]["journal_warnings_count"] is not None:
    assert root["services"]["journal_warnings_redaction"] == "local_only", (
        f"p2-en-root journal_warnings_redaction={root['services']['journal_warnings_redaction']!r}"
    )

print(
    "P2_ASSERT ok: "
    f"unpriv_preview_would_upgrade_count={unpriv['packages']['preview_would_upgrade_count']} "
    f"unpriv_preview_limitations={unpriv['packages']['preview_limitations']} "
    f"root_preview_would_upgrade_count={root['packages']['preview_would_upgrade_count']} "
    f"root_preview_limitations={root['packages']['preview_limitations']} "
    f"unpriv_journal={unpriv['services']['journal_status']} "
    f"root_journal={root['services']['journal_status']} "
    f"root_journal_warnings_count={root['services']['journal_warnings_count']} "
    f"root_journal_redaction={root['services']['journal_warnings_redaction']} "
    f"unpriv_smart={unpriv['storage']['smart_status']} "
    f"root_smart={root['storage']['smart_status']} "
    f"unpriv_smart_probes={sorted(k for k in unpriv['storage']['probes'] if k.startswith('storage.smart.'))} "
    f"root_smart_probes={sorted(k for k in root['storage']['probes'] if k.startswith('storage.smart.'))}"
)
PY_P2

echo "==> Running P3 raw localization proof (C.UTF-8 vs de_DE.UTF-8) ..."
ssh_vm "sudo -u ldtest python3 -" <<'PY_LOCALE_PROOF'
import os, subprocess, sys

commands = [
    ["apt-get", "-s", "--no-download", "check"],
    ["apt-get", "-s", "upgrade"],
    ["apt-get", "--help"],
    ["dpkg", "--audit"],
    ["dpkg", "--help"],
    ["systemctl", "--help"],
]

def run_cmd(cmd, locale_env):
    env = os.environ.copy()
    env.update(locale_env)
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, errors="replace")
    combined = proc.stdout + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
    return proc.returncode, combined

en_env = {"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8", "LANGUAGE": ""}
de_env = {"LC_ALL": "de_DE.UTF-8", "LANG": "de_DE.UTF-8", "LANGUAGE": "de_DE:de"}

differing = []
for cmd in commands:
    en_rc, en_out = run_cmd(cmd, en_env)
    de_rc, de_out = run_cmd(cmd, de_env)
    differs = en_out != de_out
    if differs:
        differing.append(" ".join(cmd))
    print(f"LOCALE_CMD={' '.join(cmd)} differs={str(differs).lower()} en_rc={en_rc} de_rc={de_rc}")
    en_lines = en_out.splitlines()[:4]
    de_lines = de_out.splitlines()[:4]
    print(f"  EN: {en_lines}")
    print(f"  DE: {de_lines}")

if not differing:
    print("ERROR: No tested CLI command produced localized output under de_DE.UTF-8!", file=sys.stderr)
    sys.exit(1)

print(f"LOCALE_PROOF ok: differing_commands={differing}")
PY_LOCALE_PROOF

echo "==> Running P3 (de_DE.UTF-8, unprivileged ldtest and root) ..."
P3_UNPRIV_JSON="$WORK_DIR/p3-de-unpriv.json"
P3_ROOT_JSON="$WORK_DIR/p3-de-root.json"
ssh_vm "sudo -u ldtest env LC_ALL=de_DE.UTF-8 LANG=de_DE.UTF-8 LANGUAGE=de_DE:de /usr/local/bin/phase2_probes_vm_client p3-de-unpriv" > "$P3_UNPRIV_JSON"
echo "P3_UNPRIV_JSON=$(cat "$P3_UNPRIV_JSON")"
ssh_vm "sudo env LC_ALL=de_DE.UTF-8 LANG=de_DE.UTF-8 LANGUAGE=de_DE:de /usr/local/bin/phase2_probes_vm_client p3-de-root" > "$P3_ROOT_JSON"
echo "P3_ROOT_JSON=$(cat "$P3_ROOT_JSON")"

python3 - "$P2_UNPRIV_JSON" "$P3_UNPRIV_JSON" "$P2_ROOT_JSON" "$P3_ROOT_JSON" <<'PY_P3'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    p2_unpriv = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    p3_unpriv = json.load(f)
with open(sys.argv[3], "r", encoding="utf-8") as f:
    p2_root = json.load(f)
with open(sys.argv[4], "r", encoding="utf-8") as f:
    p3_root = json.load(f)

def probe_status_exit_map(mapping):
    return {k: (v.get("status"), v.get("exit_code")) for k, v in sorted(mapping.items())}

def assert_pair_equal(pair_name, en_data, de_data):
    en_env = en_data["env_locale"]
    de_env = de_data["env_locale"]
    assert en_env["LC_ALL"] == "C.UTF-8", f"{pair_name} en LC_ALL={en_env!r}"
    assert de_env["LC_ALL"] == "de_DE.UTF-8", f"{pair_name} de LC_ALL={de_env!r}"
    assert de_env["LANG"] == "de_DE.UTF-8", f"{pair_name} de LANG={de_env!r}"
    assert de_env["LANGUAGE"] == "de_DE:de", f"{pair_name} de LANGUAGE={de_env!r}"

    en_pkg, de_pkg = en_data["packages"], de_data["packages"]
    assert probe_status_exit_map(en_pkg["probe_statuses"]) == probe_status_exit_map(de_pkg["probe_statuses"]), (
        f"{pair_name} packages.probe_statuses mismatch: "
        f"{probe_status_exit_map(en_pkg['probe_statuses'])} != {probe_status_exit_map(de_pkg['probe_statuses'])}"
    )
    for key in (
        "broken_packages",
        "held_packages",
        "unmet_dependencies",
        "signature_errors",
        "downgrade_warnings",
        "preview_supported",
        "preview_would_upgrade_count",
        "preview_would_remove_count",
        "preview_limitations",
    ):
        assert en_pkg[key] == de_pkg[key], f"{pair_name} packages.{key} mismatch: {en_pkg[key]!r} != {de_pkg[key]!r}"

    en_svc, de_svc = en_data["services"], de_data["services"]
    for key in (
        "failed_units_status",
        "failed_units",
        "disabled_units_status",
        "disabled_units_count",
        "journal_status",
    ):
        assert en_svc[key] == de_svc[key], f"{pair_name} services.{key} mismatch: {en_svc[key]!r} != {de_svc[key]!r}"
    assert probe_status_exit_map(en_svc["probes"]) == probe_status_exit_map(de_svc["probes"]), (
        f"{pair_name} services.probes mismatch: "
        f"{probe_status_exit_map(en_svc['probes'])} != {probe_status_exit_map(de_svc['probes'])}"
    )

    en_sto, de_sto = en_data["storage"], de_data["storage"]
    for key in ("smart_status", "smart_devices"):
        assert en_sto[key] == de_sto[key], f"{pair_name} storage.{key} mismatch: {en_sto[key]!r} != {de_sto[key]!r}"
    assert probe_status_exit_map(en_sto["probes"]) == probe_status_exit_map(de_sto["probes"]), (
        f"{pair_name} storage.probes mismatch: "
        f"{probe_status_exit_map(en_sto['probes'])} != {probe_status_exit_map(de_sto['probes'])}"
    )

    print(f"P3_ASSERT ok: {pair_name} matched across packages, services, and storage")

assert_pair_equal("unpriv", p2_unpriv, p3_unpriv)
assert_pair_equal("root", p2_root, p3_root)
PY_P3

echo "==> Running P4 read-only dpkg integrity check ..."
POST_P3_STATE="$(capture_dpkg_state)"
echo "$POST_P3_STATE"
if [[ "$POST_INSTALL_BASELINE" != "$POST_P3_STATE" ]]; then
  echo "ERROR: P4 dpkg read-only integrity check failed!" >&2
  echo "--- post-install baseline (before P2) ---" >&2
  echo "$POST_INSTALL_BASELINE" >&2
  echo "--- after P3 ---" >&2
  echo "$POST_P3_STATE" >&2
  exit 1
fi
echo "P4_ASSERT ok: /var/lib/dpkg/status SHA-256 and /var/lib/dpkg/updates unchanged"

ELAPSED="$(( $(date +%s) - START_TS ))"
echo "==> ALL PHASE 2 VM SMOKE TESTS P1-P4 PASSED in ${ELAPSED}s"
