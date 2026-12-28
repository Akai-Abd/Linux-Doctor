#!/usr/bin/env bash
set -euo pipefail

START_TS="$(date +%s)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm"
IMAGE_NAME="ubuntu-24.04-minimal-cloudimg-amd64.img"
IMAGE_BASE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
BASE_IMAGE="$CACHE_DIR/$IMAGE_NAME"

CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/debug/examples/phase4_probes_vm_client}"
DESKTOP_BIN="${DESKTOP_BIN:-$REPO_ROOT/target/debug/linux-doctor-desktop}"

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
  echo "Build with: cargo build --locked --package ld-collectors --example phase4_probes_vm_client" >&2
  exit 1
fi
if [[ ! -x "$DESKTOP_BIN" ]]; then
  echo "ERROR: Desktop CLI binary not found or not executable: $DESKTOP_BIN" >&2
  echo "Build with: cargo build --locked --package ld-desktop --bin linux-doctor-desktop" >&2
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/linux-doctor-phase4-vm-XXXXXX")"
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
instance-id: linux-doctor-phase4-vm-test
local-hostname: ld-phase4-vm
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

capture_readonly_state() {
  ssh_vm bash -s <<'READONLY_STATE'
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
printf 'DPKG_STATUS_SHA=%s\n' "$STATUS_SHA"
printf 'DPKG_UPDATES_COUNT=%s\n' "$UPDATES_COUNT"
printf 'DPKG_UPDATES_ENTRIES=%s\n' "$(printf '%s' "$UPDATES_LIST" | paste -sd',' -)"

for path in /etc/fstab /etc/hosts /etc/resolv.conf /etc/nsswitch.conf /etc/ld.so.conf; do
  if [[ -e "$path" || -L "$path" ]]; then
    if [[ -r "$path" ]]; then
      printf 'FILE_SHA[%s]=%s\n' "$path" "$(sha256sum "$path" | awk '{print $1}')"
    else
      printf 'FILE_SHA[%s]=unreadable\n' "$path"
    fi
  else
    printf 'FILE_SHA[%s]=missing\n' "$path"
  fi
done

if [[ -d /boot ]]; then
  if ls -la /boot >/dev/null 2>&1; then
    BOOT_LISTING="$(LC_ALL=C ls -la /boot | awk 'NR>1 && $NF != "." && $NF != ".." {print $1, $5, $NF}' | sort)"
    printf 'BOOT_ENTRIES=%s\n' "$(printf '%s' "$BOOT_LISTING" | paste -sd';' -)"
  else
    printf 'BOOT_ENTRIES=unreadable\n'
  fi
else
  printf 'BOOT_ENTRIES=missing\n'
fi
READONLY_STATE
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

echo "==> Staging and uploading phase4_probes_vm_client and linux-doctor-desktop ..."
STAGE_DIR="$WORK_DIR/stage"
mkdir -p "$STAGE_DIR"
cp "$CLIENT_BIN" "$STAGE_DIR/phase4_probes_vm_client"
cp "$DESKTOP_BIN" "$STAGE_DIR/linux-doctor-desktop"
if command -v strip >/dev/null 2>&1; then
  strip "$STAGE_DIR/phase4_probes_vm_client" || true
  strip "$STAGE_DIR/linux-doctor-desktop" || true
fi
scp_vm "$STAGE_DIR/phase4_probes_vm_client" "$STAGE_DIR/linux-doctor-desktop" ldadmin@127.0.0.1:/tmp/
ssh_vm bash -s <<'VM_INSTALL'
set -euo pipefail
sudo install -D -m 0755 -o root -g root /tmp/phase4_probes_vm_client /usr/local/bin/phase4_probes_vm_client
sudo install -D -m 0755 -o root -g root /tmp/linux-doctor-desktop /usr/local/bin/linux-doctor-desktop
rm -f /tmp/phase4_probes_vm_client /tmp/linux-doctor-desktop
echo "VM_INSTALL ok: phase4_probes_vm_client + linux-doctor-desktop"
VM_INSTALL

echo "==> Checking preinstalled Phase 4 tool availability before Q1 ..."
PREINSTALL_INFO="$(ssh_vm bash -s <<'PRECHECK'
set -euo pipefail
for tool in ldconfig dkms bootctl efibootmgr mokutil; do
  PATH_VAL="$(command -v "$tool" || echo missing)"
  echo "PREINSTALL_${tool^^}=$PATH_VAL"
done
if [[ -d /sys/firmware/efi ]]; then
  echo "PREINSTALL_EFI=present"
else
  echo "PREINSTALL_EFI=absent"
fi
echo "GUEST_UNAME_R=$(uname -r)"
if [[ -d /boot ]]; then
  echo "BOOT_PERMS=$(stat -c '%a %U:%G' /boot)"
else
  echo "BOOT_PERMS=missing"
fi
PRECHECK
)"
echo "$PREINSTALL_INFO"
GUEST_UNAME_R="$(awk -F= '/^GUEST_UNAME_R=/{print $2}' <<<"$PREINSTALL_INFO")"

echo "==> Recording pre-Q1 read-only baseline ..."
Q1_BASELINE="$(capture_readonly_state)"
echo "$Q1_BASELINE"

echo "==> Running Q1 (pre-install baseline: ldtest and root, C.UTF-8) ..."
Q1_UNPRIV_JSON="$WORK_DIR/q1-en-unpriv-pre.json"
Q1_ROOT_JSON="$WORK_DIR/q1-en-root-pre.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client q1-en-unpriv-pre" > "$Q1_UNPRIV_JSON"
ssh_vm "sudo env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client q1-en-root-pre" > "$Q1_ROOT_JSON"

Q1_AFTER="$(capture_readonly_state)"
if [[ "$Q1_BASELINE" != "$Q1_AFTER" ]]; then
  echo "ERROR: Q1 mutated read-only system state!" >&2
  echo "--- before ---" >&2
  echo "$Q1_BASELINE" >&2
  echo "--- after ---" >&2
  echo "$Q1_AFTER" >&2
  exit 1
fi
echo "Q1_READONLY ok"

python3 - "$Q1_UNPRIV_JSON" "$Q1_ROOT_JSON" "$GUEST_UNAME_R" <<'PY_Q1'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    unpriv = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    root = json.load(f)
guest_uname_r = sys.argv[3]

for expected_label, data in (("q1-en-unpriv-pre", unpriv), ("q1-en-root-pre", root)):
    assert data["label"] == expected_label, f"unexpected label: {data['label']}"

    sf = data["system_files"]
    bk = data["boot_kernel"]

    assert sf["recursive_permission_changes_allowed"] is False, (
        f"{expected_label}: recursive_permission_changes_allowed={sf['recursive_permission_changes_allowed']!r}"
    )
    assert bk["bootloader_write_performed"] is False, (
        f"{expected_label}: bootloader_write_performed={bk['bootloader_write_performed']!r}"
    )
    assert bk["kernel_running"] == guest_uname_r, (
        f"{expected_label}: kernel_running={bk['kernel_running']!r} != {guest_uname_r!r}"
    )
    assert bk["kernel_status"] == "available", (
        f"{expected_label}: kernel_status={bk['kernel_status']!r}, expected 'available'"
    )

    sf_probes = sf["probes"]
    bk_probes = bk["probes"]
    for scope_name, probes in (("system_files", sf_probes), ("boot_kernel", bk_probes)):
        for probe_id, probe in sorted(probes.items()):
            assert probe["status"] != "unsupported", (
                f"{expected_label}: {scope_name}.probes.{probe_id} returned unsupported"
            )

    assert "ldconfig" in sf_probes, f"{expected_label}: missing system_files.probes.ldconfig"
    ldconfig_probe = sf_probes["ldconfig"]
    assert ldconfig_probe["status"] in ("ok", "tool_missing"), (
        f"{expected_label}: unexpected ldconfig status={ldconfig_probe['status']!r}"
    )
    if ldconfig_probe["status"] == "ok" and ldconfig_probe.get("truncated") is not True:
        assert isinstance(sf["ldconfig_library_count"], int) and sf["ldconfig_library_count"] > 0, (
            f"{expected_label}: expected ldconfig_library_count > 0, got {sf['ldconfig_library_count']!r}"
        )

    print(
        f"Q1_SUMMARY[{expected_label}] "
        f"firmware={bk['firmware_mode']} "
        f"secure_boot={bk['secure_boot_status']} "
        f"kernels={bk['kernels_status']}:{bk['installed_kernels_count']} "
        f"dkms={bk['dkms_status']} "
        f"bootloader={bk['bootloader_kind']}:{bk['bootloader_status']} "
        f"ldconfig_libs={sf['ldconfig_library_count']} "
        f"sf_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(sf_probes.items())} } "
        f"bk_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(bk_probes.items())} }"
    )
PY_Q1

echo "==> Installing dkms, efibootmgr, and mokutil inside disposable VM ..."
POST_TOOL_INFO="$(ssh_vm bash -s <<'VM_PKGS'
set -euo pipefail
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends dkms efibootmgr mokutil
for tool in ldconfig dkms bootctl efibootmgr mokutil; do
  PATH_VAL="$(command -v "$tool" || echo missing)"
  echo "POST_PATH_${tool^^}=$PATH_VAL"
  if [[ "$PATH_VAL" != "missing" ]]; then
    case "$tool" in
      ldconfig) VER="$(ldconfig --version 2>&1 | head -n 1 || true)" ;;
      dkms) VER="$(dkms --version 2>&1 | head -n 1 || true)" ;;
      bootctl) VER="$(bootctl --version 2>&1 | head -n 1 || true)" ;;
      efibootmgr) VER="$(efibootmgr --version 2>&1 | head -n 1 || true)" ;;
      mokutil) VER="$(mokutil --help 2>&1 | head -n 1 || true)" ;;
    esac
    echo "POST_VER_${tool^^}=$VER"
  fi
done
if [[ -e /sys/firmware/efi/efivars ]]; then
  echo "POST_EFIVARS=present"
else
  echo "POST_EFIVARS=absent"
fi
VM_PKGS
)"
echo "$POST_TOOL_INFO"

HAS_BOOTCTL="false"
HAS_EFIBOOTMGR="false"
HAS_MOKUTIL="false"
HAS_DKMS="false"
[[ "$(awk -F= '/^POST_PATH_BOOTCTL=/{print $2}' <<<"$POST_TOOL_INFO")" != "missing" ]] && HAS_BOOTCTL="true"
[[ "$(awk -F= '/^POST_PATH_EFIBOOTMGR=/{print $2}' <<<"$POST_TOOL_INFO")" != "missing" ]] && HAS_EFIBOOTMGR="true"
[[ "$(awk -F= '/^POST_PATH_MOKUTIL=/{print $2}' <<<"$POST_TOOL_INFO")" != "missing" ]] && HAS_MOKUTIL="true"
[[ "$(awk -F= '/^POST_PATH_DKMS=/{print $2}' <<<"$POST_TOOL_INFO")" != "missing" ]] && HAS_DKMS="true"

echo "==> Recording post-install read-only baseline (for Q4 integrity check) ..."
POST_INSTALL_BASELINE="$(capture_readonly_state)"
echo "$POST_INSTALL_BASELINE"

echo "==> Running Q2 (post-install: ldtest and root, C.UTF-8) ..."
Q2_UNPRIV_JSON="$WORK_DIR/q2-en-unpriv.json"
Q2_ROOT_JSON="$WORK_DIR/q2-en-root.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client q2-en-unpriv" > "$Q2_UNPRIV_JSON"
ssh_vm "sudo env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client q2-en-root" > "$Q2_ROOT_JSON"

python3 - "$Q2_UNPRIV_JSON" "$Q2_ROOT_JSON" "$HAS_DKMS" "$HAS_BOOTCTL" "$HAS_EFIBOOTMGR" "$HAS_MOKUTIL" <<'PY_Q2'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    unpriv = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    root = json.load(f)
has_dkms = sys.argv[3] == "true"
has_bootctl = sys.argv[4] == "true"
has_efibootmgr = sys.argv[5] == "true"
has_mokutil = sys.argv[6] == "true"

for expected_label, data in (("q2-en-unpriv", unpriv), ("q2-en-root", root)):
    assert data["label"] == expected_label, f"unexpected label: {data['label']}"

    sf = data["system_files"]
    bk = data["boot_kernel"]
    sf_probes = sf["probes"]
    bk_probes = bk["probes"]

    assert sf["recursive_permission_changes_allowed"] is False, (
        f"{expected_label}: recursive_permission_changes_allowed={sf['recursive_permission_changes_allowed']!r}"
    )
    assert bk["bootloader_write_performed"] is False, (
        f"{expected_label}: bootloader_write_performed={bk['bootloader_write_performed']!r}"
    )

    for scope_name, probes in (("system_files", sf_probes), ("boot_kernel", bk_probes)):
        for probe_id, probe in sorted(probes.items()):
            assert probe["status"] != "unsupported", (
                f"{expected_label}: {scope_name}.probes.{probe_id} returned unsupported"
            )

    assert "ldconfig" in sf_probes, f"{expected_label}: missing ldconfig probe"
    assert sf_probes["ldconfig"]["status"] == "ok", (
        f"{expected_label}: ldconfig status={sf_probes['ldconfig']['status']!r}, expected 'ok'"
    )
    if sf_probes["ldconfig"].get("truncated") is not True:
        assert isinstance(sf["ldconfig_library_count"], int) and sf["ldconfig_library_count"] > 0, (
            f"{expected_label}: expected ldconfig_library_count > 0, got {sf['ldconfig_library_count']!r}"
        )

    assert "dkms" in bk_probes, f"{expected_label}: missing dkms probe"
    if has_dkms:
        assert bk_probes["dkms"]["status"] != "tool_missing", (
            f"{expected_label}: dkms reported tool_missing after install"
        )

    if has_bootctl:
        assert "bootctl_status" in bk_probes, f"{expected_label}: missing bootctl_status probe"
        assert "bootctl_list" in bk_probes, f"{expected_label}: missing bootctl_list probe"

    if has_efibootmgr:
        assert "efibootmgr" in bk_probes, f"{expected_label}: missing efibootmgr probe"

    if has_mokutil and bk["secure_boot_status"] not in ("enabled", "disabled"):
        # On Legacy BIOS / unreadable SecureBoot efivars, mokutil probe is expected when installed.
        assert "mokutil" in bk_probes, (
            f"{expected_label}: missing mokutil probe with secure_boot_status={bk['secure_boot_status']!r}"
        )

    print(
        f"Q2_SUMMARY[{expected_label}] "
        f"firmware={bk['firmware_mode']} "
        f"secure_boot={bk['secure_boot_status']} "
        f"kernels={bk['kernels_status']}:{bk['installed_kernels_count']} "
        f"missing_initramfs={bk['installed_kernels_missing_initramfs_count']} "
        f"modules={bk['modules_status']}:{bk['modules_loaded_count']} "
        f"taint={bk['taint_value']} "
        f"dkms={bk['dkms_status']}:{bk['dkms_entries_count']} "
        f"driver_mismatches={bk['driver_mismatch_count']} "
        f"bootloader={bk['bootloader_kind']}:{bk['bootloader_status']}:{bk['bootloader_entry_count']} "
        f"sf_issues={sf['issue_count']} "
        f"broken_symlinks={sf['broken_symlink_count']} "
        f"perm_anomalies={sf['permission_anomaly_count']} "
        f"ldconfig_libs={sf['ldconfig_library_count']} "
        f"sf_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(sf_probes.items())} } "
        f"bk_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(bk_probes.items())} }"
    )
PY_Q2

echo "==> Running Q3 (end-to-end linux-doctor-desktop CLI as unprivileged ldtest) ..."
ssh_vm "sudo install -d -m 0700 -o ldtest -g ldtest /home/ldtest/.local/state/linux-doctor"
Q3_SCAN_JSON="$WORK_DIR/q3-scan.json"
Q3_CORRELATE_JSON="$WORK_DIR/q3-correlate.json"
Q3_RECOMMEND_JSON="$WORK_DIR/q3-recommend.json"

ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --scan-once --scope all --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db" > "$Q3_SCAN_JSON"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --correlate --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db" > "$Q3_CORRELATE_JSON"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --recommend --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db" > "$Q3_RECOMMEND_JSON"

python3 - "$Q3_SCAN_JSON" "$Q3_CORRELATE_JSON" "$Q3_RECOMMEND_JSON" <<'PY_Q3'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    scan = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    correlate = json.load(f)
with open(sys.argv[3], "r", encoding="utf-8") as f:
    recommend = json.load(f)

required_paths = {
    "/etc/fstab",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/ld.so.conf",
}

for top_key in ("boot_kernel", "correlations", "recommendations"):
    assert top_key in scan, f"q3-scan.json missing top-level key {top_key!r}"

bk = scan["boot_kernel"]
for field in (
    "firmware_mode",
    "secure_boot",
    "dkms_status",
    "installed_kernels",
    "system_file_checks",
    "recovery_guides",
    "downgrade_safety_note",
):
    assert field in bk, f"q3-scan.json boot_kernel missing field {field!r}"

assert isinstance(bk["recovery_guides"], list) and len(bk["recovery_guides"]) == 7, (
    f"expected 7 recovery_guides, got {len(bk['recovery_guides']) if isinstance(bk['recovery_guides'], list) else type(bk['recovery_guides'])}"
)
assert isinstance(bk["downgrade_safety_note"], str) and bk["downgrade_safety_note"].strip(), (
    "downgrade_safety_note must be non-empty"
)
checks = bk["system_file_checks"]
assert isinstance(checks, list) and len(checks) >= 5, (
    f"expected >= 5 system_file_checks, got {len(checks) if isinstance(checks, list) else type(checks)}"
)
seen_paths = {c.get("path") for c in checks if isinstance(c, dict)}
missing_paths = sorted(required_paths - seen_paths)
assert not missing_paths, f"system_file_checks missing required paths: {missing_paths}"

assert correlate.get("offline_only") is True, f"correlate offline_only={correlate.get('offline_only')!r}"
assert correlate.get("engine_mode") == "deterministic_rules_v1", (
    f"correlate engine_mode={correlate.get('engine_mode')!r}"
)
assert isinstance(correlate.get("causation_disclaimer"), str) and correlate["causation_disclaimer"].strip(), (
    "correlate causation_disclaimer must be non-empty"
)
assert correlate == scan["correlations"], "q3-correlate.json does not equal q3-scan.json['correlations']"

overview = scan.get("overview", {})
finding_ids = {
    rf["id"]
    for rf in overview.get("recent_findings", [])
    if isinstance(rf, dict) and rf.get("id")
}
fd_single = scan.get("finding_detail")
if isinstance(fd_single, dict) and isinstance(fd_single.get("header"), dict) and fd_single["header"].get("id"):
    finding_ids.add(fd_single["header"]["id"])
for fr in recommend.get("finding_recommendations", []):
    if isinstance(fr, dict) and fr.get("target_id"):
        finding_ids.add(fr["target_id"])

for chain in correlate.get("chains", []):
    for step in chain.get("steps", []):
        ref_id = step.get("finding_id")
        if ref_id is not None:
            assert ref_id in finding_ids, (
                f"chain {chain.get('id')!r} step references unknown finding_id={ref_id!r}"
            )

assert recommend.get("offline_only") is True, f"recommend offline_only={recommend.get('offline_only')!r}"
assert recommend.get("engine_mode") == "deterministic_evidence_links_v1", (
    f"recommend engine_mode={recommend.get('engine_mode')!r}"
)
assert isinstance(recommend.get("disclaimer"), str) and recommend["disclaimer"].strip(), (
    "recommend disclaimer must be non-empty"
)
assert recommend.get("catalog_articles_total") == 15, (
    f"catalog_articles_total={recommend.get('catalog_articles_total')!r}"
)
assert recommend.get("catalog_guides_total") == 7, (
    f"catalog_guides_total={recommend.get('catalog_guides_total')!r}"
)
assert recommend.get("catalog_playbooks_total") == 3, (
    f"catalog_playbooks_total={recommend.get('catalog_playbooks_total')!r}"
)
assert recommend == scan["recommendations"], "q3-recommend.json does not equal q3-scan.json['recommendations']"

playbook_count = 0
for group_name in ("chain_recommendations", "finding_recommendations"):
    for bundle in recommend.get(group_name, []):
        for pb in bundle.get("playbooks", []):
            playbook_count += 1
            assert pb.get("is_signed") is False, (
                f"{group_name} playbook {pb.get('id')!r} unexpectedly has is_signed={pb.get('is_signed')!r}"
            )
            label = pb.get("execution_status_label")
            assert isinstance(label, str) and label.strip(), (
                f"{group_name} playbook {pb.get('id')!r} missing execution_status_label"
            )

print(
    "Q3_ASSERT ok: "
    f"findings={overview.get('findings_total', len(finding_ids))} "
    f"chains={len(correlate.get('chains', []))} "
    f"uncorrelated={len(correlate.get('uncorrelated_finding_ids', []))} "
    f"chain_bundles={len(recommend.get('chain_recommendations', []))} "
    f"finding_bundles={len(recommend.get('finding_recommendations', []))} "
    f"playbooks_checked={playbook_count} "
    f"firmware={bk.get('firmware_mode')} "
    f"secure_boot={bk.get('secure_boot')} "
    f"dkms_status={bk.get('dkms_status')} "
    f"installed_kernels={len(bk.get('installed_kernels', []))} "
    f"system_file_checks={len(checks)} "
    f"recovery_guides={len(bk.get('recovery_guides', []))}"
)
PY_Q3

echo "==> Running Q4 read-only integrity check ..."
POST_Q3_STATE="$(capture_readonly_state)"
if [[ "$POST_INSTALL_BASELINE" != "$POST_Q3_STATE" ]]; then
  echo "ERROR: Q4 read-only integrity check failed!" >&2
  echo "--- post-install baseline (before Q2) ---" >&2
  echo "$POST_INSTALL_BASELINE" >&2
  echo "--- after Q3 ---" >&2
  echo "$POST_Q3_STATE" >&2
  exit 1
fi
echo "Q4_ASSERT ok: dpkg state, core /etc file SHA-256s, and /boot listing unchanged"

ELAPSED="$(( $(date +%s) - START_TS ))"
echo "==> ALL PHASE 4 VM SMOKE TESTS Q1-Q4 PASSED in ${ELAPSED}s"
