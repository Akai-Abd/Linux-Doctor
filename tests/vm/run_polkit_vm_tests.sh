#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm"
IMAGE_NAME="ubuntu-24.04-minimal-cloudimg-amd64.img"
IMAGE_BASE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
BASE_IMAGE="$CACHE_DIR/$IMAGE_NAME"

AGENT_BIN="${AGENT_BIN:-$REPO_ROOT/target/debug/privileged-agent}"
CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/debug/examples/polkit_vm_client}"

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
if [[ ! -x "$AGENT_BIN" ]]; then
  echo "ERROR: Agent binary not found or not executable: $AGENT_BIN" >&2
  echo "Build with: cargo build --locked --package privileged-agent" >&2
  exit 1
fi
if [[ ! -x "$CLIENT_BIN" ]]; then
  echo "ERROR: VM client binary not found or not executable: $CLIENT_BIN" >&2
  echo "Build with: cargo build --locked --package ld-app-service --example polkit_vm_client" >&2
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
instance-id: linux-doctor-vm-test
local-hostname: ld-vm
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
  - name: ldother
    uid: 1002
    shell: /bin/bash
    lock_passwd: true
package_update: false
write_files:
  - path: /etc/wireplumber/wireplumber.conf
    permissions: '0640'
    owner: root:root
    content: |
      # vm-test-original-v1
runcmd:
  - chown 1001:1001 /etc/wireplumber/wireplumber.conf
  - chmod 0640 /etc/wireplumber/wireplumber.conf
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

echo "==> Uploading binaries and production D-Bus/Polkit/systemd configs ..."
# Strip copies inside $WORK_DIR to speed up transfer when strip is available.
STAGE_DIR="$WORK_DIR/stage"
mkdir -p "$STAGE_DIR"
cp "$AGENT_BIN" "$STAGE_DIR/privileged-agent"
cp "$CLIENT_BIN" "$STAGE_DIR/polkit_vm_client"
if command -v strip >/dev/null 2>&1; then
  strip "$STAGE_DIR/privileged-agent" || true
  strip "$STAGE_DIR/polkit_vm_client" || true
fi

scp_vm \
  "$STAGE_DIR/privileged-agent" \
  "$STAGE_DIR/polkit_vm_client" \
  "$REPO_ROOT/packaging/dbus/org.linuxdoctor.Agent1.conf" \
  "$REPO_ROOT/packaging/dbus/org.linuxdoctor.Agent1.service" \
  "$REPO_ROOT/packaging/systemd/linux-doctor-agent.service" \
  "$REPO_ROOT/packaging/polkit/org.linuxdoctor.agent.policy" \
  ldadmin@127.0.0.1:/tmp/

ssh_vm bash -s <<'VM_SETUP'
set -euo pipefail
# Ensure polkitd and dbus are present and active; check systemd-resolved availability.
NEED_PKGS=()
if ! command -v polkitd >/dev/null 2>&1 && ! test -x /usr/lib/polkit-1/polkitd; then
  NEED_PKGS+=(polkitd)
fi
if ! test -x /usr/bin/resolvectl; then
  NEED_PKGS+=(systemd-resolved)
fi
if [[ "${#NEED_PKGS[@]}" -gt 0 ]]; then
  echo "==> Installing missing VM packages: ${NEED_PKGS[*]} ..."
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${NEED_PKGS[@]}"
fi
sudo systemctl is-active dbus.service
sudo systemctl is-active polkit.service || sudo systemctl start polkit.service
sudo systemctl is-active systemd-resolved.service || sudo systemctl start systemd-resolved.service

# Install into exact production paths.
sudo install -D -m 0755 -o root -g root /tmp/privileged-agent /usr/libexec/linux-doctor/privileged-agent
sudo install -D -m 0755 -o root -g root /tmp/polkit_vm_client /usr/local/bin/polkit_vm_client
sudo install -D -m 0644 -o root -g root /tmp/org.linuxdoctor.Agent1.conf /etc/dbus-1/system.d/org.linuxdoctor.Agent1.conf
sudo install -D -m 0644 -o root -g root /tmp/org.linuxdoctor.Agent1.service /usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service
sudo install -D -m 0644 -o root -g root /tmp/linux-doctor-agent.service /etc/systemd/system/linux-doctor-agent.service
sudo install -D -m 0644 -o root -g root /tmp/org.linuxdoctor.agent.policy /usr/share/polkit-1/actions/org.linuxdoctor.agent.policy
rm -f /tmp/privileged-agent /tmp/polkit_vm_client /tmp/org.linuxdoctor.Agent1.conf /tmp/org.linuxdoctor.Agent1.service /tmp/linux-doctor-agent.service /tmp/org.linuxdoctor.agent.policy

# Ensure exact test fixture state (1001:1001 mode 0640).
sudo mkdir -p /etc/wireplumber
printf '# vm-test-original-v1\n' | sudo tee /etc/wireplumber/wireplumber.conf >/dev/null
sudo chown 1001:1001 /etc/wireplumber/wireplumber.conf
sudo chmod 0640 /etc/wireplumber/wireplumber.conf

sudo systemctl daemon-reload
sudo systemctl reload dbus.service
sudo systemctl enable linux-doctor-agent.service >/dev/null
# Restart polkit to pick up new policy actions cleanly.
sudo systemctl restart polkit.service
echo "VM_SETUP ok: dbus=$(systemctl is-active dbus) polkit=$(systemctl is-active polkit) resolved=$(systemctl is-active systemd-resolved)"
echo "fixture_stat=$(stat -c '%u:%g:%a' /etc/wireplumber/wireplumber.conf)"
VM_SETUP

echo "==> Running T1: Non-root user denied by Polkit (zero mutation, audit logged) ..."
ssh_vm bash -s <<'T1_CHECK'
set -euo pipefail
ORIG_HASH="$(sudo sha256sum /etc/wireplumber/wireplumber.conf | awk '{print $1}')"
sudo -u ldtest /usr/local/bin/polkit_vm_client t1
AFTER_HASH="$(sudo sha256sum /etc/wireplumber/wireplumber.conf | awk '{print $1}')"
test "$ORIG_HASH" = "$AFTER_HASH"
if sudo test -d /var/lib/linux-doctor/backups; then
  BAK_COUNT="$(sudo find /var/lib/linux-doctor/backups -type f | wc -l)"
else
  BAK_COUNT=0
fi
test "$BAK_COUNT" -eq 0
echo "T1_FS ok: hash_unchanged=true backup_files=$BAK_COUNT"
T1_CHECK

echo "==> Installing temporary VM-only Polkit rule for ldtest (service-control + storage-recovery) ..."
ssh_vm bash -s <<'POLKIT_RULE'
set -euo pipefail
sudo tee /etc/polkit-1/rules.d/49-linux-doctor-vm-test.rules >/dev/null <<'RULE'
polkit.addRule(function(action, subject) {
    if (subject.user === "ldtest" && (
        action.id === "org.linuxdoctor.agent.service-control" ||
        action.id === "org.linuxdoctor.agent.storage-recovery"
    )) {
        return polkit.Result.YES;
    }
});
RULE
sudo chmod 0644 /etc/polkit-1/rules.d/49-linux-doctor-vm-test.rules
sudo systemctl restart polkit.service
POLKIT_RULE

echo "==> Running T2: Ephemeral Ed25519 playbook + D-Bus execution ..."
ssh_vm "sudo -u ldtest /usr/local/bin/polkit_vm_client t2"

echo "==> Running T3: Ownership-preserving backup (0600 store) & restore (1001:1001 mode 0640) ..."
ssh_vm bash -s <<'T3_CHECK'
set -euo pipefail
sudo mkdir -p /etc/wireplumber
printf '# vm-test-original-v1\n' | sudo tee /etc/wireplumber/wireplumber.conf >/dev/null
sudo chown 1001:1001 /etc/wireplumber/wireplumber.conf
sudo chmod 0640 /etc/wireplumber/wireplumber.conf

OUT="$(sudo -u ldtest /usr/local/bin/polkit_vm_client t3-backup)"
echo "$OUT"
BACKUP_ID="$(echo "$OUT" | awk -F= '/^BACKUP_ID=/{print $2}')"
test -n "$BACKUP_ID"

DIR_MODE="$(sudo stat -c '%a' /var/lib/linux-doctor/backups)"
BAK_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.bak")"
META_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json")"
test "$DIR_MODE" = "700"
test "$BAK_MODE" = "600"
test "$META_MODE" = "600"
sudo cat "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json"
echo ""
sudo grep -q '"original_uid":1001' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json"
sudo grep -q '"original_gid":1001' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json"
sudo grep -q '"original_mode":416' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json"

# Mutate content in place (keeping 1001:1001:640 on the existing target inode);
# privileged-agent writes its temp file as root (0:0) and must fchown -> 1001:1001 and fchmod -> 0640.
printf '# vm-test-mutated-v2\n' | sudo tee /etc/wireplumber/wireplumber.conf >/dev/null
echo "T3_BEFORE stat=$(sudo stat -c '%u:%g:%a' /etc/wireplumber/wireplumber.conf) content=$(sudo cat /etc/wireplumber/wireplumber.conf)"

sudo -u ldtest /usr/local/bin/polkit_vm_client t3-restore "$BACKUP_ID"

RESTORED_STAT="$(sudo stat -c '%u:%g:%a' /etc/wireplumber/wireplumber.conf)"
RESTORED_CONTENT="$(sudo cat /etc/wireplumber/wireplumber.conf)"
echo "T3_AFTER stat=$RESTORED_STAT content=$RESTORED_CONTENT"
test "$RESTORED_STAT" = "1001:1001:640"
test "$RESTORED_CONTENT" = "# vm-test-original-v1"
echo "T3 PASS dir_mode=$DIR_MODE bak_mode=$BAK_MODE meta_mode=$META_MODE restored_stat=$RESTORED_STAT"
echo "$BACKUP_ID" > /tmp/t3_backup_id
T3_CHECK

echo "==> Running T4: verify_operation semantics + cross-user PermissionDenied ..."
ssh_vm bash -s <<'T4_CHECK'
set -euo pipefail
OUT="$(sudo -u ldtest /usr/local/bin/polkit_vm_client t4)"
echo "$OUT"
TX_BACKUP="$(echo "$OUT" | awk -F= '/^TX_BACKUP=/{print $2}')"
test -n "$TX_BACKUP"
sudo -u ldother /usr/local/bin/polkit_vm_client t4-cross-user "$TX_BACKUP"
T4_CHECK

echo "==> Running T5: Multiset token execution, replay rejection, and rollback ..."
ssh_vm bash -s <<'T5_CHECK'
set -euo pipefail
printf '# vm-test-original-v1\n' | sudo tee /etc/wireplumber/wireplumber.conf >/dev/null
sudo chown 1001:1001 /etc/wireplumber/wireplumber.conf
sudo chmod 0640 /etc/wireplumber/wireplumber.conf
sudo -u ldtest /usr/local/bin/polkit_vm_client t5
# Restore baseline fixture for subsequent tests.
printf '# vm-test-original-v1\n' | sudo tee /etc/wireplumber/wireplumber.conf >/dev/null
sudo chown 1001:1001 /etc/wireplumber/wireplumber.conf
sudo chmod 0640 /etc/wireplumber/wireplumber.conf
T5_CHECK

echo "==> Running T6: Crash recovery (executing -> needs_recovery, never replayed) ..."
ssh_vm bash -s <<'T6_CHECK'
set -euo pipefail
BAK_BEFORE="$(sudo find /var/lib/linux-doctor/backups -name '*.bak' | wc -l)"
SEED_TX="11111111-1111-4111-8111-111111111111"
SEED_STEP="22222222-2222-4222-8222-222222222222"
sudo systemctl stop linux-doctor-agent.service
printf '{"transaction_id":"%s","step_id":"%s","operation_id":"file.backup_config","state":"executing","updated_at_ms":1766880000000,"owner_sender":":1.999999"}\n' \
  "$SEED_TX" "$SEED_STEP" | sudo tee -a /var/lib/linux-doctor/agent-journal.jsonl >/dev/null
sudo systemctl start linux-doctor-agent.service
sudo -u ldtest /usr/local/bin/polkit_vm_client info
BAK_AFTER="$(sudo find /var/lib/linux-doctor/backups -name '*.bak' | wc -l)"
test "$BAK_BEFORE" -eq "$BAK_AFTER"
sudo grep -E "$SEED_TX" /var/lib/linux-doctor/agent-journal.jsonl
sudo grep -q "\"transaction_id\":\"${SEED_TX}\".*\"state\":\"needs_recovery\"" /var/lib/linux-doctor/agent-journal.jsonl
if sudo grep -q "\"transaction_id\":\"${SEED_TX}\".*\"state\":\"succeeded\"" /var/lib/linux-doctor/agent-journal.jsonl; then
  echo "ERROR: Seeded executing entry was unexpectedly replayed!" >&2
  exit 1
fi
echo "T6 PASS needs_recovery=true replayed=false bak_before=$BAK_BEFORE bak_after=$BAK_AFTER"
T6_CHECK

echo "==> Running T7: Symlink target rejected fail-closed before mutation ..."
ssh_vm bash -s <<'T7_CHECK'
set -euo pipefail
BACKUP_ID="$(cat /tmp/t3_backup_id)"
BAK_BEFORE="$(sudo find /var/lib/linux-doctor/backups -name '*.bak' | wc -l)"
printf 'DO_NOT_READ_SECRET\n' | sudo tee /var/tmp/ld-symlink-target >/dev/null
sudo chmod 0644 /var/tmp/ld-symlink-target
sudo mv /etc/wireplumber/wireplumber.conf /var/tmp/wireplumber.conf.real
sudo ln -s /var/tmp/ld-symlink-target /etc/wireplumber/wireplumber.conf

sudo -u ldtest /usr/local/bin/polkit_vm_client t7-symlink "$BACKUP_ID"

BAK_AFTER="$(sudo find /var/lib/linux-doctor/backups -name '*.bak' | wc -l)"
TARGET_CONTENT="$(sudo cat /var/tmp/ld-symlink-target)"
test "$BAK_BEFORE" -eq "$BAK_AFTER"
test "$TARGET_CONTENT" = "DO_NOT_READ_SECRET"
sudo rm -f /etc/wireplumber/wireplumber.conf
sudo mv /var/tmp/wireplumber.conf.real /etc/wireplumber/wireplumber.conf
sudo rm -f /var/tmp/ld-symlink-target /tmp/t3_backup_id
echo "T7_FS ok: bak_before=$BAK_BEFORE bak_after=$BAK_AFTER target_intact=true"
T7_CHECK

echo "==> Verifying systemd sandbox hardening and agent health ..."
ssh_vm bash -s <<'HARDENING_CHECK'
set -euo pipefail
systemctl status linux-doctor-agent.service --no-pager
systemctl show linux-doctor-agent.service \
  -p ActiveState -p SubState -p RestrictAddressFamilies -p ProtectSystem \
  -p NoNewPrivileges -p CapabilityBoundingSet -p PrivateTmp -p PrivateDevices \
  -p DevicePolicy -p DeviceAllow \
  -p MemoryDenyWriteExecute -p MemoryCurrent -p TasksCurrent -p ReadWritePaths
assert_prop() {
  local prop="$1"
  local expected="$2"
  local actual
  actual="$(systemctl show -p "$prop" --value linux-doctor-agent.service)"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: Hardening assertion failed: ${prop}=${actual} (expected ${expected})" >&2
    exit 1
  fi
  echo "ASSERT ok: ${prop}=${actual}"
}
assert_prop ActiveState active
assert_prop SubState running
assert_prop RestrictAddressFamilies AF_UNIX
assert_prop ProtectSystem strict
assert_prop NoNewPrivileges yes
assert_prop PrivateTmp yes
assert_prop PrivateDevices no
assert_prop DevicePolicy closed
# ProtectClock=true implicitly adds read-only char-rtc r alongside DeviceAllow=block-* r.
ACTUAL_DEVICE_ALLOW="$(systemctl show -p DeviceAllow --value linux-doctor-agent.service | sed '/^$/d' | sort | paste -sd',' -)"
EXPECTED_DEVICE_ALLOW="block-* r,char-rtc r"
if [[ "$ACTUAL_DEVICE_ALLOW" != "$EXPECTED_DEVICE_ALLOW" ]]; then
  echo "ERROR: Hardening assertion failed: DeviceAllow='${ACTUAL_DEVICE_ALLOW}' (expected '${EXPECTED_DEVICE_ALLOW}')" >&2
  exit 1
fi
echo "ASSERT ok: DeviceAllow=${ACTUAL_DEVICE_ALLOW}"
assert_prop MemoryDenyWriteExecute yes
ACTUAL_CAPS="$(systemctl show -p CapabilityBoundingSet --value linux-doctor-agent.service | tr ' ' '\n' | sed '/^$/d' | sort | paste -sd' ' -)"
EXPECTED_CAPS="cap_chown cap_dac_override cap_fowner"
if [[ "$ACTUAL_CAPS" != "$EXPECTED_CAPS" ]]; then
  echo "ERROR: Hardening assertion failed: CapabilityBoundingSet='${ACTUAL_CAPS}' (expected '${EXPECTED_CAPS}')" >&2
  exit 1
fi
echo "ASSERT ok: CapabilityBoundingSet=${ACTUAL_CAPS}"
MAIN_PID="$(systemctl show -p MainPID --value linux-doctor-agent.service)"
test "$MAIN_PID" -gt 0
# Confirm zero TCP/UDP listeners owned by agent PID (AF_UNIX only).
LISTEN_SOCKS="$(sudo ss -H -tulpn | grep "pid=${MAIN_PID}," || true)"
test -z "$LISTEN_SOCKS"
echo "NETWORK_LISTENERS=none"
echo "--- journalctl linux-doctor-agent.service ---"
sudo journalctl -u linux-doctor-agent.service --no-pager -n 40
# Confirm zero seccomp/network/EPERM failures or OOM kills in agent journal.
if sudo journalctl -u linux-doctor-agent.service --no-pager | grep -iE 'SIGSYS|bad system call|oom-kill|address family not supported|EAFNOSUPPORT'; then
  echo "ERROR: Found sandbox denial/crash in agent journal!" >&2
  exit 1
fi
echo "HARDENING PASS"
HARDENING_CHECK

echo "==> ALL VM TESTS T1-T7 + SYSTEMD HARDENING PASSED"
