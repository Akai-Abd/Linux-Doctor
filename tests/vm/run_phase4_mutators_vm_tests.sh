#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm"
IMAGE_NAME="ubuntu-24.04-minimal-cloudimg-amd64.img"
IMAGE_BASE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
BASE_IMAGE="$CACHE_DIR/$IMAGE_NAME"

AGENT_BIN="${AGENT_BIN:-$REPO_ROOT/target/debug/privileged-agent}"
CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/debug/examples/phase4_mutators_vm_client}"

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
  echo "Build with: cargo build --locked --package ld-app-service --example phase4_mutators_vm_client" >&2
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/linux-doctor-p4-vm-XXXXXX")"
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
instance-id: linux-doctor-p4-vm-test
local-hostname: ld-vm-p4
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
  -m 3072 \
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
STAGE_DIR="$WORK_DIR/stage"
mkdir -p "$STAGE_DIR"
cp "$AGENT_BIN" "$STAGE_DIR/privileged-agent"
cp "$CLIENT_BIN" "$STAGE_DIR/phase4_mutators_vm_client"
if command -v strip >/dev/null 2>&1; then
  strip "$STAGE_DIR/privileged-agent" || true
  strip "$STAGE_DIR/phase4_mutators_vm_client" || true
fi

scp_vm \
  "$STAGE_DIR/privileged-agent" \
  "$STAGE_DIR/phase4_mutators_vm_client" \
  "$REPO_ROOT/packaging/dbus/org.linuxdoctor.Agent1.conf" \
  "$REPO_ROOT/packaging/dbus/org.linuxdoctor.Agent1.service" \
  "$REPO_ROOT/packaging/systemd/linux-doctor-agent.service" \
  "$REPO_ROOT/packaging/polkit/org.linuxdoctor.agent.policy" \
  ldadmin@127.0.0.1:/tmp/

ssh_vm bash -s <<'VM_SETUP'
set -euo pipefail
NEED_PKGS=()
if ! command -v polkitd >/dev/null 2>&1 && ! test -x /usr/lib/polkit-1/polkitd; then
  NEED_PKGS+=(polkitd)
fi
if ! test -x /usr/bin/resolvectl; then
  NEED_PKGS+=(systemd-resolved)
fi
if ! test -x /usr/sbin/update-initramfs; then
  NEED_PKGS+=(initramfs-tools)
fi
if [[ "${#NEED_PKGS[@]}" -gt 0 ]]; then
  echo "==> Installing missing VM packages: ${NEED_PKGS[*]} ..."
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${NEED_PKGS[@]}"
fi
sudo systemctl is-active dbus.service
sudo systemctl is-active polkit.service || sudo systemctl start polkit.service
sudo systemctl is-active systemd-resolved.service || sudo systemctl start systemd-resolved.service

KVER="$(uname -r)"
if ! sudo test -f "/boot/vmlinuz-${KVER}"; then
  echo "ERROR: Missing kernel image /boot/vmlinuz-${KVER}" >&2
  exit 1
fi
if ! sudo test -f "/boot/initrd.img-${KVER}"; then
  echo "==> Creating baseline /boot/initrd.img-${KVER} with update-initramfs ..."
  sudo update-initramfs -c -k "$KVER"
fi
sudo test -f "/boot/initrd.img-${KVER}"

# Install into exact production paths.
sudo install -D -m 0755 -o root -g root /tmp/privileged-agent /usr/libexec/linux-doctor/privileged-agent
sudo install -D -m 0755 -o root -g root /tmp/phase4_mutators_vm_client /usr/local/bin/phase4_mutators_vm_client
sudo install -D -m 0644 -o root -g root /tmp/org.linuxdoctor.Agent1.conf /etc/dbus-1/system.d/org.linuxdoctor.Agent1.conf
sudo install -D -m 0644 -o root -g root /tmp/org.linuxdoctor.Agent1.service /usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service
sudo install -D -m 0644 -o root -g root /tmp/linux-doctor-agent.service /etc/systemd/system/linux-doctor-agent.service
sudo install -D -m 0644 -o root -g root /tmp/org.linuxdoctor.agent.policy /usr/share/polkit-1/actions/org.linuxdoctor.agent.policy
rm -f /tmp/privileged-agent /tmp/phase4_mutators_vm_client /tmp/org.linuxdoctor.Agent1.conf /tmp/org.linuxdoctor.Agent1.service /tmp/linux-doctor-agent.service /tmp/org.linuxdoctor.agent.policy

sudo systemctl daemon-reload
sudo systemctl reload dbus.service
sudo systemctl enable linux-doctor-agent.service >/dev/null
sudo systemctl restart polkit.service

# Capture baseline stats and SHA-256 checksums for exact restoration checks.
mkdir -p /tmp/p4-baseline
printf '%s\n' "$KVER" > /tmp/p4-baseline/kver
sudo stat -c '%u:%g:%a' /etc/hosts > /tmp/p4-baseline/hosts.stat
sudo sha256sum /etc/hosts | awk '{print $1}' > /tmp/p4-baseline/hosts.sha
sudo stat -c '%u:%g:%a' /etc/fstab > /tmp/p4-baseline/fstab.stat
sudo sha256sum /etc/fstab | awk '{print $1}' > /tmp/p4-baseline/fstab.sha
sudo stat -c '%u:%g:%a' "/boot/initrd.img-${KVER}" > /tmp/p4-baseline/initrd.stat
sudo sha256sum "/boot/initrd.img-${KVER}" | awk '{print $1}' > /tmp/p4-baseline/initrd.sha
lsinitramfs "/boot/initrd.img-${KVER}" | sort > /tmp/p4-baseline/initrd.entries
wc -l < /tmp/p4-baseline/initrd.entries > /tmp/p4-baseline/initrd.entry_count

echo "VM_SETUP ok: kernel=$KVER dbus=$(systemctl is-active dbus) polkit=$(systemctl is-active polkit) resolved=$(systemctl is-active systemd-resolved)"
echo "baseline hosts_stat=$(cat /tmp/p4-baseline/hosts.stat) hosts_sha=$(cat /tmp/p4-baseline/hosts.sha)"
echo "baseline fstab_stat=$(cat /tmp/p4-baseline/fstab.stat) fstab_sha=$(cat /tmp/p4-baseline/fstab.sha)"
echo "baseline initrd_stat=$(cat /tmp/p4-baseline/initrd.stat) initrd_sha=$(cat /tmp/p4-baseline/initrd.sha) initrd_entries=$(cat /tmp/p4-baseline/initrd.entry_count)"
sudo stat -c 'baseline initrd_full=%u:%g:%a size=%s mtime=%y %n' "/boot/initrd.img-${KVER}"
VM_SETUP

echo "==> Running M1: Non-root user denied by Polkit for all 3 Phase 4 mutators ..."
ssh_vm bash -s <<'M1_CHECK'
set -euo pipefail
sudo -u ldtest /usr/local/bin/phase4_mutators_vm_client m1-denied
HOSTS_SHA="$(sudo sha256sum /etc/hosts | awk '{print $1}')"
FSTAB_SHA="$(sudo sha256sum /etc/fstab | awk '{print $1}')"
KVER="$(cat /tmp/p4-baseline/kver)"
INITRD_SHA="$(sudo sha256sum "/boot/initrd.img-${KVER}" | awk '{print $1}')"
test "$HOSTS_SHA" = "$(cat /tmp/p4-baseline/hosts.sha)"
test "$FSTAB_SHA" = "$(cat /tmp/p4-baseline/fstab.sha)"
test "$INITRD_SHA" = "$(cat /tmp/p4-baseline/initrd.sha)"
if sudo test -d /var/lib/linux-doctor/backups; then
  BAK_COUNT="$(sudo find /var/lib/linux-doctor/backups -type f | wc -l)"
else
  BAK_COUNT=0
fi
test "$BAK_COUNT" -eq 0
echo "M1_FS ok: all_hashes_unchanged=true backup_files=$BAK_COUNT"
M1_CHECK

echo "==> Running M2: Real system D-Bus CheckOperation preflight rejections & allows ..."
ssh_vm bash -s <<'M2_CHECK'
set -euo pipefail
KVER="$(cat /tmp/p4-baseline/kver)"
HOSTS_SHA="$(cat /tmp/p4-baseline/hosts.sha)"
FSTAB_SHA="$(cat /tmp/p4-baseline/fstab.sha)"
sudo -u ldtest /usr/local/bin/phase4_mutators_vm_client m2-preflight "$KVER" "$HOSTS_SHA" "$FSTAB_SHA"
M2_CHECK

echo "==> Installing temporary Polkit rule for ldtest (storage-recovery ONLY) ..."
ssh_vm bash -s <<'POLKIT_SPLIT'
set -euo pipefail
sudo tee /etc/polkit-1/rules.d/49-linux-doctor-vm-test.rules >/dev/null <<'RULE'
polkit.addRule(function(action, subject) {
    if (subject.user === "ldtest" && action.id === "org.linuxdoctor.agent.storage-recovery") {
        return polkit.Result.YES;
    }
});
RULE
sudo chmod 0644 /etc/polkit-1/rules.d/49-linux-doctor-vm-test.rules
sudo systemctl restart polkit.service
POLKIT_SPLIT

echo "==> Running M3: Polkit split (storage-recovery allowed, boot-repair denied) ..."
ssh_vm "sudo -u ldtest /usr/local/bin/phase4_mutators_vm_client m3-polkit-split"

echo "==> Extending temporary Polkit rule for ldtest (storage-recovery + boot-repair) ..."
ssh_vm bash -s <<'POLKIT_FULL'
set -euo pipefail
sudo tee /etc/polkit-1/rules.d/49-linux-doctor-vm-test.rules >/dev/null <<'RULE'
polkit.addRule(function(action, subject) {
    if (subject.user === "ldtest" && (
        action.id === "org.linuxdoctor.agent.storage-recovery" ||
        action.id === "org.linuxdoctor.agent.boot-repair"
    )) {
        return polkit.Result.YES;
    }
});
RULE
sudo chmod 0644 /etc/polkit-1/rules.d/49-linux-doctor-vm-test.rules
sudo systemctl restart polkit.service
POLKIT_FULL

echo "==> Running M4: file.apply_config_edit on /etc/hosts + verify + rollback ..."
ssh_vm bash -s <<'M4_CHECK'
set -euo pipefail
HOSTS_SHA="$(cat /tmp/p4-baseline/hosts.sha)"
HOSTS_STAT="$(cat /tmp/p4-baseline/hosts.stat)"
OUT="$(sudo -u ldtest /usr/local/bin/phase4_mutators_vm_client m4-config-edit "$HOSTS_SHA")"
echo "$OUT"
BACKUP_ID="$(echo "$OUT" | awk -F= '/^BACKUP_ID=/{print $2}')"
test -n "$BACKUP_ID"

DIR_MODE="$(sudo stat -c '%a' /var/lib/linux-doctor/backups)"
BAK_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.bak")"
META_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json")"
test "$DIR_MODE" = "700"
test "$BAK_MODE" = "600"
test "$META_MODE" = "600"

AFTER_STAT="$(sudo stat -c '%u:%g:%a' /etc/hosts)"
AFTER_SHA="$(sudo sha256sum /etc/hosts | awk '{print $1}')"
test "$AFTER_STAT" = "$HOSTS_STAT"
test "$AFTER_SHA" = "$HOSTS_SHA"
echo "M4_FS ok: dir_mode=$DIR_MODE bak_mode=$BAK_MODE meta_mode=$META_MODE hosts_stat=$AFTER_STAT hosts_sha=$AFTER_SHA"
M4_CHECK

echo "==> Running M5: file.apply_fstab_edit (reject root-drop, edit, verify, rollback) ..."
ssh_vm bash -s <<'M5_CHECK'
set -euo pipefail
FSTAB_SHA="$(cat /tmp/p4-baseline/fstab.sha)"
FSTAB_STAT="$(cat /tmp/p4-baseline/fstab.stat)"
OUT="$(sudo -u ldtest /usr/local/bin/phase4_mutators_vm_client m5-fstab-edit "$FSTAB_SHA")"
echo "$OUT"
BACKUP_ID="$(echo "$OUT" | awk -F= '/^BACKUP_ID=/{print $2}')"
test -n "$BACKUP_ID"

DIR_MODE="$(sudo stat -c '%a' /var/lib/linux-doctor/backups)"
BAK_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.bak")"
META_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json")"
test "$DIR_MODE" = "700"
test "$BAK_MODE" = "600"
test "$META_MODE" = "600"

AFTER_STAT="$(sudo stat -c '%u:%g:%a' /etc/fstab)"
AFTER_SHA="$(sudo sha256sum /etc/fstab | awk '{print $1}')"
test "$AFTER_STAT" = "$FSTAB_STAT"
test "$AFTER_SHA" = "$FSTAB_SHA"
echo "M5_FS ok: dir_mode=$DIR_MODE bak_mode=$BAK_MODE meta_mode=$META_MODE fstab_stat=$AFTER_STAT fstab_sha=$AFTER_SHA"
M5_CHECK

echo "==> Running M6: boot.initramfs.rebuild + verify + rollback ..."
ssh_vm bash -s <<'M6_CHECK'
set -euo pipefail
KVER="$(cat /tmp/p4-baseline/kver)"
INITRD_SHA="$(cat /tmp/p4-baseline/initrd.sha)"
INITRD_STAT="$(cat /tmp/p4-baseline/initrd.stat)"
echo "M6_BEFORE $(sudo stat -c '%u:%g:%a size=%s mtime=%y %n' "/boot/initrd.img-${KVER}")"
OUT="$(sudo -u ldtest /usr/local/bin/phase4_mutators_vm_client m6-initramfs "$KVER")"
echo "$OUT"
BACKUP_ID="$(echo "$OUT" | awk -F= '/^BACKUP_ID=/{print $2}')"
test -n "$BACKUP_ID"
BASE_ENTRIES="$(cat /tmp/p4-baseline/initrd.entry_count)"
REBUILT_ENTRIES="$(echo "$OUT" | awk '/^INITRD_CONTENTS_AFTER_REBUILD /{for(i=1;i<=NF;i++) if($i~/^entries=/){sub(/^entries=/,"",$i); print $i}}')"
test -n "$REBUILT_ENTRIES"
test "$REBUILT_ENTRIES" -eq "$BASE_ENTRIES"
echo "M6_CONTENTS ok: rebuilt_entries=$REBUILT_ENTRIES baseline_entries=$BASE_ENTRIES"

DIR_MODE="$(sudo stat -c '%a' /var/lib/linux-doctor/backups)"
BAK_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.bak")"
META_MODE="$(sudo stat -c '%a' "/var/lib/linux-doctor/backups/${BACKUP_ID}.meta.json")"
test "$DIR_MODE" = "700"
test "$BAK_MODE" = "600"
test "$META_MODE" = "600"

echo "M6_AFTER $(sudo stat -c '%u:%g:%a size=%s mtime=%y %n' "/boot/initrd.img-${KVER}")"
AFTER_STAT="$(sudo stat -c '%u:%g:%a' "/boot/initrd.img-${KVER}")"
AFTER_SHA="$(sudo sha256sum "/boot/initrd.img-${KVER}" | awk '{print $1}')"
test "$AFTER_STAT" = "$INITRD_STAT"
test "$AFTER_SHA" = "$INITRD_SHA"
echo "M6_FS ok: dir_mode=$DIR_MODE bak_mode=$BAK_MODE meta_mode=$META_MODE initrd_stat=$AFTER_STAT initrd_sha=$AFTER_SHA"
M6_CHECK

echo "==> Verifying systemd sandbox hardening and agent health ..."
ssh_vm bash -s <<'HARDENING_CHECK'
set -euo pipefail
systemctl status linux-doctor-agent.service --no-pager
systemctl show linux-doctor-agent.service \
  -p ActiveState -p SubState -p RestrictAddressFamilies -p ProtectSystem \
  -p NoNewPrivileges -p CapabilityBoundingSet -p PrivateTmp -p PrivateDevices \
  -p DevicePolicy -p DeviceAllow \
  -p ProtectKernelModules -p ProtectProc -p ProcSubset -p SystemCallFilter \
  -p MemoryDenyWriteExecute -p MemoryMax -p TasksMax -p MemoryCurrent \
  -p MemoryPeak -p TasksCurrent -p ReadWritePaths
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
assert_prop ProtectKernelModules no
assert_prop ProtectProc invisible
assert_prop ProcSubset all
assert_prop MemoryDenyWriteExecute yes
assert_prop MemoryMax 536870912
assert_prop TasksMax 64
SC_FILTER="$(systemctl show -p SystemCallFilter --value linux-doctor-agent.service)"
test -n "$SC_FILTER"
for blocked_sc in init_module finit_module delete_module; do
  if [[ " $SC_FILTER " == *" $blocked_sc "* ]]; then
    echo "ERROR: Hardening assertion failed: SystemCallFilter allows '${blocked_sc}'" >&2
    exit 1
  fi
done
echo "ASSERT ok: SystemCallFilter excludes init_module, finit_module, delete_module"
RW_PATHS="$(systemctl show -p ReadWritePaths --value linux-doctor-agent.service)"
if [[ " $RW_PATHS " != *" -/boot "* ]]; then
  echo "ERROR: Hardening assertion failed: ReadWritePaths='${RW_PATHS}' missing '-/boot'" >&2
  exit 1
fi
echo "ASSERT ok: ReadWritePaths contains -/boot"
MEM_PEAK="$(systemctl show -p MemoryPeak --value linux-doctor-agent.service || true)"
TASKS_CUR="$(systemctl show -p TasksCurrent --value linux-doctor-agent.service || true)"
echo "INFO cgroup: MemoryPeak=${MEM_PEAK:-unavailable} TasksCurrent=${TASKS_CUR:-unavailable}"
ACTUAL_CAPS="$(systemctl show -p CapabilityBoundingSet --value linux-doctor-agent.service | tr ' ' '\n' | sed '/^$/d' | sort | paste -sd' ' -)"
EXPECTED_CAPS="cap_chown cap_dac_override cap_fowner"
if [[ "$ACTUAL_CAPS" != "$EXPECTED_CAPS" ]]; then
  echo "ERROR: Hardening assertion failed: CapabilityBoundingSet='${ACTUAL_CAPS}' (expected '${EXPECTED_CAPS}')" >&2
  exit 1
fi
echo "ASSERT ok: CapabilityBoundingSet=${ACTUAL_CAPS}"
MAIN_PID="$(systemctl show -p MainPID --value linux-doctor-agent.service)"
test "$MAIN_PID" -gt 0
LISTEN_SOCKS="$(sudo ss -H -tulpn | grep "pid=${MAIN_PID}," || true)"
test -z "$LISTEN_SOCKS"
echo "NETWORK_LISTENERS=none"
echo "--- journalctl linux-doctor-agent.service ---"
sudo journalctl -u linux-doctor-agent.service --no-pager -n 40
if sudo journalctl -u linux-doctor-agent.service --no-pager | grep -iE 'SIGSYS|bad system call|oom-kill|EROFS|EAFNOSUPPORT|address family not supported|System call .* is not known'; then
  echo "ERROR: Found sandbox denial/crash in agent journal!" >&2
  exit 1
fi
echo "HARDENING PASS"
HARDENING_CHECK

echo "==> ALL PHASE 4 MUTATOR VM TESTS M1-M6 + SYSTEMD HARDENING PASSED"
