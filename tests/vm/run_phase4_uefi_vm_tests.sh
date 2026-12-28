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

OVMF_CODE_SB="/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
OVMF_VARS_MS="/usr/share/OVMF/OVMF_VARS_4M.ms.fd"
# Stage U2 uses Secure Boot-capable firmware with blank NVRAM (Setup Mode, SB disabled)
# because non-secboot OVMF_CODE_4M.fd omits SecureBoot-* efivars (mokutil exits 255).
OVMF_VARS_STD="/usr/share/OVMF/OVMF_VARS_4M.fd"

QEMU_BIN="$(command -v qemu-system-x86_64 || true)"
QEMU_IMG="${QEMU_IMG:-$(command -v qemu-img || true)}"
ISO_TOOL="$(command -v genisoimage || command -v xorriso || command -v mkisofs || true)"

if [[ -z "$QEMU_BIN" || -z "$ISO_TOOL" ]]; then
  echo "ERROR: Missing required VM tool (qemu-system-x86_64 or genisoimage/xorriso/mkisofs)." >&2
  exit 1
fi
if [[ -z "$QEMU_IMG" || ! -x "$QEMU_IMG" ]]; then
  echo "ERROR: qemu-img not found or not executable (${QEMU_IMG:-unset})." >&2
  echo "Install qemu-img or pass QEMU_IMG=/path/to/qemu-img." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required." >&2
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
for ovmf_file in "$OVMF_CODE_SB" "$OVMF_VARS_MS" "$OVMF_VARS_STD"; do
  if [[ ! -r "$ovmf_file" ]]; then
    echo "ERROR: Required OVMF firmware file not readable: $ovmf_file" >&2
    exit 1
  fi
done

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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/linux-doctor-phase4-uefi-vm-XXXXXX")"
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
VARS_MS="$WORK_DIR/VARS_MS.fd"
VARS_STD="$WORK_DIR/VARS_STD.fd"
CONSOLE_LOG_U1="$WORK_DIR/console-u1.log"
CONSOLE_LOG_U2="$WORK_DIR/console-u2.log"

ssh-keygen -q -t ed25519 -N "" -f "$SSH_KEY"
PUB_KEY="$(cat "$SSH_KEY.pub")"

pick_ssh_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

"$QEMU_IMG" create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$OVERLAY" >/dev/null
"$QEMU_IMG" resize "$OVERLAY" 10G >/dev/null
cp "$OVMF_VARS_MS" "$VARS_MS"
cp "$OVMF_VARS_STD" "$VARS_STD"

cat > "$WORK_DIR/meta-data" <<EOF
instance-id: linux-doctor-phase4-uefi-vm-test
local-hostname: ld-phase4-uefi-vm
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

SSH_OPTS=(
  -i "$SSH_KEY"
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=5
)

SSH_PORT=""
ssh_vm() {
  ssh "${SSH_OPTS[@]}" -p "$SSH_PORT" ldadmin@127.0.0.1 "$@"
}

scp_vm() {
  scp "${SSH_OPTS[@]}" -P "$SSH_PORT" "$@"
}

wait_for_ssh() {
  local label="$1"
  local console_log="$2"
  echo "==> Waiting for SSH and cloud-init ($label) ..."
  local ready=0
  for _ in $(seq 1 120); do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
      echo "ERROR: QEMU exited unexpectedly during $label. Console tail:" >&2
      tail -n 80 "$console_log" >&2 || true
      exit 1
    fi
    if ssh_vm "cloud-init status --wait >/dev/null 2>&1 || test -f /var/lib/cloud/instance/boot-finished"; then
      ready=1
      break
    fi
    sleep 2
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for VM cloud-init ($label). Console tail:" >&2
    tail -n 80 "$console_log" >&2 || true
    exit 1
  fi
}

shutdown_vm() {
  local label="$1"
  echo "==> Shutting down VM cleanly ($label) ..."
  ssh_vm "sudo poweroff" >/dev/null 2>&1 || true
  local stopped=0
  for _ in $(seq 1 60); do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
      stopped=1
      break
    fi
    sleep 1
  done
  if [[ "$stopped" -ne 1 ]]; then
    echo "ERROR: VM did not power off cleanly within 60s ($label)." >&2
    exit 1
  fi
  wait "$QEMU_PID" 2>/dev/null || true
  QEMU_PID=""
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

run_mokutil_check() {
  local user="$1"
  local prefix="$2"
  ssh_vm bash -s -- "$user" "$prefix" <<'MOKUTIL_CHECK'
set -uo pipefail
USER_NAME="$1"
PREFIX="$2"
OUT="$(sudo -u "$USER_NAME" env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/bin/mokutil --sb-state 2>&1)"
RC=$?
LOWER="$(printf '%s' "$OUT" | tr '[:upper:]' '[:lower:]')"
if [[ "$LOWER" == *"secureboot enabled"* ]]; then
  NORM="enabled"
elif [[ "$LOWER" == *"secureboot disabled"* ]]; then
  NORM="disabled"
else
  NORM="other"
fi
printf '%s_EXIT=%d\n' "$PREFIX" "$RC"
printf '%s_STATE=%s\n' "$PREFIX" "$NORM"
MOKUTIL_CHECK
}

# ============================================================================
# Stage U1 — Boot 1: UEFI + Secure Boot enabled
# ============================================================================
SSH_PORT="$(pick_ssh_port)"
echo "==> Stage U1: Booting UEFI + Secure Boot VM (SSH 127.0.0.1:$SSH_PORT) ..."
"$QEMU_BIN" \
  -machine q35,smm=on \
  -cpu host \
  -smp 2 \
  -m 2048 \
  -enable-kvm \
  -global driver=cfi.pflash01,property=secure,value=on \
  -global ICH9-LPC.disable_s3=1 \
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE_SB" \
  -drive "if=pflash,format=raw,file=$VARS_MS" \
  -nographic \
  -serial "file:$CONSOLE_LOG_U1" \
  -monitor none \
  -drive "file=$OVERLAY,if=virtio,format=qcow2" \
  -drive "file=$SEED_ISO,if=virtio,format=raw,readonly=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
  -device "virtio-net-pci,netdev=net0" &
QEMU_PID=$!

wait_for_ssh "U1" "$CONSOLE_LOG_U1"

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

echo "==> Inspecting U1 guest environment and disk/ESP layout ..."
U1_ENV_INFO="$(ssh_vm bash -s <<'U1_ENV'
set -euo pipefail
echo "GUEST_UNAME_R=$(uname -r)"
if [[ -d /sys/firmware/efi ]]; then
  echo "EFI_DIR=present"
else
  echo "EFI_DIR=absent"
fi
SB_VAR="$(compgen -G '/sys/firmware/efi/efivars/SecureBoot-*' | head -n 1 || true)"
if [[ -n "$SB_VAR" ]]; then
  echo "SECUREBOOT_EFIVAR_PATH=$SB_VAR"
  echo "SECUREBOOT_EFIVAR_STAT=$(stat -c '%a %U:%G %s' "$SB_VAR")"
else
  echo "SECUREBOOT_EFIVAR_PATH=missing"
fi
echo "DF_ROOT=$(df -h / | awk 'NR==2{print $1, $2, $3, $4, $5}')"
if findmnt /boot/efi >/dev/null 2>&1; then
  echo "FINDMNT_ESP=$(findmnt -no SOURCE,FSTYPE,OPTIONS,TARGET /boot/efi)"
  echo "DF_ESP=$(df -h /boot/efi | awk 'NR==2{print $1, $2, $3, $4, $5}')"
else
  echo "FINDMNT_ESP=absent"
fi
echo "--- lsblk -f ---"
lsblk -f -o NAME,FSTYPE,SIZE,FSUSED,FSAVAIL,MOUNTPOINT
if [[ -d /boot ]]; then
  echo "BOOT_PERMS=$(stat -c '%a %U:%G' /boot)"
  echo "BOOT_LISTING=$(LC_ALL=C ls -la /boot | awk 'NR>1 && $NF != "." && $NF != ".." {print $1, $5, $NF}' | sort | paste -sd';' -)"
else
  echo "BOOT_PERMS=missing"
fi
U1_ENV
)"
echo "$U1_ENV_INFO"
GUEST_UNAME_R="$(awk -F= '/^GUEST_UNAME_R=/{print $2}' <<<"$U1_ENV_INFO")"

echo "==> Installing dkms, efibootmgr, mokutil, gcc, make, linux-headers-$GUEST_UNAME_R inside disposable VM ..."
U1_TOOL_INFO="$(ssh_vm bash -s -- "$GUEST_UNAME_R" <<'U1_PKGS'
set -euo pipefail
KVER="$1"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  dkms efibootmgr mokutil gcc make openssl "linux-headers-${KVER}"
for tool in ldconfig dkms bootctl efibootmgr mokutil gcc make; do
  PATH_VAL="$(command -v "$tool" || echo missing)"
  echo "U1_PATH_${tool^^}=$PATH_VAL"
  if [[ "$PATH_VAL" != "missing" ]]; then
    case "$tool" in
      ldconfig) VER="$(ldconfig --version 2>&1 | head -n 1 || true)" ;;
      dkms) VER="$(dkms --version 2>&1 | head -n 1 || true)" ;;
      bootctl) VER="$(bootctl --version 2>&1 | head -n 1 || true)" ;;
      efibootmgr) VER="$(efibootmgr --version 2>&1 | head -n 1 || true)" ;;
      mokutil) VER="$(mokutil --version 2>&1 | head -n 1 || true)" ;;
      gcc) VER="$(gcc --version 2>&1 | head -n 1 || true)" ;;
      make) VER="$(make --version 2>&1 | head -n 1 || true)" ;;
    esac
    echo "U1_VER_${tool^^}=$VER"
  fi
done
U1_PKGS
)"
echo "$U1_TOOL_INFO"

echo "==> Building and installing real DKMS smoke module ld-smoke/0.1.0 (no insmod) ..."
ssh_vm bash -s -- "$GUEST_UNAME_R" <<'U1_DKMS'
set -euo pipefail
KVER="$1"
SRC_DIR="/usr/src/ld-smoke-0.1.0"
sudo rm -rf "$SRC_DIR"
sudo mkdir -p "$SRC_DIR"

sudo tee "$SRC_DIR/ld_smoke.c" >/dev/null <<'C_SRC'
#include <linux/init.h>
#include <linux/module.h>

static int __init ld_smoke_init(void)
{
    pr_info("ld_smoke: init\n");
    return 0;
}

static void __exit ld_smoke_exit(void)
{
    pr_info("ld_smoke: exit\n");
}

module_init(ld_smoke_init);
module_exit(ld_smoke_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Linux-Doctor disposable DKMS smoke module");
MODULE_VERSION("0.1.0");
C_SRC

sudo tee "$SRC_DIR/Makefile" >/dev/null <<'MAKEFILE'
obj-m += ld_smoke.o
KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
MAKEFILE

sudo tee "$SRC_DIR/dkms.conf" >/dev/null <<'DKMS_CONF'
PACKAGE_NAME="ld-smoke"
PACKAGE_VERSION="0.1.0"
BUILT_MODULE_NAME[0]="ld_smoke"
DEST_MODULE_LOCATION[0]="/updates/dkms"
AUTOINSTALL="no"
DKMS_CONF

# Provide a disposable, unenrolled signing keypair in the guest only so Ubuntu's
# dkms does not invoke update-secureboot-policy's interactive debconf MOK prompt.
# The key is never enrolled in MOK/UEFI firmware, and the module is never loaded.
sudo install -d -m 0700 -o root -g root /root/ld-smoke-mok
sudo openssl req -x509 -new -nodes -newkey rsa:2048 \
  -keyout /root/ld-smoke-mok/mok.priv \
  -outform DER -out /root/ld-smoke-mok/mok.der \
  -days 1 -subj "/CN=ld-smoke-disposable/" >/dev/null 2>&1
sudo chmod 0600 /root/ld-smoke-mok/mok.priv
sudo mkdir -p /etc/dkms/framework.conf.d
sudo tee /etc/dkms/framework.conf.d/99-ld-smoke.conf >/dev/null <<'DKMS_FW'
mok_signing_key="/root/ld-smoke-mok/mok.priv"
mok_certificate="/root/ld-smoke-mok/mok.der"
DKMS_FW

sudo env DEBIAN_FRONTEND=noninteractive timeout 120 dkms add -m ld-smoke -v 0.1.0 </dev/null
sudo env DEBIAN_FRONTEND=noninteractive timeout 120 dkms build -m ld-smoke -v 0.1.0 -k "$KVER" </dev/null
sudo env DEBIAN_FRONTEND=noninteractive timeout 120 dkms install -m ld-smoke -v 0.1.0 -k "$KVER" </dev/null
DKMS_OUT="$(sudo dkms status)"
echo "U1_DKMS_STATUS=$DKMS_OUT"
grep -q "ld-smoke/0.1.0, ${KVER}, x86_64: installed" <<<"$DKMS_OUT"
U1_DKMS

echo "==> Recording U1 read-only baseline ..."
U1_BASELINE="$(capture_readonly_state)"
echo "$U1_BASELINE"

echo "==> Running U1 probes (ldtest and root, C.UTF-8) ..."
U1_UNPRIV_JSON="$WORK_DIR/u1-uefi-sb-unpriv.json"
U1_ROOT_JSON="$WORK_DIR/u1-uefi-sb-root.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client u1-uefi-sb-unpriv" > "$U1_UNPRIV_JSON"
ssh_vm "sudo env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client u1-uefi-sb-root" > "$U1_ROOT_JSON"

U1_MOK_UNPRIV="$(run_mokutil_check ldtest U1_MOKUTIL_UNPRIV)"
U1_MOK_ROOT="$(run_mokutil_check root U1_MOKUTIL_ROOT)"
echo "$U1_MOK_UNPRIV"
echo "$U1_MOK_ROOT"

python3 - "$U1_UNPRIV_JSON" "$U1_ROOT_JSON" "$U1_MOK_UNPRIV" "$U1_MOK_ROOT" <<'PY_U1'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    unpriv = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    root = json.load(f)

def parse_kv(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out

mok_unpriv = parse_kv(sys.argv[3])
mok_root = parse_kv(sys.argv[4])

for expected_label, data in (("u1-uefi-sb-unpriv", unpriv), ("u1-uefi-sb-root", root)):
    sf = data["system_files"]
    bk = data["boot_kernel"]
    sf_probes = sf["probes"]
    bk_probes = bk["probes"]
    print(
        f"U1_SUMMARY[{expected_label}] "
        f"firmware={bk['firmware_mode']} "
        f"secure_boot={bk['secure_boot_status']} "
        f"kernels={bk['kernels_status']}:{bk['installed_kernels_count']} "
        f"missing_initramfs={bk['installed_kernels_missing_initramfs_count']} "
        f"dkms={bk['dkms_status']}:{bk['dkms_entries_count']} "
        f"driver_mismatches={bk['driver_mismatch_count']} "
        f"bootloader={bk['bootloader_kind']}:{bk['bootloader_status']}:{bk['bootloader_entry_count']} "
        f"ldconfig_libs={sf['ldconfig_library_count']} "
        f"sf_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(sf_probes.items())} } "
        f"bk_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(bk_probes.items())} }"
    )

errors = []
for expected_label, data in (("u1-uefi-sb-unpriv", unpriv), ("u1-uefi-sb-root", root)):
    if data["label"] != expected_label:
        errors.append(f"{expected_label}: unexpected label {data['label']!r}")
    sf = data["system_files"]
    bk = data["boot_kernel"]
    sf_probes = sf["probes"]
    bk_probes = bk["probes"]
    for scope_name, probes in (("system_files", sf_probes), ("boot_kernel", bk_probes)):
        for probe_id, probe in sorted(probes.items()):
            if probe["status"] == "unsupported":
                errors.append(f"{expected_label}: {scope_name}.probes.{probe_id} returned unsupported")
    if bk["firmware_mode"] != "uefi":
        errors.append(f"{expected_label}: firmware_mode={bk['firmware_mode']!r}, expected 'uefi'")
    if bk["secure_boot_status"] != "enabled":
        errors.append(f"{expected_label}: secure_boot_status={bk['secure_boot_status']!r}, expected 'enabled'")
    dkms_p = bk_probes.get("dkms", {})
    if dkms_p.get("status") != "ok" or dkms_p.get("exit_code") != 0:
        errors.append(f"{expected_label}: dkms probe={dkms_p!r}")
    if bk["dkms_status"] != "available" or bk["dkms_entries_count"] != 1 or bk["driver_mismatch_count"] != 0:
        errors.append(
            f"{expected_label}: dkms={bk['dkms_status']!r} count={bk['dkms_entries_count']!r} mismatches={bk['driver_mismatch_count']!r}"
        )
    efi_p = bk_probes.get("efibootmgr", {})
    if efi_p.get("status") != "ok" or efi_p.get("exit_code") != 0:
        errors.append(f"{expected_label}: efibootmgr probe={efi_p!r}")
    if bk["bootloader_write_performed"] is not False:
        errors.append(f"{expected_label}: bootloader_write_performed={bk['bootloader_write_performed']!r}")
    if sf["recursive_permission_changes_allowed"] is not False:
        errors.append(f"{expected_label}: recursive_permission_changes_allowed={sf['recursive_permission_changes_allowed']!r}")

for who, mok in (("ldtest", mok_unpriv), ("root", mok_root)):
    prefix = "U1_MOKUTIL_UNPRIV" if who == "ldtest" else "U1_MOKUTIL_ROOT"
    if mok.get(f"{prefix}_EXIT") != "0" or mok.get(f"{prefix}_STATE") != "enabled":
        errors.append(f"U1 mokutil ({who}): {mok!r}")

if errors:
    for err in errors:
        print(f"U1_ASSERT_FAIL: {err}", file=sys.stderr)
    sys.exit(1)
print("U1_ASSERT ok")
PY_U1

echo "==> Running U1 linux-doctor-desktop CLI as unprivileged ldtest ..."
ssh_vm "sudo install -d -m 0700 -o ldtest -g ldtest /home/ldtest/.local/state/linux-doctor"
U1_SCAN_JSON="$WORK_DIR/u1-desktop-scan.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --scan-once --scope all --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db" > "$U1_SCAN_JSON"

python3 - "$U1_SCAN_JSON" <<'PY_U1_CLI'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    scan = json.load(f)

bk = scan["boot_kernel"]
overview = scan.get("overview", {})
def metric_val(obj, field):
    metric = obj.get(field)
    if isinstance(metric, dict):
        return metric.get("state"), metric.get("value")
    return None, metric

fw_state, fw_val = metric_val(bk, "firmware_mode")
sb_state, sb_val = metric_val(bk, "secure_boot")
dk_state, dk_val = metric_val(bk, "dkms_status")
assert fw_state == "available" and fw_val == "UEFI", f"firmware_mode={bk['firmware_mode']!r}"
assert sb_state == "available" and sb_val == "Enabled", f"secure_boot={bk['secure_boot']!r}"
assert dk_state == "available" and dk_val == "Available", f"dkms_status={bk['dkms_status']!r}"
guides = bk.get("recovery_guides")
assert isinstance(guides, list) and len(guides) == 7, f"recovery_guides len={len(guides) if isinstance(guides, list) else type(guides)}"
note = bk.get("downgrade_safety_note")
assert isinstance(note, str) and note.strip(), "downgrade_safety_note empty"

print(
    "U1_CLI_SUMMARY "
    f"findings={overview.get('findings_total', len(overview.get('recent_findings', [])))} "
    f"firmware={fw_val} "
    f"secure_boot={sb_val} "
    f"dkms_status={dk_val} "
    f"boot_entries={bk.get('boot_entries')} "
    f"installed_kernels={len(bk.get('installed_kernels', []))} "
    f"system_file_checks={len(bk.get('system_file_checks', []))} "
    f"recovery_guides={len(guides)}"
)
PY_U1_CLI

U1_AFTER="$(capture_readonly_state)"
if [[ "$U1_BASELINE" != "$U1_AFTER" ]]; then
  echo "ERROR: U1 mutated read-only system state!" >&2
  echo "--- before ---" >&2
  echo "$U1_BASELINE" >&2
  echo "--- after ---" >&2
  echo "$U1_AFTER" >&2
  exit 1
fi
echo "U1_READONLY ok"

# ============================================================================
# Stage U2 — Prepare systemd-boot on disposable overlay, reboot without SB
# ============================================================================
echo "==> Stage U2: Configuring systemd-boot on disposable overlay ..."
ssh_vm bash -s -- "$GUEST_UNAME_R" <<'U2_PREP'
set -euo pipefail
KVER="$1"
if ! command -v bootctl >/dev/null 2>&1; then
  echo "bootctl absent; checking apt policy for systemd-boot ..."
  apt-cache policy systemd-boot systemd-boot-efi || true
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd-boot
fi
echo "U2_BOOTCTL_PATH=$(command -v bootctl)"
echo "U2_BOOTCTL_VERSION=$(bootctl --version 2>&1 | head -n 1 || true)"

if ! findmnt /boot/efi >/dev/null 2>&1; then
  echo "ERROR: /boot/efi is not mounted; cannot run bootctl install --esp-path=/boot/efi." >&2
  exit 1
fi

if [[ ! -f "/boot/initrd.img-${KVER}" ]]; then
  echo "initrd.img-${KVER} absent; installing initramfs-tools and generating initrd ..."
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends initramfs-tools
  sudo update-initramfs -c -k "$KVER"
fi

echo "DF_ESP_BEFORE=$(df -h /boot/efi | awk 'NR==2{print $1, $2, $3, $4, $5}')"
sudo bootctl install --esp-path=/boot/efi

sudo mkdir -p /boot/efi/EFI/ld-smoke /boot/efi/loader/entries
sudo cp "/boot/vmlinuz-${KVER}" "/boot/efi/EFI/ld-smoke/vmlinuz-${KVER}"
sudo cp "/boot/initrd.img-${KVER}" "/boot/efi/EFI/ld-smoke/initrd.img-${KVER}"

ROOT_UUID="$(findmnt -no UUID /)"
if [[ -z "$ROOT_UUID" ]]; then
  echo "ERROR: Could not determine UUID of /." >&2
  exit 1
fi

sudo tee /boot/efi/loader/loader.conf >/dev/null <<'LOADER_CONF'
default linux-doctor-test.conf
timeout 1
console-mode keep
LOADER_CONF

sudo tee /boot/efi/loader/entries/linux-doctor-test.conf >/dev/null <<ENTRY_CONF
title Linux Doctor UEFI Test
linux /EFI/ld-smoke/vmlinuz-${KVER}
initrd /EFI/ld-smoke/initrd.img-${KVER}
options root=UUID=${ROOT_UUID} ro console=ttyS0
ENTRY_CONF

if [[ -f /boot/grub/grub.cfg ]]; then
  sudo mv /boot/grub/grub.cfg /root/grub.cfg.bak
  echo "GRUB_CFG_MOVED=/root/grub.cfg.bak"
fi

echo "DF_ESP_AFTER=$(df -h /boot/efi | awk 'NR==2{print $1, $2, $3, $4, $5}')"
SDBOOT_SHA="$(sudo sha256sum /boot/efi/EFI/systemd/systemd-bootx64.efi | awk '{print $1}')"
BOOTX64_SHA="$(sudo sha256sum /boot/efi/EFI/BOOT/BOOTX64.EFI | awk '{print $1}')"
echo "SDBOOT_EFI_SHA=$SDBOOT_SHA"
echo "FALLBACK_BOOTX64_SHA=$BOOTX64_SHA"
if [[ "$SDBOOT_SHA" == "$BOOTX64_SHA" ]]; then
  echo "FALLBACK_BOOTX64_MATCH=yes"
else
  echo "FALLBACK_BOOTX64_MATCH=no"
fi
echo "--- efibootmgr -v (pre-reboot) ---"
sudo efibootmgr -v
U2_PREP

shutdown_vm "U1"

SSH_PORT="$(pick_ssh_port)"
echo "==> Stage U2: Booting UEFI + Secure Boot disabled (Setup Mode) + systemd-boot (SSH 127.0.0.1:$SSH_PORT) ..."
"$QEMU_BIN" \
  -machine q35,smm=on \
  -cpu host \
  -smp 2 \
  -m 2048 \
  -enable-kvm \
  -global driver=cfi.pflash01,property=secure,value=on \
  -global ICH9-LPC.disable_s3=1 \
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE_SB" \
  -drive "if=pflash,format=raw,file=$VARS_STD" \
  -nographic \
  -serial "file:$CONSOLE_LOG_U2" \
  -monitor none \
  -drive "file=$OVERLAY,if=virtio,format=qcow2" \
  -drive "file=$SEED_ISO,if=virtio,format=raw,readonly=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
  -device "virtio-net-pci,netdev=net0" &
QEMU_PID=$!

wait_for_ssh "U2" "$CONSOLE_LOG_U2"

echo "==> Inspecting U2 efivar and bootctl status/list (redacted summary) ..."
ssh_vm bash -s <<'U2_BOOTCTL_INFO'
set -euo pipefail
SB_VAR="$(compgen -G '/sys/firmware/efi/efivars/SecureBoot-*' | head -n 1 || true)"
if [[ -n "$SB_VAR" ]]; then
  echo "U2_SECUREBOOT_EFIVAR_PATH=$SB_VAR"
  echo "U2_SECUREBOOT_EFIVAR_STAT=$(stat -c '%a %U:%G %s' "$SB_VAR")"
  echo "U2_SECUREBOOT_EFIVAR_HEX=$(od -An -tx1 "$SB_VAR" | tr -s ' ')"
else
  echo "U2_SECUREBOOT_EFIVAR_PATH=missing"
fi
echo "--- bootctl status key lines ---"
sudo bootctl status --no-pager 2>&1 | grep -E '^[[:space:]]*(Product|Firmware|Secure Boot|Setup Mode|TPM2 Support|Current Boot Loader|Default Boot Loader):' || true
echo "--- bootctl list entry summary ---"
LIST_OUT="$(sudo bootctl list --no-pager 2>&1 || true)"
ENTRY_IDS="$(printf '%s\n' "$LIST_OUT" | awk '/^[[:space:]]*id:/{print $2}' | sed -E 's/[0-9a-fA-F]{32}/<machine-id>/g' | paste -sd',' -)"
ENTRY_COUNT="$(printf '%s\n' "$LIST_OUT" | grep -c '^[[:space:]]*id:' || true)"
echo "BOOTCTL_LIST_ENTRY_COUNT=$ENTRY_COUNT"
echo "BOOTCTL_LIST_ENTRY_IDS=$ENTRY_IDS"
U2_BOOTCTL_INFO

echo "==> Recording U2 read-only baseline ..."
U2_BASELINE="$(capture_readonly_state)"
echo "$U2_BASELINE"

echo "==> Running U2 probes (ldtest and root, C.UTF-8) ..."
U2_UNPRIV_JSON="$WORK_DIR/u2-uefi-sdboot-unpriv.json"
U2_ROOT_JSON="$WORK_DIR/u2-uefi-sdboot-root.json"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client u2-uefi-sdboot-unpriv" > "$U2_UNPRIV_JSON"
ssh_vm "sudo env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/phase4_probes_vm_client u2-uefi-sdboot-root" > "$U2_ROOT_JSON"

U2_MOK_UNPRIV="$(run_mokutil_check ldtest U2_MOKUTIL_UNPRIV)"
U2_MOK_ROOT="$(run_mokutil_check root U2_MOKUTIL_ROOT)"
echo "$U2_MOK_UNPRIV"
echo "$U2_MOK_ROOT"

python3 - "$U2_UNPRIV_JSON" "$U2_ROOT_JSON" "$U2_MOK_UNPRIV" "$U2_MOK_ROOT" <<'PY_U2'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    unpriv = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    root = json.load(f)

def parse_kv(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out

mok_unpriv = parse_kv(sys.argv[3])
mok_root = parse_kv(sys.argv[4])

for expected_label, data in (("u2-uefi-sdboot-unpriv", unpriv), ("u2-uefi-sdboot-root", root)):
    sf = data["system_files"]
    bk = data["boot_kernel"]
    sf_probes = sf["probes"]
    bk_probes = bk["probes"]
    print(
        f"U2_SUMMARY[{expected_label}] "
        f"firmware={bk['firmware_mode']} "
        f"secure_boot={bk['secure_boot_status']} "
        f"kernels={bk['kernels_status']}:{bk['installed_kernels_count']} "
        f"missing_initramfs={bk['installed_kernels_missing_initramfs_count']} "
        f"dkms={bk['dkms_status']}:{bk['dkms_entries_count']} "
        f"driver_mismatches={bk['driver_mismatch_count']} "
        f"bootloader={bk['bootloader_kind']}:{bk['bootloader_status']}:{bk['bootloader_entry_count']} "
        f"ldconfig_libs={sf['ldconfig_library_count']} "
        f"sf_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(sf_probes.items())} } "
        f"bk_probes={ {k: (v['status'], v['exit_code']) for k, v in sorted(bk_probes.items())} }"
    )

errors = []
for expected_label, data in (("u2-uefi-sdboot-unpriv", unpriv), ("u2-uefi-sdboot-root", root)):
    if data["label"] != expected_label:
        errors.append(f"{expected_label}: unexpected label {data['label']!r}")
    sf = data["system_files"]
    bk = data["boot_kernel"]
    sf_probes = sf["probes"]
    bk_probes = bk["probes"]
    for scope_name, probes in (("system_files", sf_probes), ("boot_kernel", bk_probes)):
        for probe_id, probe in sorted(probes.items()):
            if probe["status"] == "unsupported":
                errors.append(f"{expected_label}: {scope_name}.probes.{probe_id} returned unsupported")
    if bk["firmware_mode"] != "uefi":
        errors.append(f"{expected_label}: firmware_mode={bk['firmware_mode']!r}, expected 'uefi'")
    if bk["secure_boot_status"] != "disabled":
        errors.append(f"{expected_label}: secure_boot_status={bk['secure_boot_status']!r}, expected 'disabled'")
    dkms_p = bk_probes.get("dkms", {})
    if dkms_p.get("status") != "ok" or dkms_p.get("exit_code") != 0:
        errors.append(f"{expected_label}: dkms probe={dkms_p!r}")
    if bk["dkms_status"] != "available" or bk["dkms_entries_count"] != 1 or bk["driver_mismatch_count"] != 0:
        errors.append(
            f"{expected_label}: dkms={bk['dkms_status']!r} count={bk['dkms_entries_count']!r} mismatches={bk['driver_mismatch_count']!r}"
        )
    efi_p = bk_probes.get("efibootmgr", {})
    if efi_p.get("status") != "ok" or efi_p.get("exit_code") != 0:
        errors.append(f"{expected_label}: efibootmgr probe={efi_p!r}")
    bs_p = bk_probes.get("bootctl_status", {})
    bl_p = bk_probes.get("bootctl_list", {})
    if expected_label == "u2-uefi-sdboot-root":
        if bs_p.get("status") != "ok" or bs_p.get("exit_code") != 0:
            errors.append(f"{expected_label}: bootctl_status probe={bs_p!r}")
        if bl_p.get("status") != "ok" or bl_p.get("exit_code") != 0:
            errors.append(f"{expected_label}: bootctl_list probe={bl_p!r}")
        if bk["bootloader_kind"] != "systemd-boot":
            errors.append(f"{expected_label}: bootloader_kind={bk['bootloader_kind']!r}, expected 'systemd-boot'")
        if bk["bootloader_status"] != "available":
            errors.append(f"{expected_label}: bootloader_status={bk['bootloader_status']!r}, expected 'available'")
        if not (isinstance(bk["bootloader_entry_count"], int) and bk["bootloader_entry_count"] >= 1):
            errors.append(f"{expected_label}: bootloader_entry_count={bk['bootloader_entry_count']!r}, expected >= 1")
    else:
        if bs_p.get("status") != "non_zero_exit" or bs_p.get("exit_code") != 1:
            errors.append(f"{expected_label}: bootctl_status probe={bs_p!r}, expected non_zero_exit/1")
        if bl_p.get("status") != "non_zero_exit" or bl_p.get("exit_code") != 1:
            errors.append(f"{expected_label}: bootctl_list probe={bl_p!r}, expected non_zero_exit/1")
        if bk["bootloader_kind"] != "systemd-boot":
            errors.append(f"{expected_label}: bootloader_kind={bk['bootloader_kind']!r}, expected 'systemd-boot'")
        if bk["bootloader_status"] != "permission_denied":
            errors.append(f"{expected_label}: bootloader_status={bk['bootloader_status']!r}, expected 'permission_denied'")
        if bk["bootloader_entry_count"] is not None:
            errors.append(f"{expected_label}: bootloader_entry_count={bk['bootloader_entry_count']!r}, expected None")
    if bk["bootloader_write_performed"] is not False:
        errors.append(f"{expected_label}: bootloader_write_performed={bk['bootloader_write_performed']!r}")
    if sf["recursive_permission_changes_allowed"] is not False:
        errors.append(f"{expected_label}: recursive_permission_changes_allowed={sf['recursive_permission_changes_allowed']!r}")

for who, mok in (("ldtest", mok_unpriv), ("root", mok_root)):
    prefix = "U2_MOKUTIL_UNPRIV" if who == "ldtest" else "U2_MOKUTIL_ROOT"
    if mok.get(f"{prefix}_EXIT") != "0" or mok.get(f"{prefix}_STATE") != "disabled":
        errors.append(f"U2 mokutil ({who}): {mok!r}")

if errors:
    for err in errors:
        print(f"U2_ASSERT_FAIL: {err}", file=sys.stderr)
    sys.exit(1)
print("U2_ASSERT ok")
PY_U2

echo "==> Running U2 end-to-end linux-doctor-desktop CLI as unprivileged ldtest ..."
U2_DB="/home/ldtest/.local/state/linux-doctor/linux-doctor-u2.db"
ssh_vm "sudo -u ldtest rm -f '$U2_DB'"
U2_SCAN_JSON="$WORK_DIR/u2-desktop-scan.json"
U2_CORRELATE_JSON="$WORK_DIR/u2-desktop-correlate.json"
U2_RECOMMEND_JSON="$WORK_DIR/u2-desktop-recommend.json"

ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --scan-once --scope all --json --db '$U2_DB'" > "$U2_SCAN_JSON"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --correlate --json --db '$U2_DB'" > "$U2_CORRELATE_JSON"
ssh_vm "sudo -u ldtest env LC_ALL=C.UTF-8 LANG=C.UTF-8 /usr/local/bin/linux-doctor-desktop --recommend --json --db '$U2_DB'" > "$U2_RECOMMEND_JSON"

python3 - "$U2_SCAN_JSON" "$U2_CORRELATE_JSON" "$U2_RECOMMEND_JSON" <<'PY_U2_CLI'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    scan = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    correlate = json.load(f)
with open(sys.argv[3], "r", encoding="utf-8") as f:
    recommend = json.load(f)

bk = scan["boot_kernel"]
overview = scan.get("overview", {})
def metric_val(obj, field):
    metric = obj.get(field)
    if isinstance(metric, dict):
        return metric.get("state"), metric.get("value")
    return None, metric

fw_state, fw_val = metric_val(bk, "firmware_mode")
sb_state, sb_val = metric_val(bk, "secure_boot")
dk_state, dk_val = metric_val(bk, "dkms_status")
be_state, be_val = metric_val(bk, "boot_entries")
assert fw_state == "available" and fw_val == "UEFI", f"firmware_mode={bk['firmware_mode']!r}"
assert sb_state == "available" and sb_val == "Disabled", f"secure_boot={bk['secure_boot']!r}"
assert dk_state == "available" and dk_val == "Available", f"dkms_status={bk['dkms_status']!r}"
assert be_state == "available" and be_val == "systemd-boot (permission denied)", f"boot_entries={bk['boot_entries']!r}"
assert correlate == scan["correlations"], "u2-desktop-correlate.json != scan['correlations']"
assert recommend == scan["recommendations"], "u2-desktop-recommend.json != scan['recommendations']"
assert correlate.get("offline_only") is True
assert recommend.get("offline_only") is True

print(
    "U2_CLI_SUMMARY "
    f"findings={overview.get('findings_total', len(overview.get('recent_findings', [])))} "
    f"chains={len(correlate.get('chains', []))} "
    f"uncorrelated={len(correlate.get('uncorrelated_finding_ids', []))} "
    f"chain_bundles={len(recommend.get('chain_recommendations', []))} "
    f"finding_bundles={len(recommend.get('finding_recommendations', []))} "
    f"firmware={fw_val} "
    f"secure_boot={sb_val} "
    f"dkms_status={dk_val} "
    f"boot_entries={bk.get('boot_entries')} "
    f"installed_kernels={len(bk.get('installed_kernels', []))} "
    f"system_file_checks={len(bk.get('system_file_checks', []))} "
    f"recovery_guides={len(bk.get('recovery_guides', []))}"
)
PY_U2_CLI

U2_AFTER="$(capture_readonly_state)"
if [[ "$U2_BASELINE" != "$U2_AFTER" ]]; then
  echo "ERROR: U2 mutated read-only system state!" >&2
  echo "--- before ---" >&2
  echo "$U2_BASELINE" >&2
  echo "--- after ---" >&2
  echo "$U2_AFTER" >&2
  exit 1
fi
echo "U2_READONLY ok"

ELAPSED="$(( $(date +%s) - START_TS ))"
echo "==> ALL PHASE 4 UEFI VM SMOKE TESTS U1-U2 PASSED in ${ELAPSED}s"
