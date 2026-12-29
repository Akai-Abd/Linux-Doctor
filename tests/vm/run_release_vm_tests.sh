#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm"
IMAGE_NAME="ubuntu-24.04-minimal-cloudimg-amd64.img"
IMAGE_BASE_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
BASE_IMAGE="$CACHE_DIR/$IMAGE_NAME"

VERSION_V1="${VERSION_V1:-0.1.0}"
VERSION_V2="${VERSION_V2:-0.1.1}"
BUILD_IN_VM="${BUILD_IN_VM:-0}"
DEB_V1="${DEB_V1:-}"
DEB_V2="${DEB_V2:-}"
LEGACY_SPLIT_AGENT_DEB="${LEGACY_SPLIT_AGENT_DEB:-}"
LEGACY_SPLIT_DESKTOP_DEB="${LEGACY_SPLIT_DESKTOP_DEB:-}"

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
if [[ "$BUILD_IN_VM" != "0" && "$BUILD_IN_VM" != "1" ]]; then
  echo "ERROR: BUILD_IN_VM must be 0 or 1 (got '$BUILD_IN_VM')." >&2
  exit 1
fi
if [[ "$BUILD_IN_VM" -eq 0 ]] && ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "ERROR: dpkg-deb not found; required to inspect/build .deb packages." >&2
  exit 1
fi
if [[ "$BUILD_IN_VM" -eq 1 ]] && ! command -v tar >/dev/null 2>&1; then
  echo "ERROR: tar not found; required for BUILD_IN_VM=1." >&2
  exit 1
fi

if [[ ( -n "$LEGACY_SPLIT_AGENT_DEB" && -z "$LEGACY_SPLIT_DESKTOP_DEB" ) || ( -z "$LEGACY_SPLIT_AGENT_DEB" && -n "$LEGACY_SPLIT_DESKTOP_DEB" ) ]]; then
  echo "ERROR: Set both LEGACY_SPLIT_AGENT_DEB and LEGACY_SPLIT_DESKTOP_DEB together, or neither." >&2
  exit 1
fi
if [[ "$BUILD_IN_VM" -eq 1 && ( -n "$DEB_V1" || -n "$DEB_V2" ) ]]; then
  echo "ERROR: Cannot combine BUILD_IN_VM=1 with pre-built DEB_V1/DEB_V2 overrides." >&2
  exit 1
fi
if [[ "$BUILD_IN_VM" -eq 1 && "$VERSION_V1" == "$VERSION_V2" ]]; then
  echo "ERROR: VERSION_V1 and VERSION_V2 must differ to test upgrade/downgrade (both $VERSION_V1)." >&2
  exit 1
fi

if [[ -n "${VM_RAM_MB:-}" ]]; then
  if [[ ! "$VM_RAM_MB" =~ ^[0-9]+$ ]]; then
    echo "ERROR: VM_RAM_MB must be a positive integer (got '$VM_RAM_MB')." >&2
    exit 1
  fi
elif [[ "$BUILD_IN_VM" -eq 1 ]]; then
  VM_RAM_MB=4096
else
  VM_RAM_MB=2048
fi

if [[ -n "${VM_CPUS:-}" ]]; then
  if [[ ! "$VM_CPUS" =~ ^[0-9]+$ ]] || [[ "$VM_CPUS" -lt 1 ]]; then
    echo "ERROR: VM_CPUS must be a positive integer (got '$VM_CPUS')." >&2
    exit 1
  fi
elif [[ "$BUILD_IN_VM" -eq 1 ]]; then
  HOST_CPUS="$(nproc 2>/dev/null || echo 2)"
  VM_CPUS=$(( HOST_CPUS > 4 ? 4 : HOST_CPUS ))
else
  VM_CPUS=2
fi

NEED_BUILD_V1=0
NEED_BUILD_V2=0
if [[ "$BUILD_IN_VM" -eq 0 ]]; then
  [[ -z "$DEB_V1" ]] && NEED_BUILD_V1=1
  [[ -z "$DEB_V2" ]] && NEED_BUILD_V2=1
fi

if [[ "$NEED_BUILD_V1" -eq 1 || "$NEED_BUILD_V2" -eq 1 ]]; then
  if [[ -z "${BIN_DIR:-}" ]]; then
    HOST_TRIPLE="$(uname -m)-unknown-linux-gnu"
    if [[ -n "${TARGET:-}" ]]; then
      BIN_DIR="$REPO_ROOT/target/${TARGET}/release"
    elif [[ -x "$REPO_ROOT/target/release/privileged-agent" && -x "$REPO_ROOT/target/release/linux-doctor-desktop" ]]; then
      BIN_DIR="$REPO_ROOT/target/release"
    elif [[ -x "$REPO_ROOT/target/${HOST_TRIPLE}/release/privileged-agent" && -x "$REPO_ROOT/target/${HOST_TRIPLE}/release/linux-doctor-desktop" ]]; then
      BIN_DIR="$REPO_ROOT/target/${HOST_TRIPLE}/release"
    else
      echo "ERROR: Release binaries not found under target/release or target/${HOST_TRIPLE}/release." >&2
      echo "Build with: cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt" >&2
      exit 1
    fi
  fi
  for bin in privileged-agent linux-doctor-desktop; do
    if [[ ! -f "$BIN_DIR/$bin" || ! -x "$BIN_DIR/$bin" ]]; then
      echo "ERROR: Release binary not found or not executable: $BIN_DIR/$bin" >&2
      exit 1
    fi
  done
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/linux-doctor-release-vm-XXXXXX")"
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

BUILD_ARCH="${DEB_ARCH:-amd64}"
if [[ "$NEED_BUILD_V1" -eq 1 ]]; then
  echo "==> Building V1 ($VERSION_V1) single .deb package from $BIN_DIR ..."
  VERSION="$VERSION_V1" DEB_ARCH="$BUILD_ARCH" BIN_DIR="$BIN_DIR" OUT_DIR="$WORK_DIR/debs-v1" \
    "$REPO_ROOT/scripts/build-deb-packages.sh"
  DEB_V1="$WORK_DIR/debs-v1/linux-doctor_${VERSION_V1}_${BUILD_ARCH}.deb"
fi
if [[ "$NEED_BUILD_V2" -eq 1 ]]; then
  echo "==> Building V2 ($VERSION_V2) single .deb package from $BIN_DIR ..."
  VERSION="$VERSION_V2" DEB_ARCH="$BUILD_ARCH" BIN_DIR="$BIN_DIR" OUT_DIR="$WORK_DIR/debs-v2" \
    "$REPO_ROOT/scripts/build-deb-packages.sh"
  DEB_V2="$WORK_DIR/debs-v2/linux-doctor_${VERSION_V2}_${BUILD_ARCH}.deb"
fi

if [[ "$BUILD_IN_VM" -eq 0 ]]; then
  for deb in "$DEB_V1" "$DEB_V2"; do
    if [[ ! -f "$deb" ]]; then
      echo "ERROR: .deb file not found: $deb" >&2
      exit 1
    fi
  done

  check_deb_pkg() {
    local deb="$1"
    local expected_pkg="$2"
    local actual_pkg
    actual_pkg="$(dpkg-deb -f "$deb" Package)"
    if [[ "$actual_pkg" != "$expected_pkg" ]]; then
      echo "ERROR: Expected Package=$expected_pkg in $deb, got '$actual_pkg'." >&2
      exit 1
    fi
  }

  check_deb_pkg "$DEB_V1" "linux-doctor"
  check_deb_pkg "$DEB_V2" "linux-doctor"

  VER_V1="$(dpkg-deb -f "$DEB_V1" Version)"
  VER_V2="$(dpkg-deb -f "$DEB_V2" Version)"
  if [[ "$VER_V1" == "$VER_V2" ]]; then
    echo "ERROR: V1 and V2 versions must differ to test upgrade/downgrade (both $VER_V1)." >&2
    exit 1
  fi
else
  VER_V1="$VERSION_V1"
  VER_V2="$VERSION_V2"
  SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO_ROOT" log -1 --format=%ct)}"
  if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Invalid SOURCE_DATE_EPOCH: '$SOURCE_DATE_EPOCH'" >&2
    exit 1
  fi
fi

if [[ -n "$LEGACY_SPLIT_AGENT_DEB" ]]; then
  for deb in "$LEGACY_SPLIT_AGENT_DEB" "$LEGACY_SPLIT_DESKTOP_DEB"; do
    if [[ ! -f "$deb" ]]; then
      echo "ERROR: Legacy split .deb file not found: $deb" >&2
      exit 1
    fi
  done
fi

OVERLAY="$WORK_DIR/overlay.qcow2"
SEED_ISO="$WORK_DIR/seed.iso"
SSH_KEY="$WORK_DIR/id_ed25519"
CONSOLE_LOG="$WORK_DIR/console.log"

ssh-keygen -q -t ed25519 -N "" -f "$SSH_KEY"
PUB_KEY="$(cat "$SSH_KEY.pub")"

SSH_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

"$QEMU_IMG" create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$OVERLAY" >/dev/null
if [[ "$BUILD_IN_VM" -eq 1 ]]; then
  "$QEMU_IMG" resize "$OVERLAY" 20G >/dev/null
fi

cat > "$WORK_DIR/meta-data" <<EOF
instance-id: linux-doctor-release-vm-test
local-hostname: ld-release-vm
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

echo "==> Booting disposable Ubuntu 24.04 LTS QEMU/KVM VM (SSH 127.0.0.1:$SSH_PORT, ${VM_CPUS} vCPU, ${VM_RAM_MB} MB RAM) ..."
"$QEMU_BIN" \
  -enable-kvm \
  -cpu host \
  -smp "$VM_CPUS" \
  -m "$VM_RAM_MB" \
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

if [[ "$BUILD_IN_VM" -eq 1 ]]; then
  echo "==> Archiving repository source for in-VM Ubuntu 24.04 build ..."
  SRC_TAR="$WORK_DIR/src.tar.gz"
  tar -czf "$SRC_TAR" -C "$REPO_ROOT" \
    --exclude='./.git' \
    --exclude='./target' \
    --exclude='./dist' \
    --exclude='./.superpowers' \
    .
  scp_vm "$SRC_TAR" ldadmin@127.0.0.1:/tmp/ld-src.tar.gz
  echo "==> Building release binaries (with --features ld-desktop/qt) and single .deb packages inside VM ..."
  ssh_vm bash -s -- "$VERSION_V1" "$VERSION_V2" "$BUILD_ARCH" "$SOURCE_DATE_EPOCH" <<'VM_BUILD'
set -euo pipefail
VER_V1="$1"
VER_V2="$2"
DEB_ARCH="$3"
SRC_EPOCH="$4"

rm -rf /tmp/ld-src /tmp/ld-debs
mkdir -p /tmp/ld-src /tmp/ld-debs/v1 /tmp/ld-debs/v2
tar -xzf /tmp/ld-src.tar.gz -C /tmp/ld-src
rm -f /tmp/ld-src.tar.gz

echo "==> Installing build dependencies inside Ubuntu 24.04 VM ..."
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  build-essential pkg-config libdbus-1-dev qt6-base-dev qt6-declarative-dev \
  dpkg-dev python3 git ca-certificates curl binutils

if ! command -v rustup >/dev/null 2>&1; then
  echo "==> Installing pinned Rust 1.95.0 toolchain inside VM ..."
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.95.0 --profile minimal
fi
# shellcheck source=/dev/null
source "$HOME/.cargo/env"
rustc --version
cargo --version
df -h /

cd /tmp/ld-src
cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt

echo "==> Inspecting linux-doctor-desktop ELF NEEDED entries (Ubuntu 24.04) ..."
readelf -d target/release/linux-doctor-desktop | grep '(NEEDED)'

SOURCE_DATE_EPOCH="$SRC_EPOCH" VERSION="$VER_V1" DEB_ARCH="$DEB_ARCH" \
  BIN_DIR=/tmp/ld-src/target/release OUT_DIR=/tmp/ld-debs/v1 \
  ./scripts/build-deb-packages.sh
SOURCE_DATE_EPOCH="$SRC_EPOCH" VERSION="$VER_V2" DEB_ARCH="$DEB_ARCH" \
  BIN_DIR=/tmp/ld-src/target/release OUT_DIR=/tmp/ld-debs/v2 \
  ./scripts/build-deb-packages.sh

for pair in \
  "/tmp/ld-debs/v1/linux-doctor_${VER_V1}_${DEB_ARCH}.deb:linux-doctor:${VER_V1}" \
  "/tmp/ld-debs/v2/linux-doctor_${VER_V2}_${DEB_ARCH}.deb:linux-doctor:${VER_V2}"; do
  IFS=: read -r deb expected_pkg expected_ver <<< "$pair"
  test -f "$deb"
  test "$(dpkg-deb -f "$deb" Package)" = "$expected_pkg"
  test "$(dpkg-deb -f "$deb" Version)" = "$expected_ver"
done

echo "==> Generated V1 linux-doctor .deb control metadata:"
dpkg-deb -f "/tmp/ld-debs/v1/linux-doctor_${VER_V1}_${DEB_ARCH}.deb"

cd /
rm -rf /tmp/ld-src
VM_BUILD
  DEB_V1_REMOTE="/tmp/ld-debs/v1/linux-doctor_${VERSION_V1}_${BUILD_ARCH}.deb"
  DEB_V2_REMOTE="/tmp/ld-debs/v2/linux-doctor_${VERSION_V2}_${BUILD_ARCH}.deb"
else
  echo "==> Uploading V1 ($VER_V1) and V2 ($VER_V2) single .deb packages ..."
  ssh_vm "mkdir -p /tmp/ld-debs/v1 /tmp/ld-debs/v2"
  scp_vm "$DEB_V1" ldadmin@127.0.0.1:/tmp/ld-debs/v1/
  scp_vm "$DEB_V2" ldadmin@127.0.0.1:/tmp/ld-debs/v2/

  DEB_V1_REMOTE="/tmp/ld-debs/v1/$(basename "$DEB_V1")"
  DEB_V2_REMOTE="/tmp/ld-debs/v2/$(basename "$DEB_V2")"
fi

if [[ -n "$LEGACY_SPLIT_AGENT_DEB" ]]; then
  echo "==> Uploading legacy split .deb packages for upgrade-replacement check ..."
  ssh_vm "mkdir -p /tmp/ld-debs/legacy"
  scp_vm "$LEGACY_SPLIT_AGENT_DEB" "$LEGACY_SPLIT_DESKTOP_DEB" ldadmin@127.0.0.1:/tmp/ld-debs/legacy/
  LEGACY_AGENT_REMOTE="/tmp/ld-debs/legacy/$(basename "$LEGACY_SPLIT_AGENT_DEB")"
  LEGACY_DESKTOP_REMOTE="/tmp/ld-debs/legacy/$(basename "$LEGACY_SPLIT_DESKTOP_DEB")"
fi

echo "==> Ensuring base runtime dependencies (dbus, polkitd) are present ..."
ssh_vm bash -s <<'VM_SETUP'
set -euo pipefail
NEED_PKGS=()
if ! command -v dbus-daemon >/dev/null 2>&1; then
  NEED_PKGS+=(dbus)
fi
if ! command -v polkitd >/dev/null 2>&1 && ! test -x /usr/lib/polkit-1/polkitd; then
  NEED_PKGS+=(polkitd)
fi
if [[ "${#NEED_PKGS[@]}" -gt 0 ]]; then
  echo "Installing missing base packages: ${NEED_PKGS[*]}"
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${NEED_PKGS[@]}"
else
  echo "Base packages already present (dbus, polkitd)."
fi
sudo systemctl is-active dbus.service
sudo systemctl is-active polkit.service || sudo systemctl start polkit.service
VM_SETUP

if [[ -n "$LEGACY_SPLIT_AGENT_DEB" ]]; then
  echo "==> Running R1b: Replace legacy split packages with single linux-doctor ($VER_V1) ..."
  ssh_vm bash -s -- "$LEGACY_AGENT_REMOTE" "$LEGACY_DESKTOP_REMOTE" "$DEB_V1_REMOTE" "$VER_V1" <<'R1B_CHECK'
set -euo pipefail
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$1" "$2"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$3"
test "$(dpkg-query -W -f='${Status}' linux-doctor)" = "install ok installed"
test "$(dpkg-query -W -f='${Version}' linux-doctor)" = "$4"
for old_pkg in linux-doctor-agent linux-doctor-desktop; do
  OLD_STATUS="$(dpkg-query -W -f='${Status}' "$old_pkg" 2>/dev/null || echo "unknown ok not-installed")"
  # apt-get removes (does not purge) replaced packages, so linux-doctor-agent
  # stays in 'deinstall ok config-files' (rc) because it ships a postrm script.
  case "$OLD_STATUS" in
    "unknown ok not-installed"|"deinstall ok not-installed"|"deinstall ok config-files"|"purge ok not-installed") ;;
    *)
      echo "ERROR: Legacy split package $old_pkg left in unexpected state '$OLD_STATUS' after replacing with linux-doctor" >&2
      exit 1
      ;;
  esac
done
test "$(systemctl show -p LoadState --value linux-doctor-agent.service)" = "loaded"
test "$(systemctl show -p ActiveState --value linux-doctor-agent.service)" = "inactive"
test "$(systemctl show -p UnitFileState --value linux-doctor-agent.service)" = "disabled"
test "$(stat -c '%a' /usr/libexec/linux-doctor/privileged-agent)" = "755"
test "$(stat -c '%a' /usr/bin/linux-doctor-desktop)" = "755"
test -f /usr/lib/systemd/system/linux-doctor-agent.service
test -f /usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf
test -f /usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service
test -f /usr/share/polkit-1/actions/org.linuxdoctor.agent.policy
test -f /usr/share/linux-doctor/qml/Main.qml
test "$(stat -c '%a' /usr/share/linux-doctor/trusted-keys.json)" = "644"
test "$(stat -c '%u:%g' /usr/share/linux-doctor/trusted-keys.json)" = "0:0"
test "$(stat -c '%a' /usr/share/applications/org.linuxdoctor.Desktop.desktop)" = "644"
test "$(stat -c '%a' /usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg)" = "644"
sudo dpkg -P linux-doctor
echo "R1B PASS legacy_split_replaced=true"
R1B_CHECK
fi

echo "==> Running R1: Clean install of V1 ($VER_V1) single .deb package ..."
ssh_vm bash -s -- "$DEB_V1_REMOTE" "$VER_V1" <<'R1_CHECK'
set -euo pipefail
PKG_DEB="$1"
EXPECTED_VER="$2"

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$PKG_DEB"

STATUS="$(dpkg-query -W -f='${Status}' linux-doctor)"
VER="$(dpkg-query -W -f='${Version}' linux-doctor)"
test "$STATUS" = "install ok installed"
test "$VER" = "$EXPECTED_VER"
echo "R1_PKG ok: linux-doctor status='$STATUS' version=$VER"

LOAD_STATE="$(systemctl show -p LoadState --value linux-doctor-agent.service)"
ACTIVE_STATE="$(systemctl show -p ActiveState --value linux-doctor-agent.service)"
UNIT_FILE_STATE="$(systemctl show -p UnitFileState --value linux-doctor-agent.service)"
test "$LOAD_STATE" = "loaded"
test "$ACTIVE_STATE" = "inactive"
test "$UNIT_FILE_STATE" = "disabled"

test "$(stat -c '%a' /usr/libexec/linux-doctor/privileged-agent)" = "755"
test "$(stat -c '%a' /usr/bin/linux-doctor-desktop)" = "755"
test -f /usr/lib/systemd/system/linux-doctor-agent.service
test -f /usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf
test -f /usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service
test -f /usr/share/polkit-1/actions/org.linuxdoctor.agent.policy
test -d /usr/share/linux-doctor/rules/catalog
test -d /usr/share/linux-doctor/rules/schemas
test -f /usr/share/linux-doctor/qml/Main.qml
test -f /usr/share/linux-doctor/trusted-keys.json
test "$(stat -c '%a' /usr/share/linux-doctor/trusted-keys.json)" = "644"
test "$(stat -c '%u:%g' /usr/share/linux-doctor/trusted-keys.json)" = "0:0"
test "$(stat -c '%a' /usr/share/applications/org.linuxdoctor.Desktop.desktop)" = "644"
test "$(stat -c '%a' /usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg)" = "644"

LDD_OUT="$(ldd /usr/bin/linux-doctor-desktop)"
if printf '%s\n' "$LDD_OUT" | grep -q 'not found'; then
  echo "ERROR: Unresolved shared library in /usr/bin/linux-doctor-desktop:" >&2
  printf '%s\n' "$LDD_OUT" >&2
  exit 1
fi
echo "R1_LDD ok: zero missing shared libraries"

echo "R1 PASS version=$EXPECTED_VER load_state=$LOAD_STATE active_state=$ACTIVE_STATE unit_file_state=$UNIT_FILE_STATE"
R1_CHECK

echo "==> Running R2: Unprivileged offline startup as ldtest ..."
ssh_vm bash -s <<'R2_CHECK'
set -euo pipefail
LD_UID="$(id -u ldtest)"
LD_GID="$(id -g ldtest)"
DB_DIR="/home/ldtest/.local/state/linux-doctor"
DB_PATH="$DB_DIR/linux-doctor.db"

# Run in an isolated empty network namespace (no active interfaces) as unprivileged ldtest.
sudo unshare -n -- setpriv --reuid="$LD_UID" --regid="$LD_GID" --init-groups \
  env HOME=/home/ldtest XDG_STATE_HOME=/home/ldtest/.local/state \
  /usr/bin/linux-doctor-desktop --scan-once --scope vertical-slice --json > /tmp/r2-scan.json

DIR_MODE="$(sudo stat -c '%a' "$DB_DIR")"
DB_MODE="$(sudo stat -c '%a' "$DB_PATH")"
DB_OWNER="$(sudo stat -c '%u:%g' "$DB_PATH")"
test "$DIR_MODE" = "700"
test "$DB_MODE" = "600"
test "$DB_OWNER" = "${LD_UID}:${LD_GID}"

sudo -u ldtest env HOME=/home/ldtest XDG_STATE_HOME=/home/ldtest/.local/state \
  /usr/bin/linux-doctor-desktop --dump-snapshot > /tmp/r2-dump.json

python3 - /tmp/r2-scan.json /tmp/r2-dump.json /tmp/r2-baseline.json <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    scan = json.load(fh)
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    dump = json.load(fh)

for label, doc in (("scan", scan), ("dump", dump)):
    assert isinstance(doc.get("overview"), dict), f"{label}: missing overview"
    assert isinstance(doc.get("diagnostics"), dict), f"{label}: missing diagnostics"
    history = doc["diagnostics"].get("scan_history")
    assert isinstance(history, list) and len(history) >= 1, f"{label}: empty scan_history"
    assert isinstance(doc["overview"].get("recent_findings"), list), f"{label}: missing recent_findings"
    assert isinstance(doc["overview"].get("findings_total"), int), f"{label}: missing findings_total"

scan_id = scan["diagnostics"]["scan_history"][0]["id"]
dump_ids = [item["id"] for item in dump["diagnostics"]["scan_history"]]
assert scan_id in dump_ids, f"scan_id {scan_id!r} missing from dump history {dump_ids!r}"

scan_finding_ids = sorted(item["id"] for item in scan["overview"]["recent_findings"])
dump_finding_ids = sorted(item["id"] for item in dump["overview"]["recent_findings"])
assert scan_finding_ids == dump_finding_ids, (
    f"finding IDs mismatch between scan ({scan_finding_ids}) and dump ({dump_finding_ids})"
)

baseline = {
    "scan_id": scan_id,
    "finding_ids": scan_finding_ids,
    "findings_total": scan["overview"]["findings_total"],
    "unknown_checks_total": scan["overview"]["unknown_checks_total"],
}
with open(sys.argv[3], "w", encoding="utf-8") as fh:
    json.dump(baseline, fh)

print(
    f"R2_JSON ok: scan_id={scan_id} findings_total={baseline['findings_total']} "
    f"unknown_checks_total={baseline['unknown_checks_total']} history_count={len(dump_ids)}"
)
PY

echo "R2 PASS dir_mode=$DIR_MODE db_mode=$DB_MODE db_owner=$DB_OWNER netns=isolated"
R2_CHECK

echo "==> Running R3: On-demand D-Bus activation (GetAgentInfo) & sandbox hardening ..."
ssh_vm bash -s <<'R3_CHECK'
set -euo pipefail
BEFORE_STATE="$(systemctl show -p ActiveState --value linux-doctor-agent.service)"
test "$BEFORE_STATE" = "inactive"

CALL_OUT="$(sudo -u ldtest busctl --json=short call \
  org.linuxdoctor.Agent1 \
  /org/linuxdoctor/Agent1 \
  org.linuxdoctor.Agent1 \
  GetAgentInfo \
  s '{"protocol_version":1,"request_id":"vm-release-r3","payload":{}}')"

python3 - "$CALL_OUT" "vm-release-r3" <<'PY'
import json, sys

outer = json.loads(sys.argv[1])
req_id = sys.argv[2]
assert outer.get("type") == "s" and len(outer.get("data", [])) == 1, f"unexpected busctl output: {outer!r}"
resp = json.loads(outer["data"][0])
assert resp.get("ok") is True, f"GetAgentInfo failed: {resp!r}"
assert resp.get("request_id") == req_id, f"request_id mismatch: {resp!r}"
assert resp.get("protocol_version") == 1, f"envelope protocol_version mismatch: {resp!r}"
data = resp.get("data") or {}
assert data.get("protocol_version") == 1, f"agent protocol_version mismatch: {data!r}"
print(
    f"R3_DBUS ok: protocol_version={data['protocol_version']} "
    f"agent_version={data.get('agent_version')} capabilities={len(data.get('capabilities', []))}"
)
PY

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

systemctl show linux-doctor-agent.service \
  -p ActiveState -p SubState -p RestrictAddressFamilies -p ProtectSystem \
  -p NoNewPrivileges -p CapabilityBoundingSet -p PrivateTmp -p PrivateDevices \
  -p DevicePolicy -p DeviceAllow -p MemoryDenyWriteExecute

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

sudo python3 - "$MAIN_PID" <<'PY'
import os, re, sys

pid = int(sys.argv[1])
fd_dir = f"/proc/{pid}/fd"
sock_inodes = set()
for entry in os.listdir(fd_dir):
    try:
        target = os.readlink(os.path.join(fd_dir, entry))
    except FileNotFoundError:
        continue
    m = re.fullmatch(r"socket:\[(\d+)\]", target)
    if m:
        sock_inodes.add(m.group(1))

leaked = []
for proto in ("tcp", "tcp6", "udp", "udp6"):
    path = f"/proc/{pid}/net/{proto}"
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh.readlines()[1:]:
            cols = line.split()
            if len(cols) >= 10 and cols[9] in sock_inodes:
                leaked.append((proto, cols[1], cols[3], cols[9]))

assert not leaked, f"privileged-agent PID {pid} owns TCP/UDP sockets: {leaked!r}"
print(f"R3_NET ok: pid={pid} af_unix_or_other_fds={len(sock_inodes)} tcp_udp_sockets=0")
PY

LISTEN_SOCKS="$(sudo ss -H -tulpn | grep "pid=${MAIN_PID}," || true)"
test -z "$LISTEN_SOCKS"

echo "R3 PASS before_state=$BEFORE_STATE main_pid=$MAIN_PID"
R3_CHECK

verify_db_and_agent() {
  local label="$1"
  local expected_ver="$2"
  local req_id="$3"

  ssh_vm bash -s -- "$label" "$expected_ver" "$req_id" <<'CHECK_STATE'
set -euo pipefail
LABEL="$1"
EXPECTED_VER="$2"
REQ_ID="$3"
DB_DIR="/home/ldtest/.local/state/linux-doctor"
DB_PATH="$DB_DIR/linux-doctor.db"

STATUS="$(dpkg-query -W -f='${Status}' linux-doctor)"
VER="$(dpkg-query -W -f='${Version}' linux-doctor)"
test "$STATUS" = "install ok installed"
test "$VER" = "$EXPECTED_VER"

test "$(sudo stat -c '%a' "$DB_DIR")" = "700"
test "$(sudo stat -c '%a' "$DB_PATH")" = "600"
DB_SHA="$(sudo sha256sum "$DB_PATH" | awk '{print $1}')"

sudo -u ldtest env HOME=/home/ldtest XDG_STATE_HOME=/home/ldtest/.local/state \
  /usr/bin/linux-doctor-desktop --dump-snapshot > /tmp/check-dump.json

python3 - /tmp/r2-baseline.json /tmp/check-dump.json "$LABEL" <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    baseline = json.load(fh)
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    dump = json.load(fh)
label = sys.argv[3]

dump_ids = [item["id"] for item in dump["diagnostics"]["scan_history"]]
assert baseline["scan_id"] in dump_ids, f"{label}: scan_id {baseline['scan_id']!r} lost ({dump_ids!r})"
dump_finding_ids = sorted(item["id"] for item in dump["overview"]["recent_findings"])
assert dump_finding_ids == baseline["finding_ids"], (
    f"{label}: finding IDs changed ({dump_finding_ids} != {baseline['finding_ids']})"
)
print(f"{label}_DB ok: scan_id={baseline['scan_id']} findings={len(dump_finding_ids)}")
PY

BEFORE_STATE="$(systemctl show -p ActiveState --value linux-doctor-agent.service)"
test "$BEFORE_STATE" = "inactive"

CALL_OUT="$(sudo -u ldtest busctl --json=short call \
  org.linuxdoctor.Agent1 \
  /org/linuxdoctor/Agent1 \
  org.linuxdoctor.Agent1 \
  GetAgentInfo \
  s "{\"protocol_version\":1,\"request_id\":\"${REQ_ID}\",\"payload\":{}}")"

AFTER_STATE="$(systemctl show -p ActiveState --value linux-doctor-agent.service)"
test "$AFTER_STATE" = "active"

python3 - "$CALL_OUT" "$REQ_ID" "$LABEL" <<'PY'
import json, sys

outer = json.loads(sys.argv[1])
req_id, label = sys.argv[2], sys.argv[3]
assert outer.get("type") == "s" and len(outer.get("data", [])) == 1, f"{label}: unexpected busctl output: {outer!r}"
resp = json.loads(outer["data"][0])
assert resp.get("ok") is True and resp.get("request_id") == req_id, f"{label}: GetAgentInfo failed: {resp!r}"
assert (resp.get("data") or {}).get("protocol_version") == 1, f"{label}: bad protocol_version: {resp!r}"
print(f"{label}_DBUS ok: protocol_version=1 agent_version={resp['data'].get('agent_version')}")
PY

echo "$LABEL PASS version=$EXPECTED_VER before_state=$BEFORE_STATE after_state=$AFTER_STATE db_sha256=$DB_SHA"
CHECK_STATE
}

echo "==> Running R4: Upgrade V1 ($VER_V1) -> V2 ($VER_V2) ..."
ssh_vm bash -s -- "$DEB_V2_REMOTE" <<'R4_INSTALL'
set -euo pipefail
sudo dpkg -i "$1"
# Stop any previously activated instance so GetAgentInfo verifies fresh activation.
sudo systemctl stop linux-doctor-agent.service
R4_INSTALL
verify_db_and_agent "R4" "$VER_V2" "vm-release-r4"

echo "==> Running R5: Rollback / downgrade V2 ($VER_V2) -> V1 ($VER_V1) ..."
ssh_vm bash -s -- "$DEB_V1_REMOTE" <<'R5_INSTALL'
set -euo pipefail
sudo dpkg -i --force-downgrade "$1"
sudo systemctl stop linux-doctor-agent.service
R5_INSTALL
verify_db_and_agent "R5" "$VER_V1" "vm-release-r5"

echo "==> Running R6: Uninstall (dpkg -r) and purge (dpkg -P) preserving user DB ..."
ssh_vm bash -s <<'R6_CHECK'
set -euo pipefail
DB_DIR="/home/ldtest/.local/state/linux-doctor"
DB_PATH="$DB_DIR/linux-doctor.db"

PRE_SHA="$(sudo sha256sum "$DB_PATH" | awk '{print $1}')"
echo "R6_BEFORE db_sha256=$PRE_SHA"

sudo dpkg -r linux-doctor

test ! -e /usr/lib/systemd/system/linux-doctor-agent.service
test ! -e /usr/libexec/linux-doctor/privileged-agent
test ! -e /usr/bin/linux-doctor-desktop
test ! -e /usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf
test ! -e /usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service
test ! -e /usr/share/polkit-1/actions/org.linuxdoctor.agent.policy
test ! -e /usr/share/linux-doctor/rules
test ! -e /usr/share/linux-doctor/qml
test ! -e /usr/share/linux-doctor/trusted-keys.json
test ! -e /usr/share/applications/org.linuxdoctor.Desktop.desktop
test ! -e /usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg

ACTIVE_AFTER_REMOVE="$(systemctl show -p ActiveState --value linux-doctor-agent.service)"
LOAD_AFTER_REMOVE="$(systemctl show -p LoadState --value linux-doctor-agent.service)"
test "$ACTIVE_AFTER_REMOVE" != "active"
test "$LOAD_AFTER_REMOVE" = "not-found"
if pgrep -f '/usr/libexec/linux-doctor/privileged-agent' >/dev/null 2>&1; then
  echo "ERROR: privileged-agent process still running after dpkg -r!" >&2
  exit 1
fi

POST_REMOVE_SHA="$(sudo sha256sum "$DB_PATH" | awk '{print $1}')"
test "$PRE_SHA" = "$POST_REMOVE_SHA"
test "$(sudo stat -c '%a' "$DB_DIR")" = "700"
test "$(sudo stat -c '%a' "$DB_PATH")" = "600"
echo "R6_REMOVE ok: unit_load_state=$LOAD_AFTER_REMOVE active_state=$ACTIVE_AFTER_REMOVE db_sha256=$POST_REMOVE_SHA"

sudo dpkg -P linux-doctor

STATUS="$(dpkg-query -W -f='${Status}' linux-doctor 2>/dev/null || echo "unknown ok not-installed")"
test "$STATUS" = "unknown ok not-installed" || test "$STATUS" = "purge ok not-installed"

POST_PURGE_SHA="$(sudo sha256sum "$DB_PATH" | awk '{print $1}')"
test "$PRE_SHA" = "$POST_PURGE_SHA"
test "$(sudo stat -c '%a' "$DB_DIR")" = "700"
test "$(sudo stat -c '%a' "$DB_PATH")" = "600"
rm -rf /tmp/ld-debs /tmp/r2-scan.json /tmp/r2-dump.json /tmp/r2-baseline.json /tmp/check-dump.json
echo "R6 PASS pre_sha=$PRE_SHA post_purge_sha=$POST_PURGE_SHA db_preserved=true"
R6_CHECK

echo "==> ALL RELEASE VM ACCEPTANCE TESTS R1-R6 PASSED"
