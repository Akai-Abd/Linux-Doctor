#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C
export TZ=UTC
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CALLER_PWD="$(pwd)"

resolve_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "${CALLER_PWD}" "$1" ;;
  esac
}

require_safe_token() {
  local label="$1"
  local value="$2"
  if [[ ! "${value}" =~ ^[A-Za-z0-9.+~_-]+$ ]] || [[ "${value}" == *".."* ]]; then
    echo "ERROR: Invalid ${label}: '${value}'" >&2
    exit 1
  fi
}

TARGET="${TARGET:-$(rustc -vV | awk '/^host:/ { print $2 }')}"
VERSION="${VERSION:-0.1.0}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${REPO_ROOT}" log -1 --format=%ct)}"
OUT_DIR="$(resolve_path "${OUT_DIR:-dist}")"
SKIP_BUILD="${SKIP_BUILD:-0}"
BIN_DIR="$(resolve_path "${BIN_DIR:-${REPO_ROOT}/target/${TARGET}/release}")"

require_safe_token "TARGET" "${TARGET}"
require_safe_token "VERSION" "${VERSION}"
if [[ ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: Invalid SOURCE_DATE_EPOCH: '${SOURCE_DATE_EPOCH}'" >&2
  exit 1
fi
if [[ "${SKIP_BUILD}" != "0" && "${SKIP_BUILD}" != "1" ]]; then
  echo "ERROR: SKIP_BUILD must be '0' or '1', got '${SKIP_BUILD}'" >&2
  exit 1
fi

export TARGET VERSION SOURCE_DATE_EPOCH

cd "${REPO_ROOT}"

if [[ "${SKIP_BUILD}" != "1" ]]; then
  CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
  LINK_RUSTFLAGS=""
  if [[ "${TARGET}" == "x86_64-unknown-linux-gnu" ]]; then
    LINK_RUSTFLAGS=" -C link-arg=-fuse-ld=lld"
  fi
  RUSTFLAGS="-D warnings${LINK_RUSTFLAGS} --remap-path-prefix=${REPO_ROOT}=/build --remap-path-prefix=${CARGO_HOME_DIR}=/cargo" \
    cargo build --release --locked --target "${TARGET}" --package privileged-agent --package ld-desktop
fi

for bin in privileged-agent linux-doctor-desktop; do
  if [[ ! -f "${BIN_DIR}/${bin}" || ! -x "${BIN_DIR}/${bin}" ]]; then
    echo "ERROR: Expected executable binary not found: ${BIN_DIR}/${bin}" >&2
    echo "Hint: build first or set BIN_DIR to the directory containing privileged-agent and linux-doctor-desktop." >&2
    exit 1
  fi
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
export OUT_DIR

STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "${STAGE_ROOT}"' EXIT

normalize_tree_modes() {
  local dir="$1"
  find "${dir}" -type d -exec chmod 0755 {} +
  find "${dir}" -type f -exec chmod 0644 {} +
}

AGENT_NAME="linux-doctor-agent-${VERSION}-${TARGET}"
AGENT_STAGE="${STAGE_ROOT}/${AGENT_NAME}"
mkdir -p "${AGENT_STAGE}/libexec/linux-doctor" \
         "${AGENT_STAGE}/lib/systemd/system" \
         "${AGENT_STAGE}/share/dbus-1/system.d" \
         "${AGENT_STAGE}/share/dbus-1/system-services" \
         "${AGENT_STAGE}/share/polkit-1/actions" \
         "${AGENT_STAGE}/share/linux-doctor/rules"
install -m0755 "${BIN_DIR}/privileged-agent" \
  "${AGENT_STAGE}/libexec/linux-doctor/privileged-agent"
install -m0644 packaging/systemd/linux-doctor-agent.service "${AGENT_STAGE}/lib/systemd/system/"
install -m0644 packaging/dbus/org.linuxdoctor.Agent1.conf "${AGENT_STAGE}/share/dbus-1/system.d/"
install -m0644 packaging/dbus/org.linuxdoctor.Agent1.service "${AGENT_STAGE}/share/dbus-1/system-services/"
install -m0644 packaging/polkit/org.linuxdoctor.agent.policy "${AGENT_STAGE}/share/polkit-1/actions/"
cp -r rules/catalog rules/schemas "${AGENT_STAGE}/share/linux-doctor/rules/"
normalize_tree_modes "${AGENT_STAGE}/share/linux-doctor/rules"
install -m0644 LICENSE README.md "${AGENT_STAGE}/"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
  -C "${STAGE_ROOT}" -cf - "${AGENT_NAME}" \
  | gzip -n > "${OUT_DIR}/${AGENT_NAME}.tar.gz"

DESKTOP_NAME="linux-doctor-desktop-${VERSION}-${TARGET}"
DESKTOP_STAGE="${STAGE_ROOT}/${DESKTOP_NAME}"
mkdir -p "${DESKTOP_STAGE}/bin" \
         "${DESKTOP_STAGE}/share/linux-doctor/qml" \
         "${DESKTOP_STAGE}/share/linux-doctor/rules" \
         "${DESKTOP_STAGE}/share/linux-doctor/playbooks"
install -m0755 "${BIN_DIR}/linux-doctor-desktop" \
  "${DESKTOP_STAGE}/bin/linux-doctor-desktop"
cp -r apps/desktop/qml/. "${DESKTOP_STAGE}/share/linux-doctor/qml/"
normalize_tree_modes "${DESKTOP_STAGE}/share/linux-doctor/qml"
cp -r rules/catalog rules/schemas "${DESKTOP_STAGE}/share/linux-doctor/rules/"
normalize_tree_modes "${DESKTOP_STAGE}/share/linux-doctor/rules"
cp -r playbooks/catalog playbooks/schemas "${DESKTOP_STAGE}/share/linux-doctor/playbooks/"
normalize_tree_modes "${DESKTOP_STAGE}/share/linux-doctor/playbooks"
if [[ ! -f playbooks/trusted-keys.json ]]; then
  echo "ERROR: Expected trust store file not found: playbooks/trusted-keys.json" >&2
  exit 1
fi
install -m0644 playbooks/trusted-keys.json \
  "${DESKTOP_STAGE}/share/linux-doctor/trusted-keys.json"
install -m0644 LICENSE README.md "${DESKTOP_STAGE}/"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
  -C "${STAGE_ROOT}" -cf - "${DESKTOP_NAME}" \
  | gzip -n > "${OUT_DIR}/${DESKTOP_NAME}.tar.gz"

python3 - <<'EOF'
import datetime, json, os, subprocess

target = os.environ["TARGET"]
out_dir = os.environ["OUT_DIR"]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
))
pkgs = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
epoch = int(os.environ["SOURCE_DATE_EPOCH"])
ts = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
version = os.environ.get("VERSION") or "0.1.0"

def write_sbom(root_pkg: str, component_name: str) -> None:
    root = next(p["id"] for p in meta["packages"] if p["name"] == root_pkg)
    seen = set()
    stack = [root]
    while stack:
        cid = stack.pop()
        if cid in seen:
            continue
        seen.add(cid)
        for dep in nodes[cid].get("deps", []):
            kinds = [dk.get("kind") for dk in dep.get("dep_kinds", [])]
            if any(k in (None, "build") for k in kinds) or not kinds:
                stack.append(dep["pkg"])
    components = [
        {
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
            "licenses": [{"license": {"id": pkg["license"]}}] if pkg.get("license") else [],
        }
        for pkg in sorted((pkgs[i] for i in seen), key=lambda p: (p["name"], p["version"], p["id"]))
    ]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {"type": "application", "name": component_name, "version": version},
        },
        "components": components,
    }
    out_path = os.path.join(out_dir, f"{component_name}-{version}-{target}.cdx.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(sbom, fh, indent=2, sort_keys=True)
        fh.write("\n")

for root_pkg, component_name in (
    ("privileged-agent", "linux-doctor-agent"),
    ("ld-desktop", "linux-doctor-desktop"),
):
    write_sbom(root_pkg, component_name)
EOF

(
  cd "${OUT_DIR}"
  sha256sum \
    "${AGENT_NAME}.cdx.json" \
    "${AGENT_NAME}.tar.gz" \
    "${DESKTOP_NAME}.cdx.json" \
    "${DESKTOP_NAME}.tar.gz" \
    > "SHA256SUMS-${TARGET}.txt"
  sha256sum -c "SHA256SUMS-${TARGET}.txt"
)
