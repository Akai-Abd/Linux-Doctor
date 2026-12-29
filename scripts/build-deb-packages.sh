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

map_deb_arch() {
  case "$1" in
    x86_64|amd64) printf 'amd64\n' ;;
    aarch64|arm64) printf 'arm64\n' ;;
    *)
      echo "ERROR: Unsupported architecture for Debian packaging: '$1'" >&2
      exit 1
      ;;
  esac
}

TARGET="${TARGET:-}"
VERSION="${VERSION:-0.1.0}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${REPO_ROOT}" log -1 --format=%ct)}"
OUT_DIR="$(resolve_path "${OUT_DIR:-dist/deb}")"

if [[ -n "${BIN_DIR:-}" ]]; then
  BIN_DIR="$(resolve_path "${BIN_DIR}")"
elif [[ -n "${TARGET}" ]]; then
  BIN_DIR="${REPO_ROOT}/target/${TARGET}/release"
else
  BIN_DIR="${REPO_ROOT}/target/release"
fi

if [[ -z "${DEB_ARCH:-}" ]]; then
  if [[ -n "${TARGET}" ]]; then
    DEB_ARCH="$(map_deb_arch "${TARGET%%-*}")"
  else
    DEB_ARCH="$(map_deb_arch "$(uname -m)")"
  fi
else
  DEB_ARCH="$(map_deb_arch "${DEB_ARCH}")"
fi

if [[ -n "${TARGET}" ]]; then
  require_safe_token "TARGET" "${TARGET}"
fi
require_safe_token "VERSION" "${VERSION}"
require_safe_token "DEB_ARCH" "${DEB_ARCH}"
if [[ ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: Invalid SOURCE_DATE_EPOCH: '${SOURCE_DATE_EPOCH}'" >&2
  exit 1
fi

export SOURCE_DATE_EPOCH

DPKG_DEB="${DPKG_DEB:-dpkg-deb}"
if ! command -v "${DPKG_DEB}" >/dev/null 2>&1; then
  echo "ERROR: dpkg-deb not found (set DPKG_DEB or add dpkg-deb to PATH)." >&2
  exit 1
fi

cd "${REPO_ROOT}"

for bin in privileged-agent linux-doctor-desktop; do
  if [[ ! -f "${BIN_DIR}/${bin}" || ! -x "${BIN_DIR}/${bin}" ]]; then
    echo "ERROR: Expected executable binary not found: ${BIN_DIR}/${bin}" >&2
    echo "Hint: run cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt or set BIN_DIR." >&2
    exit 1
  fi
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "${STAGE_ROOT}"' EXIT

normalize_tree_modes() {
  local dir="$1"
  find "${dir}" -type d -exec chmod 0755 {} +
  find "${dir}" -type f -exec chmod 0644 {} +
}

resolve_shlibs_depends() {
  if [[ "$#" -eq 0 ]]; then
    echo "ERROR: resolve_shlibs_depends requires at least one binary path." >&2
    exit 1
  fi
  local binary_path readelf_out
  local -a needed_libs=()
  local -a unique_pkgs=()
  local lib pkg
  local has_qt=0

  if ! command -v readelf >/dev/null 2>&1; then
    echo "ERROR: readelf not found; required to inspect ELF NEEDED dependencies." >&2
    exit 1
  fi

  # Fail fast on any unexpected shared library across all packaged binaries.
  for binary_path in "$@"; do
    readelf_out="$(readelf -d "${binary_path}")"
    mapfile -t needed_libs < <(
      printf '%s\n' "${readelf_out}" | sed -n 's/.*(NEEDED).*Shared library: \[\([^]]*\)\].*/\1/p'
    )

    for lib in "${needed_libs[@]}"; do
      case "${lib}" in
        libc.so.6|libm.so.6|libpthread.so.0|libdl.so.2|librt.so.1|ld-linux-*.so.*)
          pkg="libc6"
          ;;
        libgcc_s.so.1)
          pkg="libgcc-s1"
          ;;
        libQt6Core.so.6)
          pkg="libqt6core6t64"
          has_qt=1
          ;;
        libQt6Gui.so.6)
          pkg="libqt6gui6"
          has_qt=1
          ;;
        libQt6Qml.so.6)
          pkg="libqt6qml6"
          has_qt=1
          ;;
        libstdc++.so.6)
          pkg="libstdc++6"
          ;;
        *)
          echo "ERROR: Unexpected NEEDED shared library '${lib}' in ${binary_path}." >&2
          echo "Update resolve_shlibs_depends in scripts/build-deb-packages.sh before packaging." >&2
          exit 1
          ;;
      esac
      if [[ " ${unique_pkgs[*]-} " != *" ${pkg} "* ]]; then
        unique_pkgs+=("${pkg}")
      fi
    done
  done

  if [[ "${#unique_pkgs[@]}" -eq 0 ]]; then
    return 0
  fi

  if command -v dpkg-shlibdeps >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1 \
    && [[ "$(dpkg --print-architecture)" == "${DEB_ARCH}" ]]; then
    local shlib_dir="${STAGE_ROOT}/shlibdeps"
    local shlib_out shlib_deps
    mkdir -p "${shlib_dir}/debian"
    cp "${REPO_ROOT}/packaging/distro/deb/control" "${shlib_dir}/debian/control"
    shlib_out="$(cd "${shlib_dir}" && dpkg-shlibdeps -O "$@")"
    shlib_deps="$(printf '%s\n' "${shlib_out}" | sed -n 's/^shlibs:Depends=//p' | head -n 1)"
    if [[ -z "${shlib_deps}" ]]; then
      echo "ERROR: dpkg-shlibdeps returned empty shlibs:Depends for $*" >&2
      exit 1
    fi
    printf '%s\n' "${shlib_deps}"
    return 0
  fi

  # Cross-arch / non-dpkg-shlibdeps fallback: derive minimum versions from ELF symbol versions.
  if [[ "${has_qt}" -eq 1 ]]; then
    echo "ERROR: Refusing non-dpkg-shlibdeps fallback for Qt-linked binaries: $*" >&2
    echo "Build natively on the target Ubuntu/Debian release with dpkg-shlibdeps installed so qt6-*-private-abi pins are emitted." >&2
    exit 1
  fi
  local readelf_ver="" max_glibc max_gcc
  local -a resolved=()
  for binary_path in "$@"; do
    readelf_ver+="$(readelf -V "${binary_path}")"$'\n'
  done
  max_glibc="$(printf '%s\n' "${readelf_ver}" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)*' | sed 's/^GLIBC_//' | sort -Vu | tail -n 1 || true)"
  max_gcc="$(printf '%s\n' "${readelf_ver}" | grep -oE 'GCC_[0-9]+(\.[0-9]+)*' | sed 's/^GCC_//' | sort -Vu | tail -n 1 | sed -E 's/^([0-9]+\.[0-9]+)\.0$/\1/' || true)"

  mapfile -t unique_pkgs < <(printf '%s\n' "${unique_pkgs[@]}" | sort)
  for pkg in "${unique_pkgs[@]}"; do
    if [[ "${pkg}" == "libc6" && -n "${max_glibc}" ]]; then
      resolved+=("libc6 (>= ${max_glibc})")
    elif [[ "${pkg}" == "libgcc-s1" && -n "${max_gcc}" ]]; then
      resolved+=("libgcc-s1 (>= ${max_gcc})")
    else
      resolved+=("${pkg}")
    fi
  done

  local IFS=,
  printf '%s\n' "${resolved[*]}" | sed 's/,/, /g'
}

write_deb_control() {
  local package_name="$1"
  local pkg_dir="$2"
  shift 2
  local shlibs_deps installed_size

  shlibs_deps="$(resolve_shlibs_depends "$@")"
  installed_size="$(du -sk "${pkg_dir}" | awk '{ print $1 }')"

  python3 - "${REPO_ROOT}/packaging/distro/deb/control" \
    "${pkg_dir}/DEBIAN/control" \
    "${package_name}" \
    "${VERSION}" \
    "${DEB_ARCH}" \
    "${installed_size}" \
    "${shlibs_deps}" <<'EOF'
import sys

src_path, dst_path, pkg_name, version, deb_arch, installed_size, shlibs_deps = sys.argv[1:8]

with open(src_path, "r", encoding="utf-8") as fh:
    raw = fh.read().strip()

stanzas = []
for block in raw.split("\n\n"):
    lines = block.splitlines()
    fields = []
    for line in lines:
        if line.startswith((" ", "\t")):
            if not fields:
                raise SystemExit(f"Unexpected continuation line in {src_path}: {line!r}")
            fields[-1] = (fields[-1][0], fields[-1][1] + "\n" + line)
        else:
            key, sep, value = line.partition(":")
            if not sep:
                raise SystemExit(f"Malformed control line in {src_path}: {line!r}")
            fields.append((key.strip(), value.lstrip()))
    stanzas.append(fields)

if not stanzas:
    raise SystemExit(f"No stanzas found in {src_path}")

source_map = dict(stanzas[0])
pkg_fields = next((s for s in stanzas[1:] if dict(s).get("Package") == pkg_name), None)
if pkg_fields is None:
    raise SystemExit(f"Package stanza '{pkg_name}' not found in {src_path}")
pkg_map = dict(pkg_fields)

def resolve_depends(raw_depends: str) -> str:
    items = []
    for token in raw_depends.split(","):
        dep = token.strip()
        if not dep or dep == "${misc:Depends}":
            continue
        if dep == "${shlibs:Depends}":
            for resolved in shlibs_deps.split(","):
                r = resolved.strip()
                if r and r not in items:
                    items.append(r)
        elif dep not in items:
            items.append(dep)
    return ", ".join(items)

out_lines = [
    f"Package: {pkg_name}",
    f"Version: {version}",
    f"Architecture: {deb_arch}",
    f"Section: {pkg_map.get('Section', source_map['Section'])}",
    f"Priority: {pkg_map.get('Priority', source_map['Priority'])}",
    f"Maintainer: {source_map['Maintainer']}",
    f"Installed-Size: {installed_size}",
]

depends = resolve_depends(pkg_map.get("Depends", ""))
if depends:
    out_lines.append(f"Depends: {depends}")
if "Recommends" in pkg_map:
    out_lines.append(f"Recommends: {pkg_map['Recommends']}")
for rel_field in ("Conflicts", "Replaces", "Provides"):
    if rel_field in pkg_map:
        out_lines.append(f"{rel_field}: {pkg_map[rel_field]}")
if "Homepage" in source_map:
    out_lines.append(f"Homepage: {source_map['Homepage']}")
out_lines.append(f"Description: {pkg_map['Description']}")

rendered = "\n".join(out_lines) + "\n"
if "${" in rendered:
    raise SystemExit(f"Unresolved substitution variable in generated control for {pkg_name}:\n{rendered}")

with open(dst_path, "w", encoding="utf-8") as fh:
    fh.write(rendered)
EOF
  chmod 0644 "${pkg_dir}/DEBIAN/control"
}

# Stage single linux-doctor package (matches packaging/distro/deb/rules).
# Preserves two separate binaries and the ADR-002 D-Bus/Polkit boundary at runtime.
PKG_STAGE="${STAGE_ROOT}/linux-doctor"
mkdir -p "${PKG_STAGE}/usr/libexec/linux-doctor" \
         "${PKG_STAGE}/usr/lib/systemd/system" \
         "${PKG_STAGE}/usr/share/dbus-1/system.d" \
         "${PKG_STAGE}/usr/share/dbus-1/system-services" \
         "${PKG_STAGE}/usr/share/polkit-1/actions" \
         "${PKG_STAGE}/usr/share/linux-doctor/rules" \
         "${PKG_STAGE}/usr/bin" \
         "${PKG_STAGE}/usr/share/linux-doctor/qml" \
         "${PKG_STAGE}/usr/share/linux-doctor/playbooks" \
         "${PKG_STAGE}/usr/share/applications" \
         "${PKG_STAGE}/usr/share/icons/hicolor/scalable/apps" \
         "${PKG_STAGE}/usr/share/doc/linux-doctor"
install -m0755 "${BIN_DIR}/privileged-agent" \
  "${PKG_STAGE}/usr/libexec/linux-doctor/privileged-agent"
install -m0644 packaging/systemd/linux-doctor-agent.service \
  "${PKG_STAGE}/usr/lib/systemd/system/linux-doctor-agent.service"
install -m0644 packaging/dbus/org.linuxdoctor.Agent1.conf \
  "${PKG_STAGE}/usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf"
install -m0644 packaging/dbus/org.linuxdoctor.Agent1.service \
  "${PKG_STAGE}/usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service"
install -m0644 packaging/polkit/org.linuxdoctor.agent.policy \
  "${PKG_STAGE}/usr/share/polkit-1/actions/org.linuxdoctor.agent.policy"
cp -r rules/catalog rules/schemas "${PKG_STAGE}/usr/share/linux-doctor/rules/"
normalize_tree_modes "${PKG_STAGE}/usr/share/linux-doctor/rules"
install -m0755 "${BIN_DIR}/linux-doctor-desktop" \
  "${PKG_STAGE}/usr/bin/linux-doctor-desktop"
cp -r apps/desktop/qml/. "${PKG_STAGE}/usr/share/linux-doctor/qml/"
normalize_tree_modes "${PKG_STAGE}/usr/share/linux-doctor/qml"
cp -r playbooks/catalog playbooks/schemas "${PKG_STAGE}/usr/share/linux-doctor/playbooks/"
normalize_tree_modes "${PKG_STAGE}/usr/share/linux-doctor/playbooks"
if [[ ! -f playbooks/trusted-keys.json ]]; then
  echo "ERROR: Expected trust store file not found: playbooks/trusted-keys.json" >&2
  exit 1
fi
install -m0644 playbooks/trusted-keys.json \
  "${PKG_STAGE}/usr/share/linux-doctor/trusted-keys.json"
install -m0644 packaging/desktop/org.linuxdoctor.Desktop.desktop \
  "${PKG_STAGE}/usr/share/applications/org.linuxdoctor.Desktop.desktop"
install -m0644 packaging/icons/org.linuxdoctor.Desktop.svg \
  "${PKG_STAGE}/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg"
install -m0644 LICENSE "${PKG_STAGE}/usr/share/doc/linux-doctor/copyright"
install -m0644 README.md "${PKG_STAGE}/usr/share/doc/linux-doctor/README.md"

mkdir -p "${PKG_STAGE}/DEBIAN"
write_deb_control "linux-doctor" "${PKG_STAGE}" \
  "${PKG_STAGE}/usr/libexec/linux-doctor/privileged-agent" \
  "${PKG_STAGE}/usr/bin/linux-doctor-desktop"
install -m0755 packaging/distro/deb/postinst "${PKG_STAGE}/DEBIAN/postinst"
install -m0755 packaging/distro/deb/prerm "${PKG_STAGE}/DEBIAN/prerm"
install -m0755 packaging/distro/deb/postrm "${PKG_STAGE}/DEBIAN/postrm"

PKG_DEB="${OUT_DIR}/linux-doctor_${VERSION}_${DEB_ARCH}.deb"
"${DPKG_DEB}" --root-owner-group --build "${PKG_STAGE}" "${PKG_DEB}"

PKG_PATHS="${STAGE_ROOT}/pkg-paths.txt"
"${DPKG_DEB}" --contents "${PKG_DEB}" | awk '{ print $6 }' | sort -u > "${PKG_PATHS}"
for required_path in \
  "./usr/libexec/linux-doctor/privileged-agent" \
  "./usr/bin/linux-doctor-desktop" \
  "./usr/lib/systemd/system/linux-doctor-agent.service" \
  "./usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf" \
  "./usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service" \
  "./usr/share/polkit-1/actions/org.linuxdoctor.agent.policy" \
  "./usr/share/linux-doctor/qml/Main.qml" \
  "./usr/share/linux-doctor/trusted-keys.json" \
  "./usr/share/applications/org.linuxdoctor.Desktop.desktop" \
  "./usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg"; do
  if ! grep -Fxq "${required_path}" "${PKG_PATHS}"; then
    echo "ERROR: Missing required path ${required_path} in ${PKG_DEB}" >&2
    exit 1
  fi
done
if grep -q "ld-playbook-signer" "${PKG_PATHS}"; then
  echo "ERROR: Maintainer-only tool ld-playbook-signer must not be packaged in ${PKG_DEB}" >&2
  exit 1
fi

echo "Built single Debian package (ADR-002 separate binaries verified):"
echo "  ${PKG_DEB}"
