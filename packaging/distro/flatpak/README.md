# Flatpak Boundary Notes (`org.linuxdoctor.Desktop`)

Linux Doctor separates its unprivileged desktop UI from its privileged host agent:

- **Inside Flatpak:** Only the unprivileged desktop client (`linux-doctor-desktop`), declarative Qt 6/QML tree (`apps/desktop/qml/` → `/app/share/linux-doctor/qml/`), and static diagnostic rule catalogs (`rules/` → `/app/share/linux-doctor/rules/`).
- **Outside Flatpak (host-installed native package):** The root-owned D-Bus agent (`org.linuxdoctor.Agent1`, `/usr/libexec/linux-doctor/privileged-agent`), its hardened systemd unit (`linux-doctor-agent.service`), D-Bus system bus policy, and Polkit action definitions.

## Why Flatpak Does Not Bundle the Agent

Flatpak sandboxes cannot grant Polkit-authenticated host root privileges or safely install system-wide D-Bus/systemd units. Users who install the GUI via Flatpak must install `linux-doctor-agent` via their native distribution package (`.deb`, `.rpm`, or Arch) to enable privileged inspections or approved repairs.

## Sandbox Guarantees

- Talks strictly to `org.linuxdoctor.Agent1` over the system bus (`--system-talk-name=org.linuxdoctor.Agent1`).
- Requests no unrestricted host filesystem (`--filesystem=host` is prohibited).
- Omits `--share=network` by default; offline diagnostics remain functional without remote connectivity.
- Never bundles `privileged-agent`.

## Current Runtime Status

The packaged `linux-doctor-desktop` binary currently runs in headless mode (`--scan-once`, `--dump-snapshot`). Native Qt 6/QML linking, `cxx-qt` bridge pinning, and live Wayland/X11 rendering are pending Qt 6 development headers. Offline Flatpak builds also require vendored Cargo sources matching `Cargo.lock`.
