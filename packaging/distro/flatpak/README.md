# Flatpak Boundary Notes (`org.linuxdoctor.Desktop`)

Linux Doctor separates its unprivileged desktop UI from its privileged host agent:

- **Inside Flatpak (planned, pending Task 8 merge):** Only the unprivileged Qt 6/QML desktop GUI (`linux-doctor-desktop`) and static diagnostic rule catalogs (`rules/`).
- **Outside Flatpak (host-installed native package):** The root-owned D-Bus agent (`org.linuxdoctor.Agent1`, `/usr/libexec/linux-doctor/privileged-agent`), its hardened systemd unit (`linux-doctor-agent.service`), D-Bus system bus policy, and Polkit action definitions.

## Why Flatpak Does Not Bundle the Agent

Flatpak sandboxes cannot grant Polkit-authenticated host root privileges or safely install system-wide D-Bus/systemd units. Users who install the GUI via Flatpak must install `linux-doctor-agent` via their native distribution package (`.deb`, `.rpm`, or Arch) to enable privileged inspections or approved repairs.

## Sandbox Guarantees

- Talks strictly to `org.linuxdoctor.Agent1` over the system bus (`--system-talk-name=org.linuxdoctor.Agent1`).
- Requests no unrestricted host filesystem (`--filesystem=host` is prohibited).
- Omits `--share=network` by default; offline diagnostics remain functional without remote connectivity.
- `apps/desktop` is not yet merged on `main` (tracked in Task 8); this manifest cannot produce a runnable desktop Flatpak until Task 8 lands.
