Name:           linux-doctor-agent
Version:        0.1.0
Release:        1%{?dist}
Summary:        Linux Doctor privileged D-Bus agent and system policies

License:        MIT
URL:            https://github.com/Akai-Abd/Linux-Doctor
Source0:        https://github.com/Akai-Abd/Linux-Doctor/archive/refs/tags/v%{version}.tar.gz#/Linux-Doctor-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust >= 1.89
BuildRequires:  pkgconfig(dbus-1)
Requires:       dbus
Requires:       polkit

%description
On-demand privileged D-Bus agent (org.linuxdoctor.Agent1) for Linux Doctor,
including hardened systemd unit, D-Bus activation/policy files, Polkit actions,
and declarative diagnostic rule definitions. Packaged separately from the
unprivileged desktop client to preserve least privilege.

%package -n linux-doctor-desktop
Summary:        Linux Doctor unprivileged desktop client and QML UI tree
Recommends:     linux-doctor-agent = %{version}-%{release}

%description -n linux-doctor-desktop
Unprivileged desktop client (linux-doctor-desktop) and declarative Qt 6/QML
component tree (%{_datadir}/linux-doctor/qml/). Communicates optionally with
linux-doctor-agent over D-Bus (org.linuxdoctor.Agent1) for privileged
inspections and approved repairs.

Note: Native Qt 6/QML linking and cxx-qt bridge pinning are pending Qt 6
development headers; the shipped binary currently runs in headless mode
(--scan-once / --dump-snapshot).

%prep
%autosetup -n Linux-Doctor-%{version}

%build
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date -u +%s)}"
cargo build --release --locked --package privileged-agent --package ld-desktop

%install
install -Dm0755 target/release/privileged-agent \
    %{buildroot}%{_libexecdir}/linux-doctor/privileged-agent
install -Dm0644 packaging/systemd/linux-doctor-agent.service \
    %{buildroot}%{_unitdir}/linux-doctor-agent.service
install -Dm0644 packaging/dbus/org.linuxdoctor.Agent1.conf \
    %{buildroot}%{_datadir}/dbus-1/system.d/org.linuxdoctor.Agent1.conf
install -Dm0644 packaging/dbus/org.linuxdoctor.Agent1.service \
    %{buildroot}%{_datadir}/dbus-1/system-services/org.linuxdoctor.Agent1.service
install -Dm0644 packaging/polkit/org.linuxdoctor.agent.policy \
    %{buildroot}%{_datadir}/polkit-1/actions/org.linuxdoctor.agent.policy
mkdir -p %{buildroot}%{_datadir}/linux-doctor/rules
cp -r rules/catalog rules/schemas %{buildroot}%{_datadir}/linux-doctor/rules/
install -Dm0755 target/release/linux-doctor-desktop \
    %{buildroot}%{_bindir}/linux-doctor-desktop
mkdir -p %{buildroot}%{_datadir}/linux-doctor/qml
cp -r apps/desktop/qml/. %{buildroot}%{_datadir}/linux-doctor/qml/

%post
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
if command -v busctl >/dev/null 2>&1 && [ -S /run/dbus/system_bus_socket ]; then
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1 || true
fi

%preun
if [ "$1" -eq 0 ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop linux-doctor-agent.service >/dev/null 2>&1 || true
    fi
fi

%postun
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
if command -v busctl >/dev/null 2>&1 && [ -S /run/dbus/system_bus_socket ]; then
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1 || true
fi

%files
%license LICENSE
%doc README.md
%{_libexecdir}/linux-doctor/privileged-agent
%{_unitdir}/linux-doctor-agent.service
%{_datadir}/dbus-1/system.d/org.linuxdoctor.Agent1.conf
%{_datadir}/dbus-1/system-services/org.linuxdoctor.Agent1.service
%{_datadir}/polkit-1/actions/org.linuxdoctor.agent.policy
%{_datadir}/linux-doctor/rules/

%files -n linux-doctor-desktop
%license LICENSE
%doc README.md
%{_bindir}/linux-doctor-desktop
%{_datadir}/linux-doctor/qml/

%changelog
* Mon Dec 28 2026 Abdurrahman <maintainers@linuxdoctor.invalid> - 0.1.0-1
- Initial split packaging for linux-doctor-agent and linux-doctor-desktop
- Native Qt 6/QML linking and cxx-qt bridge pinning pending Qt 6 dev headers
