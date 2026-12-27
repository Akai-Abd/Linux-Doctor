//! Fixture tests for `ld-capabilities` compatibility evaluation.

use ld_capabilities::{CapabilityRegistry, CompatibilityOutcome, ModuleManifest};
use ld_domain::{Availability, InitSystem, OsInfo, PackageManagerKind};
use ld_platform::PlatformCapabilities;

fn fedora_os() -> OsInfo {
    OsInfo {
        id: "fedora".to_owned(),
        name: "Fedora Linux".to_owned(),
        version_id: Some("42".to_owned()),
        pretty_name: Some("Fedora Linux 42".to_owned()),
        kernel_release: "6.14.0".to_owned(),
        architecture: "x86_64".to_owned(),
        init_system: InitSystem::Systemd,
        package_managers: vec![PackageManagerKind::Dnf],
    }
}

#[test]
fn supports_matching_host_and_blocks_unknown_or_mismatched_host() {
    let manifest = ModuleManifest {
        id: "packages.dnf".to_owned(),
        supported_distro_ids: vec!["fedora".to_owned(), "rocky".to_owned()],
        supported_architectures: vec!["x86_64".to_owned()],
        required_init_systems: vec![InitSystem::Systemd],
    };

    assert_eq!(
        CapabilityRegistry::evaluate(&fedora_os(), &manifest),
        CompatibilityOutcome::Supported
    );

    let mut unknown = fedora_os();
    unknown.id = "customos".to_owned();
    unknown.init_system = InitSystem::Unknown;
    let outcome = CapabilityRegistry::evaluate(&unknown, &manifest);
    assert!(
        matches!(outcome, CompatibilityOutcome::NotSupported { reasons } if reasons.len() == 2)
    );
}

#[test]
fn maps_platform_capabilities_to_explicit_availability() {
    let caps = PlatformCapabilities {
        can_read_journal: true,
        can_manage_services: true,
        can_manage_packages: false,
        can_manage_network: false,
        supported_package_managers: vec![],
    };
    let statuses = CapabilityRegistry::capability_statuses(&caps);
    assert!(statuses.contains(&("journal", Availability::Available)));
    assert!(statuses.contains(&("services", Availability::Available)));
    assert!(statuses.contains(&("packages", Availability::Unavailable)));
    assert!(statuses.contains(&("network", Availability::Unavailable)));
}
