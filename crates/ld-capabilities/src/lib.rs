//! Capability evaluation and explicit module compatibility declarations (`PRD §4.2`).

use ld_domain::{Availability, InitSystem, OsInfo};
use ld_platform::PlatformCapabilities;

/// Declares the exact platform range supported by a diagnostic or repair module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleManifest {
    /// Stable module identifier.
    pub id: String,
    /// Supported distribution IDs (lowercase; empty means any distro).
    pub supported_distro_ids: Vec<String>,
    /// Supported CPU architectures (empty means any architecture).
    pub supported_architectures: Vec<String>,
    /// Required init systems (empty means any init system).
    pub required_init_systems: Vec<InitSystem>,
}

/// Result of evaluating a host profile against a [`ModuleManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityOutcome {
    /// Host satisfies all declared compatibility constraints.
    Supported,
    /// Host does not satisfy one or more constraints; unsafe actions must be blocked.
    NotSupported {
        /// Human-readable reasons why the host is unsupported.
        reasons: Vec<String>,
    },
}

/// Registry evaluating host compatibility without guessing or silently falling back.
#[derive(Debug, Default)]
pub struct CapabilityRegistry;

impl CapabilityRegistry {
    /// Evaluates whether `os` satisfies every constraint in `manifest`.
    pub fn evaluate(os: &OsInfo, manifest: &ModuleManifest) -> CompatibilityOutcome {
        let mut reasons = Vec::new();
        let distro = os.id.to_ascii_lowercase();

        if !manifest.supported_distro_ids.is_empty()
            && !manifest
                .supported_distro_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&distro))
        {
            reasons.push(format!(
                "Distribution '{distro}' is not supported by module '{}'.",
                manifest.id
            ));
        }

        if !manifest.supported_architectures.is_empty()
            && !manifest
                .supported_architectures
                .iter()
                .any(|arch| arch.eq_ignore_ascii_case(&os.architecture))
        {
            reasons.push(format!(
                "Architecture '{}' is not supported by module '{}'.",
                os.architecture, manifest.id
            ));
        }

        if !manifest.required_init_systems.is_empty()
            && !manifest.required_init_systems.contains(&os.init_system)
        {
            reasons.push(format!(
                "Init system '{:?}' is not supported by module '{}'.",
                os.init_system, manifest.id
            ));
        }

        if reasons.is_empty() {
            CompatibilityOutcome::Supported
        } else {
            CompatibilityOutcome::NotSupported { reasons }
        }
    }

    /// Maps discovered [`PlatformCapabilities`] flags to explicit [`Availability`] values.
    pub fn capability_statuses(caps: &PlatformCapabilities) -> Vec<(&'static str, Availability)> {
        let to_avail = |flag: bool| {
            if flag {
                Availability::Available
            } else {
                Availability::Unavailable
            }
        };
        vec![
            ("journal", to_avail(caps.can_read_journal)),
            ("services", to_avail(caps.can_manage_services)),
            ("packages", to_avail(caps.can_manage_packages)),
            ("network", to_avail(caps.can_manage_network)),
        ]
    }
}
