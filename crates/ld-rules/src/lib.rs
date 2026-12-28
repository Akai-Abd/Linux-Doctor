//! Deterministic, side-effect-free diagnostic rules for Linux Doctor.

pub mod core_rules;
pub mod recovery_rules;
pub mod yaml;

pub use core_rules::{
    AudioNotVerifiedRule, DisabledServiceNotFailureRule, GpuDriverRule,
    MemorySnapshotDisclaimerRule, MountedFilesystemRepairRefusalRule, PackageHealthRule,
    StorageHealthRule, core_rules_for_category,
};
pub use recovery_rules::{
    BootloaderWriteSafetyRule, KernelBootHealthRule, KernelDowngradeSafetyRule,
    SystemFileIntegrityRule,
};

use async_trait::async_trait;
use ld_domain::{
    AppError, Confidence, Evidence, EvidenceId, Finding, FindingId, FindingStatus, ResultStatus,
    ScanId, Severity, UnixMillis,
};

/// Freshness limit for OS/distribution metadata (`24 hours`, TDD §7.3).
pub const OS_METADATA_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1_000;

/// Freshness limit for memory sample evidence (`5 seconds`, TDD §7.3).
pub const MEMORY_SAMPLE_MAX_AGE_MS: i64 = 5 * 1_000;

/// Execution context passed into every diagnostic rule evaluation (TDD §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleContext {
    /// Owning diagnostic scan identifier.
    pub scan_id: ScanId,
    /// Evaluation reference timestamp (UTC Unix milliseconds).
    pub now: UnixMillis,
    /// Normalized platform identifier (e.g., `"ubuntu"`, `"fedora"`, `"unknown"`).
    pub platform_id: String,
}

/// Deterministic, side-effect-free rule interface (TDD §3.3).
#[async_trait]
pub trait DiagnosticRule: Send + Sync {
    /// Stable rule identifier.
    fn id(&self) -> &str;
    /// Semantic version of the rule.
    fn version(&self) -> &str;
    /// Evidence keys required by this rule.
    fn required_evidence_keys(&self) -> Vec<&str>;
    /// Evaluates evidence deterministically without mutating state or assuming missing data is healthy.
    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError>;
}

/// Returns whether `observed_at` is within `max_age_ms` of `now` and not in the future.
pub fn is_fresh(observed_at: UnixMillis, now: UnixMillis, max_age_ms: i64) -> bool {
    if max_age_ms < 0 {
        return false;
    }
    let Some(age) = now.0.checked_sub(observed_at.0) else {
        return false;
    };
    (0..=max_age_ms).contains(&age)
}

/// Builds a stable deterministic FNV-1a 64-bit hex deduplication key over `rule_id` and `scope`.
pub fn deduplication_key(rule_id: &str, scope: &str) -> String {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = OFFSET_BASIS;
    for byte in rule_id.bytes().chain([0xff]).chain(scope.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

/// Flags unsupported distributions using an explicit supported-platform policy (Appendix B).
#[derive(Debug, Clone)]
pub struct UnsupportedDistributionRule {
    supported_ids: Vec<String>,
}

impl UnsupportedDistributionRule {
    /// Default supported-platform policy matching `PRD §4.1` and `ADR-012`.
    pub fn default_policy() -> Self {
        Self::new([
            "ubuntu",
            "debian",
            "fedora",
            "linuxmint",
            "arch",
            "opensuse-tumbleweed",
            "opensuse-leap",
            "pop",
            "rocky",
            "almalinux",
        ])
    }

    /// Creates a rule using an explicit allowlist of distribution IDs.
    pub fn new<I, S>(ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            supported_ids: ids
                .into_iter()
                .map(|s| s.into().to_ascii_lowercase())
                .collect(),
        }
    }
}

impl Default for UnsupportedDistributionRule {
    fn default() -> Self {
        Self::default_policy()
    }
}

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for UnsupportedDistributionRule {
    fn id(&self) -> &str {
        "system.os.unsupported_distribution"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["os.id"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let Some(os_ev) = latest_evidence(evidence, "os.id") else {
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Distribution support could not be verified",
                "Missing os.id evidence prevents evaluating platform compatibility.",
                vec![],
                "Evidence key 'os.id' was absent.",
            )]);
        };

        if !is_fresh(os_ev.observed_at, context.now, OS_METADATA_MAX_AGE_MS) {
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Distribution support check is stale",
                "Observed os.id metadata exceeded the 24-hour freshness threshold.",
                vec![os_ev.id],
                "Refresh platform discovery before trusting compatibility status.",
            )]);
        }

        let Some(distro_id) = os_ev.value.as_str().map(str::to_ascii_lowercase) else {
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Distribution metadata is malformed",
                "The os.id evidence value was not a string.",
                vec![os_ev.id],
                "Expected a string distribution identifier.",
            )]);
        };

        if self.supported_ids.iter().any(|item| item == &distro_id) {
            return Ok(Vec::new());
        }

        Ok(vec![Finding {
            id: FindingId::new(),
            scan_id: context.scan_id,
            rule_id: self.id().to_owned(),
            rule_version: self.version().to_owned(),
            title: "Distribution is outside the supported policy".to_owned(),
            summary: format!(
                "Detected distribution '{distro_id}' is not in the currently supported policy."
            ),
            explanation: "Linux Doctor places unrecognized or unsupported distributions into \
                restricted compatibility mode so incompatible package, service, or boot repairs \
                are blocked."
                .to_owned(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            status: FindingStatus::Open,
            result: ResultStatus::Detected,
            evidence_ids: vec![os_ev.id],
            remediation_ids: Vec::new(),
            detected_at: context.now,
            updated_at: context.now,
            deduplication_key: deduplication_key(self.id(), &distro_id),
            limitations: vec![
                "Read-only diagnostics may still succeed, but distribution-specific repairs are disabled."
                    .to_owned(),
            ],
        }])
    }
}

/// Flags low available memory using documented percentage thresholds (Appendix B).
#[derive(Debug, Clone, Copy)]
pub struct LowAvailableMemoryRule {
    medium_threshold_percent: u8,
    high_threshold_percent: u8,
}

impl LowAvailableMemoryRule {
    /// Default thresholds: `< 20%` available = `Medium`, `< 10%` available = `High`.
    pub fn default_thresholds() -> Self {
        Self {
            medium_threshold_percent: 20,
            high_threshold_percent: 10,
        }
    }

    /// Creates a rule with custom thresholds (`high_threshold_percent <= medium_threshold_percent`).
    pub fn new(medium_threshold_percent: u8, high_threshold_percent: u8) -> Self {
        Self {
            medium_threshold_percent,
            high_threshold_percent,
        }
    }
}

impl Default for LowAvailableMemoryRule {
    fn default() -> Self {
        Self::default_thresholds()
    }
}

#[async_trait]
#[allow(clippy::unnecessary_literal_bound)]
impl DiagnosticRule for LowAvailableMemoryRule {
    fn id(&self) -> &str {
        "system.memory.low_available"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        vec!["memory.total_bytes", "memory.available_bytes"]
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let total_ev = latest_evidence(evidence, "memory.total_bytes");
        let avail_ev = latest_evidence(evidence, "memory.available_bytes");

        let (Some(total_ev), Some(avail_ev)) = (total_ev, avail_ev) else {
            let ids = [total_ev, avail_ev]
                .into_iter()
                .flatten()
                .map(|ev| ev.id)
                .collect();
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Available memory could not be evaluated",
                "Both memory.total_bytes and memory.available_bytes are required.",
                ids,
                "Missing memory evidence is never treated as healthy.",
            )]);
        };

        let ids = vec![total_ev.id, avail_ev.id];
        if !is_fresh(total_ev.observed_at, context.now, MEMORY_SAMPLE_MAX_AGE_MS)
            || !is_fresh(avail_ev.observed_at, context.now, MEMORY_SAMPLE_MAX_AGE_MS)
        {
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Available memory sample is stale",
                "Memory observations exceeded the 5-second freshness limit.",
                ids,
                "Refresh memory metrics before drawing conclusions.",
            )]);
        }

        let (Some(total), Some(available)) = (total_ev.value.as_u64(), avail_ev.value.as_u64())
        else {
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Available memory evidence is malformed",
                "Expected unsigned integer byte counts for total and available memory.",
                ids,
                "Malformed memory metrics are treated as unknown.",
            )]);
        };

        if total == 0 {
            return Ok(vec![unknown_finding(
                context,
                self.id(),
                self.version(),
                "Available memory ratio is undefined",
                "Total memory reported as zero bytes.",
                ids,
                "Cannot compute percentage against zero total memory.",
            )]);
        }

        let total_128 = u128::from(total);
        let avail_scaled = u128::from(available).saturating_mul(100);
        let high_limit = u128::from(self.high_threshold_percent).saturating_mul(total_128);
        let medium_limit = u128::from(self.medium_threshold_percent).saturating_mul(total_128);

        let severity = if avail_scaled < high_limit {
            Severity::High
        } else if avail_scaled < medium_limit {
            Severity::Medium
        } else {
            return Ok(Vec::new());
        };

        let percent = avail_scaled / total_128;
        let threshold = if severity == Severity::High {
            self.high_threshold_percent
        } else {
            self.medium_threshold_percent
        };

        Ok(vec![Finding {
            id: FindingId::new(),
            scan_id: context.scan_id,
            rule_id: self.id().to_owned(),
            rule_version: self.version().to_owned(),
            title: "Available memory is low".to_owned(),
            summary: format!(
                "Approximately {percent}% of memory is available (below the {threshold}% threshold)."
            ),
            explanation: "Observed available memory relative to total physical memory fell below \
                the configured software threshold."
                .to_owned(),
            severity,
            confidence: Confidence::High,
            status: FindingStatus::Open,
            result: ResultStatus::Detected,
            evidence_ids: ids,
            remediation_ids: Vec::new(),
            detected_at: context.now,
            updated_at: context.now,
            deduplication_key: deduplication_key(self.id(), &context.platform_id),
            limitations: vec![
                "A software memory snapshot does not indicate physical RAM health or faults."
                    .to_owned(),
            ],
        }])
    }
}

pub(crate) fn latest_evidence<'a>(evidence: &'a [Evidence], key: &str) -> Option<&'a Evidence> {
    evidence
        .iter()
        .filter(|ev| ev.key == key)
        .max_by_key(|ev| ev.observed_at)
}

pub(crate) fn unknown_finding(
    context: &RuleContext,
    rule_id: &str,
    rule_version: &str,
    title: &str,
    summary: &str,
    evidence_ids: Vec<EvidenceId>,
    limitation: &str,
) -> Finding {
    Finding {
        id: FindingId::new(),
        scan_id: context.scan_id,
        rule_id: rule_id.to_owned(),
        rule_version: rule_version.to_owned(),
        title: title.to_owned(),
        summary: summary.to_owned(),
        explanation: "Evaluation could not reach a conclusive result from the supplied evidence."
            .to_owned(),
        severity: Severity::Info,
        confidence: Confidence::Low,
        status: FindingStatus::UnableToVerify,
        result: ResultStatus::Unknown,
        evidence_ids,
        remediation_ids: Vec::new(),
        detected_at: context.now,
        updated_at: context.now,
        deduplication_key: deduplication_key(rule_id, &context.platform_id),
        limitations: vec![limitation.to_owned()],
    }
}
