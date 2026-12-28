//! Deterministic offline root-cause correlation engine.
//!
//! Groups co-occurring diagnostic findings and evidence records into explicit,
//! auditable causal hypotheses without invoking network services or LLMs.
//! Correlation never proves causation; every chain carries an explicit
//! uncertainty label, alternative explanations, and limitations.

use ld_domain::{Confidence, Evidence, EvidenceId, Finding, FindingId, ResultStatus, Severity};
use std::collections::{BTreeMap, BTreeSet};

/// Identifier for the deterministic rule-based correlation engine mode.
pub const CORRELATION_ENGINE_MODE: &str = "deterministic_rules_v1";

/// Global disclaimer attached to every [`CorrelationReport`].
pub const CAUSATION_DISCLAIMER: &str = "Correlations group co-occurring findings and evidence into plausible hypotheses. Correlation does not prove causation; verify independently before taking repair actions.";

/// Per-chain uncertainty label reminding users that correlation is not proof.
const UNCERTAINTY_LABEL: &str = "Correlation only — causation not proven";

/// Role assigned to a step within a [`CorrelationChain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CorrelationRole {
    /// Primary hypothesized root trigger of the chain.
    PrimaryTrigger,
    /// Secondary condition amplifying or contributing to the issue.
    ContributingFactor,
    /// Observable effect potentially downstream of the trigger.
    DownstreamSymptom,
    /// Read-only safety guard or measurement disclaimer attached for context.
    SafetyGuard,
}

impl CorrelationRole {
    /// Returns the stable `snake_case` identifier for this role.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryTrigger => "primary_trigger",
            Self::ContributingFactor => "contributing_factor",
            Self::DownstreamSymptom => "downstream_symptom",
            Self::SafetyGuard => "safety_guard",
        }
    }

    /// Returns the human-readable label for this role.
    pub const fn label(self) -> &'static str {
        match self {
            Self::PrimaryTrigger => "Primary trigger hypothesis",
            Self::ContributingFactor => "Contributing factor",
            Self::DownstreamSymptom => "Downstream symptom",
            Self::SafetyGuard => "Safety guard / context",
        }
    }
}

/// Ordered step within a [`CorrelationChain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationStep {
    /// 1-based position in the hypothesized causal sequence.
    pub order: usize,
    /// Structural role of this step in the chain.
    pub role: CorrelationRole,
    /// Referenced finding ID when this step is backed by a finding.
    pub finding_id: Option<FindingId>,
    /// Rule ID associated with `finding_id`, when applicable.
    pub rule_id: Option<String>,
    /// Evidence key referenced directly when this step is backed by evidence.
    pub evidence_key: Option<String>,
    /// Concise human-readable step title.
    pub label: String,
    /// Explanation of why this step is linked to the chain.
    pub rationale: String,
}

/// Single deterministic hypothesis linking co-occurring findings and evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationChain {
    /// Stable correlation rule identifier (for example, `"corr.boot.initramfs_dkms_chain"`).
    pub id: String,
    /// Human-readable chain title.
    pub title: String,
    /// Concise summary of the co-occurring signals.
    pub summary: String,
    /// Plain-language root-cause hypothesis statement.
    pub root_hypothesis: String,
    /// Maximum severity across triggering findings (excluding safety guards).
    pub severity: Severity,
    /// Minimum confidence across triggering findings (excluding safety guards).
    pub confidence: Confidence,
    /// Explicit non-causal uncertainty label.
    pub uncertainty_label: String,
    /// Ordered causal hypothesis steps starting at `order = 1`.
    pub steps: Vec<CorrelationStep>,
    /// Deduplicated supporting finding IDs sorted by string representation.
    pub supporting_finding_ids: Vec<FindingId>,
    /// Deduplicated supporting evidence IDs sorted by string representation.
    pub supporting_evidence_ids: Vec<EvidenceId>,
    /// Non-empty list of plausible alternative explanations.
    pub alternative_explanations: Vec<String>,
    /// Non-empty list of evidence gaps and analytical limitations.
    pub limitations: Vec<String>,
}

/// Result of running deterministic root-cause correlation over scan output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationReport {
    /// Always `true`; correlation runs strictly offline.
    pub offline_only: bool,
    /// Engine mode identifier (`CORRELATION_ENGINE_MODE`).
    pub engine_mode: String,
    /// Global causation disclaimer (`CAUSATION_DISCLAIMER`).
    pub causation_disclaimer: String,
    /// Matched chains sorted by severity descending, confidence descending, and ID ascending.
    pub chains: Vec<CorrelationChain>,
    /// Active (`Detected`/`Suspected`) finding IDs not referenced in any chain, sorted and deduplicated.
    pub uncorrelated_finding_ids: Vec<FindingId>,
}

/// Evaluates deterministic correlation rules over findings and evidence records.
pub fn correlate_findings(findings: &[Finding], evidence: &[Evidence]) -> CorrelationReport {
    let ctx = CorrelationContext::new(findings, evidence);
    let mut chains = [
        correlate_boot_initramfs_dkms(&ctx),
        correlate_packages_dpkg_boot(&ctx),
        correlate_storage_readonly(&ctx),
        correlate_memory_pressure(&ctx),
        correlate_gpu_driver_display(&ctx),
        correlate_audio_pipewire_alsa(&ctx),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();

    chains.sort_by(|lhs, rhs| {
        severity_rank(rhs.severity)
            .cmp(&severity_rank(lhs.severity))
            .then_with(|| confidence_rank(rhs.confidence).cmp(&confidence_rank(lhs.confidence)))
            .then_with(|| lhs.id.cmp(&rhs.id))
    });

    let referenced_ids: BTreeSet<FindingId> = chains
        .iter()
        .flat_map(|chain| chain.supporting_finding_ids.iter().copied())
        .collect();

    let mut uncorrelated_finding_ids: Vec<FindingId> = findings
        .iter()
        .filter(|finding| is_active(finding) && !referenced_ids.contains(&finding.id))
        .map(|finding| finding.id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    uncorrelated_finding_ids.sort_by_key(ToString::to_string);

    CorrelationReport {
        offline_only: true,
        engine_mode: CORRELATION_ENGINE_MODE.to_owned(),
        causation_disclaimer: CAUSATION_DISCLAIMER.to_owned(),
        chains,
        uncorrelated_finding_ids,
    }
}

struct CorrelationContext<'a> {
    active_by_rule: BTreeMap<&'a str, Vec<&'a Finding>>,
    unknown_rules: BTreeSet<&'a str>,
    evidence_by_key: BTreeMap<&'a str, Vec<&'a Evidence>>,
}

impl<'a> CorrelationContext<'a> {
    fn new(findings: &'a [Finding], evidence: &'a [Evidence]) -> Self {
        let mut active_by_rule: BTreeMap<&'a str, Vec<&'a Finding>> = BTreeMap::new();
        let mut unknown_rules: BTreeSet<&'a str> = BTreeSet::new();
        for finding in findings {
            if is_active(finding) {
                active_by_rule
                    .entry(finding.rule_id.as_str())
                    .or_default()
                    .push(finding);
            } else if finding.result == ResultStatus::Unknown {
                unknown_rules.insert(finding.rule_id.as_str());
            }
        }
        for group in active_by_rule.values_mut() {
            group.sort_by_key(|finding| finding.id.to_string());
        }

        let mut evidence_by_key: BTreeMap<&'a str, Vec<&'a Evidence>> = BTreeMap::new();
        for record in evidence {
            evidence_by_key
                .entry(record.key.as_str())
                .or_default()
                .push(record);
        }
        for group in evidence_by_key.values_mut() {
            group.sort_by(|lhs, rhs| {
                lhs.observed_at
                    .cmp(&rhs.observed_at)
                    .then_with(|| lhs.id.to_string().cmp(&rhs.id.to_string()))
            });
        }

        Self {
            active_by_rule,
            unknown_rules,
            evidence_by_key,
        }
    }

    fn active(&self, rule_id: &str) -> &[&'a Finding] {
        self.active_by_rule.get(rule_id).map_or(&[], Vec::as_slice)
    }

    fn latest_evidence(&self, key: &str) -> Option<&'a Evidence> {
        self.evidence_by_key
            .get(key)
            .and_then(|v| v.last())
            .copied()
    }

    fn matching_evidence(
        &self,
        key: &str,
        predicate: fn(&Evidence) -> bool,
    ) -> Option<&'a Evidence> {
        self.latest_evidence(key).filter(|ev| predicate(ev))
    }
}

struct ChainBuilder<'a> {
    steps: Vec<CorrelationStep>,
    trigger_findings: Vec<&'a Finding>,
    supporting_finding_ids: BTreeSet<FindingId>,
    supporting_evidence_ids: BTreeSet<EvidenceId>,
    limitations: Vec<String>,
}

impl<'a> ChainBuilder<'a> {
    fn new() -> Self {
        Self {
            steps: Vec::new(),
            trigger_findings: Vec::new(),
            supporting_finding_ids: BTreeSet::new(),
            supporting_evidence_ids: BTreeSet::new(),
            limitations: Vec::new(),
        }
    }

    fn add_finding_step(
        &mut self,
        role: CorrelationRole,
        finding: &'a Finding,
        rationale: &str,
        is_trigger: bool,
    ) {
        if is_trigger && role != CorrelationRole::SafetyGuard {
            self.trigger_findings.push(finding);
        }
        self.supporting_finding_ids.insert(finding.id);
        for ev_id in &finding.evidence_ids {
            self.supporting_evidence_ids.insert(*ev_id);
        }
        self.steps.push(CorrelationStep {
            order: self.steps.len() + 1,
            role,
            finding_id: Some(finding.id),
            rule_id: Some(finding.rule_id.clone()),
            evidence_key: None,
            label: finding.title.clone(),
            rationale: rationale.to_owned(),
        });
    }

    fn add_findings(
        &mut self,
        role: CorrelationRole,
        findings: &[&'a Finding],
        rationale: &str,
        is_trigger: bool,
    ) {
        for finding in findings {
            self.add_finding_step(role, finding, rationale, is_trigger);
        }
    }

    fn add_evidence_step(
        &mut self,
        role: CorrelationRole,
        evidence: &'a Evidence,
        label: &str,
        rationale: &str,
    ) {
        self.supporting_evidence_ids.insert(evidence.id);
        self.steps.push(CorrelationStep {
            order: self.steps.len() + 1,
            role,
            finding_id: None,
            rule_id: None,
            evidence_key: Some(evidence.key.clone()),
            label: label.to_owned(),
            rationale: rationale.to_owned(),
        });
    }

    fn add_limitation(&mut self, text: impl Into<String>) {
        self.limitations.push(text.into());
    }

    fn add_unknown_limitations(&mut self, ctx: &CorrelationContext<'_>, domain_rule_ids: &[&str]) {
        let mut matched: BTreeSet<&str> = BTreeSet::new();
        for rule_id in domain_rule_ids {
            if ctx.unknown_rules.contains(rule_id) {
                matched.insert(rule_id);
            }
        }
        for rule_id in matched {
            self.limitations.push(format!(
                "Related check '{rule_id}' returned Unknown; evidence is incomplete."
            ));
        }
    }

    fn finish(
        self,
        id: &str,
        title: &str,
        summary: &str,
        root_hypothesis: &str,
        alternative_explanations: Vec<String>,
    ) -> CorrelationChain {
        let severity = self
            .trigger_findings
            .iter()
            .map(|f| f.severity)
            .max_by_key(|s| severity_rank(*s))
            .unwrap_or(Severity::Info);
        let confidence = self
            .trigger_findings
            .iter()
            .map(|f| f.confidence)
            .min_by_key(|c| confidence_rank(*c))
            .unwrap_or(Confidence::Low);

        let mut supporting_finding_ids: Vec<FindingId> =
            self.supporting_finding_ids.into_iter().collect();
        supporting_finding_ids.sort_by_key(ToString::to_string);

        let mut supporting_evidence_ids: Vec<EvidenceId> =
            self.supporting_evidence_ids.into_iter().collect();
        supporting_evidence_ids.sort_by_key(ToString::to_string);

        CorrelationChain {
            id: id.to_owned(),
            title: title.to_owned(),
            summary: summary.to_owned(),
            root_hypothesis: root_hypothesis.to_owned(),
            severity,
            confidence,
            uncertainty_label: UNCERTAINTY_LABEL.to_owned(),
            steps: self.steps,
            supporting_finding_ids,
            supporting_evidence_ids,
            alternative_explanations,
            limitations: self.limitations,
        }
    }
}

fn boot_signal_evidence<'a>(
    ctx: &CorrelationContext<'a>,
    kernel_health: &[&'a Finding],
    downgrade_safety: &[&'a Finding],
) -> Option<(
    Option<&'a Evidence>,
    Option<&'a Evidence>,
    Option<&'a Evidence>,
)> {
    let missing_initramfs_ev =
        ctx.matching_evidence("boot.kernels.missing_initramfs_count", is_positive_u64);
    let driver_mismatch_ev = ctx.matching_evidence("boot.driver_mismatch_count", is_positive_u64);
    let taint_ev = ctx.matching_evidence("boot.kernel.taint_value", is_positive_u64);

    let text_blobs: Vec<String> = kernel_health
        .iter()
        .map(|f| finding_text_lower(f))
        .collect();
    let has_missing_initramfs =
        missing_initramfs_ev.is_some() || text_blobs.iter().any(|t| t.contains("initramfs"));
    let has_driver_mismatch = driver_mismatch_ev.is_some()
        || text_blobs
            .iter()
            .any(|t| t.contains("mismatch") || t.contains("dkms"));
    let has_taint = taint_ev.is_some() || text_blobs.iter().any(|t| t.contains("taint"));
    let signal_count = u8::from(has_missing_initramfs)
        + u8::from(has_driver_mismatch)
        + u8::from(has_taint)
        + u8::from(!downgrade_safety.is_empty());

    (signal_count >= 2).then_some((missing_initramfs_ev, driver_mismatch_ev, taint_ev))
}

fn correlate_boot_initramfs_dkms(ctx: &CorrelationContext<'_>) -> Option<CorrelationChain> {
    let kernel_health = ctx.active("boot.kernel.health");
    if kernel_health.is_empty() {
        return None;
    }
    let downgrade_safety = ctx.active("boot.kernel.downgrade_safety");
    let (missing_initramfs_ev, driver_mismatch_ev, taint_ev) =
        boot_signal_evidence(ctx, kernel_health, downgrade_safety)?;

    let mut builder = ChainBuilder::new();
    builder.add_findings(
        CorrelationRole::PrimaryTrigger,
        kernel_health,
        "Active kernel health finding co-occurs with multiple boot/module signals.",
        true,
    );
    if let Some(ev) = missing_initramfs_ev {
        builder.add_evidence_step(
            CorrelationRole::ContributingFactor,
            ev,
            "Missing initramfs images detected",
            "Positive missing initramfs count indicates an incomplete kernel boot artifact.",
        );
    }
    if let Some(ev) = driver_mismatch_ev {
        builder.add_evidence_step(
            CorrelationRole::ContributingFactor,
            ev,
            "Kernel/driver module mismatch count > 0",
            "Driver mismatch suggests DKMS or kernel-module rebuild did not complete cleanly.",
        );
    }
    if let Some(ev) = taint_ev {
        builder.add_evidence_step(
            CorrelationRole::ContributingFactor,
            ev,
            "Kernel taint value > 0",
            "Non-zero taint flag indicates out-of-tree, unsigned, or unexpected kernel modules.",
        );
    }
    builder.add_findings(
        CorrelationRole::ContributingFactor,
        downgrade_safety,
        "Downgrade safety check warns against removing the active or fallback kernel.",
        true,
    );
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        ctx.active("gpu.drm.no_driver_bound"),
        "Unbound DRM GPU device may be downstream of a missing or mismatched kernel module.",
        false,
    );
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        ctx.active("gpu.driver.status"),
        "GPU driver status finding may reflect the same kernel/DKMS mismatch.",
        false,
    );
    builder.add_findings(
        CorrelationRole::SafetyGuard,
        ctx.active("boot.bootloader.write_guard"),
        "Read-only bootloader write guard attached for safety context; never triggers this chain.",
        false,
    );

    add_u64_count_limitation(
        &mut builder,
        ctx,
        "boot.driver_mismatch_count",
        "DKMS/driver mismatch",
    );
    add_u64_count_limitation(
        &mut builder,
        ctx,
        "boot.kernels.missing_initramfs_count",
        "missing initramfs count",
    );
    builder.add_limitation(
        "Correlation cannot confirm a boot failure without previous-boot journal inspection.",
    );
    builder.add_unknown_limitations(
        ctx,
        &[
            "boot.kernel.health",
            "boot.kernel.downgrade_safety",
            "boot.bootloader.write_guard",
            "gpu.drm.no_driver_bound",
            "gpu.driver.status",
        ],
    );

    Some(builder.finish(
        "corr.boot.initramfs_dkms_chain",
        "Kernel, initramfs, and DKMS mismatch chain",
        "Multiple boot and kernel module signals co-occurred alongside an active kernel health finding.",
        "An incomplete kernel update, missing initramfs image, or DKMS rebuild mismatch may explain the co-occurring boot and module observations.",
        vec![
            "An out-of-tree kernel module may be intentionally blacklisted.".to_owned(),
            "A partial kernel upgrade may simply be pending a reboot.".to_owned(),
            "Secure Boot may be rejecting unsigned DKMS modules.".to_owned(),
        ],
    ))
}

fn add_u64_count_limitation(
    builder: &mut ChainBuilder<'_>,
    ctx: &CorrelationContext<'_>,
    key: &str,
    subject: &str,
) {
    match ctx.latest_evidence(key) {
        None => {
            builder.add_limitation(format!(
                "Evidence key '{key}' was absent; {subject} could not be directly verified."
            ));
        }
        Some(ev) if ev.value.as_u64().is_none() => {
            builder.add_limitation(format!(
                "Evidence key '{key}' did not provide a verifiable unsigned integer count; {subject} could not be directly verified."
            ));
        }
        Some(_) => {}
    }
}

fn correlate_packages_dpkg_boot(ctx: &CorrelationContext<'_>) -> Option<CorrelationChain> {
    let apt_health = ctx.active("packages.apt.health");
    if apt_health.is_empty() {
        return None;
    }

    let kernel_health = ctx.active("boot.kernel.health");
    let missing_initramfs_ev =
        ctx.matching_evidence("boot.kernels.missing_initramfs_count", is_positive_u64);
    let failed_units = ctx.active("services.systemd.failed_units");
    if kernel_health.is_empty() && missing_initramfs_ev.is_none() && failed_units.is_empty() {
        return None;
    }

    let ro_mounts_ev = ctx.matching_evidence("storage.readonly_mounts", is_nonempty_array);
    let inode_exhaustion_ev =
        ctx.matching_evidence("storage.inodes_status", is_inode_exhaustion_indicator);

    let mut builder = ChainBuilder::new();
    builder.add_findings(
        CorrelationRole::ContributingFactor,
        ctx.active("storage.mount.readonly_detected"),
        "Read-only mount could block package unpacking or initramfs regeneration.",
        false,
    );
    builder.add_findings(
        CorrelationRole::ContributingFactor,
        ctx.active("storage.health.summary"),
        "Storage health finding may explain interrupted package or boot-artifact writes.",
        false,
    );
    if let Some(ev) = ro_mounts_ev {
        builder.add_evidence_step(
            CorrelationRole::ContributingFactor,
            ev,
            "Read-only mounts present",
            "Read-only mountpoint evidence can prevent dpkg post-install scripts or initramfs updates from writing.",
        );
    }
    if let Some(ev) = inode_exhaustion_ev {
        builder.add_evidence_step(
            CorrelationRole::ContributingFactor,
            ev,
            "Filesystem inode exhaustion indicator",
            "Inode exhaustion indicator may explain failed package or boot-artifact writes.",
        );
    }

    builder.add_findings(
        CorrelationRole::PrimaryTrigger,
        apt_health,
        "Active APT/dpkg health finding co-occurs with boot artifact or systemd unit issues.",
        true,
    );
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        kernel_health,
        "Kernel health issue may reflect interrupted kernel package configuration.",
        true,
    );
    if let Some(ev) = missing_initramfs_ev {
        builder.add_evidence_step(
            CorrelationRole::DownstreamSymptom,
            ev,
            "Missing initramfs images detected",
            "Missing initramfs count may result from an interrupted kernel post-install trigger.",
        );
    }
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        failed_units,
        "Failed systemd units may be downstream of partially configured packages.",
        true,
    );

    if inode_exhaustion_ev.is_none() {
        builder.add_limitation(
            "Direct /boot free space was not measured by the correlation engine; verify disk space and inode usage before retrying package or initramfs operations.",
        );
    }
    builder.add_limitation(
        "Correlation cannot prove whether storage state or an interrupted upgrade initiated the APT failure without dpkg and journal logs.",
    );
    builder.add_unknown_limitations(
        ctx,
        &[
            "packages.apt.health",
            "boot.kernel.health",
            "services.systemd.failed_units",
            "storage.mount.readonly_detected",
            "storage.health.summary",
        ],
    );

    Some(builder.finish(
        "corr.packages.dpkg_boot_interruption",
        "Interrupted APT/dpkg and boot or service chain",
        "An active APT/dpkg issue co-occurs with missing initramfs, kernel health, or failed systemd units.",
        "An interrupted package transaction or write constraint during upgrade may have left kernel artifacts or system units unconfigured.",
        vec![
            "An interactive upgrade terminal may have been closed or interrupted by power loss.".to_owned(),
            "An incompatible third-party PPA or repository pinning rule may be blocking dependency resolution.".to_owned(),
            "A transient network interruption may have halted package downloads.".to_owned(),
        ],
    ))
}

fn correlate_storage_readonly(ctx: &CorrelationContext<'_>) -> Option<CorrelationChain> {
    let ro_detected = ctx.active("storage.mount.readonly_detected");
    let health_summary = ctx.active("storage.health.summary");
    if ro_detected.is_empty() && health_summary.is_empty() {
        return None;
    }

    let failed_units = ctx.active("services.systemd.failed_units");
    let apt_health = ctx.active("packages.apt.health");
    let both_storage_findings = !ro_detected.is_empty() && !health_summary.is_empty();
    if failed_units.is_empty() && apt_health.is_empty() && !both_storage_findings {
        return None;
    }

    let mut builder = ChainBuilder::new();
    builder.add_findings(
        CorrelationRole::PrimaryTrigger,
        ro_detected,
        "Read-only mount detection can block writes for services and package managers.",
        true,
    );
    let summary_role = if ro_detected.is_empty() {
        CorrelationRole::PrimaryTrigger
    } else {
        CorrelationRole::ContributingFactor
    };
    builder.add_findings(
        summary_role,
        health_summary,
        "Storage health finding co-occurs with service, package, or read-only mount issues.",
        true,
    );
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        failed_units,
        "Systemd units may fail when required filesystems cannot accept writes.",
        true,
    );
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        apt_health,
        "Package manager operations may abort on read-only or unhealthy storage.",
        true,
    );
    builder.add_findings(
        CorrelationRole::SafetyGuard,
        ctx.active("storage.fs.mounted_repair_refused"),
        "Mounted filesystem repair guard attached for safety context; never triggers this chain.",
        false,
    );

    builder.add_limitation(
        "Read-only mount flags alone do not distinguish filesystem faults from intentional read-only configuration.",
    );
    builder
        .add_limitation("Automatic filesystem repair is refused while filesystems remain mounted.");
    builder.add_unknown_limitations(
        ctx,
        &[
            "storage.mount.readonly_detected",
            "storage.health.summary",
            "storage.fs.mounted_repair_refused",
            "services.systemd.failed_units",
            "packages.apt.health",
        ],
    );

    Some(builder.finish(
        "corr.storage.readonly_service_package_chain",
        "Read-only storage impacting services or packages",
        "Storage read-only or health findings co-occur with each other, failed systemd units, or APT/dpkg issues.",
        "A read-only or degraded filesystem may be blocking writes required by systemd services or package operations.",
        vec![
            "The mount may be intentionally read-only (live media, immutable snapshot, or /etc/fstab 'ro' option).".to_owned(),
            "A failed systemd unit may be unrelated to storage.".to_owned(),
            "Package manager state may be locked or interrupted independently of mount state.".to_owned(),
        ],
    ))
}

fn correlate_memory_pressure(ctx: &CorrelationContext<'_>) -> Option<CorrelationChain> {
    let low_available = ctx.active("system.memory.low_available");
    if low_available.is_empty() {
        return None;
    }

    let no_swap = ctx.active("system.memory.no_swap_configured");
    let failed_units = ctx.active("services.systemd.failed_units");
    let oom_ev = ctx.matching_evidence(
        "memory.oom_killer_events",
        has_positive_count_or_nonempty_array,
    );
    if no_swap.is_empty() && failed_units.is_empty() && oom_ev.is_none() {
        return None;
    }

    let mut builder = ChainBuilder::new();
    builder.add_findings(
        CorrelationRole::PrimaryTrigger,
        low_available,
        "Low available memory indicates acute memory pressure at scan time.",
        true,
    );
    builder.add_findings(
        CorrelationRole::ContributingFactor,
        no_swap,
        "Absence of swap reduces headroom when physical memory approaches exhaustion.",
        true,
    );
    if let Some(ev) = oom_ev {
        builder.add_evidence_step(
            CorrelationRole::ContributingFactor,
            ev,
            "OOM killer events recorded",
            "Positive OOM killer event evidence indicates prior memory-exhaustion terminations.",
        );
    }
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        failed_units,
        "Failed systemd units may have been terminated or disrupted under memory pressure.",
        true,
    );
    builder.add_findings(
        CorrelationRole::SafetyGuard,
        ctx.active("system.memory.snapshot_disclaimer"),
        "Point-in-time memory snapshot disclaimer attached; cannot prove RAM hardware health.",
        false,
    );

    builder.add_limitation(
        "A point-in-time memory snapshot reflects usage at scan time and cannot prove physical RAM hardware health.",
    );
    match ctx.latest_evidence("memory.oom_killer_events") {
        None => {
            builder.add_limitation(
                "Evidence key 'memory.oom_killer_events' was absent; kernel OOM killer history could not be verified.",
            );
        }
        Some(ev) if ev.value.as_u64().is_none() && ev.value.as_array().is_none() => {
            builder.add_limitation(
                "Evidence key 'memory.oom_killer_events' did not provide verifiable count or event data; kernel OOM killer history could not be verified.",
            );
        }
        Some(_) => {}
    }
    builder.add_unknown_limitations(
        ctx,
        &[
            "system.memory.low_available",
            "system.memory.no_swap_configured",
            "system.memory.snapshot_disclaimer",
            "services.systemd.failed_units",
        ],
    );

    Some(builder.finish(
        "corr.memory.pressure_oom_services",
        "Memory pressure, swap, and OOM service chain",
        "Low available memory co-occurs with missing swap, OOM killer events, or failed systemd units.",
        "Sustained memory pressure without swap headroom may have triggered OOM kills or destabilized running services.",
        vec![
            "Low available memory may reflect a temporary cache or workload spike at scan time.".to_owned(),
            "A single memory-hungry user application may account for the pressure.".to_owned(),
            "Failed systemd units may be unrelated to memory pressure.".to_owned(),
        ],
    ))
}

fn correlate_gpu_driver_display(ctx: &CorrelationContext<'_>) -> Option<CorrelationChain> {
    let no_driver_bound = ctx.active("gpu.drm.no_driver_bound");
    let driver_status = ctx.active("gpu.driver.status");
    let no_devices = ctx.active("gpu.drm.no_devices_detected");
    if no_driver_bound.is_empty() && driver_status.is_empty() && no_devices.is_empty() {
        return None;
    }

    let kernel_health = ctx.active("boot.kernel.health");
    let driver_mismatch_ev = ctx.matching_evidence("boot.driver_mismatch_count", is_positive_u64);
    let taint_ev = ctx.matching_evidence("boot.kernel.taint_value", is_positive_u64);
    let failed_units = ctx.active("services.systemd.failed_units");
    if kernel_health.is_empty()
        && driver_mismatch_ev.is_none()
        && taint_ev.is_none()
        && failed_units.is_empty()
    {
        return None;
    }

    let mut builder = ChainBuilder::new();
    let has_kernel_root =
        !kernel_health.is_empty() || driver_mismatch_ev.is_some() || taint_ev.is_some();

    builder.add_findings(
        CorrelationRole::PrimaryTrigger,
        kernel_health,
        "Active kernel health finding may prevent GPU DRM drivers from loading cleanly.",
        true,
    );
    if let Some(ev) = driver_mismatch_ev {
        let role = if kernel_health.is_empty() {
            CorrelationRole::PrimaryTrigger
        } else {
            CorrelationRole::ContributingFactor
        };
        builder.add_evidence_step(
            role,
            ev,
            "Kernel/driver module mismatch count > 0",
            "Driver module mismatch can leave GPU devices without a compatible DRM driver.",
        );
    }
    if let Some(ev) = taint_ev {
        let role = if kernel_health.is_empty() && driver_mismatch_ev.is_none() {
            CorrelationRole::PrimaryTrigger
        } else {
            CorrelationRole::ContributingFactor
        };
        builder.add_evidence_step(
            role,
            ev,
            "Kernel taint value > 0",
            "Non-zero taint value may indicate out-of-tree GPU driver build or signing issues.",
        );
    }

    let mut gpu_findings: Vec<&Finding> = Vec::new();
    gpu_findings.extend_from_slice(no_driver_bound);
    gpu_findings.extend_from_slice(driver_status);
    gpu_findings.extend_from_slice(no_devices);
    for (idx, finding) in gpu_findings.into_iter().enumerate() {
        let role = if !has_kernel_root && idx == 0 {
            CorrelationRole::PrimaryTrigger
        } else {
            CorrelationRole::DownstreamSymptom
        };
        builder.add_finding_step(
            role,
            finding,
            "GPU/DRM observation co-occurs with kernel, module mismatch, or service signals.",
            true,
        );
    }
    builder.add_findings(
        CorrelationRole::DownstreamSymptom,
        failed_units,
        "Failed systemd units may include display-manager or GPU-dependent services.",
        true,
    );

    builder.add_limitation(
        "Kernel and DRM inspection cannot verify physical display output, monitor cabling, or active compositor state.",
    );
    builder.add_unknown_limitations(
        ctx,
        &[
            "gpu.drm.no_driver_bound",
            "gpu.driver.status",
            "gpu.drm.no_devices_detected",
            "boot.kernel.health",
            "services.systemd.failed_units",
        ],
    );

    Some(builder.finish(
        "corr.gpu.driver_display_chain",
        "GPU driver and display subsystem chain",
        "GPU or DRM findings co-occur with kernel health, driver mismatch, taint, or failed systemd unit signals.",
        "A kernel upgrade, module mismatch, or failing display service may prevent the GPU driver from binding normally.",
        vec![
            "The system may be a headless server without a discrete or integrated GPU.".to_owned(),
            "The GPU may be intentionally bound for VFIO/passthrough.".to_owned(),
            "A hybrid GPU may be powered down for energy savings.".to_owned(),
            "A proprietary GPU driver may have been intentionally removed or uninstalled.".to_owned(),
        ],
    ))
}

fn correlate_audio_pipewire_alsa(ctx: &CorrelationContext<'_>) -> Option<CorrelationChain> {
    let alsa_missing = ctx.active("audio.alsa.no_cards_detected");
    let pipewire_inactive = ctx.active("audio.pipewire.user_service_inactive");
    if alsa_missing.is_empty() && pipewire_inactive.is_empty() {
        return None;
    }

    let failed_units = ctx.active("services.systemd.failed_units");
    let file_integrity = ctx.active("system.files.integrity");
    let both_audio = !alsa_missing.is_empty() && !pipewire_inactive.is_empty();
    if !both_audio && failed_units.is_empty() && file_integrity.is_empty() {
        return None;
    }

    let mut builder = ChainBuilder::new();
    builder.add_findings(
        CorrelationRole::PrimaryTrigger,
        alsa_missing,
        "Absence of ALSA sound cards can leave user audio stacks with no hardware sinks.",
        true,
    );
    let pipewire_role = if alsa_missing.is_empty() {
        CorrelationRole::PrimaryTrigger
    } else {
        CorrelationRole::DownstreamSymptom
    };
    builder.add_findings(
        pipewire_role,
        pipewire_inactive,
        "Inactive PipeWire user service co-occurs with ALSA, systemd, or file-integrity signals.",
        true,
    );
    builder.add_findings(
        CorrelationRole::ContributingFactor,
        failed_units,
        "Failed systemd units may indicate broader service or session disruption.",
        true,
    );
    builder.add_findings(
        CorrelationRole::ContributingFactor,
        file_integrity,
        "System file integrity issues may affect audio daemon binaries or configuration.",
        true,
    );
    builder.add_findings(
        CorrelationRole::SafetyGuard,
        ctx.active("audio.output.unverified"),
        "Unverified audio output disclaimer attached for safety context; never triggers this chain.",
        false,
    );

    builder.add_limitation(
        "Diagnostics do not perform physical audio playback or loopback verification.",
    );
    builder.add_limitation(
        "PipeWire is a user-session service; scans run without an active desktop session may report it inactive.",
    );
    builder.add_unknown_limitations(
        ctx,
        &[
            "audio.alsa.no_cards_detected",
            "audio.pipewire.user_service_inactive",
            "audio.output.unverified",
            "services.systemd.failed_units",
            "system.files.integrity",
        ],
    );

    Some(builder.finish(
        "corr.audio.pipewire_alsa_chain",
        "Audio ALSA and PipeWire session chain",
        "Audio findings co-occur with another audio signal, failed systemd units, or system file integrity issues.",
        "Missing ALSA devices, inactive user audio services, or related service/file faults may jointly disrupt audio availability.",
        vec![
            "The host may be a container or VM without a virtual audio device.".to_owned(),
            "Hardware outputs may be muted or physically unplugged.".to_owned(),
            "No user desktop session may be active for the per-user PipeWire service.".to_owned(),
        ],
    ))
}

fn is_active(finding: &Finding) -> bool {
    matches!(
        finding.result,
        ResultStatus::Detected | ResultStatus::Suspected
    )
}

fn finding_text_lower(finding: &Finding) -> String {
    format!(
        "{} {} {}",
        finding.title, finding.summary, finding.explanation
    )
    .to_ascii_lowercase()
}

fn is_positive_u64(evidence: &Evidence) -> bool {
    evidence.value.as_u64().is_some_and(|count| count > 0)
}

fn has_positive_count_or_nonempty_array(evidence: &Evidence) -> bool {
    is_positive_u64(evidence)
        || evidence
            .value
            .as_array()
            .is_some_and(|items| !items.is_empty())
}

fn is_nonempty_array(evidence: &Evidence) -> bool {
    evidence
        .value
        .as_array()
        .is_some_and(|items| !items.is_empty())
}

fn is_inode_exhaustion_indicator(evidence: &Evidence) -> bool {
    if let Some(flag) = evidence.value.as_bool() {
        return flag;
    }
    if let Some(count) = evidence.value.as_u64() {
        return count > 0;
    }
    if let Some(text) = evidence.value.as_str() {
        let lower = text.trim().to_ascii_lowercase();
        if lower.is_empty()
            || matches!(
                lower.as_str(),
                "ok" | "healthy" | "normal" | "unavailable" | "unknown" | "none" | "n/a"
            )
        {
            return false;
        }
        return [
            "full", "exhaust", "error", "critical", "warn", "enospc", "low",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    }
    false
}

const fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

const fn confidence_rank(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_domain::{EvidenceSource, FindingStatus, RedactionLevel, ScanId, UnixMillis};
    use serde_json::{Value, json};

    fn scan_id() -> ScanId {
        serde_json::from_value(json!("00000000-0000-4000-8000-000000000001"))
            .expect("valid scan uuid")
    }

    fn finding_id(num: u128) -> FindingId {
        serde_json::from_value(json!(format!(
            "00000000-0000-4000-8000-{:012x}",
            1000 + num
        )))
        .expect("valid finding uuid")
    }

    fn evidence_id(num: u128) -> EvidenceId {
        serde_json::from_value(json!(format!(
            "00000000-0000-4000-8000-{:012x}",
            2000 + num
        )))
        .expect("valid evidence uuid")
    }

    struct FindingSpec<'a> {
        id_num: u128,
        rule_id: &'a str,
        title: &'a str,
        summary: &'a str,
        explanation: &'a str,
        severity: Severity,
        confidence: Confidence,
        result: ResultStatus,
        evidence_ids: Vec<EvidenceId>,
    }

    fn make_finding(spec: FindingSpec<'_>) -> Finding {
        Finding {
            id: finding_id(spec.id_num),
            scan_id: scan_id(),
            rule_id: spec.rule_id.to_owned(),
            rule_version: "1.0.0".to_owned(),
            title: spec.title.to_owned(),
            summary: spec.summary.to_owned(),
            explanation: spec.explanation.to_owned(),
            severity: spec.severity,
            confidence: spec.confidence,
            status: FindingStatus::Open,
            result: spec.result,
            evidence_ids: spec.evidence_ids,
            remediation_ids: Vec::new(),
            detected_at: UnixMillis(1_700_000_000_000),
            updated_at: UnixMillis(1_700_000_000_000),
            deduplication_key: format!("{}:{}", spec.rule_id, spec.id_num),
            limitations: Vec::new(),
        }
    }

    fn finding(
        id_num: u128,
        rule_id: &str,
        title: &str,
        severity: Severity,
        confidence: Confidence,
        result: ResultStatus,
    ) -> Finding {
        make_finding(FindingSpec {
            id_num,
            rule_id,
            title,
            summary: title,
            explanation: title,
            severity,
            confidence,
            result,
            evidence_ids: Vec::new(),
        })
    }

    fn make_evidence(id_num: u128, key: &str, value: Value, observed_at: i64) -> Evidence {
        Evidence {
            id: evidence_id(id_num),
            scan_id: scan_id(),
            collector_id: "test.collector".to_owned(),
            key: key.to_owned(),
            value,
            unit: None,
            observed_at: UnixMillis(observed_at),
            source: EvidenceSource::Procfs,
            redaction: RedactionLevel::Public,
        }
    }

    fn sorted_finding_ids(ids: &[u128]) -> Vec<FindingId> {
        let mut out: Vec<FindingId> = ids.iter().copied().map(finding_id).collect();
        out.sort_by_key(ToString::to_string);
        out
    }

    fn sorted_evidence_ids(ids: &[u128]) -> Vec<EvidenceId> {
        let mut out: Vec<EvidenceId> = ids.iter().copied().map(evidence_id).collect();
        out.sort_by_key(ToString::to_string);
        out
    }

    #[test]
    fn empty_input_returns_offline_empty_report() {
        let report = correlate_findings(&[], &[]);

        assert!(report.offline_only);
        assert_eq!(report.engine_mode, CORRELATION_ENGINE_MODE);
        assert_eq!(report.causation_disclaimer, CAUSATION_DISCLAIMER);
        assert!(!report.causation_disclaimer.is_empty());
        assert!(report.chains.is_empty());
        assert!(report.uncorrelated_finding_ids.is_empty());
    }

    #[test]
    fn role_strings_and_labels_match_contract() {
        assert_eq!(CorrelationRole::PrimaryTrigger.as_str(), "primary_trigger");
        assert_eq!(
            CorrelationRole::PrimaryTrigger.label(),
            "Primary trigger hypothesis"
        );
        assert_eq!(
            CorrelationRole::ContributingFactor.as_str(),
            "contributing_factor"
        );
        assert_eq!(
            CorrelationRole::ContributingFactor.label(),
            "Contributing factor"
        );
        assert_eq!(
            CorrelationRole::DownstreamSymptom.as_str(),
            "downstream_symptom"
        );
        assert_eq!(
            CorrelationRole::DownstreamSymptom.label(),
            "Downstream symptom"
        );
        assert_eq!(CorrelationRole::SafetyGuard.as_str(), "safety_guard");
        assert_eq!(
            CorrelationRole::SafetyGuard.label(),
            "Safety guard / context"
        );
    }

    #[test]
    fn inactive_findings_never_trigger_chains_or_uncorrelated_list() {
        let findings = vec![
            finding(
                1,
                "boot.kernel.health",
                "Missing initramfs and DKMS mismatch taint",
                Severity::Critical,
                Confidence::High,
                ResultStatus::NotDetected,
            ),
            finding(
                2,
                "packages.apt.health",
                "dpkg interrupted",
                Severity::High,
                Confidence::High,
                ResultStatus::Unknown,
            ),
            finding(
                3,
                "services.systemd.failed_units",
                "failed units",
                Severity::Medium,
                Confidence::Medium,
                ResultStatus::Skipped,
            ),
        ];

        let report = correlate_findings(&findings, &[]);
        assert!(report.chains.is_empty());
        assert!(report.uncorrelated_finding_ids.is_empty());
    }

    #[test]
    fn safety_guard_findings_alone_never_trigger_chains() {
        let findings = vec![
            finding(
                1,
                "boot.bootloader.write_guard",
                "Bootloader write guard active",
                Severity::Info,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "storage.fs.mounted_repair_refused",
                "Mounted repair refused",
                Severity::Info,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                3,
                "system.memory.snapshot_disclaimer",
                "Memory snapshot disclaimer",
                Severity::Info,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                4,
                "audio.output.unverified",
                "Audio output unverified",
                Severity::Info,
                Confidence::High,
                ResultStatus::Detected,
            ),
        ];

        let report = correlate_findings(&findings, &[]);
        assert!(report.chains.is_empty());
        assert_eq!(
            report.uncorrelated_finding_ids,
            sorted_finding_ids(&[1, 2, 3, 4])
        );
    }

    #[test]
    fn boot_initramfs_dkms_chain_triggers_links_gpu_guard_and_unknown_limitation() {
        let ev_initramfs = make_evidence(1, "boot.kernels.missing_initramfs_count", json!(1), 10);
        let ev_dkms = make_evidence(2, "boot.driver_mismatch_count", json!(2), 10);
        let mut kernel_finding = finding(
            1,
            "boot.kernel.health",
            "Kernel health issue: missing initramfs and mismatch",
            Severity::High,
            Confidence::High,
            ResultStatus::Detected,
        );
        kernel_finding.evidence_ids = vec![ev_initramfs.id, ev_dkms.id];
        let findings = vec![
            kernel_finding,
            finding(
                2,
                "boot.kernel.downgrade_safety",
                "Kernel downgrade unsafe",
                Severity::Critical,
                Confidence::Medium,
                ResultStatus::Suspected,
            ),
            finding(
                3,
                "gpu.drm.no_driver_bound",
                "No DRM driver bound",
                Severity::Medium,
                Confidence::Low,
                ResultStatus::Detected,
            ),
            finding(
                4,
                "boot.bootloader.write_guard",
                "Bootloader write guard active",
                Severity::Info,
                Confidence::Low,
                ResultStatus::Detected,
            ),
            finding(
                5,
                "gpu.driver.status",
                "GPU driver status unknown",
                Severity::Low,
                Confidence::Low,
                ResultStatus::Unknown,
            ),
        ];

        let report = correlate_findings(&findings, &[ev_initramfs, ev_dkms]);
        let chain = report
            .chains
            .iter()
            .find(|c| c.id == "corr.boot.initramfs_dkms_chain")
            .expect("boot chain should trigger");

        assert_eq!(chain.severity, Severity::Critical);
        assert_eq!(chain.confidence, Confidence::Medium);
        assert_eq!(
            chain.uncertainty_label,
            "Correlation only — causation not proven"
        );
        assert!(!chain.alternative_explanations.is_empty());
        assert!(
            chain
                .limitations
                .iter()
                .any(|l| l.contains("gpu.driver.status") && l.contains("Unknown"))
        );
        assert!(
            chain
                .limitations
                .iter()
                .any(|l| l.to_ascii_lowercase().contains("previous-boot"))
        );
        assert!(chain.steps.iter().any(|s| {
            s.rule_id.as_deref() == Some("boot.kernel.health")
                && s.role == CorrelationRole::PrimaryTrigger
        }));
        assert!(chain.steps.iter().any(|s| {
            s.rule_id.as_deref() == Some("gpu.drm.no_driver_bound")
                && s.role == CorrelationRole::DownstreamSymptom
        }));
        assert!(chain.steps.iter().any(|s| {
            s.rule_id.as_deref() == Some("boot.bootloader.write_guard")
                && s.role == CorrelationRole::SafetyGuard
        }));
        assert_eq!(
            chain.supporting_finding_ids,
            sorted_finding_ids(&[1, 2, 3, 4])
        );
        assert_eq!(chain.supporting_evidence_ids, sorted_evidence_ids(&[1, 2]));
        let orders: Vec<usize> = chain.steps.iter().map(|s| s.order).collect();
        assert_eq!(orders, (1..=chain.steps.len()).collect::<Vec<_>>());
        assert!(report.uncorrelated_finding_ids.is_empty());
    }

    #[test]
    fn boot_chain_reports_absent_evidence_keys_when_triggered_by_text() {
        let findings = vec![finding(
            1,
            "boot.kernel.health",
            "Kernel missing initramfs and tainted after DKMS mismatch",
            Severity::High,
            Confidence::Medium,
            ResultStatus::Detected,
        )];

        let report = correlate_findings(&findings, &[]);
        assert_eq!(report.chains.len(), 1);
        let chain = &report.chains[0];
        assert_eq!(chain.id, "corr.boot.initramfs_dkms_chain");
        assert!(
            chain
                .limitations
                .iter()
                .any(|l| l.contains("boot.driver_mismatch_count"))
        );
        assert!(
            chain
                .limitations
                .iter()
                .any(|l| l.contains("boot.kernels.missing_initramfs_count"))
        );
    }

    #[test]
    fn boot_chain_does_not_trigger_with_single_signal() {
        let findings = vec![finding(
            1,
            "boot.kernel.health",
            "Kernel taint detected",
            Severity::Low,
            Confidence::High,
            ResultStatus::Detected,
        )];

        let report = correlate_findings(&findings, &[]);
        assert!(report.chains.is_empty());
        assert_eq!(report.uncorrelated_finding_ids, sorted_finding_ids(&[1]));
    }

    #[test]
    fn packages_dpkg_boot_interruption_orders_storage_before_apt_and_discloses_boot_space() {
        let ev_ro = make_evidence(10, "storage.readonly_mounts", json!(["/boot"]), 10);
        let ev_missing = make_evidence(11, "boot.kernels.missing_initramfs_count", json!(1), 10);
        let findings = vec![
            finding(
                1,
                "packages.apt.health",
                "APT interrupted",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "services.systemd.failed_units",
                "Failed systemd units",
                Severity::Medium,
                Confidence::Medium,
                ResultStatus::Detected,
            ),
        ];

        let report = correlate_findings(&findings, &[ev_ro, ev_missing]);
        let chain = report
            .chains
            .iter()
            .find(|c| c.id == "corr.packages.dpkg_boot_interruption")
            .expect("packages chain should trigger");

        assert_eq!(chain.severity, Severity::High);
        assert_eq!(chain.confidence, Confidence::Medium);
        let ro_idx = chain
            .steps
            .iter()
            .position(|s| s.evidence_key.as_deref() == Some("storage.readonly_mounts"))
            .expect("readonly mount step should exist");
        let apt_idx = chain
            .steps
            .iter()
            .position(|s| s.rule_id.as_deref() == Some("packages.apt.health"))
            .expect("apt step should exist");
        assert!(ro_idx < apt_idx);
        assert_eq!(
            chain.steps[ro_idx].role,
            CorrelationRole::ContributingFactor
        );
        assert_eq!(chain.steps[apt_idx].role, CorrelationRole::PrimaryTrigger);
        assert!(
            chain
                .limitations
                .iter()
                .any(|l| l.contains("/boot") && l.to_ascii_lowercase().contains("free space"))
        );
        assert!(!chain.alternative_explanations.is_empty());
        assert_eq!(
            chain.supporting_evidence_ids,
            sorted_evidence_ids(&[10, 11])
        );
    }

    #[test]
    fn packages_chain_handles_inode_exhaustion_safely() {
        let ev_inodes = make_evidence(12, "storage.inodes_status", json!("full"), 10);
        let ev_unavailable = make_evidence(13, "storage.inodes_status", json!("unavailable"), 10);
        let findings = vec![
            finding(
                1,
                "packages.apt.health",
                "APT interrupted",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "boot.kernel.health",
                "Kernel health issue",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
        ];

        let with_full = correlate_findings(&findings, &[ev_inodes]);
        let chain_full = with_full
            .chains
            .iter()
            .find(|c| c.id == "corr.packages.dpkg_boot_interruption")
            .expect("chain should trigger");
        assert!(chain_full.steps.iter().any(|s| {
            s.evidence_key.as_deref() == Some("storage.inodes_status")
                && s.role == CorrelationRole::ContributingFactor
        }));
        assert!(
            !chain_full
                .limitations
                .iter()
                .any(|l| l.contains("/boot") && l.to_ascii_lowercase().contains("free space"))
        );

        let with_unavail = correlate_findings(&findings, &[ev_unavailable]);
        let chain_unavail = with_unavail
            .chains
            .iter()
            .find(|c| c.id == "corr.packages.dpkg_boot_interruption")
            .expect("chain should trigger");
        assert!(
            !chain_unavail
                .steps
                .iter()
                .any(|s| s.evidence_key.as_deref() == Some("storage.inodes_status"))
        );
        assert!(
            chain_unavail
                .limitations
                .iter()
                .any(|l| l.contains("/boot") && l.to_ascii_lowercase().contains("free space"))
        );

        let ev_bool_true = make_evidence(14, "storage.inodes_status", json!(true), 10);
        let ev_zero = make_evidence(15, "storage.inodes_status", json!(0), 10);
        assert!(
            correlate_findings(&findings, &[ev_bool_true]).chains[0]
                .steps
                .iter()
                .any(|s| s.evidence_key.as_deref() == Some("storage.inodes_status"))
        );
        assert!(
            !correlate_findings(&findings, &[ev_zero]).chains[0]
                .steps
                .iter()
                .any(|s| s.evidence_key.as_deref() == Some("storage.inodes_status"))
        );
    }

    #[test]
    fn storage_readonly_chain_does_not_trigger_with_only_safety_guard() {
        let findings = vec![
            finding(
                1,
                "storage.mount.readonly_detected",
                "Read-only mount detected",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "storage.fs.mounted_repair_refused",
                "Mounted repair refused",
                Severity::Info,
                Confidence::High,
                ResultStatus::Detected,
            ),
        ];

        let report = correlate_findings(&findings, &[]);
        assert!(report.chains.is_empty());
        assert_eq!(report.uncorrelated_finding_ids, sorted_finding_ids(&[1, 2]));
    }

    #[test]
    fn storage_readonly_chain_triggers_on_both_storage_findings_and_attaches_guard() {
        let findings = vec![
            finding(
                1,
                "storage.mount.readonly_detected",
                "Read-only mount detected",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "storage.health.summary",
                "Storage health warning",
                Severity::Critical,
                Confidence::Medium,
                ResultStatus::Suspected,
            ),
            finding(
                3,
                "storage.fs.mounted_repair_refused",
                "Mounted repair refused",
                Severity::Info,
                Confidence::Low,
                ResultStatus::Detected,
            ),
        ];

        let report = correlate_findings(&findings, &[]);
        let chain = report
            .chains
            .iter()
            .find(|c| c.id == "corr.storage.readonly_service_package_chain")
            .expect("storage chain should trigger");

        assert_eq!(chain.severity, Severity::Critical);
        assert_eq!(chain.confidence, Confidence::Medium);
        assert!(chain.steps.iter().any(|s| {
            s.rule_id.as_deref() == Some("storage.fs.mounted_repair_refused")
                && s.role == CorrelationRole::SafetyGuard
        }));
        assert!(!chain.alternative_explanations.is_empty());
        assert!(!chain.limitations.is_empty());
        assert!(report.uncorrelated_finding_ids.is_empty());
    }

    #[test]
    fn memory_pressure_chain_triggers_with_oom_evidence_and_ignores_string_status() {
        let ev_oom = make_evidence(20, "memory.oom_killer_events", json!(3), 10);
        let findings = vec![
            finding(
                1,
                "system.memory.low_available",
                "Low available memory",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "system.memory.snapshot_disclaimer",
                "Snapshot disclaimer",
                Severity::Info,
                Confidence::Low,
                ResultStatus::Detected,
            ),
        ];

        let triggered = correlate_findings(&findings, &[ev_oom]);
        let chain = triggered
            .chains
            .iter()
            .find(|c| c.id == "corr.memory.pressure_oom_services")
            .expect("memory chain should trigger on positive oom count");
        assert_eq!(chain.severity, Severity::High);
        assert_eq!(chain.confidence, Confidence::High);
        assert!(
            chain
                .steps
                .iter()
                .any(|s| s.evidence_key.as_deref() == Some("memory.oom_killer_events"))
        );
        assert!(chain.steps.iter().any(|s| {
            s.rule_id.as_deref() == Some("system.memory.snapshot_disclaimer")
                && s.role == CorrelationRole::SafetyGuard
        }));
        assert!(!chain.alternative_explanations.is_empty());
        assert!(!chain.limitations.is_empty());

        for non_positive in [json!("tool_missing"), json!(0), json!([])] {
            let ev = make_evidence(21, "memory.oom_killer_events", non_positive, 10);
            assert!(correlate_findings(&findings, &[ev]).chains.is_empty());
        }
    }

    #[test]
    fn memory_pressure_chain_reports_unverifiable_oom_status_limitation() {
        let findings = vec![
            finding(
                1,
                "system.memory.low_available",
                "Low available memory",
                Severity::High,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "system.memory.no_swap_configured",
                "No swap configured",
                Severity::Medium,
                Confidence::High,
                ResultStatus::Detected,
            ),
        ];

        let ev_tool_missing =
            make_evidence(22, "memory.oom_killer_events", json!("tool_missing"), 10);
        let report_missing_tool = correlate_findings(&findings, &[ev_tool_missing]);
        let chain = report_missing_tool
            .chains
            .iter()
            .find(|c| c.id == "corr.memory.pressure_oom_services")
            .expect("memory chain should trigger via no_swap_configured");
        assert!(chain.limitations.iter().any(|l| {
            l.contains("memory.oom_killer_events")
                && l.contains("kernel OOM killer history could not be verified")
        }));

        let ev_zero = make_evidence(23, "memory.oom_killer_events", json!(0), 10);
        let report_zero = correlate_findings(&findings, &[ev_zero]);
        let chain_zero = report_zero
            .chains
            .iter()
            .find(|c| c.id == "corr.memory.pressure_oom_services")
            .expect("memory chain should trigger via no_swap_configured");
        assert!(
            !chain_zero
                .limitations
                .iter()
                .any(|l| l.contains("memory.oom_killer_events"))
        );
    }

    #[test]
    fn gpu_driver_display_chain_triggers_with_driver_mismatch_evidence() {
        let ev_mismatch = make_evidence(30, "boot.driver_mismatch_count", json!(1), 10);
        let findings = vec![finding(
            1,
            "gpu.drm.no_driver_bound",
            "No DRM driver bound",
            Severity::Medium,
            Confidence::Medium,
            ResultStatus::Detected,
        )];

        let report = correlate_findings(&findings, &[ev_mismatch]);
        let chain = report
            .chains
            .iter()
            .find(|c| c.id == "corr.gpu.driver_display_chain")
            .expect("gpu chain should trigger");
        assert_eq!(chain.severity, Severity::Medium);
        assert_eq!(chain.confidence, Confidence::Medium);
        assert!(
            chain
                .steps
                .iter()
                .any(|s| s.rule_id.as_deref() == Some("gpu.drm.no_driver_bound"))
        );
        assert!(
            chain
                .steps
                .iter()
                .any(|s| s.evidence_key.as_deref() == Some("boot.driver_mismatch_count"))
        );
        assert!(!chain.alternative_explanations.is_empty());
        assert!(!chain.limitations.is_empty());
    }

    #[test]
    fn audio_chain_triggers_and_attaches_output_unverified_guard() {
        let findings = vec![
            finding(
                1,
                "audio.alsa.no_cards_detected",
                "No ALSA cards",
                Severity::Medium,
                Confidence::High,
                ResultStatus::Detected,
            ),
            finding(
                2,
                "audio.pipewire.user_service_inactive",
                "PipeWire inactive",
                Severity::Medium,
                Confidence::Low,
                ResultStatus::Suspected,
            ),
            finding(
                3,
                "audio.output.unverified",
                "Audio output unverified",
                Severity::Info,
                Confidence::High,
                ResultStatus::Detected,
            ),
        ];

        let report = correlate_findings(&findings, &[]);
        let chain = report
            .chains
            .iter()
            .find(|c| c.id == "corr.audio.pipewire_alsa_chain")
            .expect("audio chain should trigger");
        assert_eq!(chain.severity, Severity::Medium);
        assert_eq!(chain.confidence, Confidence::Low);
        assert!(chain.steps.iter().any(|s| {
            s.rule_id.as_deref() == Some("audio.output.unverified")
                && s.role == CorrelationRole::SafetyGuard
        }));
        assert!(!chain.alternative_explanations.is_empty());
        assert!(!chain.limitations.is_empty());
        assert!(report.uncorrelated_finding_ids.is_empty());
    }

    #[test]
    fn correlation_output_is_deterministic_across_input_permutations_and_tracks_uncorrelated() {
        let ev1 = make_evidence(1, "boot.kernels.missing_initramfs_count", json!(1), 10);
        let ev2 = make_evidence(2, "boot.driver_mismatch_count", json!(2), 10);
        let ev3 = make_evidence(3, "memory.oom_killer_events", json!(["oom event"]), 10);

        let mut f1 = finding(
            1,
            "boot.kernel.health",
            "Kernel issue: initramfs missing mismatch",
            Severity::Critical,
            Confidence::High,
            ResultStatus::Detected,
        );
        f1.evidence_ids = vec![ev1.id];
        let f2 = finding(
            2,
            "system.memory.low_available",
            "Low memory",
            Severity::High,
            Confidence::High,
            ResultStatus::Detected,
        );
        let f3 = finding(
            3,
            "gpu.drm.no_driver_bound",
            "No GPU driver",
            Severity::Medium,
            Confidence::Medium,
            ResultStatus::Detected,
        );
        let f4 = finding(
            4,
            "custom.unrelated.finding",
            "Unrelated",
            Severity::Low,
            Confidence::High,
            ResultStatus::Suspected,
        );

        let forward = correlate_findings(
            &[f1.clone(), f2.clone(), f3.clone(), f4.clone()],
            &[ev1.clone(), ev2.clone(), ev3.clone()],
        );
        let reversed = correlate_findings(&[f4, f3, f2, f1], &[ev3, ev2, ev1]);

        assert_eq!(forward, reversed);
        assert!(forward.chains.len() >= 2);
        for window in forward.chains.windows(2) {
            let lhs = (
                std::cmp::Reverse(severity_rank(window[0].severity)),
                std::cmp::Reverse(confidence_rank(window[0].confidence)),
                window[0].id.as_str(),
            );
            let rhs = (
                std::cmp::Reverse(severity_rank(window[1].severity)),
                std::cmp::Reverse(confidence_rank(window[1].confidence)),
                window[1].id.as_str(),
            );
            assert!(lhs <= rhs);
        }
        assert_eq!(forward.uncorrelated_finding_ids, sorted_finding_ids(&[4]));
    }

    #[test]
    fn boot_chain_reports_unverifiable_non_u64_count_limitations() {
        let findings = vec![finding(
            1,
            "boot.kernel.health",
            "Missing initramfs and DKMS mismatch detected",
            Severity::High,
            Confidence::Medium,
            ResultStatus::Detected,
        )];

        let malformed = vec![
            make_evidence(2, "boot.driver_mismatch_count", json!("unavailable"), 10),
            make_evidence(
                3,
                "boot.kernels.missing_initramfs_count",
                json!("tool_missing"),
                10,
            ),
        ];
        let report = correlate_findings(&findings, &malformed);
        let chain = report
            .chains
            .iter()
            .find(|c| c.id == "corr.boot.initramfs_dkms_chain")
            .expect("boot chain should trigger from finding text signals");
        assert!(chain.limitations.iter().any(|l| {
            l.contains("boot.driver_mismatch_count")
                && l.contains("DKMS/driver mismatch could not be directly verified")
        }));
        assert!(chain.limitations.iter().any(|l| {
            l.contains("boot.kernels.missing_initramfs_count")
                && l.contains("missing initramfs count could not be directly verified")
        }));

        let valid = vec![
            make_evidence(4, "boot.driver_mismatch_count", json!(1), 10),
            make_evidence(5, "boot.kernels.missing_initramfs_count", json!(1), 10),
        ];
        let report_valid = correlate_findings(&findings, &valid);
        let chain_valid = report_valid
            .chains
            .iter()
            .find(|c| c.id == "corr.boot.initramfs_dkms_chain")
            .expect("boot chain should trigger from numeric evidence");
        assert!(
            !chain_valid
                .limitations
                .iter()
                .any(|l| l.contains("boot.driver_mismatch_count")
                    || l.contains("boot.kernels.missing_initramfs_count"))
        );
    }
}
