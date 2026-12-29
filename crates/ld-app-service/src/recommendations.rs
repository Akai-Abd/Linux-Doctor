//! Deterministic offline linker attaching curated articles, recovery guides, and
//! verified catalog playbook metadata to correlation chains and active findings.

use std::collections::{BTreeMap, BTreeSet};

use ld_collectors::{RecoveryGuide, offline_recovery_guides};
use ld_config::redact_text;
use ld_diagnostics::{CorrelationChain, CorrelationReport};
use ld_domain::{
    Confidence, Finding, FindingId, InitSystem, OsInfo, ResultStatus, ReviewStatus, Severity,
};
use ld_knowledge::{OfflineArticle, offline_articles};
use ld_playbooks::{Playbook, PlaybookPlatforms};

use crate::dto::{
    RecommendationBundleVm, RecommendationCompatibility, RecommendationTargetKind,
    RecommendationsReportVm, RecommendedArticleVm, RecommendedGuideVm, RecommendedPlaybookVm,
};
use crate::labels::risk_display;

/// Identifier for the deterministic offline recommendation linker mode.
pub(crate) const RECOMMENDATIONS_ENGINE_MODE: &str = "deterministic_evidence_links_v1";

/// Global disclaimer attached to every [`RecommendationsReportVm`].
pub(crate) const RECOMMENDATIONS_DISCLAIMER: &str = "Recommendations are deterministically linked offline from curated local articles, recovery guides, and verified catalog playbook metadata. They are not AI-generated advice, do not prove causation, and never execute automatically.";

const ARTICLE_REVIEW_STATUS_LABEL: &str = "Verified (bundled)";
const PLAYBOOK_REVIEW_STATUS_LABEL: &str = "Verified metadata (bundled catalog)";
const UNSIGNED_PLAYBOOK_EXECUTION_STATUS: &str =
    "Metadata only — signed playbook and user approval required before execution";
const SIGNED_PLAYBOOK_EXECUTION_STATUS: &str =
    "Signed metadata — explicit review and user approval required before execution";

const BUNDLED_CATALOG_PLAYBOOKS: &[&str] = &[
    include_str!("../../../playbooks/catalog/audio.restart_pipewire_user_service.yaml"),
    include_str!("../../../playbooks/catalog/network.flush_dns_cache.yaml"),
    include_str!("../../../playbooks/catalog/system.backup_resolved_config.yaml"),
];

struct GuideLink {
    guide_id: &'static str,
    chain_ids: &'static [&'static str],
    rule_ids: &'static [&'static str],
}

const GUIDE_LINKS: &[GuideLink] = &[
    GuideLink {
        guide_id: "emergency_mode",
        chain_ids: &[
            "corr.storage.readonly_service_package_chain",
            "corr.packages.dpkg_boot_interruption",
        ],
        rule_ids: &["services.systemd.failed_units", "system.files.integrity"],
    },
    GuideLink {
        guide_id: "failed_kernel_boot",
        chain_ids: &["corr.boot.initramfs_dkms_chain"],
        rule_ids: &[
            "boot.kernel.health",
            "boot.kernel.downgrade_safety",
            "boot.bootloader.write_guard",
        ],
    },
    GuideLink {
        guide_id: "broken_fstab",
        chain_ids: &["corr.storage.readonly_service_package_chain"],
        rule_ids: &["system.files.integrity", "storage.mount.readonly_detected"],
    },
    GuideLink {
        guide_id: "mounted_filesystem_fsck",
        chain_ids: &["corr.storage.readonly_service_package_chain"],
        rule_ids: &[
            "storage.fs.mounted_repair_refused",
            "storage.mount.readonly_detected",
            "storage.health.summary",
        ],
    },
    GuideLink {
        guide_id: "dkms_driver_mismatch",
        chain_ids: &[
            "corr.boot.initramfs_dkms_chain",
            "corr.gpu.driver_display_chain",
        ],
        rule_ids: &[
            "boot.kernel.health",
            "gpu.drm.no_driver_bound",
            "gpu.driver.status",
        ],
    },
    GuideLink {
        guide_id: "interrupted_package_update",
        chain_ids: &["corr.packages.dpkg_boot_interruption"],
        rule_ids: &["packages.apt.health"],
    },
    GuideLink {
        guide_id: "missing_initramfs",
        chain_ids: &[
            "corr.boot.initramfs_dkms_chain",
            "corr.packages.dpkg_boot_interruption",
        ],
        rule_ids: &["boot.kernel.health"],
    },
];

struct PlaybookLink {
    playbook_id: &'static str,
    rule_ids: &'static [&'static str],
    chain_ids: &'static [&'static str],
}

const PLAYBOOK_LINKS: &[PlaybookLink] = &[PlaybookLink {
    playbook_id: "audio.restart_pipewire_user_service",
    rule_ids: &["audio.pipewire.user_service_inactive"],
    chain_ids: &["corr.audio.pipewire_alsa_chain"],
}];

struct RecommendationCatalog {
    articles: Vec<OfflineArticle>,
    guides_by_id: BTreeMap<&'static str, RecoveryGuide>,
    verified_playbooks: Vec<Playbook>,
    catalog_playbooks_total: usize,
}

impl RecommendationCatalog {
    fn load() -> Self {
        let articles = offline_articles();
        let guides_by_id = offline_recovery_guides()
            .into_iter()
            .map(|guide| (guide.id, guide))
            .collect();
        let loaded_playbooks: Vec<Playbook> = BUNDLED_CATALOG_PLAYBOOKS
            .iter()
            .filter_map(|raw| Playbook::from_yaml(raw).ok())
            .collect();
        let catalog_playbooks_total = loaded_playbooks.len();
        let verified_playbooks = loaded_playbooks
            .into_iter()
            .filter(|pb| pb.review_status == ReviewStatus::Verified && pb.deprecation.is_none())
            .collect();
        Self {
            articles,
            guides_by_id,
            verified_playbooks,
            catalog_playbooks_total,
        }
    }
}

/// Deterministically attaches bundled offline articles, recovery guides, and verified
/// catalog playbook metadata to correlation chains and active findings.
pub(crate) fn build_recommendations(
    correlation: &CorrelationReport,
    findings: &[Finding],
    os_info: Option<&OsInfo>,
) -> RecommendationsReportVm {
    let catalog = RecommendationCatalog::load();
    let findings_by_id: BTreeMap<FindingId, &Finding> = findings
        .iter()
        .map(|finding| (finding.id, finding))
        .collect();

    let chain_recommendations = correlation
        .chains
        .iter()
        .map(|chain| build_chain_bundle(&catalog, chain, &findings_by_id, os_info))
        .collect();

    let mut active_findings: Vec<&Finding> = findings
        .iter()
        .filter(|finding| is_active_result(finding.result))
        .collect();
    active_findings.sort_by(|lhs, rhs| {
        severity_rank(rhs.severity)
            .cmp(&severity_rank(lhs.severity))
            .then_with(|| confidence_rank(rhs.confidence).cmp(&confidence_rank(lhs.confidence)))
            .then_with(|| lhs.rule_id.cmp(&rhs.rule_id))
            .then_with(|| lhs.id.to_string().cmp(&rhs.id.to_string()))
    });

    let finding_recommendations = active_findings
        .into_iter()
        .map(|finding| build_finding_bundle(&catalog, finding, os_info))
        .collect();

    RecommendationsReportVm {
        offline_only: true,
        engine_mode: RECOMMENDATIONS_ENGINE_MODE.to_owned(),
        disclaimer: redact(RECOMMENDATIONS_DISCLAIMER),
        chain_recommendations,
        finding_recommendations,
        catalog_articles_total: catalog.articles.len(),
        catalog_guides_total: catalog.guides_by_id.len(),
        catalog_playbooks_total: catalog.catalog_playbooks_total,
    }
}

fn build_chain_bundle(
    catalog: &RecommendationCatalog,
    chain: &CorrelationChain,
    findings_by_id: &BTreeMap<FindingId, &Finding>,
    os_info: Option<&OsInfo>,
) -> RecommendationBundleVm {
    let rule_ids: Vec<String> = chain
        .steps
        .iter()
        .filter_map(|step| step.rule_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let declared_remediation_ids: BTreeSet<&str> = chain
        .supporting_finding_ids
        .iter()
        .filter_map(|id| findings_by_id.get(id))
        .flat_map(|finding| finding.remediation_ids.iter().map(String::as_str))
        .collect();

    build_bundle(
        catalog,
        RecommendationTargetKind::CorrelationChain,
        chain.id.clone(),
        &chain.title,
        Some(chain.id.as_str()),
        rule_ids,
        &declared_remediation_ids,
        os_info,
    )
}

fn build_finding_bundle(
    catalog: &RecommendationCatalog,
    finding: &Finding,
    os_info: Option<&OsInfo>,
) -> RecommendationBundleVm {
    let rule_ids = vec![finding.rule_id.clone()];
    let declared_remediation_ids: BTreeSet<&str> =
        finding.remediation_ids.iter().map(String::as_str).collect();

    build_bundle(
        catalog,
        RecommendationTargetKind::Finding,
        finding.id.to_string(),
        &finding.title,
        None,
        rule_ids,
        &declared_remediation_ids,
        os_info,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_bundle(
    catalog: &RecommendationCatalog,
    target_kind: RecommendationTargetKind,
    target_id: String,
    title: &str,
    chain_id: Option<&str>,
    rule_ids: Vec<String>,
    declared_remediation_ids: &BTreeSet<&str>,
    os_info: Option<&OsInfo>,
) -> RecommendationBundleVm {
    let rule_set: BTreeSet<&str> = rule_ids.iter().map(String::as_str).collect();
    let articles = match_articles(&catalog.articles, &rule_set, os_info);
    let recovery_guides = match_guides(&catalog.guides_by_id, chain_id, &rule_set);
    let playbooks = match_playbooks(
        &catalog.verified_playbooks,
        chain_id,
        &rule_set,
        declared_remediation_ids,
        os_info,
    );
    let limitations = build_limitations(target_kind, &articles, &recovery_guides, &playbooks);

    RecommendationBundleVm {
        target_kind,
        target_id,
        title: redact(title),
        rule_ids,
        articles,
        recovery_guides,
        playbooks,
        limitations,
    }
}

fn match_articles(
    articles: &[OfflineArticle],
    rule_set: &BTreeSet<&str>,
    os_info: Option<&OsInfo>,
) -> Vec<RecommendedArticleVm> {
    let mut matched = Vec::new();
    for article in articles {
        let matched_rule_ids: Vec<String> = article
            .rule_ids
            .iter()
            .filter(|rule_id| rule_set.contains(**rule_id))
            .map(|rule_id| (*rule_id).to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if matched_rule_ids.is_empty() {
            continue;
        }
        let (compatibility, compatibility_note) =
            evaluate_article_compatibility(article.compatibility, os_info);
        let match_basis = match matched_rule_ids.as_slice() {
            [single] => format!("Matches rule '{single}'"),
            many => format!("Matches rules: {}", many.join(", ")),
        };
        matched.push(RecommendedArticleVm {
            id: article.id.to_owned(),
            title: redact(article.title),
            summary: redact(article.summary),
            matched_rule_ids,
            distro_notes: redact(article.distro_notes),
            risk_notice: redact(article.risk_notice),
            review_status_label: redact(ARTICLE_REVIEW_STATUS_LABEL),
            compatibility,
            compatibility_note: redact(&compatibility_note),
            content_hash: article.content_hash(),
            match_basis: redact(&match_basis),
        });
    }
    matched.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    matched
}

fn match_guides(
    guides_by_id: &BTreeMap<&'static str, RecoveryGuide>,
    chain_id: Option<&str>,
    rule_set: &BTreeSet<&str>,
) -> Vec<RecommendedGuideVm> {
    let mut matched = Vec::new();
    for link in GUIDE_LINKS {
        let mut reasons = Vec::new();
        if let Some(cid) = chain_id
            && link.chain_ids.contains(&cid)
        {
            reasons.push(format!("Related to correlation chain '{cid}'"));
        }
        let matched_rules: Vec<&str> = link
            .rule_ids
            .iter()
            .copied()
            .filter(|rule_id| rule_set.contains(rule_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        match matched_rules.as_slice() {
            [] => {}
            [single] => reasons.push(format!("Related to rule '{single}'")),
            many => reasons.push(format!("Related to rules: {}", many.join(", "))),
        }
        if reasons.is_empty() {
            continue;
        }
        let Some(guide) = guides_by_id.get(link.guide_id) else {
            continue;
        };
        matched.push(RecommendedGuideVm {
            id: guide.id.to_owned(),
            title: redact(guide.title),
            applies_when: redact(guide.applies_when),
            risk_notice: redact(guide.risk_notice),
            requires_live_media: guide.requires_live_media,
            distro_notes: redact(guide.distro_notes),
            steps: guide.steps.iter().map(|step| redact(step)).collect(),
            do_not_do: guide.do_not_do.iter().map(|item| redact(item)).collect(),
            match_basis: redact(&reasons.join("; ")),
        });
    }
    matched.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    matched
}

fn match_playbooks(
    playbooks: &[Playbook],
    chain_id: Option<&str>,
    rule_set: &BTreeSet<&str>,
    declared_remediation_ids: &BTreeSet<&str>,
    os_info: Option<&OsInfo>,
) -> Vec<RecommendedPlaybookVm> {
    let mut matched = Vec::new();
    for playbook in playbooks {
        let mut reasons = Vec::new();
        if declared_remediation_ids.contains(playbook.id.as_str()) {
            reasons.push("Declared by finding remediation_ids".to_owned());
        }
        for link in PLAYBOOK_LINKS
            .iter()
            .filter(|link| link.playbook_id == playbook.id)
        {
            if let Some(cid) = chain_id
                && link.chain_ids.contains(&cid)
            {
                reasons.push(format!("Linked to correlation chain '{cid}'"));
            }
            let matched_rules: Vec<&str> = link
                .rule_ids
                .iter()
                .copied()
                .filter(|rule_id| rule_set.contains(rule_id))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            match matched_rules.as_slice() {
                [] => {}
                [single] => reasons.push(format!("Matches rule '{single}'")),
                many => reasons.push(format!("Matches rules: {}", many.join(", "))),
            }
        }
        if reasons.is_empty() {
            continue;
        }
        let is_signed = playbook.signature.is_some();
        let execution_status_label = if is_signed {
            SIGNED_PLAYBOOK_EXECUTION_STATUS
        } else {
            UNSIGNED_PLAYBOOK_EXECUTION_STATUS
        };
        let (compatibility, compatibility_note) =
            evaluate_playbook_compatibility(&playbook.platforms, os_info);
        matched.push(RecommendedPlaybookVm {
            id: playbook.id.clone(),
            version: playbook.version.clone(),
            title: redact(&playbook.title),
            description: redact(&playbook.description),
            risk: risk_display(playbook.risk),
            requires_reboot: playbook.requires_reboot,
            review_status_label: redact(PLAYBOOK_REVIEW_STATUS_LABEL),
            is_signed,
            execution_status_label: redact(execution_status_label),
            compatibility,
            compatibility_note: redact(&compatibility_note),
            supported_distros: playbook
                .platforms
                .distro_ids
                .iter()
                .map(|distro| redact(distro))
                .collect(),
            match_basis: redact(&reasons.join("; ")),
        });
    }
    matched.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    matched
}

fn evaluate_article_compatibility(
    compatibility: &[&str],
    os_info: Option<&OsInfo>,
) -> (RecommendationCompatibility, String) {
    let Some(os) = os_info else {
        return (
            RecommendationCompatibility::Unknown,
            "Host distribution unavailable; verify article compatibility before following steps."
                .to_owned(),
        );
    };
    if compatibility
        .iter()
        .any(|distro| distro.eq_ignore_ascii_case(&os.id))
    {
        (
            RecommendationCompatibility::Compatible,
            format!("Applies to distribution '{}'.", os.id),
        )
    } else {
        (
            RecommendationCompatibility::Incompatible,
            format!(
                "Guidance targets {}; host reported '{}'.",
                compatibility.join(", "),
                os.id
            ),
        )
    }
}

fn evaluate_playbook_compatibility(
    platforms: &PlaybookPlatforms,
    os_info: Option<&OsInfo>,
) -> (RecommendationCompatibility, String) {
    let Some(os) = os_info else {
        return (
            RecommendationCompatibility::Unknown,
            "Host platform unavailable; verify distro, architecture, and init system compatibility."
                .to_owned(),
        );
    };

    let mut mismatches = Vec::new();
    if !platforms
        .distro_ids
        .iter()
        .any(|distro| distro.eq_ignore_ascii_case(&os.id))
    {
        mismatches.push(format!(
            "Distribution '{}' is not supported (expected {}).",
            os.id,
            platforms.distro_ids.join(", ")
        ));
    }
    if !platforms
        .architectures
        .iter()
        .any(|arch| arch.eq_ignore_ascii_case(&os.architecture))
    {
        mismatches.push(format!(
            "Architecture '{}' is not supported (expected {}).",
            os.architecture,
            platforms.architectures.join(", ")
        ));
    }
    if !platforms.init_systems.contains(&os.init_system) {
        let expected: Vec<&str> = platforms
            .init_systems
            .iter()
            .copied()
            .map(init_system_label)
            .collect();
        mismatches.push(format!(
            "Init system '{}' is not supported (expected {}).",
            init_system_label(os.init_system),
            expected.join(", ")
        ));
    }

    if mismatches.is_empty() {
        (
            RecommendationCompatibility::Compatible,
            format!(
                "Matches host platform ({}, {}, {}).",
                os.id,
                os.architecture,
                init_system_label(os.init_system)
            ),
        )
    } else {
        (
            RecommendationCompatibility::Incompatible,
            mismatches.join(" "),
        )
    }
}

fn build_limitations(
    target_kind: RecommendationTargetKind,
    articles: &[RecommendedArticleVm],
    recovery_guides: &[RecommendedGuideVm],
    playbooks: &[RecommendedPlaybookVm],
) -> Vec<String> {
    let mut limitations = Vec::new();
    if target_kind == RecommendationTargetKind::CorrelationChain {
        limitations.push(redact(
            "Linked from a correlation hypothesis; correlation does not prove causation.",
        ));
    }
    if articles.is_empty() && recovery_guides.is_empty() {
        limitations.push(redact(
            "No curated offline article or recovery guide matches this rule ID.",
        ));
    }
    if playbooks.is_empty() {
        limitations.push(redact(
            "No verified catalog repair playbook is currently mapped to this item; use read-only guidance above.",
        ));
    } else if playbooks.iter().any(|pb| !pb.is_signed) {
        limitations.push(redact(
            "Linked catalog playbook metadata is unsigned; execution requires a verified signature and explicit user approval.",
        ));
    }
    let has_incompatible = articles
        .iter()
        .any(|item| item.compatibility == RecommendationCompatibility::Incompatible)
        || playbooks
            .iter()
            .any(|item| item.compatibility == RecommendationCompatibility::Incompatible);
    if has_incompatible {
        limitations.push(redact(
            "One or more linked items target a different platform than reported by the host; verify compatibility before acting.",
        ));
    }
    let has_unknown = articles
        .iter()
        .any(|item| item.compatibility == RecommendationCompatibility::Unknown)
        || playbooks
            .iter()
            .any(|item| item.compatibility == RecommendationCompatibility::Unknown);
    if has_unknown {
        limitations.push(redact(
            "Host platform metadata is unavailable; verify compatibility of linked items before acting.",
        ));
    }
    if limitations.is_empty() {
        limitations.push(redact(
            "Recommendations are offline-only and never execute repairs automatically.",
        ));
    }
    limitations
}

fn redact(input: &str) -> String {
    redact_text(input).0
}

const fn is_active_result(status: ResultStatus) -> bool {
    matches!(status, ResultStatus::Detected | ResultStatus::Suspected)
}

const fn init_system_label(init: InitSystem) -> &'static str {
    match init {
        InitSystem::Systemd => "systemd",
        InitSystem::OpenRc => "openrc",
        InitSystem::SysV => "sysv",
        InitSystem::Unknown => "unknown",
    }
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
    use std::collections::BTreeSet;

    use ld_collectors::offline_recovery_guides;
    use ld_diagnostics::{CorrelationChain, CorrelationReport, CorrelationRole, CorrelationStep};
    use ld_domain::{
        Confidence, Finding, FindingId, FindingStatus, InitSystem, OsInfo, PackageManagerKind,
        ResultStatus, ReviewStatus, ScanId, Severity, UnixMillis,
    };
    use ld_knowledge::offline_articles;
    use ld_playbooks::{Playbook, PlaybookSignature};

    use super::{
        BUNDLED_CATALOG_PLAYBOOKS, GUIDE_LINKS, RECOMMENDATIONS_DISCLAIMER,
        RECOMMENDATIONS_ENGINE_MODE, SIGNED_PLAYBOOK_EXECUTION_STATUS,
        UNSIGNED_PLAYBOOK_EXECUTION_STATUS, build_recommendations, match_playbooks,
    };
    use crate::dto::{RecommendationCompatibility, RecommendationTargetKind};

    const CANONICAL_RULE_IDS: &[&str] = &[
        "audio.alsa.no_cards_detected",
        "audio.pipewire.user_service_inactive",
        "audio.output.unverified",
        "gpu.drm.no_devices_detected",
        "gpu.drm.no_driver_bound",
        "gpu.driver.status",
        "network.interface.none_detected",
        "storage.mount.readonly_detected",
        "storage.health.summary",
        "storage.fs.mounted_repair_refused",
        "system.memory.low_available",
        "system.memory.snapshot_disclaimer",
        "system.memory.no_swap_configured",
        "system.init.unknown",
        "system.os.unsupported_distribution",
        "services.systemd.failed_units",
        "packages.apt.health",
        "system.files.integrity",
        "boot.kernel.health",
        "boot.kernel.downgrade_safety",
        "boot.bootloader.write_guard",
    ];

    fn empty_report() -> CorrelationReport {
        CorrelationReport {
            offline_only: true,
            engine_mode: "deterministic_rules_v1".to_owned(),
            causation_disclaimer: "Correlation is not causation.".to_owned(),
            chains: Vec::new(),
            uncorrelated_finding_ids: Vec::new(),
        }
    }

    fn make_os(id: &str, arch: &str, init_system: InitSystem) -> OsInfo {
        OsInfo {
            id: id.to_owned(),
            name: id.to_owned(),
            version_id: Some("24.04".to_owned()),
            pretty_name: Some(id.to_owned()),
            kernel_release: "6.8.0-generic".to_owned(),
            architecture: arch.to_owned(),
            init_system,
            package_managers: vec![PackageManagerKind::Apt],
        }
    }

    fn make_finding(
        rule_id: &str,
        title: &str,
        severity: Severity,
        confidence: Confidence,
        result: ResultStatus,
        remediation_ids: Vec<&str>,
    ) -> Finding {
        Finding {
            id: FindingId::new(),
            scan_id: ScanId::new(),
            rule_id: rule_id.to_owned(),
            rule_version: "1.0.0".to_owned(),
            title: title.to_owned(),
            summary: format!("Summary for {rule_id}"),
            explanation: format!("Explanation for {rule_id}"),
            severity,
            confidence,
            status: FindingStatus::Open,
            result,
            evidence_ids: Vec::new(),
            remediation_ids: remediation_ids.into_iter().map(str::to_owned).collect(),
            detected_at: UnixMillis(1_700_000_000_000),
            updated_at: UnixMillis(1_700_000_000_000),
            deduplication_key: format!("dedup:{rule_id}"),
            limitations: Vec::new(),
        }
    }

    fn make_chain(
        id: &str,
        title: &str,
        rule_ids: &[&str],
        finding_ids: Vec<FindingId>,
    ) -> CorrelationChain {
        let steps = rule_ids
            .iter()
            .enumerate()
            .map(|(index, rule_id)| CorrelationStep {
                order: index + 1,
                role: if index == 0 {
                    CorrelationRole::PrimaryTrigger
                } else {
                    CorrelationRole::DownstreamSymptom
                },
                finding_id: finding_ids.get(index).copied(),
                rule_id: Some((*rule_id).to_owned()),
                evidence_key: None,
                label: format!("Step {}", index + 1),
                rationale: "Co-occurring signal".to_owned(),
            })
            .collect();
        CorrelationChain {
            id: id.to_owned(),
            title: title.to_owned(),
            summary: "Co-occurring summary".to_owned(),
            root_hypothesis: "Plausible hypothesis".to_owned(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            uncertainty_label: "Correlation only — causation not proven".to_owned(),
            steps,
            supporting_finding_ids: finding_ids,
            supporting_evidence_ids: Vec::new(),
            alternative_explanations: vec!["Independent trigger".to_owned()],
            limitations: vec!["Limited window".to_owned()],
        }
    }

    #[test]
    fn empty_input_returns_offline_metadata_and_catalog_totals() {
        let report = build_recommendations(&empty_report(), &[], None);

        assert!(report.offline_only);
        assert_eq!(report.engine_mode, RECOMMENDATIONS_ENGINE_MODE);
        assert_eq!(report.disclaimer, RECOMMENDATIONS_DISCLAIMER);
        assert!(report.chain_recommendations.is_empty());
        assert!(report.finding_recommendations.is_empty());
        assert_eq!(report.catalog_articles_total, 15);
        assert_eq!(report.catalog_guides_total, 7);
        assert_eq!(report.catalog_playbooks_total, 3);
    }

    #[test]
    fn all_bundled_catalog_playbooks_parse_as_verified_non_deprecated() {
        assert_eq!(BUNDLED_CATALOG_PLAYBOOKS.len(), 3);
        let mut ids = BTreeSet::new();
        for raw in BUNDLED_CATALOG_PLAYBOOKS {
            let pb = Playbook::from_yaml(raw).expect("catalog YAML should parse cleanly");
            assert_eq!(pb.review_status, ReviewStatus::Verified);
            assert!(pb.deprecation.is_none());
            ids.insert(pb.id);
        }
        assert_eq!(
            ids,
            BTreeSet::from([
                "audio.restart_pipewire_user_service".to_owned(),
                "network.flush_dns_cache".to_owned(),
                "system.backup_resolved_config".to_owned(),
            ])
        );
    }

    #[test]
    fn guide_links_match_offline_recovery_guides_bijectively() {
        let real_ids: BTreeSet<&str> = offline_recovery_guides()
            .into_iter()
            .map(|guide| guide.id)
            .collect();
        let mapped_ids: BTreeSet<&str> = GUIDE_LINKS.iter().map(|link| link.guide_id).collect();
        assert_eq!(real_ids.len(), 7);
        assert_eq!(mapped_ids.len(), GUIDE_LINKS.len());
        assert_eq!(mapped_ids, real_ids);
    }

    #[test]
    fn all_21_canonical_rules_link_to_at_least_one_article() {
        assert_eq!(CANONICAL_RULE_IDS.len(), 21);
        let findings: Vec<Finding> = CANONICAL_RULE_IDS
            .iter()
            .map(|rule_id| {
                make_finding(
                    rule_id,
                    rule_id,
                    Severity::Medium,
                    Confidence::Medium,
                    ResultStatus::Detected,
                    Vec::new(),
                )
            })
            .collect();

        let report = build_recommendations(&empty_report(), &findings, None);
        assert_eq!(report.finding_recommendations.len(), 21);
        for bundle in &report.finding_recommendations {
            assert_eq!(bundle.target_kind, RecommendationTargetKind::Finding);
            assert!(
                !bundle.articles.is_empty(),
                "expected at least one article for rule {:?}",
                bundle.rule_ids
            );
            assert!(!bundle.limitations.is_empty());
        }
    }

    #[test]
    fn inactive_findings_are_excluded() {
        let findings = vec![
            make_finding(
                "audio.pipewire.user_service_inactive",
                "active",
                Severity::Medium,
                Confidence::High,
                ResultStatus::Detected,
                Vec::new(),
            ),
            make_finding(
                "services.systemd.failed_units",
                "suspected",
                Severity::Low,
                Confidence::Low,
                ResultStatus::Suspected,
                Vec::new(),
            ),
            make_finding(
                "packages.apt.health",
                "not detected",
                Severity::High,
                Confidence::High,
                ResultStatus::NotDetected,
                Vec::new(),
            ),
            make_finding(
                "storage.mount.readonly_detected",
                "unknown",
                Severity::Critical,
                Confidence::Low,
                ResultStatus::Unknown,
                Vec::new(),
            ),
            make_finding(
                "boot.kernel.health",
                "skipped",
                Severity::Medium,
                Confidence::Medium,
                ResultStatus::Skipped,
                Vec::new(),
            ),
        ];

        let report = build_recommendations(&empty_report(), &findings, None);
        let rules: BTreeSet<&str> = report
            .finding_recommendations
            .iter()
            .flat_map(|bundle| bundle.rule_ids.iter().map(String::as_str))
            .collect();
        assert_eq!(
            rules,
            BTreeSet::from([
                "audio.pipewire.user_service_inactive",
                "services.systemd.failed_units",
            ])
        );
    }

    #[test]
    fn pipewire_finding_and_chain_link_article_and_unsigned_playbook() {
        let finding = make_finding(
            "audio.pipewire.user_service_inactive",
            "PipeWire user service inactive",
            Severity::Medium,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );
        let mut corr = empty_report();
        corr.chains.push(make_chain(
            "corr.audio.pipewire_alsa_chain",
            "PipeWire & ALSA audio chain",
            &[
                "audio.pipewire.user_service_inactive",
                "audio.output.unverified",
            ],
            vec![finding.id],
        ));
        let os = make_os("ubuntu", "x86_64", InitSystem::Systemd);
        let report = build_recommendations(&corr, &[finding], Some(&os));

        assert_eq!(report.finding_recommendations.len(), 1);
        let finding_bundle = &report.finding_recommendations[0];
        assert!(
            finding_bundle
                .articles
                .iter()
                .any(|article| article.id == "kb.audio.pipewire_inactive")
        );
        let parsed = Playbook::from_yaml(BUNDLED_CATALOG_PLAYBOOKS[0])
            .expect("bundled pipewire catalog playbook should parse");
        assert_eq!(parsed.id, "audio.restart_pipewire_user_service");
        let expected_signed = parsed.signature.is_some();

        let pb = finding_bundle
            .playbooks
            .iter()
            .find(|pb| pb.id == "audio.restart_pipewire_user_service")
            .expect("expected pipewire playbook on finding");
        assert_eq!(pb.is_signed, expected_signed);
        let expected_status_label = if expected_signed {
            SIGNED_PLAYBOOK_EXECUTION_STATUS
        } else {
            UNSIGNED_PLAYBOOK_EXECUTION_STATUS
        };
        assert_eq!(pb.execution_status_label, expected_status_label);
        assert_eq!(pb.compatibility, RecommendationCompatibility::Compatible);
        assert_eq!(pb.risk.label, "Low");
        assert_eq!(
            pb.review_status_label,
            "Verified metadata (bundled catalog)"
        );

        assert_eq!(report.chain_recommendations.len(), 1);
        let chain_bundle = &report.chain_recommendations[0];
        assert_eq!(
            chain_bundle.target_kind,
            RecommendationTargetKind::CorrelationChain
        );
        assert_eq!(chain_bundle.target_id, "corr.audio.pipewire_alsa_chain");
        assert!(
            chain_bundle
                .articles
                .iter()
                .any(|article| article.id == "kb.audio.pipewire_inactive")
        );
        assert!(
            chain_bundle
                .playbooks
                .iter()
                .any(|pb| pb.id == "audio.restart_pipewire_user_service")
        );
        assert!(
            chain_bundle
                .limitations
                .iter()
                .any(|note| note.contains("correlation does not prove causation"))
        );
    }

    #[test]
    fn match_playbooks_labels_signed_and_unsigned_metadata_honestly() {
        let base = Playbook::from_yaml(BUNDLED_CATALOG_PLAYBOOKS[0])
            .expect("bundled pipewire catalog playbook should parse");
        let rule_set = BTreeSet::from(["audio.pipewire.user_service_inactive"]);
        let declared_remediation_ids = BTreeSet::new();
        let os = make_os("ubuntu", "x86_64", InitSystem::Systemd);

        let mut unsigned = base.clone();
        unsigned.signature = None;
        let unsigned_matched = match_playbooks(
            &[unsigned],
            None,
            &rule_set,
            &declared_remediation_ids,
            Some(&os),
        );
        assert_eq!(unsigned_matched.len(), 1);
        assert!(!unsigned_matched[0].is_signed);
        assert_eq!(
            unsigned_matched[0].execution_status_label,
            UNSIGNED_PLAYBOOK_EXECUTION_STATUS
        );

        let mut signed = base;
        signed.signature = Some(PlaybookSignature {
            key_id: "release-test-key".to_owned(),
            algorithm: "ed25519".to_owned(),
            signature_hex: "00".repeat(64),
            signed_at: UnixMillis(1_700_000_000_000),
        });
        let signed_matched = match_playbooks(
            &[signed],
            None,
            &rule_set,
            &declared_remediation_ids,
            Some(&os),
        );
        assert_eq!(signed_matched.len(), 1);
        assert!(signed_matched[0].is_signed);
        assert_eq!(
            signed_matched[0].execution_status_label,
            SIGNED_PLAYBOOK_EXECUTION_STATUS
        );
    }

    #[test]
    fn remediation_ids_link_dns_playbook_only_when_explicitly_referenced() {
        let unrelated = make_finding(
            "network.interface.none_detected",
            "No interfaces",
            Severity::High,
            Confidence::Medium,
            ResultStatus::Detected,
            Vec::new(),
        );
        let explicit = make_finding(
            "network.interface.none_detected",
            "DNS cache hint",
            Severity::Medium,
            Confidence::Medium,
            ResultStatus::Detected,
            vec!["network.flush_dns_cache"],
        );
        let mut corr = empty_report();
        corr.chains.push(make_chain(
            "corr.network.custom_dns_chain",
            "Network chain",
            &["network.interface.none_detected"],
            vec![explicit.id],
        ));
        let report = build_recommendations(&corr, &[unrelated, explicit], None);

        let unrelated_bundle = report
            .finding_recommendations
            .iter()
            .find(|bundle| bundle.title == "No interfaces")
            .expect("unrelated bundle present");
        assert!(unrelated_bundle.playbooks.is_empty());

        let explicit_bundle = report
            .finding_recommendations
            .iter()
            .find(|bundle| bundle.title == "DNS cache hint")
            .expect("explicit bundle present");
        let pb = explicit_bundle
            .playbooks
            .iter()
            .find(|pb| pb.id == "network.flush_dns_cache")
            .expect("explicitly referenced playbook should link");
        assert!(
            pb.match_basis
                .contains("Declared by finding remediation_ids")
        );
        assert!(
            !explicit_bundle
                .playbooks
                .iter()
                .any(|pb| pb.id == "system.backup_resolved_config")
        );

        let chain_pb = report.chain_recommendations[0]
            .playbooks
            .iter()
            .find(|pb| pb.id == "network.flush_dns_cache")
            .expect("supporting finding remediation_ids should link to chain");
        assert!(
            chain_pb
                .match_basis
                .contains("Declared by finding remediation_ids")
        );
    }

    #[test]
    fn boot_kernel_health_guide_match_basis_is_honestly_phrased() {
        let finding = make_finding(
            "boot.kernel.health",
            "Kernel health warning",
            Severity::High,
            Confidence::Medium,
            ResultStatus::Detected,
            Vec::new(),
        );
        let report = build_recommendations(&empty_report(), &[finding], None);
        let bundle = &report.finding_recommendations[0];
        for guide_id in ["missing_initramfs", "dkms_driver_mismatch"] {
            let guide = bundle
                .recovery_guides
                .iter()
                .find(|guide| guide.id == guide_id)
                .expect("expected guide linked to boot.kernel.health");
            assert_eq!(guide.match_basis, "Related to rule 'boot.kernel.health'");
        }
    }

    #[test]
    fn compatibility_checks_articles_and_playbooks_against_os_info() {
        let apt_finding = make_finding(
            "packages.apt.health",
            "APT health",
            Severity::Medium,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );
        let audio_finding = make_finding(
            "audio.pipewire.user_service_inactive",
            "PipeWire inactive",
            Severity::Medium,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );

        let ubuntu = make_os("ubuntu", "x86_64", InitSystem::Systemd);
        let ubuntu_report = build_recommendations(
            &empty_report(),
            &[apt_finding.clone(), audio_finding.clone()],
            Some(&ubuntu),
        );
        let apt_ubuntu = ubuntu_report
            .finding_recommendations
            .iter()
            .find(|b| b.rule_ids == ["packages.apt.health"])
            .expect("apt bundle");
        assert_eq!(
            apt_ubuntu.articles[0].compatibility,
            RecommendationCompatibility::Compatible
        );
        let pw_ubuntu = ubuntu_report
            .finding_recommendations
            .iter()
            .find(|b| b.rule_ids == ["audio.pipewire.user_service_inactive"])
            .expect("audio bundle");
        assert_eq!(
            pw_ubuntu.playbooks[0].compatibility,
            RecommendationCompatibility::Compatible
        );

        let fedora = make_os("fedora", "x86_64", InitSystem::Systemd);
        let fedora_report = build_recommendations(
            &empty_report(),
            std::slice::from_ref(&apt_finding),
            Some(&fedora),
        );
        assert_eq!(
            fedora_report.finding_recommendations[0].articles[0].compatibility,
            RecommendationCompatibility::Incompatible
        );

        let openrc_riscv = make_os("ubuntu", "riscv64", InitSystem::OpenRc);
        let openrc_report = build_recommendations(
            &empty_report(),
            std::slice::from_ref(&audio_finding),
            Some(&openrc_riscv),
        );
        let pw_openrc = &openrc_report.finding_recommendations[0].playbooks[0];
        assert_eq!(
            pw_openrc.compatibility,
            RecommendationCompatibility::Incompatible
        );
        assert!(pw_openrc.compatibility_note.contains("riscv64"));
        assert!(
            pw_openrc
                .compatibility_note
                .to_ascii_lowercase()
                .contains("openrc")
        );

        let unknown_report =
            build_recommendations(&empty_report(), &[apt_finding, audio_finding], None);
        for bundle in &unknown_report.finding_recommendations {
            for article in &bundle.articles {
                assert_eq!(article.compatibility, RecommendationCompatibility::Unknown);
            }
            for pb in &bundle.playbooks {
                assert_eq!(pb.compatibility, RecommendationCompatibility::Unknown);
            }
        }
    }

    #[test]
    fn redacts_sensitive_tokens_paths_and_ips_from_bundle_title() {
        let finding = make_finding(
            "services.systemd.failed_units",
            "Failure reading /home/aliceuser/cfg token=sk-recsecret9876543210 from 10.20.30.40",
            Severity::High,
            Confidence::Medium,
            ResultStatus::Detected,
            Vec::new(),
        );
        let report = build_recommendations(&empty_report(), &[finding], None);
        let title = &report.finding_recommendations[0].title;
        assert!(
            !title.contains("/home/aliceuser"),
            "unredacted path: {title}"
        );
        assert!(
            !title.contains("sk-recsecret9876543210"),
            "unredacted token: {title}"
        );
        assert!(!title.contains("10.20.30.40"), "unredacted IP: {title}");
    }

    #[test]
    fn ordering_is_deterministic_regardless_of_input_finding_order_and_preserves_chain_order() {
        let f1 = make_finding(
            "services.systemd.failed_units",
            "Failed units",
            Severity::High,
            Confidence::Medium,
            ResultStatus::Detected,
            Vec::new(),
        );
        let f2 = make_finding(
            "audio.pipewire.user_service_inactive",
            "PipeWire inactive",
            Severity::Medium,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );
        let f3 = make_finding(
            "boot.kernel.health",
            "Kernel health",
            Severity::High,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );
        let f4 = make_finding(
            "packages.apt.health",
            "APT health",
            Severity::High,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );
        let mut corr = empty_report();
        corr.chains.push(make_chain(
            "corr.z",
            "Z chain",
            &["packages.apt.health"],
            vec![f4.id],
        ));
        corr.chains.push(make_chain(
            "corr.a",
            "A chain",
            &["boot.kernel.health"],
            vec![f3.id],
        ));

        let report_a = build_recommendations(
            &corr,
            &[f1.clone(), f2.clone(), f3.clone(), f4.clone()],
            None,
        );
        let report_b = build_recommendations(&corr, &[f4, f2, f1, f3], None);
        assert_eq!(report_a, report_b);

        let chain_ids: Vec<&str> = report_a
            .chain_recommendations
            .iter()
            .map(|b| b.target_id.as_str())
            .collect();
        assert_eq!(chain_ids, vec!["corr.z", "corr.a"]);

        let ordered_rules: Vec<&str> = report_a
            .finding_recommendations
            .iter()
            .map(|b| b.rule_ids[0].as_str())
            .collect();
        assert_eq!(
            ordered_rules,
            vec![
                "boot.kernel.health",
                "packages.apt.health",
                "services.systemd.failed_units",
                "audio.pipewire.user_service_inactive",
            ]
        );
    }

    #[test]
    fn unmapped_rule_reports_explicit_limitations() {
        let finding = make_finding(
            "custom.unknown.rule",
            "Unmapped finding",
            Severity::Low,
            Confidence::Low,
            ResultStatus::Suspected,
            Vec::new(),
        );
        let report = build_recommendations(&empty_report(), &[finding], None);
        let bundle = &report.finding_recommendations[0];
        assert!(bundle.articles.is_empty());
        assert!(bundle.recovery_guides.is_empty());
        assert!(bundle.playbooks.is_empty());
        assert!(
            bundle
                .limitations
                .iter()
                .any(|note| note.contains("No curated offline article or recovery guide"))
        );
        assert!(
            bundle
                .limitations
                .iter()
                .any(|note| note.contains("No verified catalog repair playbook"))
        );
    }

    #[test]
    fn article_content_hash_matches_ld_knowledge() {
        let expected_hash = offline_articles()
            .into_iter()
            .find(|a| a.id == "kb.audio.pipewire_inactive")
            .expect("article exists")
            .content_hash();
        let finding = make_finding(
            "audio.pipewire.user_service_inactive",
            "PipeWire",
            Severity::Low,
            Confidence::High,
            ResultStatus::Detected,
            Vec::new(),
        );
        let report = build_recommendations(&empty_report(), &[finding], None);
        assert_eq!(
            report.finding_recommendations[0].articles[0].content_hash,
            expected_hash
        );
        assert_eq!(
            report.finding_recommendations[0].articles[0].review_status_label,
            "Verified (bundled)"
        );
    }
}
