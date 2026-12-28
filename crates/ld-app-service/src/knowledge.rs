//! Unified 4-source offline knowledge search orchestration (`ld-app-service`).
//!
//! Combines:
//! 1. Built-in recovery guides (`ld_collectors::offline_recovery_guides`).
//! 2. Curated bundled offline articles (`ld_knowledge::offline_articles`).
//! 3. Persisted local diagnostic findings (redacted before matching or display).
//! 4. Unexpired verified `knowledge_cache` entries (redacted before matching or display).
//!
//! Matching is strictly local, case-insensitive ASCII substring (`LIKE`) with zero
//! stemming, BM25 ranking, or network I/O.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;

use ld_collectors::offline_recovery_guides;
use ld_config::redact_text;
use ld_domain::{ErrorCode, Finding, ReviewStatus};
use ld_knowledge::protocol::{MAX_QUERY_LEN, MAX_SEARCH_LIMIT};
use ld_knowledge::{KnowledgeCacheEntry, offline_articles};

use crate::dto::{KnowledgeSearchResponseVm, KnowledgeSearchResultVm, KnowledgeSourceKind};
use crate::labels::finding_status_label;
use crate::state::SafeUiError;

pub(crate) const MAX_FINDING_SEARCH_SCAN: u32 = 200;
const MATCH_MODE_SUBSTRING_LIKE: &str = "substring_like";
const LIMITATION_NOTE: &str = "Offline-only case-insensitive ASCII substring matching (LIKE-style; no stemming, BM25, or fuzzy ranking). Scans up to the 200 most recent local findings and pre-filters up to 50 unexpired verified knowledge_cache rows on title/summary only (id/body_markdown are post-filtered in memory).";

/// Validated, trimmed query ready for cross-source offline search.
pub(crate) struct PreparedSearchQuery<'a> {
    pub(crate) trimmed: &'a str,
    pub(crate) terms: Vec<String>,
    pub(crate) effective_limit: usize,
}

impl PreparedSearchQuery<'_> {
    pub(crate) fn should_short_circuit(&self) -> bool {
        self.terms.is_empty() || self.effective_limit == 0
    }
}

/// Trims, validates byte length, clamps `limit`, and extracts unique lowercase terms (`len >= 2`).
pub(crate) fn prepare_search_query(
    query: &str,
    limit: usize,
) -> Result<PreparedSearchQuery<'_>, SafeUiError> {
    let trimmed = query.trim();
    if trimmed.len() > MAX_QUERY_LEN {
        return Err(SafeUiError::new(
            ErrorCode::InvalidArgument,
            format!("Knowledge search query exceeds maximum length of {MAX_QUERY_LEN} bytes."),
            false,
            Some("Shorten your search query and try again."),
            "ld-app-service",
        ));
    }

    let effective_limit = limit.min(MAX_SEARCH_LIMIT as usize);
    let mut terms: Vec<String> = Vec::new();
    for raw in trimmed.split_whitespace() {
        let lower = raw.to_ascii_lowercase();
        if lower.len() >= 2 && !terms.iter().any(|existing| existing == &lower) {
            terms.push(lower);
        }
    }

    Ok(PreparedSearchQuery {
        trimmed,
        terms,
        effective_limit,
    })
}

/// Returns an honest empty offline search response preserving mode/limitation metadata.
pub(crate) fn empty_response(query: &str) -> KnowledgeSearchResponseVm {
    KnowledgeSearchResponseVm {
        query: query.to_owned(),
        match_mode: MATCH_MODE_SUBSTRING_LIKE.to_owned(),
        offline_only: true,
        total_matches: 0,
        results: Vec::new(),
        limitation_note: LIMITATION_NOTE.to_owned(),
    }
}

/// Pure orchestrator searching all 4 offline sources, deduplicating, and deterministically ranking.
#[cfg(test)]
pub(crate) fn search_all_offline_sources(
    query: &str,
    limit: usize,
    findings: &[Finding],
    cached_entries: &[KnowledgeCacheEntry],
) -> Result<KnowledgeSearchResponseVm, SafeUiError> {
    let prepared = prepare_search_query(query, limit)?;
    if prepared.should_short_circuit() {
        return Ok(empty_response(prepared.trimmed));
    }
    Ok(merge_and_rank_sources(&prepared, findings, cached_entries))
}

/// Matches, deduplicates, and ranks all 4 offline knowledge sources for a prepared query.
pub(crate) fn merge_and_rank_sources(
    prepared: &PreparedSearchQuery<'_>,
    findings: &[Finding],
    cached_entries: &[KnowledgeCacheEntry],
) -> KnowledgeSearchResponseVm {
    let mut deduped: HashMap<(u8, String), KnowledgeSearchResultVm> = HashMap::new();

    collect_guide_hits(&mut deduped, &prepared.terms);
    collect_article_hits(&mut deduped, &prepared.terms);
    collect_finding_hits(&mut deduped, findings, &prepared.terms);
    collect_cache_hits(&mut deduped, cached_entries, &prepared.terms);

    let mut ranked: Vec<KnowledgeSearchResultVm> = deduped.into_values().collect();
    ranked.sort_by(compare_results);

    let total_matches = ranked.len();
    ranked.truncate(prepared.effective_limit);

    KnowledgeSearchResponseVm {
        query: prepared.trimmed.to_owned(),
        match_mode: MATCH_MODE_SUBSTRING_LIKE.to_owned(),
        offline_only: true,
        total_matches,
        results: ranked,
        limitation_note: LIMITATION_NOTE.to_owned(),
    }
}

fn collect_guide_hits(
    deduped: &mut HashMap<(u8, String), KnowledgeSearchResultVm>,
    terms: &[String],
) {
    for guide in offline_recovery_guides() {
        let steps_joined = guide.steps.join(" ");
        let do_not_do_joined = guide.do_not_do.join(" ");
        let haystack = format!(
            "{} {} {} {} {} {} {}",
            guide.id,
            guide.title,
            guide.applies_when,
            guide.risk_notice,
            steps_joined,
            do_not_do_joined,
            guide.distro_notes,
        )
        .to_ascii_lowercase();

        let match_count = count_unique_term_hits(&haystack, terms);
        if match_count == 0 {
            continue;
        }

        let mut body = String::new();
        for (idx, step) in guide.steps.iter().enumerate() {
            let _ = writeln!(&mut body, "{}. {step}", idx + 1);
        }
        if !guide.do_not_do.is_empty() {
            body.push_str("\nDo not:\n");
            for item in &guide.do_not_do {
                let _ = writeln!(&mut body, "- {item}");
            }
        }

        insert_deduped(
            deduped,
            KnowledgeSearchResultVm {
                id: guide.id.to_owned(),
                source: KnowledgeSourceKind::BundledGuide,
                source_label: KnowledgeSourceKind::BundledGuide.label().to_owned(),
                title: guide.title.to_owned(),
                summary: guide.applies_when.to_owned(),
                body_or_steps: body.trim_end().to_owned(),
                rule_ids: Vec::new(),
                distro_notes: Some(guide.distro_notes.to_owned()),
                risk_notice: Some(guide.risk_notice.to_owned()),
                requires_live_media: guide.requires_live_media,
                review_status_label: "Built-in offline guide".to_owned(),
                match_count,
                content_hash: None,
            },
        );
    }
}

fn collect_article_hits(
    deduped: &mut HashMap<(u8, String), KnowledgeSearchResultVm>,
    terms: &[String],
) {
    for article in offline_articles() {
        let haystack = format!(
            "{} {} {} {} {} {} {} {} {}",
            article.id,
            article.title,
            article.summary,
            article.body_markdown,
            article.rule_ids.join(" "),
            article.error_signatures.join(" "),
            article.categories.join(" "),
            article.distro_notes,
            article.risk_notice,
        )
        .to_ascii_lowercase();

        let match_count = count_unique_term_hits(&haystack, terms);
        if match_count == 0 {
            continue;
        }

        insert_deduped(
            deduped,
            KnowledgeSearchResultVm {
                id: article.id.to_owned(),
                source: KnowledgeSourceKind::BundledArticle,
                source_label: KnowledgeSourceKind::BundledArticle.label().to_owned(),
                title: article.title.to_owned(),
                summary: article.summary.to_owned(),
                body_or_steps: article.body_markdown.to_owned(),
                rule_ids: article.rule_ids.iter().map(|s| (*s).to_owned()).collect(),
                distro_notes: Some(article.distro_notes.to_owned()),
                risk_notice: Some(article.risk_notice.to_owned()),
                requires_live_media: false,
                review_status_label: "Verified (bundled)".to_owned(),
                match_count,
                content_hash: Some(article.content_hash()),
            },
        );
    }
}

fn collect_finding_hits(
    deduped: &mut HashMap<(u8, String), KnowledgeSearchResultVm>,
    findings: &[Finding],
    terms: &[String],
) {
    for finding in findings {
        // Redact before matching so unredacted secrets, home paths, or IPs cannot be oracle-probed.
        let safe_title = redact_text(&finding.title).0;
        let safe_summary = redact_text(&finding.summary).0;
        let safe_explanation = redact_text(&finding.explanation).0;
        let haystack = format!(
            "{} {} {} {}",
            finding.rule_id, safe_title, safe_summary, safe_explanation,
        )
        .to_ascii_lowercase();

        let match_count = count_unique_term_hits(&haystack, terms);
        if match_count == 0 {
            continue;
        }

        insert_deduped(
            deduped,
            KnowledgeSearchResultVm {
                id: finding.id.to_string(),
                source: KnowledgeSourceKind::LocalFinding,
                source_label: KnowledgeSourceKind::LocalFinding.label().to_owned(),
                title: safe_title,
                summary: safe_summary,
                body_or_steps: safe_explanation,
                rule_ids: vec![finding.rule_id.clone()],
                distro_notes: None,
                risk_notice: None,
                requires_live_media: false,
                review_status_label: format!(
                    "Local finding ({})",
                    finding_status_label(finding.status)
                ),
                match_count,
                content_hash: None,
            },
        );
    }
}

fn collect_cache_hits(
    deduped: &mut HashMap<(u8, String), KnowledgeSearchResultVm>,
    cached_entries: &[KnowledgeCacheEntry],
    terms: &[String],
) {
    for entry in cached_entries {
        if entry.review_status != ReviewStatus::Verified {
            continue;
        }

        let safe_title = redact_text(&entry.title).0;
        let safe_summary = redact_text(&entry.summary).0;
        let raw_body = entry
            .content_json
            .get("body_markdown")
            .or_else(|| entry.content_json.get("body"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let safe_body = redact_text(raw_body).0;
        let haystack = format!("{} {} {} {}", entry.id, safe_title, safe_summary, safe_body)
            .to_ascii_lowercase();

        let match_count = count_unique_term_hits(&haystack, terms);
        if match_count == 0 {
            continue;
        }

        let rule_ids = entry
            .content_json
            .get("rule_ids")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let distro_notes = entry
            .content_json
            .get("distro_notes")
            .and_then(serde_json::Value::as_str)
            .map(|s| redact_text(s).0);
        let risk_notice = entry
            .content_json
            .get("risk_notice")
            .and_then(serde_json::Value::as_str)
            .map(|s| redact_text(s).0);

        insert_deduped(
            deduped,
            KnowledgeSearchResultVm {
                id: entry.id.clone(),
                source: KnowledgeSourceKind::LocalCache,
                source_label: KnowledgeSourceKind::LocalCache.label().to_owned(),
                title: safe_title,
                summary: safe_summary,
                body_or_steps: safe_body,
                rule_ids,
                distro_notes,
                risk_notice,
                requires_live_media: false,
                review_status_label: "Verified (cached)".to_owned(),
                match_count,
                content_hash: Some(entry.content_hash.clone()),
            },
        );
    }
}

fn count_unique_term_hits(haystack_lower: &str, unique_terms: &[String]) -> usize {
    unique_terms
        .iter()
        .filter(|term| haystack_lower.contains(term.as_str()))
        .count()
}

fn dedup_group(source: KnowledgeSourceKind) -> u8 {
    match source {
        KnowledgeSourceKind::LocalFinding => 0,
        KnowledgeSourceKind::BundledGuide => 1,
        // BundledArticle and LocalCache share group 2 so identical IDs deduplicate.
        KnowledgeSourceKind::BundledArticle | KnowledgeSourceKind::LocalCache => 2,
    }
}

fn insert_deduped(
    map: &mut HashMap<(u8, String), KnowledgeSearchResultVm>,
    candidate: KnowledgeSearchResultVm,
) {
    let key = (dedup_group(candidate.source), candidate.id.clone());
    match map.get(&key) {
        Some(existing) if compare_results(&candidate, existing) != Ordering::Less => {}
        _ => {
            map.insert(key, candidate);
        }
    }
}

fn compare_results(a: &KnowledgeSearchResultVm, b: &KnowledgeSearchResultVm) -> Ordering {
    b.match_count
        .cmp(&a.match_count)
        .then_with(|| a.source.priority().cmp(&b.source.priority()))
        .then_with(|| a.id.cmp(&b.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_domain::{
        Confidence, FindingId, FindingStatus, ResultStatus, ScanId, Severity, UnixMillis,
    };
    use serde_json::json;

    fn sample_finding(
        seed: u128,
        rule_id: &str,
        title: &str,
        summary: &str,
        explanation: &str,
    ) -> Finding {
        let uuid = uuid::Uuid::from_u128(seed);
        let id = FindingId(uuid);
        Finding {
            id,
            scan_id: ScanId::new(),
            rule_id: rule_id.to_owned(),
            rule_version: "1.0.0".to_owned(),
            title: title.to_owned(),
            summary: summary.to_owned(),
            explanation: explanation.to_owned(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            status: FindingStatus::Open,
            result: ResultStatus::Detected,
            evidence_ids: Vec::new(),
            remediation_ids: Vec::new(),
            detected_at: UnixMillis(1_000),
            updated_at: UnixMillis(1_000),
            deduplication_key: format!("dedup:{seed}"),
            limitations: Vec::new(),
        }
    }

    fn sample_cache_entry(
        id: &str,
        title: &str,
        summary: &str,
        body: &str,
        status: ReviewStatus,
    ) -> KnowledgeCacheEntry {
        KnowledgeCacheEntry {
            id: id.to_owned(),
            content_type: "article".to_owned(),
            title: title.to_owned(),
            summary: summary.to_owned(),
            content_json: json!({
                "body_markdown": body,
                "rule_ids": ["test.rule"],
            }),
            source_url: None,
            review_status: status,
            compatibility_json: json!({}),
            content_hash: "abc123".to_owned(),
            fetched_at: UnixMillis(1_000),
            expires_at: None,
        }
    }

    #[test]
    fn rejects_overlong_query() {
        let query = "a".repeat(MAX_QUERY_LEN + 1);
        let err = search_all_offline_sources(&query, 10, &[], &[])
            .expect_err("query exceeding MAX_QUERY_LEN must fail");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn empty_single_char_and_zero_limit_return_empty_honest_response() {
        for (q, limit) in [("", 10), ("   ", 10), ("a b", 10), ("fstab", 0)] {
            let res = search_all_offline_sources(q, limit, &[], &[]).expect("valid query");
            assert_eq!(res.match_mode, "substring_like");
            assert!(res.offline_only);
            assert_eq!(res.total_matches, 0);
            assert!(res.results.is_empty());
            assert!(!res.limitation_note.is_empty());
        }
    }

    #[test]
    fn searches_all_four_sources_and_deduplicates_repeated_terms() {
        let finding = sample_finding(
            1,
            "audio.alsa.no_cards_detected",
            "Custom zebra diagnostic",
            "No zebra audio detected locally",
            "Local explanation mentioning zebra",
        );
        let cache = sample_cache_entry(
            "cache.custom.zebra",
            "Cached zebra guide",
            "Offline cached zebra note",
            "Detailed zebra recovery steps",
            ReviewStatus::Verified,
        );

        let res = search_all_offline_sources("zebra zebra fstab alsa", 50, &[finding], &[cache])
            .expect("search should succeed");

        assert!(
            res.results
                .iter()
                .any(|r| r.source == KnowledgeSourceKind::LocalFinding)
        );
        assert!(
            res.results
                .iter()
                .any(|r| r.source == KnowledgeSourceKind::BundledGuide)
        );
        assert!(
            res.results
                .iter()
                .any(|r| r.source == KnowledgeSourceKind::BundledArticle)
        );
        assert!(
            res.results
                .iter()
                .any(|r| r.source == KnowledgeSourceKind::LocalCache)
        );

        // Repeated term "zebra" must count once, not twice.
        let cached_hit = res
            .results
            .iter()
            .find(|r| r.id == "cache.custom.zebra")
            .expect("cached hit present");
        assert_eq!(cached_hit.match_count, 1);
    }

    #[test]
    fn deduplicates_bundled_article_and_local_cache_with_same_id() {
        let bundled_id = offline_articles()[0].id;
        // Same match count (1): BundledArticle wins by source priority (2 < 3).
        let same_count_cache = sample_cache_entry(
            bundled_id,
            "Cached duplicate soundcards",
            "Duplicate entry",
            "Body text",
            ReviewStatus::Verified,
        );
        let res = search_all_offline_sources("soundcards", 50, &[], &[same_count_cache])
            .expect("search should succeed");
        let hits: Vec<_> = res.results.iter().filter(|r| r.id == bundled_id).collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, KnowledgeSourceKind::BundledArticle);

        // Higher match count in cache wins over bundled article with fewer hits.
        let richer_cache = sample_cache_entry(
            bundled_id,
            "Cached richer entry",
            "Contains zzuniqueone zzuniquetwo",
            "Extra detail",
            ReviewStatus::Verified,
        );
        let res2 = search_all_offline_sources("zzuniqueone zzuniquetwo", 50, &[], &[richer_cache])
            .expect("search should succeed");
        let hits2: Vec<_> = res2.results.iter().filter(|r| r.id == bundled_id).collect();
        assert_eq!(hits2.len(), 1);
        assert_eq!(hits2[0].source, KnowledgeSourceKind::LocalCache);
        assert_eq!(hits2[0].match_count, 2);
    }

    #[test]
    fn ranks_by_match_count_desc_then_source_priority_then_id() {
        let finding_b = sample_finding(2, "r.b", "kwone", "summary", "expl");
        let finding_a = sample_finding(1, "r.a", "kwone", "summary", "expl");
        let expected_a = finding_a.id.to_string();
        let expected_b = finding_b.id.to_string();
        let cache_multi = sample_cache_entry(
            "c-multi",
            "kwone kwtwo",
            "summary",
            "body",
            ReviewStatus::Verified,
        );
        let cache_single = sample_cache_entry(
            "c-single",
            "kwone",
            "summary",
            "body",
            ReviewStatus::Verified,
        );

        let res = search_all_offline_sources(
            "kwone kwtwo",
            10,
            &[finding_b, finding_a],
            &[cache_single, cache_multi],
        )
        .expect("search should succeed");

        let ordered_ids: Vec<&str> = res.results.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ordered_ids,
            vec![
                "c-multi",
                expected_a.as_str(),
                expected_b.as_str(),
                "c-single"
            ]
        );
    }

    #[test]
    fn redacts_findings_and_cache_before_matching_or_display() {
        let secret_finding = sample_finding(
            99,
            "net.check",
            "Issue for /home/aliceuser/profile",
            "Config at /home/aliceuser/secret.conf with token=sk-supersecret1234567890",
            "Client IP 192.168.42.99 unreachable",
        );
        let secret_cache = sample_cache_entry(
            "c-secret",
            "Cached note for /home/bobuser/app",
            "Reachable at 10.20.30.40",
            "Use token=abcd1234567890efghijkl",
            ReviewStatus::Verified,
        );

        // Searching raw secret/home path/IP must NOT match redacted text.
        for raw_probe in [
            "aliceuser",
            "sk-supersecret1234567890",
            "192.168.42.99",
            "bobuser",
            "10.20.30.40",
        ] {
            let probe = search_all_offline_sources(
                raw_probe,
                10,
                std::slice::from_ref(&secret_finding),
                std::slice::from_ref(&secret_cache),
            )
            .expect("probe should succeed");
            assert!(
                probe.results.is_empty(),
                "raw sensitive probe '{raw_probe}' must not match"
            );
        }

        // Searching a non-sensitive term returns redacted output without leaking secrets.
        let safe = search_all_offline_sources("net.check", 10, &[secret_finding], &[secret_cache])
            .expect("safe search should succeed");
        assert_eq!(safe.results.len(), 1);
        let item = &safe.results[0];
        assert!(!item.summary.contains("aliceuser"));
        assert!(!item.summary.contains("sk-supersecret1234567890"));
        assert!(!item.body_or_steps.contains("192.168.42.99"));
    }

    #[test]
    fn limit_truncation_preserves_total_matches() {
        let res = search_all_offline_sources("boot", 2, &[], &[]).expect("search should succeed");
        assert!(res.total_matches > 2);
        assert_eq!(res.results.len(), 2);
    }

    #[test]
    fn ignores_unverified_cache_entries() {
        let unverified = sample_cache_entry(
            "c-draft",
            "Unverified xqzyentry",
            "Should never appear",
            "Draft body",
            ReviewStatus::Draft,
        );
        let res = search_all_offline_sources("xqzyentry", 10, &[], &[unverified])
            .expect("search should succeed");
        assert!(res.results.is_empty());
    }
}
