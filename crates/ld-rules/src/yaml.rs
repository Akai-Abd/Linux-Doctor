//! Declarative YAML rule parser using strictly allowlisted operators (TDD §7.4).

use crate::{
    DiagnosticRule, RuleContext, deduplication_key, is_fresh, latest_evidence, unknown_finding,
};
use async_trait::async_trait;
use ld_domain::{
    AppError, Confidence, DiagnosticCategory, ErrorCode, Evidence, Finding, FindingId,
    FindingStatus, ResultStatus, Severity,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawYamlRule {
    id: String,
    version: String,
    #[allow(dead_code)]
    category: DiagnosticCategory,
    requires: Vec<RequiredEvidence>,
    when: Condition,
    severity: Severity,
    confidence: Confidence,
    result: ResultStatus,
    finding: FindingTemplate,
    #[serde(default)]
    remediation_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequiredEvidence {
    key: String,
    max_age_seconds: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingTemplate {
    title: String,
    summary: String,
    #[serde(default)]
    limitations: Vec<String>,
}

/// Strictly allowlisted declarative condition operators (TDD §7.4).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum Condition {
    All { all: Vec<Condition> },
    Any { any: Vec<Condition> },
    Not { not: Box<Condition> },
    Leaf(LeafPredicate),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafPredicate {
    key: String,
    equals: Option<Value>,
    not_equals: Option<Value>,
    gt: Option<f64>,
    gte: Option<f64>,
    lt: Option<f64>,
    lte: Option<f64>,
    exists: Option<bool>,
}

/// Parsed declarative YAML rule implementing [`DiagnosticRule`] with zero heap leaks.
#[derive(Debug, Clone)]
pub struct YamlRule {
    spec: RawYamlRule,
}

impl YamlRule {
    /// Parses a YAML rule definition, rejecting unknown fields, non-finite numbers,
    /// contradictory predicates, undeclared `when` keys, or unsupported operators.
    ///
    /// # Errors
    ///
    /// Returns `RuleEvaluationFailed` on invalid YAML syntax or disallowed rule semantics.
    pub fn from_yaml(input: &str) -> Result<Self, AppError> {
        let spec: RawYamlRule = serde_yaml_ng::from_str(input).map_err(|_| {
            rule_error("YAML rule definition is invalid or contains disallowed operators/fields.")
        })?;
        if spec.id.trim().is_empty() || spec.version.trim().is_empty() {
            return Err(rule_error("Rule id and version must be non-empty."));
        }
        if spec.requires.is_empty() || spec.requires.iter().any(|r| r.max_age_seconds <= 0) {
            return Err(rule_error(
                "Rule requires at least one evidence key with positive max_age_seconds.",
            ));
        }
        let declared_keys: Vec<&str> = spec.requires.iter().map(|r| r.key.as_str()).collect();
        validate_condition(&spec.when, &declared_keys)?;

        Ok(Self { spec })
    }
}

#[async_trait]
impl DiagnosticRule for YamlRule {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn version(&self) -> &str {
        &self.spec.version
    }

    fn required_evidence_keys(&self) -> Vec<&str> {
        self.spec.requires.iter().map(|r| r.key.as_str()).collect()
    }

    async fn evaluate(
        &self,
        evidence: &[Evidence],
        context: &RuleContext,
    ) -> Result<Vec<Finding>, AppError> {
        let mut evidence_ids = Vec::with_capacity(self.spec.requires.len());
        for req in &self.spec.requires {
            let Some(ev) = latest_evidence(evidence, &req.key) else {
                return Ok(vec![unknown_finding(
                    context,
                    &self.spec.id,
                    &self.spec.version,
                    &format!("Rule '{}' missing required evidence", self.spec.id),
                    &format!("Required evidence key '{}' was absent.", req.key),
                    evidence_ids,
                    "Missing evidence is never treated as healthy.",
                )]);
            };
            let max_age_ms = req.max_age_seconds.saturating_mul(1_000);
            if !is_fresh(ev.observed_at, context.now, max_age_ms) {
                evidence_ids.push(ev.id);
                return Ok(vec![unknown_finding(
                    context,
                    &self.spec.id,
                    &self.spec.version,
                    &format!("Rule '{}' evidence is stale", self.spec.id),
                    &format!(
                        "Evidence key '{}' exceeded its {}-second freshness limit.",
                        req.key, req.max_age_seconds
                    ),
                    evidence_ids,
                    "Refresh observations before evaluating this rule.",
                )]);
            }
            evidence_ids.push(ev.id);
        }

        if !eval_condition(&self.spec.when, evidence) {
            return Ok(Vec::new());
        }

        let mut limitations = self.spec.finding.limitations.clone();
        if self.spec.confidence != Confidence::High && limitations.is_empty() {
            limitations
                .push("Confidence is below High; verify supporting evidence manually.".to_owned());
        }

        Ok(vec![Finding {
            id: FindingId::new(),
            scan_id: context.scan_id,
            rule_id: self.spec.id.clone(),
            rule_version: self.spec.version.clone(),
            title: self.spec.finding.title.clone(),
            summary: self.spec.finding.summary.clone(),
            explanation: format!(
                "Matched declarative rule '{}' v{} against fresh collected evidence.",
                self.spec.id, self.spec.version
            ),
            severity: self.spec.severity,
            confidence: self.spec.confidence,
            status: FindingStatus::Open,
            result: self.spec.result,
            evidence_ids,
            remediation_ids: self.spec.remediation_ids.clone(),
            detected_at: context.now,
            updated_at: context.now,
            deduplication_key: deduplication_key(&self.spec.id, &context.platform_id),
            limitations,
        }])
    }
}

fn validate_condition(cond: &Condition, declared_keys: &[&str]) -> Result<(), AppError> {
    match cond {
        Condition::All { all } => {
            if all.is_empty() {
                return Err(rule_error("'all' condition must not be empty."));
            }
            for item in all {
                validate_condition(item, declared_keys)?;
            }
        }
        Condition::Any { any } => {
            if any.is_empty() {
                return Err(rule_error("'any' condition must not be empty."));
            }
            for item in any {
                validate_condition(item, declared_keys)?;
            }
        }
        Condition::Not { not } => validate_condition(not, declared_keys)?,
        Condition::Leaf(leaf) => {
            if !declared_keys.contains(&leaf.key.as_str()) {
                return Err(rule_error(
                    "Condition references an evidence key not declared in 'requires'.",
                ));
            }
            let has_value_op = leaf.equals.is_some()
                || leaf.not_equals.is_some()
                || leaf.gt.is_some()
                || leaf.gte.is_some()
                || leaf.lt.is_some()
                || leaf.lte.is_some();
            if !has_value_op && leaf.exists.is_none() {
                return Err(rule_error(
                    "Leaf predicate must specify at least one allowlisted operator.",
                ));
            }
            if leaf.exists == Some(false) && has_value_op {
                return Err(rule_error(
                    "Leaf predicate cannot combine 'exists: false' with value comparisons.",
                ));
            }
            for n in [leaf.gt, leaf.gte, leaf.lt, leaf.lte].into_iter().flatten() {
                if !n.is_finite() {
                    return Err(rule_error(
                        "Numeric comparison thresholds must be finite numbers.",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn json_same_type(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (Value::Null, Value::Null)
            | (Value::Bool(_), Value::Bool(_))
            | (Value::Number(_), Value::Number(_))
            | (Value::String(_), Value::String(_))
            | (Value::Array(_), Value::Array(_))
            | (Value::Object(_), Value::Object(_))
    )
}

fn eval_condition(cond: &Condition, evidence: &[Evidence]) -> bool {
    match cond {
        Condition::All { all } => all.iter().all(|c| eval_condition(c, evidence)),
        Condition::Any { any } => any.iter().any(|c| eval_condition(c, evidence)),
        Condition::Not { not } => !eval_condition(not, evidence),
        Condition::Leaf(leaf) => {
            let ev = latest_evidence(evidence, &leaf.key);
            if let Some(expected_exists) = leaf.exists
                && ev.is_some() != expected_exists
            {
                return false;
            }
            let Some(ev) = ev else {
                return leaf.exists == Some(false);
            };
            if let Some(expected) = &leaf.equals
                && &ev.value != expected
            {
                return false;
            }
            if let Some(unexpected) = &leaf.not_equals {
                if !json_same_type(&ev.value, unexpected) || &ev.value == unexpected {
                    return false;
                }
            }
            if let Some(threshold) = leaf.gt
                && ev
                    .value
                    .as_f64()
                    .is_none_or(|v| !v.is_finite() || v <= threshold)
            {
                return false;
            }
            if let Some(threshold) = leaf.gte
                && ev
                    .value
                    .as_f64()
                    .is_none_or(|v| !v.is_finite() || v < threshold)
            {
                return false;
            }
            if let Some(threshold) = leaf.lt
                && ev
                    .value
                    .as_f64()
                    .is_none_or(|v| !v.is_finite() || v >= threshold)
            {
                return false;
            }
            if let Some(threshold) = leaf.lte
                && ev
                    .value
                    .as_f64()
                    .is_none_or(|v| !v.is_finite() || v > threshold)
            {
                return false;
            }
            true
        }
    }
}

fn rule_error(message: &str) -> AppError {
    AppError {
        code: ErrorCode::RuleEvaluationFailed,
        message: message.to_owned(),
        retryable: false,
        user_action: Some("Validate the rule against rules/schemas/rule.schema.json.".to_owned()),
        correlation_id: "ld-rules-yaml".to_owned(),
        details: None,
    }
}
