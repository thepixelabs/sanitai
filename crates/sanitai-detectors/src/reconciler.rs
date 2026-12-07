//! Overlapping-span reconciler for per-turn findings.
//!
//! When multiple detectors match overlapping byte ranges in the same turn
//! (for example, `generic_password_assignment` matching `api_key=sk_live_...`
//! while `stripe_live_secret_key` matches `sk_live_...`, or overlapping chunk
//! windows reporting the same secret twice), [`SpanReconciler`] resolves the
//! collision deterministically by preferring:
//! 1. Specific rules over generic rules (`generic_password_assignment`,
//!    `natural_language_password`).
//! 2. Higher confidence (`High > Medium > Low`).
//! 3. Longer matched span (e.g. a full PEM block over an inner fragment).
//! 4. Direct (non-transformed) matches over transformed matches.

use sanitai_core::{
    finding::{Confidence, Finding, SpanKind},
    traits::Reconciler,
};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::ops::Range;

#[derive(Debug, Default, Clone, Copy)]
pub struct SpanReconciler;

impl SpanReconciler {
    pub fn new() -> Self {
        Self
    }
}

fn is_generic_detector(id: &str) -> bool {
    matches!(
        id,
        "generic_password_assignment" | "natural_language_password"
    )
}

fn confidence_rank(c: &Confidence) -> u8 {
    match c {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

fn span_len(r: &Range<usize>) -> usize {
    r.end.saturating_sub(r.start)
}

fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    if a.start == a.end && b.start == b.end {
        return a.start == b.start;
    }
    a.start < b.end && b.start < a.end
}

/// Higher priority sorts FIRST (Ordering::Less).
fn priority_cmp(a: &Finding, b: &Finding) -> Ordering {
    // 1. Specific over generic.
    let a_spec = !is_generic_detector(a.detector_id);
    let b_spec = !is_generic_detector(b.detector_id);
    if a_spec != b_spec {
        return b_spec.cmp(&a_spec);
    }
    // 2. Higher confidence first.
    let conf_ord = confidence_rank(&b.confidence).cmp(&confidence_rank(&a.confidence));
    if conf_ord != Ordering::Equal {
        return conf_ord;
    }
    // 3. Longer byte range first.
    let len_ord = span_len(&b.byte_range).cmp(&span_len(&a.byte_range));
    if len_ord != Ordering::Equal {
        return len_ord;
    }
    // 4. Direct over transformed.
    let direct_ord = b.transform.is_empty().cmp(&a.transform.is_empty());
    if direct_ord != Ordering::Equal {
        return direct_ord;
    }
    // 5. Deterministic tie-break by start offset and detector id.
    a.byte_range
        .start
        .cmp(&b.byte_range.start)
        .then_with(|| a.detector_id.cmp(b.detector_id))
}

/// Decide whether an incoming `candidate` conflicts with an already-accepted
/// `kept` finding.
fn conflicts(kept: &Finding, candidate: &Finding) -> bool {
    if kept.turn_id != candidate.turn_id {
        return false;
    }
    if !ranges_overlap(&kept.byte_range, &candidate.byte_range) {
        return false;
    }
    // Exact duplicate (same detector + raw bytes at overlapping span).
    if kept.detector_id == candidate.detector_id && kept.matched_raw == candidate.matched_raw {
        return true;
    }
    // Two distinct specific secrets decoded from the SAME outer encoded token
    // (e.g. one base64 blob containing both an AWS key and a GitHub PAT) share
    // the source token's byte_range — keep both unless one's decoded text
    // overlaps/contains the other or one is generic.
    if !kept.transform.is_empty()
        && !candidate.transform.is_empty()
        && kept.byte_range == candidate.byte_range
        && !is_generic_detector(kept.detector_id)
        && !is_generic_detector(candidate.detector_id)
        && !kept.matched_raw.contains(&candidate.matched_raw)
        && !candidate.matched_raw.contains(&kept.matched_raw)
    {
        return false;
    }
    true
}

impl Reconciler for SpanReconciler {
    fn reconcile(&self, _message_span: Range<usize>, findings: Vec<Finding>) -> Vec<Finding> {
        if findings.len() <= 1 {
            return findings;
        }

        let mut single: Vec<Finding> = Vec::with_capacity(findings.len());
        let mut cross_turn: Vec<Finding> = Vec::new();
        for f in findings {
            match f.span_kind {
                SpanKind::Single => single.push(f),
                SpanKind::CrossTurn { .. } => cross_turn.push(f),
            }
        }

        single.sort_by(priority_cmp);
        let mut accepted: Vec<Finding> = Vec::with_capacity(single.len());
        for cand in single {
            if accepted.iter().any(|kept| conflicts(kept, &cand)) {
                continue;
            }
            accepted.push(cand);
        }

        // Deduplicate cross-turn findings without colliding against Single byte_ranges
        // (cross-turn byte_ranges are relative to the reassembled join buffer).
        let mut seen_cross: HashSet<(&'static str, String, usize)> = HashSet::new();
        for f in cross_turn {
            let key = (f.detector_id, f.matched_raw.clone(), f.turn_id.1);
            if seen_cross.insert(key) {
                accepted.push(f);
            }
        }

        accepted.sort_by(|a, b| {
            a.byte_range
                .start
                .cmp(&b.byte_range.start)
                .then_with(|| a.byte_range.end.cmp(&b.byte_range.end))
                .then_with(|| a.detector_id.cmp(b.detector_id))
        });
        accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::{
        finding::{compute_fingerprint, ContextClass, Transform, TransformChain},
        traits::Category,
    };
    use std::path::PathBuf;
    use std::sync::Arc;

    fn mk_finding(
        detector_id: &'static str,
        range: Range<usize>,
        raw: &str,
        confidence: Confidence,
        transform: TransformChain,
    ) -> Finding {
        let path = PathBuf::from("/tmp/r");
        let fp = compute_fingerprint(raw.as_bytes(), detector_id, &path, 0);
        Finding {
            turn_id: (Arc::new(path), 0),
            detector_id,
            byte_range: range,
            matched_raw: raw.to_owned(),
            transform,
            confidence,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Secret,
            entropy_score: 4.2,
            context_class: ContextClass::Unclassified,
            fingerprint: fp,
            line_in_file: None,
            excerpt: String::new(),
        }
    }

    #[test]
    fn specific_rule_beats_generic_password_assignment() {
        let rec = SpanReconciler::new();
        let generic = mk_finding(
            "generic_password_assignment",
            0..40,
            concat!("api_key=", "sk_live", "_1234567890abcdefghijklmn"),
            Confidence::Medium,
            TransformChain::default(),
        );
        let stripe = mk_finding(
            "stripe_live_secret_key",
            8..40,
            concat!("sk_live", "_1234567890abcdefghijklmn"),
            Confidence::High,
            TransformChain::default(),
        );
        let out = rec.reconcile(0..50, vec![generic, stripe]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detector_id, "stripe_live_secret_key");
    }

    #[test]
    fn higher_confidence_beats_lower_confidence() {
        let rec = SpanReconciler::new();
        let med = mk_finding(
            "jwt",
            0..50,
            "eyJ...",
            Confidence::Medium,
            TransformChain::default(),
        );
        let high = mk_finding(
            "http_auth_bearer",
            0..50,
            "eyJ...",
            Confidence::High,
            TransformChain::default(),
        );
        let out = rec.reconcile(0..60, vec![med, high]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detector_id, "http_auth_bearer");
    }

    #[test]
    fn longer_span_beats_inner_fragment_at_same_confidence() {
        let rec = SpanReconciler::new();
        let pem = mk_finding(
            "private_key_pem",
            0..200,
            "-----BEGIN RSA PRIVATE KEY-----...",
            Confidence::High,
            TransformChain::default(),
        );
        let inner = mk_finding(
            "some_provider_key",
            60..100,
            "innerfragment",
            Confidence::High,
            TransformChain::default(),
        );
        let out = rec.reconcile(0..220, vec![inner, pem]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detector_id, "private_key_pem");
    }

    #[test]
    fn non_overlapping_findings_are_preserved_and_sorted() {
        let rec = SpanReconciler::new();
        let f2 = mk_finding(
            "github_pat_classic",
            50..90,
            "ghp_xxxx",
            Confidence::High,
            TransformChain::default(),
        );
        let f1 = mk_finding(
            "aws_access_key_id",
            5..25,
            "AKIA1234",
            Confidence::High,
            TransformChain::default(),
        );
        let out = rec.reconcile(0..100, vec![f2, f1]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].detector_id, "aws_access_key_id");
        assert_eq!(out[1].detector_id, "github_pat_classic");
    }

    #[test]
    fn distinct_secrets_inside_same_base64_blob_are_both_kept() {
        let rec = SpanReconciler::new();
        let aws = mk_finding(
            "aws_access_key_id",
            10..90,
            "AKIAJ5Q3Z7MX4PB2LQ9K",
            Confidence::High,
            TransformChain(vec![Transform::Base64]),
        );
        let gh = mk_finding(
            "github_pat_classic",
            10..90,
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            Confidence::High,
            TransformChain(vec![Transform::Base64]),
        );
        let out = rec.reconcile(0..100, vec![aws, gh]);
        assert_eq!(out.len(), 2);
    }
}
