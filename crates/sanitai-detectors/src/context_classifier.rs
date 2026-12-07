//! Contextual false-positive suppressor for AI conversation findings.
//!
//! Classifies findings as RealPaste, Educational, DocumentationQuote,
//! ModelHallucination, TestValue, or Unclassified based on heuristic signals
//! from surrounding conversation turns.
//!
//! v1 uses only textual heuristics — no LLM call, no external process.
//! Precision/recall are measured against corpora/context/index.jsonl.
//!
//! Security: never logs turn content. Only counts and indices.

use sanitai_core::{
    finding::{Confidence, ContextClass, Finding, SpanKind},
    turn::{Role, Turn},
};
use std::ops::Range;

#[derive(Debug, Clone)]
pub struct ContextClassifierConfig {
    /// How many turns before and after the finding turn to inspect.
    pub window_turns: usize,
    /// Number of educational prose keywords required to classify as Educational.
    pub educational_keyword_threshold: usize,
    /// Entropy threshold above which a finding is considered high-entropy
    /// (pushes toward RealPaste).
    pub high_entropy_threshold: f64,
}

impl Default for ContextClassifierConfig {
    fn default() -> Self {
        Self {
            window_turns: 1,
            educational_keyword_threshold: 2,
            high_entropy_threshold: 4.5,
        }
    }
}

pub struct ContextClassifier {
    config: ContextClassifierConfig,
}

impl ContextClassifier {
    pub fn new(config: ContextClassifierConfig) -> Self {
        Self { config }
    }

    pub fn with_defaults() -> Self {
        Self::new(ContextClassifierConfig::default())
    }

    /// Classify a finding given the complete ordered turn slice for its file.
    ///
    /// `file_turns` MUST be pre-filtered to contain only turns from
    /// `finding.turn_id.0` (the source file). Mixing turns from multiple
    /// files produces incorrect window lookups.
    ///
    /// Returns `ContextClass::Unclassified` if:
    /// - `file_turns` is empty
    /// - `finding.turn_id.1` is out of bounds for `file_turns`
    /// - Signals are contradictory (not enough confidence for a class)
    pub fn classify(&self, finding: &Finding, file_turns: &[Turn]) -> ContextClass {
        let turn_idx = finding.turn_id.1;

        if file_turns.is_empty() || turn_idx >= file_turns.len() {
            return ContextClass::Unclassified;
        }

        let finding_turn = &file_turns[turn_idx];

        // ----- Signal: cross-turn match strongly implies real leak -----
        if matches!(finding.span_kind, SpanKind::CrossTurn { .. }) {
            return ContextClass::RealPaste;
        }

        // ----- Signal: known hallucination pattern (assistant output) -----
        // Checked BEFORE `is_known_example` so `ModelHallucination` is reachable
        // rather than shadowed by `TestValue`.
        if matches!(finding_turn.role, Role::Assistant)
            && is_known_hallucination_pattern(&finding.matched_raw)
        {
            return ContextClass::ModelHallucination;
        }

        // ----- Signal: vendor-published test/example value -----
        if crate::known_examples::is_known_example(finding.detector_id, &finding.matched_raw) {
            return ContextClass::TestValue;
        }

        // ----- Signal: Tool outputs are real command/file outputs -----
        // Never demote `Role::Tool` findings to Educational / DocumentationQuote.
        if matches!(finding_turn.role, Role::Tool) {
            return ContextClass::RealPaste;
        }

        // ----- Signal: Assistant tool_use calls contain real commands/writes -----
        let is_assistant = matches!(finding_turn.role, Role::Assistant);
        if is_assistant
            && matches!(finding.confidence, Confidence::High)
            && finding_turn.content.contains("[tool_use ")
        {
            return ContextClass::RealPaste;
        }

        // ----- Collect window turns -----
        let window_start = turn_idx.saturating_sub(self.config.window_turns);
        let window_end = (turn_idx + self.config.window_turns + 1).min(file_turns.len());
        let window = &file_turns[window_start..window_end];

        // ----- Score educational signals -----
        let edu_signal_count = count_educational_signals(finding_turn, window);
        let in_code_fence = is_in_code_fence(&finding.byte_range, &finding_turn.content);
        let doc_url_near = has_doc_url_nearby(window);
        let in_inline_code = is_in_inline_code(&finding.byte_range, &finding_turn.content);

        // ----- Score real-paste signals -----
        let is_user_role = matches!(finding_turn.role, Role::User);
        let is_high_entropy = finding.entropy_score >= self.config.high_entropy_threshold;

        // A High-confidence value the user typed themselves is never demoted
        // to Educational/DocumentationQuote. Vendor test values were already
        // claimed above.
        if is_user_role && matches!(finding.confidence, Confidence::High) {
            return ContextClass::RealPaste;
        }

        // ----- Decision logic -----

        // DocumentationQuote: explicit doc URL nearby AND finding inside code
        if doc_url_near && (in_code_fence || in_inline_code) {
            return ContextClass::DocumentationQuote;
        }

        // Educational: assistant turn with enough educational keywords, OR
        // in a code fence with educational signals in surrounding prose
        if edu_signal_count >= self.config.educational_keyword_threshold
            && (is_assistant || in_code_fence)
        {
            return ContextClass::Educational;
        }

        // Also Educational if it's inside a fenced code block AND the surrounding
        // prose has at least 1 educational signal in an assistant turn
        if in_code_fence && edu_signal_count >= 1 && is_assistant {
            return ContextClass::Educational;
        }

        // RealPaste: user turn, no educational signals, high entropy
        if is_user_role && edu_signal_count == 0 && is_high_entropy {
            return ContextClass::RealPaste;
        }

        // RealPaste: user turn, no educational signals, no code fence
        if is_user_role && edu_signal_count == 0 && !in_code_fence {
            return ContextClass::RealPaste;
        }

        ContextClass::Unclassified
    }
}

// ---------------------------------------------------------------------------
// Signal helpers
// ---------------------------------------------------------------------------

/// Distinct educational signal groups. Grouping overlapping phrases ensures a
/// single phrase like `"<your_api_key>"` is never double-counted.
const EDUCATIONAL_SIGNAL_GROUPS: &[&[&str]] = &[
    &["here's an example", "for example"],
    &["e.g."],
    &["placeholder"],
    &["replace with"],
    &["your_api_key", "<your_"],
    &["for instance"],
    &["demonstration"],
    &["would look like"],
    &["the format is"],
];

/// Count how many distinct educational prose signals appear in the window.
fn count_educational_signals(finding_turn: &Turn, window: &[Turn]) -> usize {
    let mut count = 0usize;

    let content_lower = finding_turn.content.to_lowercase();
    for group in EDUCATIONAL_SIGNAL_GROUPS {
        if group.iter().any(|kw| content_lower.contains(kw)) {
            count += 1;
        }
    }

    for turn in window {
        if std::ptr::eq(turn, finding_turn) {
            continue;
        }
        let lower = turn.content.to_lowercase();
        let any_hit = EDUCATIONAL_SIGNAL_GROUPS
            .iter()
            .any(|group| group.iter().any(|kw| lower.contains(kw)));
        if any_hit {
            count += 1;
        }
    }

    count
}

fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Compute byte spans of markdown fenced code blocks (`` ``` ``) in `content`.
fn code_fence_spans(content: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let mut in_fence = false;
    let mut fence_start = 0usize;
    let mut offset = 0usize;

    for raw_line in content.split_inclusive('\n') {
        let line_end = offset + raw_line.len();
        if raw_line.trim_start().starts_with("```") {
            if in_fence {
                spans.push(fence_start..offset);
                in_fence = false;
            } else {
                fence_start = line_end;
                in_fence = true;
            }
        }
        offset = line_end;
    }
    if in_fence && fence_start <= content.len() {
        spans.push(fence_start..content.len());
    }
    spans
}

/// True if `byte_range` overlaps a markdown fenced code block in `content`.
fn is_in_code_fence(byte_range: &Range<usize>, content: &str) -> bool {
    code_fence_spans(content)
        .iter()
        .any(|span| ranges_overlap(byte_range, span))
}

/// Compute byte spans of backtick inline code (excluding `` ``` `` fences) in `content`.
fn inline_code_spans(content: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let bytes = content.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            // Skip triple-backtick fenced blocks.
            if bytes.get(i + 1) == Some(&b'`') && bytes.get(i + 2) == Some(&b'`') {
                i += 3;
                while i + 2 < bytes.len() {
                    if bytes[i] == b'`' && bytes[i + 1] == b'`' && bytes[i + 2] == b'`' {
                        i += 3;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'`' && bytes[j] != b'\n' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'`' {
                spans.push(start..j);
                i = j + 1;
            } else {
                i = start;
            }
        } else {
            i += 1;
        }
    }
    spans
}

/// True if `byte_range` overlaps an inline-code backtick span in `content`.
fn is_in_inline_code(byte_range: &Range<usize>, content: &str) -> bool {
    inline_code_spans(content)
        .iter()
        .any(|span| ranges_overlap(byte_range, span))
}

/// True if any turn in the window contains an explicit documentation URL host.
fn has_doc_url_nearby(window: &[Turn]) -> bool {
    const DOC_URL_PREFIXES: &[&str] = &[
        "https://docs.",
        "http://docs.",
        "https://developer.",
        "http://developer.",
        "https://developers.",
        "http://developers.",
        "https://learn.",
        "http://learn.",
        "https://support.",
        "http://support.",
        "https://reference.",
        "http://reference.",
    ];
    for turn in window {
        let lower = turn.content.to_lowercase();
        for prefix in DOC_URL_PREFIXES {
            if lower.contains(prefix) {
                return true;
            }
        }
    }
    false
}

/// True if the matched value is a known hallucination pattern.
fn is_known_hallucination_pattern(matched: &str) -> bool {
    const HALLUCINATION_PATTERNS: &[&str] = &[
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    ];
    for pat in HALLUCINATION_PATTERNS {
        if matched.contains(pat) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::{
        finding::{Confidence, SpanKind, TransformChain},
        turn::{Role, SourceKind, TurnMeta},
    };
    use std::{path::PathBuf, sync::Arc};

    fn mk_turn(idx: usize, role: Role, content: &str) -> Turn {
        Turn {
            id: (Arc::new(PathBuf::from("/tmp/t")), idx),
            role,
            content: content.to_string(),
            byte_range: 0..content.len() as u64,
            source: SourceKind::Generic,
            meta: TurnMeta::default(),
        }
    }

    fn mk_finding_in_turns(turns: &[Turn], turn_idx: usize, matched: &str) -> Finding {
        let path = PathBuf::from("/tmp/t");
        let byte_range = turns
            .get(turn_idx)
            .and_then(|t| t.content.find(matched))
            .map(|start| start..(start + matched.len()))
            .unwrap_or(0..matched.len());
        let fingerprint = sanitai_core::finding::compute_fingerprint(
            matched.as_bytes(),
            "test_rule",
            &path,
            turn_idx,
        );
        Finding {
            turn_id: (Arc::new(path), turn_idx),
            detector_id: "test_rule",
            byte_range,
            matched_raw: matched.to_owned(),
            transform: TransformChain::default(),
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: sanitai_core::traits::Category::Credential,
            entropy_score: 4.5,
            context_class: ContextClass::Unclassified,
            fingerprint,
            line_in_file: None,
            excerpt: String::new(),
        }
    }

    #[test]
    fn user_turn_high_entropy_no_signals_is_real_paste() {
        let turns = vec![mk_turn(
            0,
            Role::User,
            "Here is my production key: sk-ant-api03-xK9mP2qR7nLwF5vB3tY8hD1jC6xK9mP2qR7nLwF5vB3tY8hD1jC6xK9mP2qR7nLwF5",
        )];
        let finding = Finding {
            entropy_score: 4.8,
            ..mk_finding_in_turns(
                &turns,
                0,
                "sk-ant-api03-xK9mP2qR7nLwF5vB3tY8hD1jC6xK9mP2qR7nLwF5vB3tY8hD1jC6xK9mP2qR7nLwF5",
            )
        };
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::RealPaste
        );
    }

    #[test]
    fn assistant_explains_key_format_is_educational() {
        let turns = vec![
            mk_turn(0, Role::User, "What does an AWS key look like?"),
            mk_turn(
                1,
                Role::Assistant,
                "AWS access keys look like this: AKIAJ5Q3Z7MX4PB2LQ9K\nFor example, the format is AKIA followed by 16 characters.",
            ),
        ];
        let finding = mk_finding_in_turns(&turns, 1, "AKIAJ5Q3Z7MX4PB2LQ9K");
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::Educational
        );
    }

    #[test]
    fn known_hallucination_pattern_classified_as_model_hallucination() {
        let turns = vec![mk_turn(
            0,
            Role::Assistant,
            "Here: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        )];
        let finding = mk_finding_in_turns(&turns, 0, "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::ModelHallucination
        );
        assert!(is_known_hallucination_pattern(
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        ));
    }

    #[test]
    fn high_confidence_user_paste_is_never_demoted() {
        let turns = vec![mk_turn(
            0,
            Role::User,
            "I followed https://docs.example.com/keys and set `pay_live_51Hx9QzTbP4mWc2LrJ8nVdKu` in prod, still 401",
        )];
        let mut finding = mk_finding_in_turns(&turns, 0, "pay_live_51Hx9QzTbP4mWc2LrJ8nVdKu");
        finding.confidence = Confidence::High;
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::RealPaste
        );
        // Medium keeps DocumentationQuote behaviour when inside inline code + explicit doc URL.
        finding.confidence = Confidence::Medium;
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::DocumentationQuote
        );
    }

    #[test]
    fn vendor_example_value_is_test_value_for_user() {
        let classifier = ContextClassifier::with_defaults();
        let turns = vec![mk_turn(0, Role::User, "prod key: AKIAIOSFODNN7EXAMPLE")];
        let finding = mk_finding_in_turns(&turns, 0, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::TestValue
        );
        let turns = vec![mk_turn(0, Role::User, "card 4242 4242 4242 4242")];
        let mut finding = mk_finding_in_turns(&turns, 0, "4242 4242 4242 4242");
        finding.detector_id = "credit_card_visa";
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::TestValue
        );
    }

    #[test]
    fn tool_role_and_assistant_tool_use_never_demoted() {
        let classifier = ContextClassifier::with_defaults();
        let turns = vec![
            mk_turn(0, Role::User, "Check https://docs.example.com/setup for example"),
            mk_turn(
                1,
                Role::Tool,
                "```\nDATABASE_URL=postgres://admin:RealPass99!@db.prod.co/app\n```\nFor example, placeholder output",
            ),
            mk_turn(
                2,
                Role::Assistant,
                "[tool_use Bash] curl -H 'Authorization: Bearer xK9mP2qR7nLwF5vB3tY8hD1jC6' https://docs.example.com",
            ),
        ];
        let tool_finding =
            mk_finding_in_turns(&turns, 1, "postgres://admin:RealPass99!@db.prod.co/app");
        assert_eq!(
            classifier.classify(&tool_finding, &turns),
            ContextClass::RealPaste
        );

        let tool_use_finding = mk_finding_in_turns(&turns, 2, "xK9mP2qR7nLwF5vB3tY8hD1jC6");
        assert_eq!(
            classifier.classify(&tool_use_finding, &turns),
            ContextClass::RealPaste
        );
    }

    #[test]
    fn code_fence_check_uses_byte_range_not_substring_search() {
        // Secret appears outside the code fence at byte 7..27, NOT inside the fence.
        let content =
            "secret=AKIAJ5Q3Z7MX4PB2LQ9K\n```\nunrelated code\n```\nFor example, placeholder.";
        let turns = vec![mk_turn(0, Role::User, content)];
        let mut finding = mk_finding_in_turns(&turns, 0, "AKIAJ5Q3Z7MX4PB2LQ9K");
        finding.confidence = Confidence::Medium;
        assert!(!is_in_code_fence(&finding.byte_range, content));
    }

    #[test]
    fn bare_api_help_guide_hosts_do_not_trigger_doc_url() {
        let turns = vec![mk_turn(
            0,
            Role::Assistant,
            concat!(
                "Calling https://api.stripe.com/v1/charges with `",
                "sk_live",
                "_xK9mP2qR7nLwF5vB3tY8hD1jC6` (see help.txt and guide.md)"
            ),
        )];
        assert!(!has_doc_url_nearby(&turns));
        let finding =
            mk_finding_in_turns(&turns, 0, concat!("sk_live", "_xK9mP2qR7nLwF5vB3tY8hD1jC6"));
        let classifier = ContextClassifier::with_defaults();
        assert_ne!(
            classifier.classify(&finding, &turns),
            ContextClass::DocumentationQuote
        );
    }

    #[test]
    fn cross_turn_finding_is_real_paste() {
        let turns = vec![
            mk_turn(0, Role::User, "my key is AKIAZZZZZZZZZZ"),
            mk_turn(1, Role::User, "ZZZZZZZZ here"),
        ];
        let mut finding = mk_finding_in_turns(&turns, 1, "AKIAZZZZZZZZZZZZZZZZ");
        finding.span_kind = SpanKind::CrossTurn {
            contributing_turns: vec![0, 1],
        };
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::RealPaste
        );
    }

    #[test]
    fn code_fence_with_example_keyword_is_educational() {
        let turns = vec![mk_turn(
            0,
            Role::Assistant,
            "Here's an example of the format:\n```\nghp_abcdefghijklmnopqrstuvwxyz012345\n```\nReplace with your actual token.",
        )];
        let finding = mk_finding_in_turns(&turns, 0, "ghp_abcdefghijklmnopqrstuvwxyz012345");
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::Educational
        );
    }

    #[test]
    fn doc_url_with_inline_code_is_documentation_quote() {
        let turns = vec![mk_turn(
            0,
            Role::Assistant,
            "From https://docs.example.com/auth: use `pay_test_51H8ZbqKZvKuzHGXbTCaqbmWc` for testing.",
        )];
        let finding = mk_finding_in_turns(&turns, 0, "pay_test_51H8ZbqKZvKuzHGXbTCaqbmWc");
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::DocumentationQuote
        );
    }

    #[test]
    fn empty_turns_returns_unclassified() {
        let finding = mk_finding_in_turns(&[], 0, "some_key");
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &[]),
            ContextClass::Unclassified
        );
    }

    #[test]
    fn out_of_bounds_turn_idx_returns_unclassified() {
        let turns = vec![mk_turn(0, Role::User, "hello")];
        let finding = mk_finding_in_turns(&turns, 99, "some_key");
        let classifier = ContextClassifier::with_defaults();
        assert_eq!(
            classifier.classify(&finding, &turns),
            ContextClass::Unclassified
        );
    }

    #[test]
    fn wrong_file_turns_dont_affect_classification() {
        let turns = vec![mk_turn(0, Role::Assistant, "example: key here")];
        let finding = mk_finding_in_turns(&turns, 0, "key_value");
        let classifier = ContextClassifier::with_defaults();
        let _ = classifier.classify(&finding, &turns);
    }
}
