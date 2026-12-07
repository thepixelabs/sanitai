//! Aho-Corasick keyword pre-filter for the regex detector.
//!
//! Before running expensive regex matching, we ask whether any of a rule's
//! keywords appear in the haystack. If none do, the rule is skipped entirely.
//! This provides O(n) linear scan over the haystack per chunk instead of
//! running O(k) regex passes.
//!
//! The filter returns a `[u64; 8]` bitmask (512 rule slots). Bit N is set iff
//! rule N has at least one keyword match in the haystack.
//! Rules with no keywords (`keywords: None`) are always considered to have
//! matched — their bits are pre-set in `always_fire_mask`.
//!
//! Matching is ASCII case-insensitive and overlapping so title-case or
//! uppercase mentions (`Discord`, `Cloudflare`, `CLOUDFLARE_API_KEY`) and
//! shared/nested keywords (`cloudflare` vs `CLOUDFLARE_API_KEY`, `bot_token`
//! shared by multiple rules) never shadow one another.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use std::collections::HashMap;

/// Maximum number of rules supported by the bitmask. 512 slots = `[u64; 8]`.
pub const MAX_RULES: usize = 512;

/// Bitmask width in 64-bit words.
const MASK_WORDS: usize = MAX_RULES / 64;

pub struct KeywordFilter {
    ac: AhoCorasick,
    /// True when at least one keyword pattern was registered in `ac`.
    has_patterns: bool,
    /// Maps deduplicated AC pattern index → `(start, end)` range in `pattern_rules`.
    pattern_rule_spans: Vec<(u32, u32)>,
    /// Flat list of rule indices referenced by `pattern_rule_spans`.
    pattern_rules: Vec<u16>,
    /// Bitmask of rules that fire unconditionally (no keyword gate).
    always_fire_mask: [u64; MASK_WORDS],
    pub rule_count: usize,
}

impl KeywordFilter {
    /// Build from a slice of `(rule_index, keywords)` pairs.
    /// `keywords` is `None` for rules with no keyword gate.
    pub fn build(rules: &[(usize, Option<&'static [&'static str]>)]) -> Self {
        let mut unique_patterns: Vec<String> = Vec::new();
        let mut pattern_index: HashMap<String, usize> = HashMap::new();
        let mut rules_per_pattern: Vec<Vec<u16>> = Vec::new();
        let mut always_fire_mask = [0u64; MASK_WORDS];

        for (rule_idx, keywords) in rules {
            assert!(
                *rule_idx < MAX_RULES,
                "rule index exceeds MAX_RULES={MAX_RULES}"
            );
            match keywords {
                None => {
                    // No keyword gate — always fires.
                    let bucket = rule_idx / 64;
                    let bit = rule_idx % 64;
                    always_fire_mask[bucket] |= 1u64 << bit;
                }
                Some(kws) => {
                    let rule_u16 = *rule_idx as u16;
                    for kw in kws.iter() {
                        if kw.is_empty() {
                            continue;
                        }
                        let lower = kw.to_ascii_lowercase();
                        if let Some(&pat_idx) = pattern_index.get(&lower) {
                            let list = &mut rules_per_pattern[pat_idx];
                            if !list.contains(&rule_u16) {
                                list.push(rule_u16);
                            }
                        } else {
                            let pat_idx = unique_patterns.len();
                            pattern_index.insert(lower.clone(), pat_idx);
                            unique_patterns.push(lower);
                            rules_per_pattern.push(vec![rule_u16]);
                        }
                    }
                }
            }
        }

        let mut pattern_rule_spans: Vec<(u32, u32)> = Vec::with_capacity(rules_per_pattern.len());
        let mut pattern_rules: Vec<u16> = Vec::new();
        for list in rules_per_pattern {
            let start = pattern_rules.len() as u32;
            pattern_rules.extend(list);
            let end = pattern_rules.len() as u32;
            pattern_rule_spans.push((start, end));
        }

        let has_patterns = !unique_patterns.is_empty();
        // Force DFA for O(1) table lookup per byte even with >100 patterns,
        // falling back to Auto only if a huge external pattern set ever exceeds DFA limits.
        let ac = AhoCorasickBuilder::new()
            .kind(Some(AhoCorasickKind::DFA))
            .ascii_case_insensitive(true)
            .build(&unique_patterns)
            .or_else(|_| {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&unique_patterns)
            })
            .expect("AhoCorasick build must succeed");

        Self {
            ac,
            has_patterns,
            pattern_rule_spans,
            pattern_rules,
            always_fire_mask,
            rule_count: rules.len(),
        }
    }

    /// Scan `hay` and return a bitmask where bit N is set iff rule N can fire.
    /// Zero heap allocation per call.
    #[inline]
    pub fn scan(&self, hay: &str) -> [u64; MASK_WORDS] {
        let mut mask = self.always_fire_mask;
        if !self.has_patterns || hay.is_empty() {
            return mask;
        }
        for mat in self.ac.find_overlapping_iter(hay) {
            let (start, end) = self.pattern_rule_spans[mat.pattern().as_usize()];
            for &rule_idx in &self.pattern_rules[start as usize..end as usize] {
                let idx = rule_idx as usize;
                mask[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        mask
    }

    /// Check if rule `idx` fires given the mask.
    #[inline]
    pub fn rule_fires(mask: &[u64; MASK_WORDS], idx: usize) -> bool {
        idx < MAX_RULES && (mask[idx / 64] & (1u64 << (idx % 64)) != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_insensitive_matching_fires_across_casings() {
        let filter = KeywordFilter::build(&[
            (0, Some(&["discord"])),
            (1, Some(&["cloudflare"])),
            (2, Some(&["twilio"])),
            (3, Some(&["jira"])),
            (4, Some(&["1password"])),
        ]);

        let mask = filter.scan("Using Discord, Cloudflare, Twilio, Jira, and 1Password today");
        for idx in 0..5 {
            assert!(
                KeywordFilter::rule_fires(&mask, idx),
                "expected rule {idx} to fire case-insensitively"
            );
        }
    }

    #[test]
    fn overlapping_and_shared_keywords_never_shadow_each_other() {
        // Rule 0 registers shorter prefix "cloudflare", rule 1 registers longer
        // "CLOUDFLARE_API_KEY", rules 2 & 3 both register "bot_token", rule 4 & 5
        // register "twilio" vs "TWILIO_AUTH_TOKEN".
        let filter = KeywordFilter::build(&[
            (0, Some(&["cloudflare"])),
            (1, Some(&["CLOUDFLARE_API_KEY"])),
            (2, Some(&["bot_token"])),
            (3, Some(&["bot_token"])),
            (4, Some(&["twilio"])),
            (5, Some(&["TWILIO_AUTH_TOKEN"])),
        ]);

        let mask_cf = filter.scan("CLOUDFLARE_API_KEY=abc");
        assert!(KeywordFilter::rule_fires(&mask_cf, 0));
        assert!(KeywordFilter::rule_fires(&mask_cf, 1));

        let mask_bot = filter.scan("BOT_TOKEN=xyz");
        assert!(KeywordFilter::rule_fires(&mask_bot, 2));
        assert!(KeywordFilter::rule_fires(&mask_bot, 3));

        let mask_tw = filter.scan("twilio_auth_token=123");
        assert!(KeywordFilter::rule_fires(&mask_tw, 4));
        assert!(KeywordFilter::rule_fires(&mask_tw, 5));
    }

    #[test]
    fn supports_rule_indices_up_to_511() {
        let filter = KeywordFilter::build(&[
            (0, Some(&["alpha"])),
            (260, Some(&["beta"])),
            (510, None),
            (511, Some(&["omega"])),
        ]);
        let mask = filter.scan("BETA and OMEGA");
        assert!(!KeywordFilter::rule_fires(&mask, 0));
        assert!(KeywordFilter::rule_fires(&mask, 260));
        assert!(KeywordFilter::rule_fires(&mask, 510));
        assert!(KeywordFilter::rule_fires(&mask, 511));
        assert!(!KeywordFilter::rule_fires(&mask, 512));
    }
}
