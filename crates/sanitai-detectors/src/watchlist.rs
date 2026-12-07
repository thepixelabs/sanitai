//! Watchlist and 1Password item-name leak detector.
//!
//! Scans chunks for user-supplied sensitive terms or distinctive item titles,
//! item IDs, and non-generic vault names exported via `op item list --format json`.
//! Uses ASCII case-insensitive overlapping Aho-Corasick matching with alphanumeric
//! word-boundary checks so `"My-Prod-Cert"` matches cleanly without matching
//! substrings inside unrelated words.

use crate::regex_detector::shannon_entropy;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use sanitai_core::{
    chunk::{Chunk, DetectorScratch},
    finding::{
        compute_excerpt, compute_fingerprint, Confidence, ContextClass, Finding, SpanKind,
        TransformChain,
    },
    traits::{Category, Detector},
};
use serde::Deserialize;
use std::collections::HashMap;
use thiserror::Error;

pub const DETECTOR_ID_OP_ITEM_NAME: &str = "onepassword_leaked_item_name";
pub const DETECTOR_ID_WATCHLIST_TERM: &str = "watchlist_term";

#[derive(Debug, Error)]
pub enum WatchlistError {
    #[error("failed to parse 1Password item list JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchlistEntry {
    pub term: String,
    pub label: String,
    pub detector_id: &'static str,
    pub confidence: Confidence,
}

#[derive(Deserialize)]
struct OpVault {
    #[allow(dead_code)]
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct OpItem {
    id: Option<String>,
    title: Option<String>,
    category: Option<String>,
    vault: Option<OpVault>,
}

const GENERIC_VAULT_NAMES: &[&str] = &[
    "private", "personal", "shared", "employee", "work", "built-in", "builtin", "default", "team",
    "family", "archive", "general", "vault", "main", "public",
];

const COMMON_STOP_WORDS: &[&str] = &[
    "login",
    "test",
    "notes",
    "note",
    "home",
    "email",
    "mail",
    "wifi",
    "card",
    "bank",
    "default",
    "admin",
    "root",
    "server",
    "local",
    "config",
    "dev",
    "prod",
    "staging",
    "github",
    "google",
    "apple",
    "aws",
    "stripe",
    "slack",
    "npm",
    "docker",
    "ssh",
    "vpn",
    "api",
    "key",
    "token",
    "secret",
    "password",
    "database",
    "postgres",
    "mysql",
    "redis",
    "mongo",
    "cloud",
    "work",
    "personal",
    "private",
    "shared",
    "account",
    "user",
    "portal",
    "billing",
    "support",
    "service",
    "system",
    "backup",
    "cert",
    "certificate",
    "website",
    "app",
    "client",
    "code",
    "data",
    "files",
    "keys",
    "misc",
    "other",
    "project",
    "scripts",
    "tools",
    "web",
];

fn confidence_rank(c: &Confidence) -> u8 {
    match c {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

fn is_high_signal_op_title(title: &str, category: Option<&str>) -> bool {
    let word_count = title.split_whitespace().count();
    if word_count < 2 || title.len() < 8 {
        return false;
    }
    if let Some(cat) = category {
        let cat_lower = cat.to_ascii_lowercase();
        if matches!(
            cat_lower.as_str(),
            "api_credential"
                | "database"
                | "ssh_key"
                | "server"
                | "password"
                | "software_license"
                | "document"
        ) {
            return true;
        }
    }
    let lower = title.to_ascii_lowercase();
    const HIGH_KEYWORDS: &[&str] = &[
        "cert",
        "certificate",
        "signing",
        "distribution",
        "key",
        "secret",
        "token",
        "password",
        "passphrase",
        "prod",
        "production",
        "root",
        "postgres",
        "mysql",
        "redis",
        "mongo",
        "keystore",
        "p12",
        "pfx",
        "ssh",
        "vault",
        "admin",
        "database",
        "db",
        "api",
    ];
    HIGH_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_op_item_id(id: &str) -> bool {
    id.len() >= 20
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id.bytes().any(|b| b.is_ascii_digit())
        && id.bytes().any(|b| b.is_ascii_lowercase())
}

fn is_distinctive_title(title: &str) -> bool {
    let trimmed = title.trim();
    if trimmed.len() < 4 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.contains(' ') {
        const GENERIC_MULTI_WORD: &[&str] = &[
            "my notes",
            "new item",
            "untitled note",
            "secure note",
            "credit card",
            "bank account",
            "wifi password",
        ];
        return trimmed.len() >= 5 && !GENERIC_MULTI_WORD.contains(&lower.as_str());
    }
    trimmed.len() >= 5 && !COMMON_STOP_WORDS.contains(&lower.as_str())
}

fn is_distinctive_vault(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.len() < 5 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !GENERIC_VAULT_NAMES.contains(&lower.as_str()) && !COMMON_STOP_WORDS.contains(&lower.as_str())
}

pub struct WatchlistDetector {
    entries: Vec<WatchlistEntry>,
    ac: Option<AhoCorasick>,
}

impl WatchlistDetector {
    /// Build a detector from an explicit list of entries (deduplicated
    /// case-insensitively, preferring higher confidence).
    pub fn from_entries(entries: Vec<WatchlistEntry>) -> Self {
        let mut dedup: HashMap<String, usize> = HashMap::new();
        let mut merged: Vec<WatchlistEntry> = Vec::new();

        for mut entry in entries {
            entry.term = entry.term.trim().to_owned();
            if entry.term.is_empty() {
                continue;
            }
            let key = entry.term.to_ascii_lowercase();
            if let Some(&idx) = dedup.get(&key) {
                if confidence_rank(&entry.confidence) > confidence_rank(&merged[idx].confidence) {
                    merged[idx] = entry;
                }
            } else {
                dedup.insert(key, merged.len());
                merged.push(entry);
            }
        }

        let ac = if merged.is_empty() {
            None
        } else {
            let patterns: Vec<&str> = merged.iter().map(|e| e.term.as_str()).collect();
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&patterns)
                    .expect("AhoCorasick watchlist build must succeed"),
            )
        };

        Self {
            entries: merged,
            ac,
        }
    }

    /// Build a detector from newline-separated watchlist terms (ignoring blank
    /// lines and `#` comments).
    pub fn from_plain_text(text: &str) -> Self {
        let entries = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|term| WatchlistEntry {
                term: term.to_owned(),
                label: format!("watchlist:{term}"),
                detector_id: DETECTOR_ID_WATCHLIST_TERM,
                confidence: Confidence::Medium,
            })
            .collect();
        Self::from_entries(entries)
    }

    /// Build a detector from the JSON array output of `op item list --format json`.
    pub fn from_op_items_json(json: &str) -> Result<Self, WatchlistError> {
        let items: Vec<OpItem> = serde_json::from_str(json)?;
        let mut entries = Vec::new();

        for item in items {
            if let Some(ref title) = item.title {
                let t = title.trim();
                if is_distinctive_title(t) {
                    let confidence = if is_high_signal_op_title(t, item.category.as_deref()) {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    entries.push(WatchlistEntry {
                        term: t.to_owned(),
                        label: format!("1password:item:{t}"),
                        detector_id: DETECTOR_ID_OP_ITEM_NAME,
                        confidence,
                    });
                }
            }
            if let Some(ref id) = item.id {
                let id_trim = id.trim();
                if is_op_item_id(id_trim) {
                    entries.push(WatchlistEntry {
                        term: id_trim.to_owned(),
                        label: "1password:item_id".to_owned(),
                        detector_id: DETECTOR_ID_OP_ITEM_NAME,
                        confidence: Confidence::High,
                    });
                }
            }
            if let Some(vault) = item.vault {
                if let Some(vname) = vault.name {
                    let v = vname.trim();
                    if is_distinctive_vault(v) {
                        entries.push(WatchlistEntry {
                            term: v.to_owned(),
                            label: format!("1password:vault:{v}"),
                            detector_id: DETECTOR_ID_OP_ITEM_NAME,
                            confidence: Confidence::Medium,
                        });
                    }
                }
            }
        }

        Ok(Self::from_entries(entries))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[WatchlistEntry] {
        &self.entries
    }
}

fn has_word_boundaries(hay: &str, start: usize, end: usize) -> bool {
    let left_ok = match hay[..start].chars().next_back() {
        Some(c) => !c.is_alphanumeric(),
        None => true,
    };
    let right_ok = match hay[end..].chars().next() {
        Some(c) => !c.is_alphanumeric(),
        None => true,
    };
    left_ok && right_ok
}

impl Detector for WatchlistDetector {
    fn id(&self) -> &'static str {
        "watchlist"
    }

    fn categories(&self) -> &'static [Category] {
        &[Category::Secret]
    }

    fn scan<'c>(&self, chunk: &Chunk<'c>, _scratch: &mut DetectorScratch, out: &mut Vec<Finding>) {
        let Some(ref ac) = self.ac else {
            return;
        };
        let hay = match std::str::from_utf8(chunk.bytes) {
            Ok(s) => s,
            Err(_) => return,
        };

        let mut matched_count = 0usize;
        for mat in ac.find_overlapping_iter(hay) {
            let start = mat.start();
            let end = mat.end();
            if !has_word_boundaries(hay, start, end) {
                continue;
            }
            let entry = &self.entries[mat.pattern().as_usize()];
            let raw = &hay[start..end];
            let fingerprint = compute_fingerprint(
                raw.as_bytes(),
                entry.detector_id,
                chunk.turn_id.0.as_ref(),
                chunk.turn_id.1,
            );
            let excerpt = compute_excerpt(hay, &(start..end), fingerprint);
            out.push(Finding {
                turn_id: chunk.turn_id.clone(),
                detector_id: entry.detector_id,
                byte_range: (chunk.turn_offset + start)..(chunk.turn_offset + end),
                matched_raw: raw.to_owned(),
                transform: TransformChain::default(),
                confidence: entry.confidence.clone(),
                span_kind: SpanKind::Single,
                synthetic: raw.contains("SANITAI_FAKE"),
                role: None,
                category: Category::Secret,
                entropy_score: shannon_entropy(raw),
                context_class: ContextClass::Unclassified,
                fingerprint,
                line_in_file: chunk.line_in_file,
                excerpt,
            });
            matched_count += 1;
        }
        tracing::trace!(
            detector = "watchlist",
            matches = matched_count,
            "scan complete"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::chunk::OffsetMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn mk_chunk<'a>(s: &'a str, turn_offset: usize) -> Chunk<'a> {
        Chunk {
            bytes: s.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset,
            is_message_start: turn_offset == 0,
            turn_id: (Arc::new(PathBuf::from("/tmp/w")), 0),
            line_in_file: Some(42),
        }
    }

    #[test]
    fn parses_op_items_json_and_filters_generic_terms() {
        let json = r#"[
            {
                "id": "ab12cd34ef56gh78ij90kl12mn",
                "title": "Apple Distribution Cert 2026",
                "category": "DOCUMENT",
                "vault": { "id": "v1", "name": "Private" }
            },
            {
                "id": "shortid",
                "title": "GitHub",
                "category": "LOGIN",
                "vault": { "id": "v2", "name": "AcmeCorp-Prod-Certs" }
            },
            {
                "title": "Prod Postgres Root",
                "category": "DATABASE",
                "vault": { "id": "v3", "name": "Personal" }
            },
            {
                "title": "cat",
                "category": "SECURE_NOTE"
            }
        ]"#;

        let det = WatchlistDetector::from_op_items_json(json).expect("valid JSON");
        let terms: Vec<&str> = det.entries().iter().map(|e| e.term.as_str()).collect();
        assert!(terms.contains(&"Apple Distribution Cert 2026"));
        assert!(terms.contains(&"ab12cd34ef56gh78ij90kl12mn"));
        assert!(terms.contains(&"AcmeCorp-Prod-Certs"));
        assert!(terms.contains(&"Prod Postgres Root"));
        // Generic/short entries must be filtered out.
        assert!(!terms.contains(&"Private"));
        assert!(!terms.contains(&"Personal"));
        assert!(!terms.contains(&"GitHub"));
        assert!(!terms.contains(&"cat"));

        let hay = "Run codesign with apple distribution cert 2026 from AcmeCorp-Prod-Certs";
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(hay, 100), &mut scratch, &mut out);
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .all(|f| f.detector_id == DETECTOR_ID_OP_ITEM_NAME));
        assert!(out
            .iter()
            .any(|f| f.matched_raw == "apple distribution cert 2026"
                && f.confidence == Confidence::High
                && f.byte_range.start == 100 + hay.find("apple").expect("pos")));
    }

    #[test]
    fn plain_text_watchlist_respects_word_boundaries_and_comments() {
        let det = WatchlistDetector::from_plain_text(
            "# internal signing certs\n\nMy-Prod-Cert\nProjectPhoenixKey\n",
        );
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();

        // Substring inside another alphanumeric word must NOT fire.
        det.scan(
            &mk_chunk("using notMy-Prod-Cert2 and My-Prod-Cert!", 10),
            &mut scratch,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detector_id, DETECTOR_ID_WATCHLIST_TERM);
        assert_eq!(out[0].matched_raw, "My-Prod-Cert");
        assert_eq!(out[0].byte_range, (10 + 27)..(10 + 39));
    }

    #[test]
    fn invalid_op_json_returns_error() {
        assert!(WatchlistDetector::from_op_items_json("{not valid").is_err());
    }
}
