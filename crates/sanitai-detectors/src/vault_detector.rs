//! Zero-disk in-memory password-manager vault matcher.
//!
//! Wraps [`VaultEntry`] values in `ZeroizeOnDrop` memory and builds two
//! Aho-Corasick automata:
//! 1. Case-sensitive exact matcher for secrets (passwords, cards with digit-only
//!    and space/dash variants, API keys, private keys, TOTP seeds).
//! 2. Case-insensitive word-boundary matcher for distinctive item names.
//!
//! NEVER logs any secret value or `matched_raw`.

use crate::regex_detector::{register_rule_metadata, shannon_entropy};
use crate::vault_parser::{
    digits_only, parse_vault_bytes, ParsedVault, VaultEntry, VaultError, VaultFormat,
    VaultSecretKind,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use sanitai_core::{
    chunk::{Chunk, DetectorScratch},
    finding::{
        compute_excerpt, compute_fingerprint, Confidence, ContextClass, Finding, SpanKind,
        TransformChain,
    },
    traits::{Category, Detector},
};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Once;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DETECTOR_ID_VAULT_PASSWORD: &str = "vault_password_match";
pub const DETECTOR_ID_VAULT_CARD: &str = "vault_card_match";
pub const DETECTOR_ID_VAULT_KEY: &str = "vault_key_match";
pub const DETECTOR_ID_VAULT_ITEM_NAME: &str = "vault_item_name_match";

const SHORT_SECRET_BOUNDARY_THRESHOLD: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStats {
    pub format: VaultFormat,
    pub item_count: usize,
    pub secret_count: usize,
    pub name_count: usize,
}

fn register_vault_rule_metadata() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        register_rule_metadata(
            DETECTOR_ID_VAULT_PASSWORD,
            "Vault Password Match",
            "Exact match against a password loaded from the password-manager vault",
        );
        register_rule_metadata(
            DETECTOR_ID_VAULT_CARD,
            "Vault Payment Card Match",
            "Exact match against a payment card number loaded from the password-manager vault",
        );
        register_rule_metadata(
            DETECTOR_ID_VAULT_KEY,
            "Vault Key / Secret Match",
            "Exact match against an API key, private key, TOTP seed, or secret from the vault",
        );
        register_rule_metadata(
            DETECTOR_ID_VAULT_ITEM_NAME,
            "Vault Item Name Match",
            "Distinctive item or vault name loaded from the password-manager vault",
        );
    });
}

fn kind_metadata(kind: VaultSecretKind) -> (&'static str, Category, Confidence) {
    match kind {
        VaultSecretKind::Password => (
            DETECTOR_ID_VAULT_PASSWORD,
            Category::Credential,
            Confidence::High,
        ),
        VaultSecretKind::CreditCard => (DETECTOR_ID_VAULT_CARD, Category::Pci, Confidence::High),
        VaultSecretKind::ApiKey
        | VaultSecretKind::PrivateKey
        | VaultSecretKind::TotpSecret
        | VaultSecretKind::NoteSecret => {
            (DETECTOR_ID_VAULT_KEY, Category::Secret, Confidence::High)
        }
        VaultSecretKind::ItemName => (
            DETECTOR_ID_VAULT_ITEM_NAME,
            Category::Secret,
            Confidence::Medium,
        ),
    }
}

pub(crate) fn safe_item_label(entry: &VaultEntry) -> String {
    let title = entry.item_title.trim();
    let field = entry.field_name.trim();
    let title_safe = !title.is_empty()
        && (entry.kind == VaultSecretKind::ItemName || !title.contains(&entry.value));
    let safe_title = if title_safe { title } else { "vault item" };
    if field.is_empty() || field == "item_name" || field.eq_ignore_ascii_case(safe_title) {
        safe_title.to_owned()
    } else {
        format!("{safe_title} · {field}")
    }
}

fn format_card_groups(digits: &str, sep: char) -> String {
    let mut out = String::with_capacity(digits.len() + 4);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

fn card_variants(raw: &str) -> Vec<Zeroizing<String>> {
    let digits = digits_only(raw);
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut variants = Vec::new();
    let mut add = |s: String| {
        if !s.is_empty() && seen.insert(Sha256::digest(s.as_bytes()).into()) {
            variants.push(Zeroizing::new(s));
        }
    };
    add(digits.clone());
    add(format_card_groups(&digits, ' '));
    add(format_card_groups(&digits, '-'));
    if digits.len() == 15 {
        add(format!(
            "{} {} {}",
            &digits[..4],
            &digits[4..10],
            &digits[10..]
        ));
        add(format!(
            "{}-{}-{}",
            &digits[..4],
            &digits[4..10],
            &digits[10..]
        ));
    }
    add(raw.trim().to_owned());
    variants
}

fn build_automaton(
    patterns: &[Zeroizing<String>],
    ci: bool,
) -> Result<Option<AhoCorasick>, VaultError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let refs: Vec<&str> = patterns.iter().map(|s| s.as_str()).collect();
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(ci)
        .match_kind(MatchKind::Standard)
        .build(&refs)
        .map(Some)
        .map_err(|e| VaultError::Parse(format!("automaton build failed: {e}")))
}

/// In-memory vault detector backed by zeroized [`VaultEntry`] storage.
/// Intentionally does NOT implement `Debug` or `Display`.
#[derive(ZeroizeOnDrop)]
pub struct VaultDetector {
    entries: Vec<VaultEntry>,
    #[zeroize(skip)]
    secret_ac: Option<AhoCorasick>,
    #[zeroize(skip)]
    secret_kinds: Vec<VaultSecretKind>,
    #[zeroize(skip)]
    name_ac: Option<AhoCorasick>,
    #[zeroize(skip)]
    label_by_digest: HashMap<[u8; 32], String>,
    #[zeroize(skip)]
    stats: VaultStats,
}

impl VaultDetector {
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, VaultStats), VaultError> {
        Self::from_parsed(parse_vault_bytes(bytes)?)
    }

    pub fn from_parsed(parsed: ParsedVault) -> Result<(Self, VaultStats), VaultError> {
        register_vault_rule_metadata();
        let mut secret_pats: Vec<Zeroizing<String>> = Vec::new();
        let mut secret_kinds: Vec<VaultSecretKind> = Vec::new();
        let mut name_pats: Vec<Zeroizing<String>> = Vec::new();
        let mut label_by_digest: HashMap<[u8; 32], String> = HashMap::new();
        let (mut secret_count, mut name_count) = (0usize, 0usize);

        for entry in &parsed.entries {
            let label = safe_item_label(entry);
            if entry.kind == VaultSecretKind::ItemName {
                name_count += 1;
                let lower = entry.value.to_ascii_lowercase();
                label_by_digest
                    .entry(Sha256::digest(lower.as_bytes()).into())
                    .or_insert(label);
                name_pats.push(Zeroizing::new(entry.value.clone()));
                continue;
            }
            secret_count += 1;
            if entry.kind == VaultSecretKind::CreditCard {
                for v in card_variants(&entry.value) {
                    label_by_digest
                        .entry(Sha256::digest(v.as_bytes()).into())
                        .or_insert_with(|| label.clone());
                    secret_pats.push(v);
                    secret_kinds.push(entry.kind);
                }
            } else {
                label_by_digest
                    .entry(Sha256::digest(entry.value.as_bytes()).into())
                    .or_insert(label);
                secret_pats.push(Zeroizing::new(entry.value.clone()));
                secret_kinds.push(entry.kind);
                if entry.kind == VaultSecretKind::PrivateKey && entry.value.contains("\r\n") {
                    let lf = Zeroizing::new(entry.value.replace("\r\n", "\n"));
                    label_by_digest
                        .entry(Sha256::digest(lf.as_bytes()).into())
                        .or_insert_with(|| safe_item_label(entry));
                    secret_pats.push(lf);
                    secret_kinds.push(entry.kind);
                }
            }
        }

        let secret_ac = build_automaton(&secret_pats, false)?;
        let name_ac = build_automaton(&name_pats, true)?;
        secret_pats.zeroize();
        name_pats.zeroize();

        let stats = VaultStats {
            format: parsed.format,
            item_count: parsed.item_count,
            secret_count,
            name_count,
        };
        Ok((
            Self {
                entries: parsed.entries,
                secret_ac,
                secret_kinds,
                name_ac,
                label_by_digest,
                stats,
            },
            stats,
        ))
    }

    pub fn stats(&self) -> VaultStats {
        self.stats
    }

    pub fn is_empty(&self) -> bool {
        self.secret_ac.is_none() && self.name_ac.is_none()
    }

    /// Look up the safe display label (e.g. `"Prod AWS Root · password"`) for a
    /// matched secret or item name without exposing any other vault entry.
    pub fn item_label_for_secret(&self, secret: &str) -> Option<String> {
        let exact: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        if let Some(l) = self.label_by_digest.get(&exact) {
            return Some(l.clone());
        }
        let lower = Zeroizing::new(secret.to_ascii_lowercase());
        if let Some(l) = self
            .label_by_digest
            .get::<[u8; 32]>(&Sha256::digest(lower.as_bytes()).into())
        {
            return Some(l.clone());
        }
        let digits = Zeroizing::new(digits_only(secret));
        if digits.len() >= 12 {
            if let Some(l) = self
                .label_by_digest
                .get::<[u8; 32]>(&Sha256::digest(digits.as_bytes()).into())
            {
                return Some(l.clone());
            }
        }
        None
    }
}

pub(crate) fn push_vault_finding(
    chunk: &Chunk<'_>,
    hay: &str,
    span: std::ops::Range<usize>,
    detector_id: &'static str,
    category: Category,
    confidence: Confidence,
    out: &mut Vec<Finding>,
) {
    let raw = &hay[span.start..span.end];
    let fingerprint = compute_fingerprint(
        raw.as_bytes(),
        detector_id,
        chunk.turn_id.0.as_ref(),
        chunk.turn_id.1,
    );
    let excerpt = compute_excerpt(hay, &span, fingerprint);
    out.push(Finding {
        turn_id: chunk.turn_id.clone(),
        detector_id,
        byte_range: (chunk.turn_offset + span.start)..(chunk.turn_offset + span.end),
        matched_raw: raw.to_owned(),
        transform: TransformChain::default(),
        confidence,
        span_kind: SpanKind::Single,
        synthetic: raw.contains("SANITAI_FAKE"),
        role: None,
        category,
        entropy_score: shannon_entropy(raw),
        context_class: ContextClass::Unclassified,
        fingerprint,
        line_in_file: chunk.line_in_file,
        excerpt,
    });
}

fn has_boundaries(hay: &str, start: usize, end: usize, digits_only_check: bool) -> bool {
    let pred = |c: char| {
        if digits_only_check {
            !c.is_ascii_digit()
        } else {
            !c.is_alphanumeric()
        }
    };
    hay[..start].chars().next_back().is_none_or(pred) && hay[end..].chars().next().is_none_or(pred)
}

impl Detector for VaultDetector {
    fn id(&self) -> &'static str {
        "vault"
    }

    fn categories(&self) -> &'static [Category] {
        &[Category::Credential, Category::Pci, Category::Secret]
    }

    fn scan<'c>(&self, chunk: &Chunk<'c>, _scratch: &mut DetectorScratch, out: &mut Vec<Finding>) {
        let Ok(hay) = std::str::from_utf8(chunk.bytes) else {
            return;
        };
        let mut hits: Vec<(usize, usize, VaultSecretKind, bool)> = Vec::new();

        if let Some(ref ac) = self.secret_ac {
            for mat in ac.find_overlapping_iter(hay) {
                let (s, e) = (mat.start(), mat.end());
                let kind = self.secret_kinds[mat.pattern().as_usize()];
                let ok = if kind == VaultSecretKind::CreditCard {
                    has_boundaries(hay, s, e, true)
                } else if e - s < SHORT_SECRET_BOUNDARY_THRESHOLD {
                    has_boundaries(hay, s, e, false)
                } else {
                    true
                };
                if ok {
                    hits.push((s, e, kind, true));
                }
            }
        }
        if let Some(ref ac) = self.name_ac {
            for mat in ac.find_overlapping_iter(hay) {
                let (s, e) = (mat.start(), mat.end());
                if has_boundaries(hay, s, e, false) {
                    hits.push((s, e, VaultSecretKind::ItemName, false));
                }
            }
        }

        hits.sort_by_key(|&(s, e, _, sec)| (s, Reverse(e), Reverse(sec)));
        let mut kept: Vec<(usize, usize, VaultSecretKind, bool)> = Vec::with_capacity(hits.len());
        for hit in hits {
            if !kept
                .iter()
                .any(|&(ps, pe, _, psec)| ps <= hit.0 && pe >= hit.1 && psec >= hit.3)
            {
                kept.push(hit);
            }
        }

        let matched = kept.len();
        for (start, end, kind, _) in kept {
            let (detector_id, category, confidence) = kind_metadata(kind);
            push_vault_finding(
                chunk,
                hay,
                start..end,
                detector_id,
                category,
                confidence,
                out,
            );
        }
        tracing::trace!(detector = "vault", matches = matched, "scan complete");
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
            turn_id: (Arc::new(PathBuf::from("/tmp/vault-test")), 0),
            line_in_file: Some(7),
        }
    }

    #[test]
    fn matches_secrets_cards_keys_and_ci_names_with_boundary_sanity() {
        let json = r#"[{"title":"Prod AWS Root","fields":[
            {"label":"password","type":"CONCEALED","value":"Str0ngPass!2026"},
            {"label":"short_pin","type":"CONCEALED","value":"Ab3$xy"},
            {"label":"card","type":"CREDIT_CARD_NUMBER","value":"4539123456789012"},
            {"label":"api_key","type":"CONCEALED","value":"sk_vault_9988776655"}
        ]}]"#;
        let (det, stats) = VaultDetector::from_bytes(json.as_bytes()).expect("build");
        assert_eq!(
            (
                stats.format,
                stats.item_count,
                stats.secret_count,
                stats.name_count
            ),
            (VaultFormat::OnePasswordJson, 1, 4, 1)
        );

        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(
            &mk_chunk("str0ngpass!2026 fooAb3$xybar 99453912345678901299", 0),
            &mut scratch,
            &mut out,
        );
        assert!(
            out.is_empty(),
            "expected 0 false positives, got {}",
            out.len()
        );

        let leak = "preStr0ngPass!2026suf pin=Ab3$xy card 4539-1234-5678-9012 key:sk_vault_9988776655 for prod aws root";
        det.scan(&mk_chunk(leak, 50), &mut scratch, &mut out);
        assert_eq!(out.len(), 5);
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_PASSWORD
                && f.category == Category::Credential
                && f.matched_raw == "Str0ngPass!2026"
                && f.byte_range.start == 50 + leak.find("Str0ngPass!2026").expect("pos")));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_PASSWORD && f.matched_raw == "Ab3$xy"));
        assert!(out.iter().any(|f| f.detector_id == DETECTOR_ID_VAULT_CARD
            && f.category == Category::Pci
            && f.matched_raw == "4539-1234-5678-9012"));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_KEY
                && f.matched_raw == "sk_vault_9988776655"));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_ITEM_NAME
                && f.confidence == Confidence::Medium
                && f.matched_raw == "prod aws root"));

        assert_eq!(
            det.item_label_for_secret("Str0ngPass!2026").as_deref(),
            Some("Prod AWS Root · password")
        );
        assert_eq!(
            det.item_label_for_secret("4539 1234 5678 9012").as_deref(),
            Some("Prod AWS Root · card")
        );
        assert_eq!(
            det.item_label_for_secret("prod aws root").as_deref(),
            Some("Prod AWS Root")
        );
    }
}
