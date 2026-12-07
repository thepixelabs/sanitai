//! Regex-based detector ruleset.
//!
//! Implements the [`Detector`] trait with a broad set of high-signal regex
//! patterns for cloud credentials, SCM tokens, API keys, private key PEM
//! blocks, database URLs, and generic password-assignment heuristics.
//!
//! Rules that are prone to false-positives (e.g. 40-character AWS secret
//! keys, Bitcoin addresses, generic `password=` assignments) are
//! entropy-gated. Credit-card and IBAN matches are algorithmically validated
//! via Luhn and mod-97 respectively.
//!
//! Security rules for this module:
//! - `Finding::matched_raw` is populated from `chunk.bytes`, but is NEVER
//!   logged, printed, or included in errors. All diagnostics use redacted
//!   summaries (length, detector id).
//! - Regex compilation happens once via `once_cell::sync::Lazy` equivalents
//!   (we use `std::sync::OnceLock`) so scanning is allocation-free on the
//!   hot path aside from the per-finding `String`.

use crate::keyword_filter::KeywordFilter;
use crate::rules_certs;
use crate::rules_onepassword;
use crate::rules_passwords;
use crate::rules_pci;
use crate::rules_providers;
use crate::stopwords;
use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use sanitai_core::{
    chunk::{Chunk, DetectorScratch},
    finding::{Confidence, Finding, SpanKind, TransformChain},
    traits::{Category, Detector},
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

// ---------------------------------------------------------------------------
// Entropy, Luhn, IBAN helpers
// ---------------------------------------------------------------------------

/// Shannon entropy in bits/byte. Range: 0.0 .. 8.0.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.as_bytes() {
        counts[*b as usize] += 1;
    }
    let len = s.len() as f64;
    let mut h = 0.0f64;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        h -= p * p.log2();
    }
    h
}

/// Luhn checksum validation for PAN-like numeric strings. Ignores spaces/dashes.
pub fn luhn_valid(s: &str) -> bool {
    let digits: Vec<u32> = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .filter_map(|c| c.to_digit(10))
        .collect();
    if digits.len() < 12 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut alt = false;
    for d in digits.iter().rev() {
        let mut v = *d;
        if alt {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        alt = !alt;
    }
    sum.is_multiple_of(10)
}

/// IBAN mod-97 validation per ISO 13616.
/// IBAN length by country code, per the SWIFT IBAN Registry. An IBAN whose
/// country is not in the registry, or whose length is wrong for it, is not
/// an IBAN no matter what mod-97 says — 1 in 97 random alphanumerics pass
/// the checksum, and trademark ids (`US50…`), VINs and tracking numbers
/// were doing exactly that.
const fn build_iban_table() -> [[u8; 26]; 26] {
    let mut t = [[0u8; 26]; 26];
    let entries: &[([u8; 2], u8)] = &[
        (*b"AL", 28),
        (*b"AD", 24),
        (*b"AT", 20),
        (*b"AZ", 28),
        (*b"BH", 22),
        (*b"BY", 28),
        (*b"BE", 16),
        (*b"BA", 20),
        (*b"BR", 29),
        (*b"BG", 22),
        (*b"BI", 27),
        (*b"CR", 22),
        (*b"HR", 21),
        (*b"CY", 28),
        (*b"CZ", 24),
        (*b"DK", 18),
        (*b"DJ", 27),
        (*b"DO", 28),
        (*b"EG", 29),
        (*b"SV", 28),
        (*b"EE", 20),
        (*b"FK", 18),
        (*b"FO", 18),
        (*b"FI", 18),
        (*b"FR", 27),
        (*b"GE", 22),
        (*b"DE", 22),
        (*b"GI", 23),
        (*b"GR", 27),
        (*b"GL", 18),
        (*b"GT", 28),
        (*b"VA", 22),
        (*b"HU", 28),
        (*b"IS", 26),
        (*b"IQ", 23),
        (*b"IE", 22),
        (*b"IL", 23),
        (*b"IT", 27),
        (*b"JO", 30),
        (*b"KZ", 20),
        (*b"XK", 20),
        (*b"KW", 30),
        (*b"LV", 21),
        (*b"LB", 28),
        (*b"LY", 25),
        (*b"LI", 21),
        (*b"LT", 20),
        (*b"LU", 20),
        (*b"MT", 31),
        (*b"MR", 27),
        (*b"MU", 30),
        (*b"MD", 24),
        (*b"MC", 27),
        (*b"MN", 20),
        (*b"ME", 22),
        (*b"NL", 18),
        (*b"NI", 28),
        (*b"MK", 19),
        (*b"NO", 15),
        (*b"OM", 23),
        (*b"PK", 24),
        (*b"PS", 29),
        (*b"PL", 28),
        (*b"PT", 25),
        (*b"QA", 29),
        (*b"RO", 24),
        (*b"RU", 33),
        (*b"LC", 32),
        (*b"SM", 27),
        (*b"ST", 25),
        (*b"SA", 24),
        (*b"RS", 22),
        (*b"SC", 31),
        (*b"SK", 24),
        (*b"SI", 19),
        (*b"SO", 23),
        (*b"ES", 24),
        (*b"SD", 18),
        (*b"SE", 24),
        (*b"CH", 21),
        (*b"TL", 23),
        (*b"TN", 24),
        (*b"TR", 26),
        (*b"UA", 29),
        (*b"AE", 23),
        (*b"GB", 22),
        (*b"VG", 24),
        (*b"YE", 30),
    ];
    let mut i = 0;
    while i < entries.len() {
        let (cc, len) = entries[i];
        t[(cc[0] - b'A') as usize][(cc[1] - b'A') as usize] = len;
        i += 1;
    }
    t
}

const IBAN_LEN_TABLE: [[u8; 26]; 26] = build_iban_table();

#[inline]
fn iban_country_valid(b0: u8, b1: u8) -> bool {
    b0.is_ascii_uppercase()
        && b1.is_ascii_uppercase()
        && IBAN_LEN_TABLE[(b0 - b'A') as usize][(b1 - b'A') as usize] != 0
}

pub fn iban_length_for(country: &str) -> Option<usize> {
    let b = country.as_bytes();
    if b.len() != 2 || !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() {
        return None;
    }
    let len = IBAN_LEN_TABLE[(b[0] - b'A') as usize][(b[1] - b'A') as usize];
    if len == 0 {
        None
    } else {
        Some(usize::from(len))
    }
}

pub fn iban_valid(s: &str) -> bool {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() < 15 || cleaned.len() > 34 {
        return false;
    }
    if iban_length_for(&cleaned[..2]) != Some(cleaned.len()) {
        return false;
    }
    if !cleaned.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    // Move first four chars to the end.
    let (head, tail) = cleaned.split_at(4);
    let rearranged: String = format!("{tail}{head}");
    // Convert letters A..Z -> 10..35.
    let mut numeric = String::with_capacity(rearranged.len() * 2);
    for c in rearranged.chars() {
        if c.is_ascii_digit() {
            numeric.push(c);
        } else if c.is_ascii_uppercase() {
            let v = (c as u8 - b'A' + 10) as u32;
            numeric.push_str(&v.to_string());
        } else {
            return false;
        }
    }
    // Compute mod 97 in chunks to avoid u128 overflow on long strings.
    let mut rem: u32 = 0;
    for ch in numeric.chars() {
        let d = match ch.to_digit(10) {
            Some(x) => x,
            None => return false,
        };
        rem = (rem * 10 + d) % 97;
    }
    rem == 1
}

// ---------------------------------------------------------------------------
// Rule model
// ---------------------------------------------------------------------------

/// A compiled rule. `validate` is an optional post-match validator
/// (entropy threshold, Luhn, etc.). `base_confidence` is the ceiling;
/// validators can demote below `base_confidence` but never promote above it.
#[allow(dead_code)]
pub(crate) struct Rule {
    pub(crate) id: &'static str,
    /// Human-readable label used in the TUI Results widget and CLI human
    /// output. The internal `id` remains the canonical identifier for
    /// JSON / SARIF / store / suppressions — only the display path uses
    /// `display_name`.
    pub(crate) display_name: &'static str,
    pub(crate) category: Category,
    pub(crate) base_confidence: Confidence,
    pub(crate) matcher: Matcher,
    pub(crate) validate: Option<fn(&str) -> Option<Confidence>>,
    /// Keywords for Aho-Corasick pre-filter. None = no keyword gate (always scan).
    /// At least one keyword must appear in the haystack for this rule to fire.
    pub(crate) keywords: Option<&'static [&'static str]>,
    /// Apply conversation-aware stopword suppression to this rule's matches.
    pub(crate) use_stopwords: bool,
}

/// Public descriptor for a built-in detector rule (used by `--list-detectors`
/// and config validation).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub display_name: &'static str,
    pub category: Category,
    pub confidence: Confidence,
    pub rationale: &'static str,
}

/// We use `regex` (linear time, zero backtracking) for all regex rules and a
/// dedicated linear byte scanner (`PciCard`) for credit cards. `Fancy` variants
/// are retained only for compatibility and are unused on the hot path.
pub(crate) enum Matcher {
    Plain(Regex),
    /// `(regex, capture_group_to_report)`. If `capture_group` > 0, the
    /// finding is the contents of that capture group instead of the full match.
    PlainCap(Regex, usize),
    /// Emits the first participating capture group `1..` of each match.
    PlainAnyCap(Regex),
    /// Handled by the dedicated single-pass PCI scanner in `rules_pci.rs`.
    PciCard,
    #[allow(dead_code)]
    Fancy(FancyRegex),
    /// Fancy regex emitting capture group `idx`.
    #[allow(dead_code)]
    FancyCap(FancyRegex, usize),
}

pub(crate) fn plain(s: &str) -> Regex {
    Regex::new(s).expect("static regex must compile")
}

pub(crate) fn plain_cap(s: &str, idx: usize) -> Matcher {
    Matcher::PlainCap(plain(s), idx)
}

pub(crate) fn plain_any_cap(s: &str) -> Matcher {
    Matcher::PlainAnyCap(plain(s))
}

#[allow(dead_code)]
pub(crate) fn fancy(s: &str) -> FancyRegex {
    FancyRegex::new(s).expect("static fancy regex must compile")
}

#[allow(dead_code)]
fn next_char_boundary(s: &str, pos: usize) -> usize {
    if pos >= s.len() {
        return s.len() + 1;
    }
    let mut next = pos + 1;
    while next < s.len() && !s.is_char_boundary(next) {
        next += 1;
    }
    next
}

impl Matcher {
    fn find_iter<'h>(&self, hay: &'h str, out: &mut Vec<(usize, usize, &'h str)>) {
        match self {
            Matcher::Plain(re) => {
                for m in re.find_iter(hay) {
                    out.push((m.start(), m.end(), &hay[m.start()..m.end()]));
                }
            }
            Matcher::PlainCap(re, idx) => {
                for caps in re.captures_iter(hay) {
                    if let Some(g) = caps.get(*idx) {
                        out.push((g.start(), g.end(), &hay[g.start()..g.end()]));
                    }
                }
            }
            Matcher::PlainAnyCap(re) => {
                for caps in re.captures_iter(hay) {
                    for i in 1..caps.len() {
                        if let Some(g) = caps.get(i) {
                            out.push((g.start(), g.end(), &hay[g.start()..g.end()]));
                            break;
                        }
                    }
                }
            }
            Matcher::PciCard => {}
            Matcher::Fancy(re) => {
                let mut pos = 0usize;
                while pos <= hay.len() {
                    match re.find_from_pos(hay, pos) {
                        Ok(Some(m)) => {
                            out.push((m.start(), m.end(), &hay[m.start()..m.end()]));
                            pos = if m.end() == m.start() {
                                next_char_boundary(hay, m.end())
                            } else {
                                m.end()
                            };
                        }
                        _ => break,
                    }
                }
            }
            Matcher::FancyCap(re, idx) => {
                let mut pos = 0usize;
                while pos <= hay.len() {
                    match re.captures_from_pos(hay, pos) {
                        Ok(Some(caps)) => {
                            if let Some(g) = caps.get(*idx) {
                                out.push((g.start(), g.end(), &hay[g.start()..g.end()]));
                            }
                            if let Some(full) = caps.get(0) {
                                pos = if full.end() == full.start() {
                                    next_char_boundary(hay, full.end())
                                } else {
                                    full.end()
                                };
                            } else {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    }
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58Check validation for a Bitcoin P2PKH address (version byte `0x00`,
/// the `1…` form). True only if the string decodes to exactly 25 bytes whose
/// trailing 4 bytes equal the first 4 bytes of SHA256(SHA256(first 21 bytes)).
///
/// A random base58-looking run (hex hash, base64 fragment, opaque id) passes
/// with probability ~2^-32, which is why this replaces the entropy heuristic:
/// hex and base64 are high-entropy by construction, so entropy cannot tell a
/// wallet address from an MD5 sum.
///
/// Out of scope: P2SH `3…` (version `0x05`) and bech32/bech32m `bc1…` addresses
/// use different prefixes/checksums and are not matched by the `1…` rule.
pub fn base58check_p2pkh_valid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 26 || bytes.len() > 35 {
        return false;
    }
    // Big-number decode into little-endian base-256 limbs (u128 would overflow
    // at 34 chars).
    let mut limbs: Vec<u8> = Vec::with_capacity(25);
    for &c in bytes {
        let mut carry = match BASE58_ALPHABET.iter().position(|&a| a == c) {
            Some(v) => v as u32,
            None => return false,
        };
        for limb in limbs.iter_mut() {
            carry += u32::from(*limb) * 58;
            *limb = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            limbs.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    // Each leading '1' encodes a single 0x00 byte that the big-number decode
    // cannot represent.
    let leading_ones = bytes.iter().take_while(|&&c| c == b'1').count();
    let mut decoded = vec![0u8; leading_ones];
    decoded.extend(limbs.iter().rev());
    if decoded.len() != 25 || decoded[0] != 0x00 {
        return false;
    }
    let (payload, checksum) = decoded.split_at(21);
    let double_sha = Sha256::digest(Sha256::digest(payload));
    double_sha[..4] == *checksum
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

pub(crate) fn entropy_gate_3_5(s: &str) -> Option<Confidence> {
    if shannon_entropy(s) >= 3.5 {
        Some(Confidence::High)
    } else {
        None
    }
}

pub(crate) fn entropy_gate_4_0(s: &str) -> Option<Confidence> {
    if shannon_entropy(s) >= 4.0 {
        Some(Confidence::High)
    } else {
        None
    }
}

/// Exact-length + entropy validator for `aws_secret_access_key`.
/// Replacing `([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])` with greedy `{40,}` +
/// `len() == 40` avoids backtracking `fancy_regex` while keeping identical
/// boundary semantics (including secrets ending in `/`, `+`, or `=`).
fn aws_secret_gate(s: &str) -> Option<Confidence> {
    if s.len() == 40 && shannon_entropy(s) >= 4.0 {
        Some(Confidence::High)
    } else {
        None
    }
}

/// A Bitcoin address is a public identifier: a valid checksum earns the rule's
/// Medium, never a promotion to High (that is reserved for the WIF private key).
fn base58check_gate(s: &str) -> Option<Confidence> {
    if base58check_p2pkh_valid(s) {
        Some(Confidence::Medium)
    } else {
        None
    }
}

/// Google API keys that are public by design and published in Google's own
/// docs or shipped inside YouTube's web/mobile clients. They pass the
/// `AIza…` format check but are nobody's secret; a scanner that reports the
/// key from every `youtubei/v1/player?key=` URL trains people to ignore it.
const PUBLIC_GOOGLE_API_KEYS: &[&str] = &[
    // Example key in developers.google.com credential docs.
    "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
    // YouTube InnerTube: web client.
    "AIzaSyAO_FJ2SlqU8Q4STEHLGCilw_Y9_11qcW8",
    // YouTube InnerTube: Android client.
    "AIzaSyA8eiZmM1FaDVjRy-df2KTyQ_vz_yYM39w",
];

fn gcp_api_key_gate(s: &str) -> Option<Confidence> {
    if PUBLIC_GOOGLE_API_KEYS.contains(&s) {
        None
    } else {
        Some(Confidence::High)
    }
}

pub(crate) fn iban_gate(s: &str) -> Option<Confidence> {
    if iban_valid(s) {
        Some(Confidence::High)
    } else {
        None
    }
}

fn vercel_token_gate(s: &str) -> Option<Confidence> {
    if s.starts_with("vcp_")
        || s.starts_with("vck_")
        || s.starts_with("vca_")
        || s.starts_with("vci_")
    {
        return Some(Confidence::High);
    }
    if shannon_entropy(s) >= 3.5 {
        Some(Confidence::Medium)
    } else {
        None
    }
}

/// Return the lower of two confidence levels (`High > Medium > Low`) so
/// validators can demote below `rule.base_confidence` but never promote above it.
pub(crate) fn min_confidence(a: Confidence, b: Confidence) -> Confidence {
    fn rank(c: &Confidence) -> u8 {
        match c {
            Confidence::Low => 0,
            Confidence::Medium => 1,
            Confidence::High => 2,
        }
    }
    if rank(&a) <= rank(&b) {
        a
    } else {
        b
    }
}

/// Grade a `scheme://user:pass@host…` connection URL by what the credential
/// is actually worth.
///
/// * Placeholder password (`<password>`, `${DB_PASS}`, `PASSWORD`, `xxx`) →
///   not a finding.
/// * Local/dev host (`localhost`, loopback, `host.docker.internal`, a bare
///   compose/k8s service name) with a trivial password (equal to the user,
///   or `postgres`/`root`/`secret`/…) → Low. Every `docker-compose.yml` in
///   the world has one of these; reporting them as High buries the real
///   ones.
/// * Local host, non-trivial password → Medium.
/// * Anything else → High.
pub(crate) fn db_url_gate(s: &str) -> Option<Confidence> {
    let rest = s.split_once("://")?.1;
    let (userinfo, host) = rest.rsplit_once('@')?;
    let (user, pass) = match userinfo.split_once(':') {
        Some((u, p)) => (u, p),
        None => ("", userinfo),
    };
    // `[2001:db8::1]:5432` — a bracketed IPv6 literal contains `:`, so
    // take the bracket body before falling back to the port/path split.
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => host.split([':', '/', '?']).next().unwrap_or(host),
    };
    if pass.is_empty() || is_placeholder_password(pass) {
        return None;
    }
    if is_local_host(host) {
        if is_trivial_password(pass, user) {
            Some(Confidence::Low)
        } else {
            Some(Confidence::Medium)
        }
    } else {
        Some(Confidence::High)
    }
}

pub(crate) fn is_placeholder_password(pass: &str) -> bool {
    if pass.starts_with(['<', '{', '[', '*', '.']) || (pass.starts_with('%') && pass.ends_with('%'))
    {
        return true;
    }
    // `$` is a reference only when it looks like one — `${DB_PASS}`,
    // `$(cmd)`, `$DB_PASS` — so a password that merely starts with `$`
    // still counts (same rule as `is_non_literal_value`).
    if pass.starts_with("${")
        || pass.starts_with("$(")
        || (pass.starts_with('$')
            && pass[1..]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
    {
        return true;
    }
    let lower = pass.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "pass"
            | "passwd"
            | "pwd"
            | "secret"
            | "xxx"
            | "xxxx"
            | "changeme"
            | "redacted"
    ) || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.starts_with("your ")
        || lower == "your"
        || lower.contains("example")
        || lower.contains("placeholder")
}

pub(crate) fn is_trivial_password(pass: &str, user: &str) -> bool {
    if pass.len() < 4 || (!user.is_empty() && pass.eq_ignore_ascii_case(user)) {
        return true;
    }
    matches!(
        pass.to_ascii_lowercase().as_str(),
        "postgres"
            | "postgresql"
            | "mysql"
            | "mongo"
            | "mongodb"
            | "redis"
            | "root"
            | "admin"
            | "test"
            | "dev"
            | "guest"
            | "1234"
            | "12345"
            | "123456"
            | "12345678"
            | "password123"
            | "devpassword"
    )
}

/// `localhost`, loopback, docker's host alias, `*.local`, or a single-label
/// name such as `db` / `postgres-postgresql` (a compose or k8s service —
/// unreachable from outside the stack).
pub(crate) fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.is_empty() {
        return false;
    }
    if matches!(
        h,
        "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "host.docker.internal"
    ) || h.starts_with("127.")
        || h.ends_with(".local")
        || h.ends_with(".localhost")
        || h.ends_with(".internal")
    {
        return true;
    }
    // Single label, not an IP: `db`, `postgres`, `redis-master`.
    !h.contains('.') && !h.contains(':') && !h.chars().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Ruleset construction
// ---------------------------------------------------------------------------

fn build_rules() -> Vec<Rule> {
    let mut rules = vec![
        // ---------------- AWS ----------------
        Rule {
            id: "aws_access_key_id",
            display_name: "AWS Access Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bAKIA[0-9A-Z]{16}\b")),
            validate: None,
            keywords: Some(&["AKIA"]),
            use_stopwords: false,
        },
        Rule {
            id: "aws_sts_access_key_id",
            display_name: "AWS STS Access Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bASIA[0-9A-Z]{16}\b")),
            validate: None,
            keywords: Some(&["ASIA"]),
            use_stopwords: false,
        },
        // AWS secret: 40-char base64-ish. Uses linear `regex` with `{40,}` +
        // `aws_secret_gate` (`len == 40`) so secrets ending in `/`, `+`, or `=`
        // match with zero backtracking, and allows up to 8 separator chars
        // (`": "`, ` => '`, etc.).
        Rule {
            id: "aws_secret_access_key",
            display_name: "AWS Secret Access Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_cap(
                r#"(?i)aws[_\- ]?(?:secret|sec)[_\- ]?(?:access[_\- ]?)?key[\s"'`:=>]{1,8}([A-Za-z0-9/+=]{40,})"#,
                1,
            ),
            validate: Some(aws_secret_gate),
            keywords: Some(&["aws_sec", "aws-sec", "aws sec", "awssec"]),
            use_stopwords: false,
        },
        // ---------------- GitHub ----------------
        Rule {
            id: "github_pat_classic",
            display_name: "GitHub Personal Access Token (classic)",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bghp_[A-Za-z0-9]{36}\b")),
            validate: None,
            keywords: Some(&["ghp_"]),
            use_stopwords: false,
        },
        Rule {
            id: "github_pat_fine_grained",
            display_name: "GitHub Personal Access Token (fine-grained)",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b")),
            validate: None,
            keywords: Some(&["github_pat_"]),
            use_stopwords: false,
        },
        Rule {
            id: "github_server_token",
            display_name: "GitHub Server Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bghs_[A-Za-z0-9]{36}\b")),
            validate: None,
            keywords: Some(&["ghs_"]),
            use_stopwords: false,
        },
        Rule {
            id: "github_oauth_token",
            display_name: "GitHub OAuth Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bgho_[A-Za-z0-9]{36}\b")),
            validate: None,
            keywords: Some(&["gho_"]),
            use_stopwords: false,
        },
        Rule {
            id: "github_refresh_token",
            display_name: "GitHub Refresh Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bghr_[A-Za-z0-9]{36,80}\b")),
            validate: None,
            keywords: Some(&["ghr_"]),
            use_stopwords: false,
        },
        // ---------------- OpenAI / Anthropic ----------------
        Rule {
            id: "openai_api_key",
            display_name: "OpenAI API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsk-[A-Za-z0-9]{48}\b")),
            validate: None,
            keywords: Some(&["sk-"]),
            use_stopwords: false,
        },
        Rule {
            id: "openai_project_key",
            display_name: "OpenAI Project Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9\-_]{40,220}\b",
            )),
            validate: None,
            keywords: Some(&["sk-proj-", "sk-svcacct-", "sk-admin-"]),
            use_stopwords: false,
        },
        Rule {
            id: "anthropic_api_key",
            display_name: "Anthropic API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\bsk-ant-(?:api03|admin01|oat01|ort01)-[A-Za-z0-9\-_]{40,}\b",
            )),
            validate: None,
            keywords: Some(&["sk-ant-"]),
            use_stopwords: false,
        },
        // ---------------- Stripe ----------------
        Rule {
            id: "stripe_live_secret_key",
            display_name: "Stripe Secret Key (live)",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsk_live_[A-Za-z0-9]{24,}\b")),
            validate: None,
            keywords: Some(&["sk_live_"]),
            use_stopwords: false,
        },
        Rule {
            id: "stripe_test_secret_key",
            display_name: "Stripe Secret Key (test)",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(r"\bsk_test_[A-Za-z0-9]{24,}\b")),
            validate: None,
            keywords: Some(&["sk_test_"]),
            use_stopwords: false,
        },
        Rule {
            id: "stripe_restricted_key",
            display_name: "Stripe Restricted Key (live)",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\brk_live_[A-Za-z0-9]{24,}\b")),
            validate: None,
            keywords: Some(&["rk_live_"]),
            use_stopwords: false,
        },
        Rule {
            id: "stripe_webhook_secret",
            display_name: "Stripe Webhook Secret",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bwhsec_[A-Za-z0-9]{32,}\b")),
            validate: None,
            keywords: Some(&["whsec_"]),
            use_stopwords: false,
        },
        // ---------------- Slack ----------------
        Rule {
            id: "slack_token",
            display_name: "Slack Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\b(?:xox[baprsce]-[0-9]{9,13}-[A-Za-z0-9-]{20,}|xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]+)\b",
            )),
            validate: None,
            keywords: Some(&["xox", "xapp-"]),
            use_stopwords: false,
        },
        // ---------------- JWT ----------------
        Rule {
            id: "jwt",
            display_name: "JSON Web Token",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            )),
            validate: None,
            keywords: Some(&[".eyJ"]),
            use_stopwords: false,
        },
        // ---------------- Database URLs ----------------
        Rule {
            id: "postgres_url",
            display_name: "Postgres Connection URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"postgres(?:ql)?://[^\s:@/]+:[^\s@/]+@[^\s/]+")),
            validate: Some(db_url_gate),
            keywords: Some(&["postgres://", "postgresql://"]),
            use_stopwords: false,
        },
        Rule {
            id: "mysql_url",
            display_name: "MySQL Connection URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"mysql://[^\s:@/]+:[^\s@/]+@[^\s/]+")),
            validate: Some(db_url_gate),
            keywords: Some(&["mysql://"]),
            use_stopwords: false,
        },
        Rule {
            id: "mongodb_srv_url",
            display_name: "MongoDB Connection URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"mongodb(?:\+srv)?://[^\s:@/]+:[^\s@/]+@[^\s/]+")),
            validate: Some(db_url_gate),
            keywords: Some(&["mongodb://", "mongodb+srv://"]),
            use_stopwords: false,
        },
        Rule {
            id: "redis_url",
            display_name: "Redis Connection URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"redis(?:s)?://(?:[^\s:@/]+:)?[^\s@/]+@[^\s/]+")),
            validate: Some(db_url_gate),
            keywords: Some(&["redis://", "rediss://"]),
            use_stopwords: false,
        },
        // ---------------- GCP ----------------
        Rule {
            id: "gcp_api_key",
            display_name: "Google Cloud API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
            validate: Some(gcp_api_key_gate),
            keywords: Some(&["AIza"]),
            use_stopwords: false,
        },
        Rule {
            id: "gcp_service_account_private_key_id",
            display_name: "Google Cloud Service Account Private Key ID",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r#""private_key_id"\s*:\s*"[0-9a-f]{40}""#)),
            validate: None,
            keywords: Some(&["private_key_id"]),
            use_stopwords: false,
        },
        // ---------------- Azure ----------------
        Rule {
            id: "azure_storage_account_key",
            display_name: "Azure Storage Account Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_cap(r"AccountKey=([A-Za-z0-9+/]{86}==)", 1),
            validate: Some(entropy_gate_4_0),
            keywords: Some(&["AccountKey="]),
            use_stopwords: false,
        },
        Rule {
            id: "azure_sas_token",
            display_name: "Azure SAS Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"sv=\d{4}-\d{2}-\d{2}&[A-Za-z0-9%=&_\-]+sig=[A-Za-z0-9%]+",
            )),
            validate: None,
            keywords: Some(&["sig="]),
            use_stopwords: false,
        },
        // ---------------- Package registries ----------------
        Rule {
            id: "npm_token",
            display_name: "npm Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bnpm_[0-9A-Za-z]{36}\b")),
            validate: None,
            keywords: Some(&["npm_"]),
            use_stopwords: false,
        },
        Rule {
            id: "pypi_token",
            display_name: "PyPI Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            // Every PyPI API token is a macaroon whose base64 body opens with
            // the `pypi.org` location, i.e. the literal `pypi-AgEIcHlwaS5vcmc`
            // (`pypi-AgENdGVzdC5weXBpLm9yZw` for test.pypi.org). Anchoring on
            // it stops URL slugs like `…-npm-pypi-supply-chain-…`.
            matcher: Matcher::Plain(plain(
                r"\bpypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[0-9A-Za-z\-_]{30,}\b",
            )),
            validate: None,
            keywords: Some(&["pypi-AgE"]),
            use_stopwords: false,
        },
        Rule {
            id: "rubygems_token",
            display_name: "RubyGems Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\brubygems_[0-9a-f]{48}\b")),
            validate: None,
            keywords: Some(&["rubygems_"]),
            use_stopwords: false,
        },
        // ---------------- HashiCorp Vault ----------------
        Rule {
            id: "vault_service_token",
            display_name: "Vault Service Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bhvs\.[A-Za-z0-9_\-]{24,}\b")),
            validate: None,
            keywords: Some(&["hvs."]),
            use_stopwords: false,
        },
        Rule {
            id: "vault_batch_token",
            display_name: "Vault Batch Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bhvb\.[A-Za-z0-9_\-]{24,}\b")),
            validate: None,
            keywords: Some(&["hvb."]),
            use_stopwords: false,
        },
        Rule {
            id: "vault_recovery_token",
            display_name: "Vault Recovery Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bhvr\.[A-Za-z0-9_\-]{24,}\b")),
            validate: None,
            keywords: Some(&["hvr."]),
            use_stopwords: false,
        },
        Rule {
            id: "vault_legacy_token",
            display_name: "Vault Legacy Token",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(r"\b[sb]\.[0-9A-Za-z]{24,}\b")),
            validate: Some(entropy_gate_4_0),
            keywords: Some(&[
                "vault",
                "VAULT_TOKEN",
                "hvault",
                "X-Vault-Token",
                "VAULT_ADDR",
            ]),
            use_stopwords: false,
        },
        // ---------------- Crypto ----------------
        Rule {
            id: "bitcoin_address",
            display_name: "Bitcoin Address",
            category: Category::HighEntropy,
            base_confidence: Confidence::Medium,
            // Exact Base58 alphabet (no 0/O/I/l) as a cheap prefilter; the
            // checksum gate does the real work, so hex hashes and base64
            // fragments that happen to start with `1` are rejected.
            matcher: Matcher::Plain(plain(r"\b1[1-9A-HJ-NP-Za-km-z]{25,34}\b")),
            validate: Some(base58check_gate),
            keywords: None,
            use_stopwords: false,
        },
        Rule {
            id: "ethereum_address",
            display_name: "Ethereum Address",
            category: Category::HighEntropy,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(r"\b0x[0-9a-fA-F]{40}\b")),
            validate: None,
            keywords: Some(&["0x"]),
            use_stopwords: false,
        },
        Rule {
            id: "bitcoin_wif_private_key",
            display_name: "Bitcoin WIF Private Key",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\b[5KL][0-9A-HJ-NP-Za-km-z]{50,51}\b")),
            validate: Some(entropy_gate_4_0),
            keywords: None,
            use_stopwords: false,
        },
        // --- Phase 1a: New provider rules ---

        // source: gitleaks/rules/discord.toml
        Rule {
            id: "discord_bot_token",
            display_name: "Discord Bot Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}\b")),
            validate: None,
            keywords: Some(&["discord", "bot_token"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/telegram.toml
        Rule {
            id: "telegram_bot_token",
            display_name: "Telegram Bot Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
            validate: None,
            keywords: Some(&["telegram", "bot_token"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/sendgrid.toml
        Rule {
            id: "sendgrid_api_key",
            display_name: "SendGrid API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
            validate: None,
            keywords: Some(&["SG."]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/mailgun.toml
        Rule {
            id: "mailgun_api_key",
            display_name: "Mailgun API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bkey-[0-9a-z]{32}\b")),
            validate: None,
            keywords: Some(&["key-"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/twilio.toml
        // Twilio Account SID is a public account identifier, not a secret.
        Rule {
            id: "twilio_account_sid",
            display_name: "Twilio Account SID",
            category: Category::Credential,
            base_confidence: Confidence::Low,
            matcher: Matcher::Plain(plain(r"\bAC[a-f0-9]{32}\b")),
            validate: None,
            keywords: Some(&["twilio", "account_sid"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/linear.toml
        Rule {
            id: "linear_api_key",
            display_name: "Linear API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\blin_api_[A-Za-z0-9]{40}\b")),
            validate: None,
            keywords: Some(&["lin_api_"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/notion.toml
        Rule {
            id: "notion_integration_token",
            display_name: "Notion Integration Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\b(?:secret|ntn)_[A-Za-z0-9]{40,50}\b")),
            validate: None,
            keywords: Some(&["secret_", "ntn_"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/fly.toml
        Rule {
            id: "fly_io_api_token",
            display_name: "Fly.io API Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\b(?:FlyV1 [A-Za-z0-9+/=_\-,]{40,}|fm2_[A-Za-z0-9+/=_\-]{40,})",
            )),
            validate: None,
            keywords: Some(&["FlyV1 ", "fm2_"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/doppler.toml
        Rule {
            id: "doppler_service_token",
            display_name: "Doppler Service Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bdp\.st\.[a-z_]+\.[A-Za-z0-9]{40}\b")),
            validate: None,
            keywords: Some(&["dp.st."]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/huggingface.toml
        Rule {
            id: "huggingface_token",
            display_name: "Hugging Face Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bhf_[A-Za-z0-9]{34,40}\b")),
            validate: None,
            keywords: Some(&["hf_"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/replicate.toml
        Rule {
            id: "replicate_api_token",
            display_name: "Replicate API Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\br8_[A-Za-z0-9]{40}\b")),
            validate: None,
            keywords: Some(&["r8_"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/pagerduty.toml
        Rule {
            id: "pagerduty_api_key",
            display_name: "PagerDuty API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bu\+[A-Za-z0-9_-]{20}\b")),
            validate: None,
            keywords: Some(&["pagerduty", "pd_"]),
            use_stopwords: false,
        },
        // source: gitleaks/rules/gitlab.toml — 13 variants
        Rule {
            id: "gitlab_pat",
            display_name: "GitLab Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglpat-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glpat-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_pipeline_trigger_token",
            display_name: "GitLab Pipeline Trigger Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglptt-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glptt-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_runner_registration_token",
            display_name: "GitLab Runner Registration Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bGR1348941[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["GR1348941"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_deploy_token",
            display_name: "GitLab Deploy Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bgldt-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["gldt-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_feature_flag_token",
            display_name: "GitLab Feature Flag Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglft-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glft-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_runner_token",
            display_name: "GitLab Runner Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglrt-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glrt-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_scim_oauth_token",
            display_name: "GitLab SCIM OAuth Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglsoat-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glsoat-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_ci_build_token",
            display_name: "GitLab CI Build Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglcbt-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glcbt-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_test_secret_token",
            display_name: "GitLab Test Secret Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bgltst-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["gltst-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_incoming_mail_token",
            display_name: "GitLab Incoming Mail Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglidt-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["glidt-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_oauth_app_secret",
            display_name: "GitLab OAuth App Secret",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bgloas-[A-Za-z0-9\-_]{64}\b")),
            validate: None,
            keywords: Some(&["gloas-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_agent_token",
            display_name: "GitLab Agent Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bglagent-[A-Za-z0-9\-_]{50}\b")),
            validate: None,
            keywords: Some(&["glagent-"]),
            use_stopwords: false,
        },
        Rule {
            id: "gitlab_pat_uppercase",
            display_name: "GitLab Personal Access Token (uppercase)",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bGLPAT-[A-Za-z0-9\-_]{20}\b")),
            validate: None,
            keywords: Some(&["GLPAT-"]),
            use_stopwords: false,
        },
        // ---------------- Phase 1b: context-gated rules (require assignment context + entropy) ----------------
        // Requiring key/assignment context prevents chunk-wide MD5/UUID/commit-hash false positives.
        Rule {
            id: "twilio_auth_token",
            display_name: "Twilio Auth Token",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:twilio[\w .-]{0,24}?(?:auth[_-]?token|token|secret)|\bauth_token|twilio_auth_token)["'`]?\s*[=:]\s*["'`]?([0-9a-f]{32})\b"#,
                1,
            ),
            validate: Some(|s: &str| {
                if crate::shannon_entropy(s) >= 3.8 {
                    Some(Confidence::Medium)
                } else {
                    None
                }
            }),
            keywords: Some(&["twilio", "auth_token"]),
            use_stopwords: true,
        },
        Rule {
            id: "datadog_api_key",
            display_name: "Datadog API Key",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:datadog[\w .-]{0,24}?(?:api[_-]?key|app[_-]?key|key)|\bdd_api_key|\bdd_app_key|\bdd_key|dd-api-key|dd-application-key)["'`]?\s*[=:]\s*["'`]?([0-9a-f]{32})\b"#,
                1,
            ),
            validate: Some(|s: &str| {
                if crate::shannon_entropy(s) >= 3.8 {
                    Some(Confidence::Medium)
                } else {
                    None
                }
            }),
            keywords: Some(&["datadog", "DD_API_KEY", "DD_APP_KEY", "dd-api-key"]),
            use_stopwords: true,
        },
        Rule {
            id: "vercel_access_token",
            display_name: "Vercel Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            // Matches modern prefixed tokens (`vcp_`/`vck_`/`vca_`/`vci_` -> High)
            // and legacy 24-alnum tokens right after a Vercel assignment (`Medium`).
            matcher: plain_any_cap(
                r#"\b(vc[pkai]_[A-Za-z0-9_]{24,})\b|(?i:(?:vercel[\w .-]{0,24}?token|\bvercel_token|--token)["'`]?\s*[=:]?\s*["'`]?)([A-Za-z0-9]{24})\b"#,
            ),
            validate: Some(vercel_token_gate),
            keywords: Some(&["vercel", "vcp_", "vck_", "vca_", "vci_"]),
            use_stopwords: true,
        },
        // -----------------------------------------------------------------
        // Phase 2: ~25 additional high-precision provider-prefix rules.
        // Each rule below cites its upstream source per the project
        // compliance template. Patterns are independently typed in Rust;
        // no TOML port.
        // -----------------------------------------------------------------

        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "github_user_to_server_token",
            display_name: "GitHub User-to-Server Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bghu_[A-Za-z0-9]{36}\b")),
            validate: None,
            keywords: Some(&["ghu_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "slack_webhook_url",
            display_name: "Slack Webhook URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}",
            )),
            validate: None,
            keywords: Some(&["hooks.slack.com/services/"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "discord_webhook_url",
            display_name: "Discord Webhook URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,80}",
            )),
            validate: None,
            keywords: Some(&["discord.com/api/webhooks/", "discordapp.com/api/webhooks/"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        // Mailchimp keys are 32-hex with a `-us<datacenter-number>` suffix.
        Rule {
            id: "mailchimp_api_key",
            display_name: "Mailchimp API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\b[a-f0-9]{32}-us[0-9]{1,2}\b")),
            validate: None,
            keywords: Some(&[
                "-us0", "-us1", "-us2", "-us3", "-us4", "-us5", "-us6", "-us7", "-us8", "-us9",
            ]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        // Brevo (formerly SendinBlue) v3 API keys.
        Rule {
            id: "brevo_api_key",
            display_name: "Brevo API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b")),
            validate: None,
            keywords: Some(&["xkeysib-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "square_access_token",
            display_name: "Square Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bEAAA[A-Za-z0-9_-]{60}\b")),
            validate: None,
            keywords: Some(&["EAAA"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "square_oauth_secret",
            display_name: "Square OAuth Secret",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsq0csp-[A-Za-z0-9_-]{43}\b")),
            validate: None,
            keywords: Some(&["sq0csp-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        // Airtable PATs: `pat` + 14 chars + `.` + 64-hex.
        Rule {
            id: "airtable_pat",
            display_name: "Airtable Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b")),
            validate: None,
            keywords: Some(&["pat"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        // Asana PATs are 32-hex; require assignment/key context to avoid generic-hash collisions.
        Rule {
            id: "asana_pat",
            display_name: "Asana Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:asana[\w .-]{0,24}?(?:pat|token|key)|\basana_pat|\basana_token)["'`]?\s*[=:]\s*["'`]?([0-9a-f]{32})\b"#,
                1,
            ),
            validate: Some(entropy_gate_3_5),
            keywords: Some(&["asana"]),
            use_stopwords: true,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "shopify_private_app_password",
            display_name: "Shopify Private App Password",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bshppa_[a-fA-F0-9]{32}\b")),
            validate: None,
            keywords: Some(&["shppa_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "shopify_shared_secret",
            display_name: "Shopify Shared Secret",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bshpss_[a-fA-F0-9]{32}\b")),
            validate: None,
            keywords: Some(&["shpss_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "shopify_access_token",
            display_name: "Shopify Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bshpat_[a-fA-F0-9]{32}\b")),
            validate: None,
            keywords: Some(&["shpat_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "digitalocean_pat",
            display_name: "DigitalOcean Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bdop_v1_[a-f0-9]{64}\b")),
            validate: None,
            keywords: Some(&["dop_v1_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "digitalocean_oauth_token",
            display_name: "DigitalOcean OAuth Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bdoo_v1_[a-f0-9]{64}\b")),
            validate: None,
            keywords: Some(&["doo_v1_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "digitalocean_refresh_token",
            display_name: "DigitalOcean Refresh Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bdor_v1_[a-f0-9]{64}\b")),
            validate: None,
            keywords: Some(&["dor_v1_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "heroku_api_key",
            display_name: "Heroku API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bHRKU-[A-Za-z0-9_-]{36}\b")),
            validate: None,
            keywords: Some(&["HRKU-"]),
            use_stopwords: false,
        },
        // source: coverage informed by gitleaks/config/gitleaks.toml; pattern independently derived
        // Cloudflare API tokens: 40-char base62 token. Require keyword + entropy
        // because the alphabet is too generic to stand alone.
        Rule {
            id: "cloudflare_api_token",
            display_name: "Cloudflare API Token",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:cloudflare[\w .-]{0,24}?(?:token|key)|\bcf_api_token|\bcf_token|\bapi_token|authorization:\s*bearer)["'`]?\s*[=:]?\s*["'`]?([A-Za-z0-9_-]{40})\b"#,
                1,
            ),
            validate: Some(entropy_gate_4_0),
            keywords: Some(&["cloudflare", "cf_api_token"]),
            use_stopwords: true,
        },
        // source: coverage informed by gitleaks/config/gitleaks.toml; pattern independently derived
        // Cloudflare global API key: 37-hex with explicit assignment/header context.
        Rule {
            id: "cloudflare_global_api_key",
            display_name: "Cloudflare Global API Key",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:cloudflare[\w .-]{0,24}?(?:global[\w .-]{0,12})?(?:api[_-]?key|key)|\bcf_api_key|\bcloudflare_api_key|x-auth-key)["'`]?\s*[=:]\s*["'`]?([a-f0-9]{37})\b"#,
                1,
            ),
            validate: Some(entropy_gate_3_5),
            keywords: Some(&["cloudflare", "cf_api_key", "x-auth-key"]),
            use_stopwords: true,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        // Cloudflare Origin CA key: very distinctive `v1.0-` + 24-hex + `-` + 146-hex.
        Rule {
            id: "cloudflare_origin_ca_key",
            display_name: "Cloudflare Origin CA Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b")),
            validate: None,
            keywords: Some(&["v1.0-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "new_relic_user_api_key",
            display_name: "New Relic User API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bNRAK-[A-Z0-9]{27}\b")),
            validate: None,
            keywords: Some(&["NRAK-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "new_relic_ingest_license_key",
            display_name: "New Relic Ingest License Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bNRII-[A-Za-z0-9_-]{27}\b")),
            validate: None,
            keywords: Some(&["NRII-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "new_relic_browser_key",
            display_name: "New Relic Browser Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bNRJS-[a-f0-9]{19}\b")),
            validate: None,
            keywords: Some(&["NRJS-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "atlassian_api_token",
            display_name: "Atlassian API Token",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:(?:atlassian|jira|confluence)[\w .-]{0,24}?(?:api[_-]?token|token|key)|\batlassian_api_token|\bjira_(?:api_)?token|\bconfluence_(?:api_)?token)["'`]?\s*[=:]\s*["'`]?([A-Za-z0-9]{24})\b"#,
                1,
            ),
            validate: Some(entropy_gate_4_0),
            keywords: Some(&["atlassian", "jira", "confluence"]),
            use_stopwords: true,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "postman_api_key",
            display_name: "Postman API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b")),
            validate: None,
            keywords: Some(&["PMAK-"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        Rule {
            id: "dockerhub_pat",
            display_name: "Docker Hub Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bdckr_pat_[A-Za-z0-9_-]{27,36}\b")),
            validate: None,
            keywords: Some(&["dckr_pat_"]),
            use_stopwords: false,
        },
        // source: gitleaks/config/gitleaks.toml — pattern informed by upstream; independently typed
        // Sentry user/org auth tokens (`sntrys_` and `sntryu_`).
        Rule {
            id: "sentry_user_token",
            display_name: "Sentry User Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsntry[su]_[A-Za-z0-9+/=_-]{50,200}")),
            validate: None,
            keywords: Some(&["sntrys_", "sntryu_"]),
            use_stopwords: false,
        },
        // source: coverage informed by gitleaks/config/gitleaks.toml; pattern independently derived
        // Algolia admin API keys are 32-hex; require explicit assignment/header context.
        Rule {
            id: "algolia_api_key",
            display_name: "Algolia API Key",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: plain_cap(
                r#"(?i)(?:algolia[\w .-]{0,24}?(?:api[_-]?key|admin[_-]?key|key)|\balgolia_api_key|\balgolia_admin_key|x-algolia-api-key)["'`]?\s*[=:]\s*["'`]?([a-f0-9]{32})\b"#,
                1,
            ),
            validate: Some(entropy_gate_3_5),
            keywords: Some(&["algolia", "x-algolia-api-key"]),
            use_stopwords: true,
        },
    ];

    rules.extend(rules_passwords::rules());
    rules.extend(rules_pci::rules());
    rules.extend(rules_certs::rules());
    rules.extend(rules_onepassword::rules());
    rules.extend(rules_providers::rules());
    rules
}

// ---------------------------------------------------------------------------
// Single-pass byte pre-check for un-anchored rules (PCI cards, IBAN, Bitcoin)
// ---------------------------------------------------------------------------

const F_WORD: u8 = 1 << 0;
const F_DIGIT: u8 = 1 << 1;
const F_B58: u8 = 1 << 2;
const F_WIF: u8 = 1 << 3;
const F_UPPER: u8 = 1 << 4;

const fn build_byte_flags() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        if b == b'0' {
            f = F_WORD | F_DIGIT | F_WIF;
        } else if b >= b'1' && b <= b'9' {
            f = F_WORD | F_DIGIT | F_B58 | F_WIF;
        } else if b >= b'A' && b <= b'Z' {
            f = if b == b'I' || b == b'O' {
                F_WORD | F_UPPER
            } else {
                F_WORD | F_UPPER | F_B58 | F_WIF
            };
        } else if b >= b'a' && b <= b'z' {
            f = if b == b'l' {
                F_WORD
            } else {
                F_WORD | F_B58 | F_WIF
            };
        } else if b == b'_' {
            f = F_WORD;
        }
        t[i] = f;
        i += 1;
    }
    t
}

const BYTE_FLAGS: [u8; 256] = build_byte_flags();

#[derive(Default)]
struct UnanchoredPrecheck {
    first_card_pos: Option<usize>,
    has_iban: bool,
    has_btc_addr: bool,
    has_btc_wif: bool,
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn finish_precheck_word(
    bytes: &[u8],
    end_idx: usize,
    word_len: usize,
    word_first: u8,
    word_flags_and: u8,
    need_iban: bool,
    need_btc_addr: bool,
    need_btc_wif: bool,
    res: &mut UnanchoredPrecheck,
) {
    if word_len < 4 {
        return;
    }
    if need_iban
        && !res.has_iban
        && bytes.len() >= 15
        && (BYTE_FLAGS[word_first as usize] & F_UPPER) != 0
    {
        let ws = end_idx - word_len;
        let b1 = bytes[ws + 1];
        let b2 = bytes[ws + 2];
        let b3 = bytes[ws + 3];
        if iban_country_valid(word_first, b1) && b2.is_ascii_digit() && b3.is_ascii_digit() {
            res.has_iban = true;
        }
    }
    if word_len >= 26 {
        if need_btc_addr
            && !res.has_btc_addr
            && word_len <= 35
            && word_first == b'1'
            && (word_flags_and & F_B58) != 0
        {
            res.has_btc_addr = true;
        } else if need_btc_wif
            && !res.has_btc_wif
            && (word_len == 51 || word_len == 52)
            && matches!(word_first, b'5' | b'K' | b'L')
            && (word_flags_and & F_WIF) != 0
        {
            res.has_btc_wif = true;
        }
    }
}

fn precheck_unanchored(
    bytes: &[u8],
    enabled_cards: u8,
    need_iban: bool,
    need_btc_addr: bool,
    need_btc_wif: bool,
) -> UnanchoredPrecheck {
    let mut res = UnanchoredPrecheck::default();
    let len = bytes.len();
    if len < 14 || (enabled_cards == 0 && !need_iban && !need_btc_addr && !need_btc_wif) {
        return res;
    }

    let mut word_len = 0usize;
    let mut word_first = 0u8;
    let mut word_flags_and = 0u8;
    let mut digit_run = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        let f = BYTE_FLAGS[b as usize];
        if (f & F_WORD) != 0 {
            if word_len == 0 {
                word_first = b;
                word_flags_and = f;
                word_len = 1;
            } else {
                word_flags_and &= f;
                word_len += 1;
            }
            if (f & F_DIGIT) != 0 {
                digit_run += 1;
                if digit_run == 4 && res.first_card_pos.is_none() && enabled_cards != 0 {
                    let start = i - 3;
                    if start + 14 <= len
                        && (start == 0 || !rules_pci::is_card_left_blocked(bytes[start - 1]))
                        && rules_pci::is_card_start_candidate(bytes, start, enabled_cards)
                    {
                        res.first_card_pos = Some(start);
                    }
                }
            } else {
                digit_run = 0;
            }
        } else {
            if word_len >= 4 {
                finish_precheck_word(
                    bytes,
                    i,
                    word_len,
                    word_first,
                    word_flags_and,
                    need_iban,
                    need_btc_addr,
                    need_btc_wif,
                    &mut res,
                );
            }
            word_len = 0;
            digit_run = 0;
        }
    }

    if word_len >= 4 {
        finish_precheck_word(
            bytes,
            len,
            word_len,
            word_first,
            word_flags_and,
            need_iban,
            need_btc_addr,
            need_btc_wif,
            &mut res,
        );
    }

    res
}

// ---------------------------------------------------------------------------
// RegexDetector
// ---------------------------------------------------------------------------

struct DefaultDetectorState {
    keyword_filter: Arc<KeywordFilter>,
    active_count: usize,
    enabled_pci_cards: u8,
    iban_rule_idx: Option<usize>,
    btc_addr_rule_idx: Option<usize>,
    btc_wif_rule_idx: Option<usize>,
}

/// A `Detector` backed by the static rule table in this module.
pub struct RegexDetector {
    rules: &'static [Rule],
    keyword_filter: Arc<KeywordFilter>,
    active_count: usize,
    enabled_pci_cards: u8,
    iban_rule_idx: Option<usize>,
    btc_addr_rule_idx: Option<usize>,
    btc_wif_rule_idx: Option<usize>,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(build_rules).as_slice()
}

fn build_detector_state(
    r: &'static [Rule],
    enabled: &[String],
    disabled: &[String],
) -> DefaultDetectorState {
    let mut kw_pairs: Vec<(usize, Option<&'static [&'static str]>)> = Vec::with_capacity(r.len());
    let mut active_count = 0usize;
    let mut enabled_pci_cards = 0u8;
    let mut iban_rule_idx = None;
    let mut btc_addr_rule_idx = None;
    let mut btc_wif_rule_idx = None;

    for (i, rule) in r.iter().enumerate() {
        let allowed = enabled.is_empty() || enabled.iter().any(|id| id == rule.id);
        let blocked = disabled.iter().any(|id| id == rule.id);
        if !allowed || blocked {
            continue;
        }
        active_count += 1;
        if let Some(bit) = rules_pci::card_bit_for_id(rule.id) {
            enabled_pci_cards |= bit;
        } else if rule.id == "iban" {
            iban_rule_idx = Some(i);
        } else if rule.id == "bitcoin_address" {
            btc_addr_rule_idx = Some(i);
        } else if rule.id == "bitcoin_wif_private_key" {
            btc_wif_rule_idx = Some(i);
        } else {
            kw_pairs.push((i, rule.keywords));
        }
    }

    let keyword_filter = Arc::new(KeywordFilter::build(&kw_pairs));
    DefaultDetectorState {
        keyword_filter,
        active_count,
        enabled_pci_cards,
        iban_rule_idx,
        btc_addr_rule_idx,
        btc_wif_rule_idx,
    }
}

fn default_detector_state() -> &'static DefaultDetectorState {
    static DEFAULT_STATE: OnceLock<DefaultDetectorState> = OnceLock::new();
    DEFAULT_STATE.get_or_init(|| build_detector_state(rules(), &[], &[]))
}

type MetadataMap = HashMap<&'static str, (&'static str, &'static str)>;

fn dynamic_metadata() -> &'static Mutex<MetadataMap> {
    static META: OnceLock<Mutex<MetadataMap>> = OnceLock::new();
    META.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Register a human-readable display name and rationale for a dynamically
/// loaded rule (custom rules, watchlist detectors, etc.). Checked by
/// [`display_name_for`] and [`rationale_for`] after built-in rules.
pub fn register_rule_metadata(
    id: &'static str,
    display_name: &'static str,
    rationale: &'static str,
) {
    let mut guard = match dynamic_metadata().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.insert(id, (display_name, rationale));
}

/// Return metadata for every built-in detector rule (used by `--list-detectors`
/// and config validation).
pub fn list_builtin_rules() -> Vec<RuleInfo> {
    rules()
        .iter()
        .map(|r| RuleInfo {
            id: r.id,
            display_name: r.display_name,
            category: r.category,
            confidence: r.base_confidence.clone(),
            rationale: rationale_for(r.id),
        })
        .collect()
}

/// Look up the human-readable display name for a detector id. Returns an
/// empty string if no rule with that id is registered — this only happens
/// when a stale finding (on disk, in JSON input, etc.) references a removed
/// rule. Callers should fall back to the canonical id in that case so the
/// row never renders blank.
pub fn display_name_for(detector_id: &str) -> &'static str {
    for r in rules() {
        if r.id == detector_id {
            return r.display_name;
        }
    }
    match detector_id {
        "onepassword_leaked_item_name" => return "1Password Item Name Leak",
        "watchlist_term" => return "Watchlist Term Match",
        _ => {}
    }
    let guard = match dynamic_metadata().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(&(name, _)) = guard.get(detector_id) {
        return name;
    }
    ""
}

/// One line explaining *why* a detector fires — the check behind the match,
/// so a reader can judge a finding without reverse-engineering the regex.
/// Specific text for the validated detectors, dynamic metadata for custom
/// rules, and a format-based fallback for the rest.
pub fn rationale_for(detector_id: &str) -> &'static str {
    match detector_id {
        "credit_card_visa" => "16 digits starting with 4 and the Luhn checksum holds",
        "credit_card_mastercard" => {
            "16 digits in the 51–55 or 2221–2720 range and the Luhn checksum holds"
        }
        "credit_card_amex" => "15 digits starting with 34/37 and the Luhn checksum holds",
        "credit_card_discover" => {
            "16 digits in the 6011/65/644–649 range and the Luhn checksum holds"
        }
        "credit_card_jcb" => "16 digits in the 3528–3589 range and the Luhn checksum holds",
        "credit_card_diners" => {
            "14 digits in the 300–305/36/38 range and the Luhn checksum holds"
        }
        "iban" => {
            "country code with the registry length for that country and the mod-97 checksum holds"
        }
        "bitcoin_address" => {
            "Base58 string whose Base58Check checksum holds (public address, not a key)"
        }
        "bitcoin_wif_private_key" => "Base58 private-key format with high entropy",
        "ethereum_address" => "0x followed by 40 hex digits (public address, not a key)",
        "postgres_url" | "mysql_url" | "mongodb_srv_url" | "redis_url" | "amqp_url"
        | "jdbc_url" | "url_basic_auth" => {
            "connection URL with an embedded password; graded by host (local dev hosts and default passwords rank low)"
        }
        "generic_password_assignment" => {
            "password/secret/token/api_key assigned a literal value (references, types, URLs, paths, and placeholders are ignored)"
        }
        "http_auth_bearer" => "Authorization Bearer header carrying a high-entropy token",
        "http_auth_basic" => {
            "Authorization Basic header whose base64 payload decodes to user:password"
        }
        "cli_password_flag" => "plaintext credential passed via a CLI password flag",
        "natural_language_password" => {
            "plaintext password or passphrase stated in natural language"
        }
        "private_key_pem" => "PEM-encoded private key block with base64 key material",
        "x509_certificate_pem" => "PEM-encoded X.509 certificate block",
        "certificate_signing_request_pem" => "PEM-encoded certificate signing request block",
        "pkcs_bundle_pem" => "PEM-encoded PKCS#7 / PKCS#12 bundle",
        "pgp_message_block" => "ASCII-armored PGP message block",
        "age_secret_key" => "age Bech32 secret key (AGE-SECRET-KEY-1...)",
        "putty_private_key" => "PuTTY private key file header",
        "wireguard_private_key" => "WireGuard PrivateKey assignment with high entropy",
        "apple_signing_identity" => {
            "Apple code-signing certificate identity name with 10-character Team ID"
        }
        "certificate_file_passphrase" => {
            "passphrase for a .p12/.pfx/.jks/.keystore certificate archive"
        }
        "onepassword_service_account_token" => "1Password service account token (ops_eyJ...)",
        "onepassword_secret_key" => "1Password account Secret Key (A3-...)",
        "onepassword_secret_ref" => "1Password secret reference URI (op://vault/item/field)",
        "onepassword_env_token" => "1Password service/connect/session token environment variable",
        "onepassword_cli_item_ref" => {
            "1Password CLI command referencing a vault or secret item name"
        }
        "onepassword_leaked_item_name" => {
            "matches a distinctive 1Password item title, item ID, or vault name from your watchlist"
        }
        "watchlist_term" => "matches a sensitive term from your configured watchlist",
        "jwt" => {
            "three base64url segments starting with eyJ (a signed token; often a public anon key)"
        }
        "gcp_api_key" => "AIza-prefixed Google API key format (well-known public keys are skipped)",
        "cloudflare_api_token" => {
            "40-char token right after a Cloudflare token assignment or Bearer header"
        }
        "cloudflare_global_api_key" => {
            "37-hex key right after a Cloudflare API key assignment or X-Auth-Key header"
        }
        "vercel_access_token" => {
            "prefixed Vercel token (vcp_/vck_/vca_/vci_) or 24-char token right after a Vercel assignment"
        }
        "pypi_token" => "pypi- macaroon prefix for pypi.org / test.pypi.org",
        "twilio_account_sid" => "Twilio Account SID (public account identifier, not a secret)",
        other => {
            let guard = match dynamic_metadata().lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(&(_, rationale)) = guard.get(other) {
                if !rationale.is_empty() {
                    return rationale;
                }
            }
            "matches the provider's documented key format"
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    hay: &str,
    turn_id: &sanitai_core::turn::TurnId,
    role: &Option<sanitai_core::turn::Role>,
    offset_base: usize,
    transform: &TransformChain,
    line_in_file: Option<u32>,
    detector_id: &'static str,
    category: Category,
    confidence: Confidence,
    start: usize,
    end: usize,
    raw: &str,
    out: &mut Vec<Finding>,
) {
    let fingerprint = sanitai_core::finding::compute_fingerprint(
        raw.as_bytes(),
        detector_id,
        turn_id.0.as_ref(),
        turn_id.1,
    );
    let excerpt = sanitai_core::finding::compute_excerpt(hay, &(start..end), fingerprint);
    out.push(Finding {
        turn_id: turn_id.clone(),
        detector_id,
        byte_range: (offset_base + start)..(offset_base + end),
        matched_raw: raw.to_owned(),
        transform: TransformChain(transform.0.clone()),
        confidence,
        span_kind: SpanKind::Single,
        synthetic: raw.contains("SANITAI_FAKE"),
        role: role.clone(),
        category,
        entropy_score: shannon_entropy(raw),
        context_class: sanitai_core::finding::ContextClass::Unclassified,
        fingerprint,
        line_in_file,
        excerpt,
    });
}

impl Default for RegexDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl RegexDetector {
    pub fn new() -> Self {
        Self::with_filter(&[], &[])
    }

    /// Build a `RegexDetector` with optional allowlist (`enabled`) and denylist
    /// (`disabled`) of built-in rule IDs.
    ///
    /// - When `enabled` is empty, all built-in rules except those in `disabled`
    ///   are active.
    /// - When `enabled` is non-empty, only rules listed in `enabled` and not
    ///   listed in `disabled` are active.
    pub fn with_filter(enabled: &[String], disabled: &[String]) -> Self {
        let r = rules();
        if enabled.is_empty() && disabled.is_empty() {
            let s = default_detector_state();
            return Self {
                rules: r,
                keyword_filter: Arc::clone(&s.keyword_filter),
                active_count: s.active_count,
                enabled_pci_cards: s.enabled_pci_cards,
                iban_rule_idx: s.iban_rule_idx,
                btc_addr_rule_idx: s.btc_addr_rule_idx,
                btc_wif_rule_idx: s.btc_wif_rule_idx,
            };
        }
        let s = build_detector_state(r, enabled, disabled);
        Self {
            rules: r,
            keyword_filter: s.keyword_filter,
            active_count: s.active_count,
            enabled_pci_cards: s.enabled_pci_cards,
            iban_rule_idx: s.iban_rule_idx,
            btc_addr_rule_idx: s.btc_addr_rule_idx,
            btc_wif_rule_idx: s.btc_wif_rule_idx,
        }
    }

    /// Convenience constructor disabling a specific set of built-in rule IDs.
    pub fn with_disabled(disabled: &[String]) -> Self {
        Self::with_filter(&[], disabled)
    }

    /// Number of active built-in rules after applying any enabled/disabled filters.
    pub fn active_rule_count(&self) -> usize {
        self.active_count
    }

    /// Scan a plain `&str` and append findings to `out`. Used by both the
    /// `Detector` impl and by the transform-aware cascade in `transform.rs`.
    ///
    /// `line_in_file` carries the 1-based source line attribution forward
    /// onto the resulting findings so the TUI / CLI can offer an editor
    /// jump without an extra post-pass over `findings`. Pass `None` when
    /// the parser could not produce a line number (tree-structured exports).
    //
    // NOTE: this signature is internal (`pub(crate)`) and intentionally
    // wide. Bundling the args into a struct would not pay off — every
    // caller already has each value as a separate local, and the cost of
    // allocating the struct on every chunk would show up in our scan-loop
    // benchmark.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_str(
        &self,
        hay: &str,
        turn_id: &sanitai_core::turn::TurnId,
        role: Option<sanitai_core::turn::Role>,
        offset_base: usize,
        transform: &TransformChain,
        line_in_file: Option<u32>,
        out: &mut Vec<Finding>,
    ) {
        if hay.is_empty() {
            return;
        }
        let bytes = hay.as_bytes();
        let mut kw_mask = self.keyword_filter.scan(hay);

        let precheck = precheck_unanchored(
            bytes,
            self.enabled_pci_cards,
            self.iban_rule_idx.is_some(),
            self.btc_addr_rule_idx.is_some(),
            self.btc_wif_rule_idx.is_some(),
        );
        if precheck.has_iban {
            if let Some(idx) = self.iban_rule_idx {
                kw_mask[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        if precheck.has_btc_addr {
            if let Some(idx) = self.btc_addr_rule_idx {
                kw_mask[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        if precheck.has_btc_wif {
            if let Some(idx) = self.btc_wif_rule_idx {
                kw_mask[idx / 64] |= 1u64 << (idx % 64);
            }
        }

        let mut matches: Vec<(usize, usize, &str)> = Vec::new();
        for (word_idx, &word) in kw_mask.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let rule_idx = word_idx * 64 + bit;
                if rule_idx >= self.rules.len() {
                    break;
                }
                let rule = &self.rules[rule_idx];
                // Cheap required-character guards for high-frequency keywords.
                if matches!(
                    rule.id,
                    "url_basic_auth"
                        | "postgres_url"
                        | "mysql_url"
                        | "mongodb_srv_url"
                        | "redis_url"
                        | "amqp_url"
                ) && !bytes.contains(&b'@')
                {
                    continue;
                }
                if rule.id == "generic_password_assignment"
                    && !bytes.iter().any(|&b| b == b'=' || b == b':')
                {
                    continue;
                }
                matches.clear();
                rule.matcher.find_iter(hay, &mut matches);
                for (start, end, raw) in matches.drain(..) {
                    let confidence = match rule.validate {
                        Some(f) => match f(raw) {
                            Some(c) => min_confidence(rule.base_confidence.clone(), c),
                            None => continue,
                        },
                        None => rule.base_confidence.clone(),
                    };
                    // Stopword suppression (only for rules with use_stopwords: true)
                    if rule.use_stopwords && stopwords::is_stopword(raw) {
                        continue;
                    }
                    push_finding(
                        hay,
                        turn_id,
                        &role,
                        offset_base,
                        transform,
                        line_in_file,
                        rule.id,
                        rule.category,
                        confidence,
                        start,
                        end,
                        raw,
                        out,
                    );
                }
                // Log detector id only — never raw value.
                tracing::trace!(detector = rule.id, "scan complete");
            }
        }

        if let Some(card_start) = precheck.first_card_pos {
            let mut card_matches: Vec<(&'static str, usize, usize, &str)> = Vec::new();
            rules_pci::scan_credit_cards(
                hay,
                card_start,
                self.enabled_pci_cards,
                &mut card_matches,
            );
            for (rule_id, start, end, raw) in card_matches {
                push_finding(
                    hay,
                    turn_id,
                    &role,
                    offset_base,
                    transform,
                    line_in_file,
                    rule_id,
                    Category::Pci,
                    Confidence::High,
                    start,
                    end,
                    raw,
                    out,
                );
            }
        }
    }
}

impl Detector for RegexDetector {
    fn id(&self) -> &'static str {
        "regex"
    }

    fn categories(&self) -> &'static [Category] {
        &[
            Category::Secret,
            Category::Credential,
            Category::Pii,
            Category::Pci,
            Category::HighEntropy,
        ]
    }

    fn scan<'c>(&self, chunk: &Chunk<'c>, _scratch: &mut DetectorScratch, out: &mut Vec<Finding>) {
        // Chunks are documented as "always valid UTF-8".
        let hay = match std::str::from_utf8(chunk.bytes) {
            Ok(s) => s,
            Err(_) => {
                tracing::warn!("regex_detector: chunk was not valid UTF-8, skipping");
                return;
            }
        };
        let empty = TransformChain::default();
        self.scan_str(
            hay,
            &chunk.turn_id,
            None,
            chunk.turn_offset,
            &empty,
            chunk.line_in_file,
            out,
        );
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::chunk::OffsetMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn tid() -> sanitai_core::turn::TurnId {
        (Arc::new(PathBuf::from("/tmp/test")), 0)
    }

    fn scan_for(input: &str) -> Vec<Finding> {
        let det = RegexDetector::new();
        let chunk = Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        out
    }

    #[test]
    fn shannon_entropy_basic() {
        assert!(shannon_entropy("") < 0.001);
        assert!(shannon_entropy("aaaaaaaa") < 0.001);
        // Random-ish string should have higher entropy.
        assert!(shannon_entropy("abcdefghijklmnopqrstuvwxyz") > 4.0);
    }

    #[test]
    fn luhn_valid_known_cards() {
        // Stripe test card 4242 4242 4242 4242.
        assert!(luhn_valid("4242424242424242"));
        // With dashes and spaces.
        assert!(luhn_valid("4242-4242-4242-4242"));
        // Amex test card.
        assert!(luhn_valid("378282246310005"));
        // Invalid checksum.
        assert!(!luhn_valid("4242424242424243"));
    }

    #[test]
    fn iban_valid_known() {
        // Canonical IBAN example from ISO 13616.
        assert!(iban_valid("GB82WEST12345698765432"));
        assert!(!iban_valid("GB82WEST12345698765431"));
        // DE example.
        assert!(iban_valid("DE89370400440532013000"));
    }

    #[test]
    fn detects_aws_access_key() {
        let f = scan_for("here is the key: AKIAIOSFODNN7EXAMPLE stuff");
        assert!(f.iter().any(|f| f.detector_id == "aws_access_key_id"));
    }

    #[test]
    fn detects_github_pat() {
        let f = scan_for("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789 x");
        assert!(f.iter().any(|f| f.detector_id == "github_pat_classic"));
    }

    #[test]
    fn detects_openai_key() {
        let key: String = "sk-".to_string() + &"A".repeat(48);
        let f = scan_for(&format!("key = {}", key));
        assert!(f.iter().any(|f| f.detector_id == "openai_api_key"));
    }

    #[test]
    fn detects_jwt() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9FYR50DAVcWiU";
        let f = scan_for(jwt);
        assert!(f.iter().any(|f| f.detector_id == "jwt"));
    }

    #[test]
    fn detects_pem_block_and_ignores_bare_header() {
        let block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END RSA PRIVATE KEY-----";
        let f = scan_for(block);
        let pem = f
            .iter()
            .find(|f| f.detector_id == "private_key_pem")
            .expect("full PEM block must fire");
        assert!(pem.matched_raw.contains("-----END RSA PRIVATE KEY-----"));

        // Bare header without base64 body must NOT fire (prevents doc/regex FPs).
        let bare = scan_for("docs mention -----BEGIN RSA PRIVATE KEY----- header only");
        assert!(!bare.iter().any(|f| f.detector_id == "private_key_pem"));
    }

    #[test]
    fn detects_postgres_url() {
        let f = scan_for("DB=postgres://user:hunter2@db.example.com/app");
        assert!(f.iter().any(|f| f.detector_id == "postgres_url"));
    }

    #[test]
    fn credit_card_requires_luhn() {
        let valid = scan_for("card: 4242424242424242");
        assert!(valid.iter().any(|f| f.detector_id == "credit_card_visa"));
        let invalid = scan_for("card: 4242424242424243");
        assert!(!invalid.iter().any(|f| f.detector_id == "credit_card_visa"));
    }

    fn has_card(findings: &[Finding]) -> bool {
        findings
            .iter()
            .any(|f| f.detector_id.starts_with("credit_card_"))
    }

    #[test]
    fn credit_card_float_fraction_not_a_card() {
        // Synth-parameter dump: the fractional digits are Luhn-valid by chance.
        assert!(luhn_valid("4545454680919647"));
        assert!(!has_card(&scan_for(
            "\"OSC.level\": {\"min\": 0.4545454680919647, \"max\": 0.75}"
        )));
        // Mastercard-shaped fraction and Amex-shaped fraction.
        assert!(!has_card(&scan_for("(0.5454545454545454, 1)")));
        assert!(!has_card(&scan_for("np.float64(1.378282246310005)")));
        // Integer part of a float is not a card either.
        assert!(!has_card(&scan_for("x = 4242424242424242.5")));
    }

    #[test]
    fn credit_card_url_path_id_not_a_card() {
        // Zendesk article id (13 digits) and a 16-digit path segment.
        assert!(!has_card(&scan_for(
            "https://support.example.com/hc/en-us/articles/4409472300051-Complete-Access-Hub-FAQ",
        )));
        assert!(!has_card(&scan_for(
            "https://example.com/orders/4242424242424242/receipt"
        )));
    }

    #[test]
    fn credit_card_leak_shapes_still_detected() {
        // The shapes a card actually leaks in: assignment, query string, JSON,
        // end of sentence, CSV.
        for input in [
            "card=4242424242424242",
            "export CARD=4242424242424242; exp=12/29",
            "https://pay.example.com/?cc=4242424242424242&cvv=123",
            r#"{"pan":"4242424242424242"}"#,
            "my number is 4242424242424242.",
            "name,4242424242424242,12/29",
        ] {
            assert!(
                has_card(&scan_for(input)),
                "expected a card finding in {input:?}"
            );
        }
    }

    #[test]
    fn visa_legacy_13_digit_not_matched() {
        // 13-digit Visa PANs have not been issued in decades; this one is a
        // Luhn-valid Zendesk id that used to fire.
        assert!(luhn_valid("4409472300051"));
        assert!(!has_card(&scan_for(
            "article 4409472300051 | More solutions"
        )));
    }

    #[test]
    fn mastercard_2_series_is_16_digits() {
        // Real 2221–2720 range card (16 digits, Luhn-valid) must fire…
        assert!(luhn_valid("2221000000000009"));
        let f = scan_for("card 2221000000000009");
        assert!(f.iter().any(|f| f.detector_id == "credit_card_mastercard"));
        // …while the 15-digit shape the old pattern accepted must not.
        assert!(luhn_valid("222100000000000"));
        assert!(!has_card(&scan_for("id 222100000000000 x")));
        // Facebook group id shape (15 digits, Luhn-valid) from the corpus.
        assert!(!has_card(&scan_for(
            "https://www.facebook.com/groups/222914377916832/"
        )));
    }

    #[test]
    fn base58check_known_vectors() {
        // Genesis block coinbase address.
        assert!(base58check_p2pkh_valid(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
        ));
        // 21 leading zero bytes — exercises the leading-'1' handling.
        assert!(base58check_p2pkh_valid("1111111111111111111114oLvT2"));
        // Single-character corruption breaks the checksum.
        assert!(!base58check_p2pkh_valid(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"
        ));
        // Non-alphabet character.
        assert!(!base58check_p2pkh_valid(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf0a"
        ));
        // Wrong length.
        assert!(!base58check_p2pkh_valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7"));
    }

    #[test]
    fn bitcoin_requires_base58check() {
        let btc = |input: &str| {
            scan_for(input)
                .into_iter()
                .find(|f| f.detector_id == "bitcoin_address")
        };
        // Bare and inside a URL path.
        let f = btc("send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").expect("genesis address");
        assert_eq!(
            f.confidence,
            Confidence::Medium,
            "an address is public: Medium, not High"
        );
        assert!(btc("https://blockchain.com/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_some());
        assert!(btc("1111111111111111111114oLvT2").is_some());
        // Corrupted checksum.
        assert!(btc("send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_none());
        // 32-char hex hash starting with 1 (MD5 shape, no 0/O/I/l).
        assert!(btc("sid=1a2b3c4d5e6f7a8b9c1d2e3f4a5b6c7d").is_none());
        // Base64 fragment split at '/' — high entropy, but not an address.
        assert!(
            btc("AKguiHoA/CiCTkvhItjE0GJu5uv8L/1sv9ALefFcchYszJwPfgFv0HGRpXaVW5M5++B8D").is_none()
        );
    }

    #[test]
    fn iban_requires_mod97() {
        let valid = scan_for("IBAN GB82WEST12345698765432");
        assert!(valid.iter().any(|f| f.detector_id == "iban"));
    }

    #[test]
    fn gcp_api_key_detected() {
        // GCP API keys are AIza + exactly 35 [0-9A-Za-z\-_] chars (39 chars total)
        let f = scan_for("key=AIzaSyA-1234567890abcdefghijklmnopqrstu");
        assert!(f.iter().any(|f| f.detector_id == "gcp_api_key"));
    }

    #[test]
    fn generic_assignment_requires_entropy() {
        let low = scan_for("password=password");
        assert!(!low
            .iter()
            .any(|f| f.detector_id == "generic_password_assignment"));
        // High entropy passes.
        let high = scan_for("password = 'Xa7!pQ9vR2mK4nL8zT5jB3hC6d'");
        assert!(high
            .iter()
            .any(|f| f.detector_id == "generic_password_assignment"));
    }

    fn has(findings: &[Finding], det: &str) -> bool {
        findings.iter().any(|f| f.detector_id == det)
    }

    fn conf_of(findings: &[Finding], det: &str) -> Option<Confidence> {
        findings
            .iter()
            .find(|f| f.detector_id == det)
            .map(|f| f.confidence.clone())
    }

    #[test]
    fn generic_assignment_ignores_references_types_and_placeholders() {
        const DET: &str = "generic_password_assignment";
        // Code that *handles* a secret is not a leak of one.
        for input in [
            "password: process.env.DB_PASSWORD || 'sa',",
            "clientSecret: process.env.ARM_CLIENT_SECRET,",
            "api_key = os.environ[\"OPENAI_API_KEY\"]",
            "apiKey: import.meta.env.VITE_SUPABASE_KEY",
            "password: ${DB_PASSWORD_FROM_VAULT}",
            "token: !secret home_assistant_token",
            "secret = settings.SECRET_KEY_FALLBACK",
            "password: string; confirmPassword: string;",
            "token = randomBytes(32).toString('base64url')",
            "token = mx.zeros((batch, prompt_len))",
            "JWT_SECRET=<generate-with-openssl-rand>",
            "API_KEY=your-api-key-goes-here-1234",
            "password=...&next=/dashboard",
            "token: string }> {",
        ] {
            assert!(!has(&scan_for(input), DET), "should not fire on {input:?}");
        }
        // Literal values still fire — including ones that start with `$`,
        // `!` or `@`, or contain parentheses.
        for input in [
            "password = 'Xa7!pQ9vR2mK4nL8zT5jB3hC6d'",
            "INTERNAL_API_KEY: \"7D4pQ9vR2mK4nL8zT5jB3hC6dXa7WqZ1\"",
            "DB_PASSWORD=DevPassMon123!Xq9",
            "password=$ecretXq9vR2mK4nL8",
            "password=!Xq9vR2mK4nL8zT5j",
            "password=@Xq9vR2mK4nL8zT5j",
            "password=P@ss(Xq9vR2mK4)nL8",
        ] {
            assert!(has(&scan_for(input), DET), "should fire on {input:?}");
        }
    }

    #[test]
    fn db_url_grades_local_defaults_low_and_remote_high() {
        const DET: &str = "postgres_url";
        // compose / k8s defaults: password == user, local host.
        assert_eq!(
            conf_of(
                &scan_for("DATABASE_URL=postgres://devapp:devapp@localhost:5433/devapp"),
                DET
            ),
            Some(Confidence::Low)
        );
        assert_eq!(
            conf_of(
                &scan_for("postgresql://postgres:postgres@postgres-postgresql:5432/app"),
                DET
            ),
            Some(Confidence::Low)
        );
        // Local host but a real-looking password: worth a look.
        assert_eq!(
            conf_of(
                &scan_for("postgres://app:Xq9!vR2mK4nL8zT5@localhost:5432/app"),
                DET
            ),
            Some(Confidence::Medium)
        );
        // Remote host: High regardless of how weak the password is.
        assert_eq!(
            conf_of(
                &scan_for("postgres://postgres:postgres@db.prod.example.net:5432/app"),
                DET
            ),
            Some(Confidence::High)
        );
        assert_eq!(
            conf_of(
                &scan_for("DB=postgres://user:hunter2@db.example.com/app"),
                DET
            ),
            Some(Confidence::High)
        );
        // Placeholders are not findings.
        for input in [
            "postgres://USER:PASSWORD@HOST:PORT/DB",
            "postgres://medusa:***@localhost:5432/medusa",
            "postgres://app:${DB_PASSWORD}@db.internal/app",
            "postgres://app:<password>@db.example.com/app",
        ] {
            assert!(!has(&scan_for(input), DET), "should not fire on {input:?}");
        }
        // A password that merely *starts* with `$` is a literal, not a
        // `${VAR}` / `$VAR` reference — same rule as the generic gate.
        assert_eq!(
            conf_of(
                &scan_for("postgres://app:$uperS3cret9@db.example.com:5432/app"),
                DET
            ),
            Some(Confidence::High)
        );
        for input in [
            "postgres://app:$DB_PASSWORD@db.example.com/app",
            "postgres://app:$(cat pw)@db.example.com/app",
        ] {
            assert!(!has(&scan_for(input), DET), "should not fire on {input:?}");
        }
        // Bracketed IPv6 hosts: loopback is local, a global address is not.
        assert_eq!(
            conf_of(
                &scan_for("postgres://app:Xq9vR2mK4nL8zT5@[::1]:5432/app"),
                DET
            ),
            Some(Confidence::Medium)
        );
        assert_eq!(
            conf_of(
                &scan_for("postgres://app:Xq9vR2mK4nL8zT5@[fd12:3456::10]:5432/app"),
                DET
            ),
            Some(Confidence::High)
        );
        // Same gate on the sibling rules.
        assert_eq!(
            conf_of(&scan_for("redis://:redis@redis:6379/0"), "redis_url"),
            Some(Confidence::Low)
        );
        assert_eq!(
            conf_of(
                &scan_for("mongodb+srv://svc:Zk8!qP2mR4tY7wE1@cluster0.abc.mongodb.net/db"),
                "mongodb_srv_url"
            ),
            Some(Confidence::High)
        );
    }

    #[test]
    fn cloudflare_token_needs_assignment_context() {
        const DET: &str = "cloudflare_api_token";
        let token = format!(
            "SANITAIFAKE{}",
            "0123456789abcdef"
                .repeat(2)
                .chars()
                .take(29)
                .collect::<String>()
        );
        // A chunk that merely mentions Cloudflare no longer turns every
        // 40-char run into a token: URL slug, challenge cookie, verification tag.
        for input in [
            format!("see https://community.cloudflare.com/t/{token}-rule-cannot-activate/884843"),
            format!("cloudflare cf_chl_opt = {{cH: '{token}.Tw-1788200171-1.2.1.1'}}"),
            format!("cloudflare zone: \"google-site-verification={token}\""),
        ] {
            assert!(!has(&scan_for(&input), DET), "should not fire on {input:?}");
        }
        for input in [
            format!("CLOUDFLARE_API_TOKEN={token}"),
            format!("cloudflare_api_token = \"{token}\""),
            format!("Cloudflare API token: {token}"),
            format!("# cloudflare\ncurl -H 'Authorization: Bearer {token}' https://api.cloudflare.com/client/v4/zones"),
            // Terraform provider block: the key is a bare `api_token`.
            format!("provider \"cloudflare\" {{\n  api_token = \"{token}\"\n}}"),
            // JSON / quoted-YAML key.
            format!("{{\"CLOUDFLARE_API_TOKEN\": \"{token}\"}}"),
            format!("'CLOUDFLARE_API_TOKEN': '{token}'"),
        ] {
            assert!(has(&scan_for(&input), DET), "should fire on {input:?}");
        }
    }

    #[test]
    fn vercel_token_needs_assignment_context() {
        const DET: &str = "vercel_access_token";
        let token = "Xq9vR2mK4nL8zT5jB3hC6dWa";
        assert!(!has(
            &scan_for(&format!("| Turnstile site key (vercel) | `{token}` |")),
            DET
        ));
        assert!(has(&scan_for(&format!("VERCEL_TOKEN={token}")), DET));
        assert!(has(
            &scan_for(&format!("vercel deploy --token {token}")),
            DET
        ));
        assert!(has(
            &scan_for(&format!("{{\"VERCEL_TOKEN\": \"{token}\"}}")),
            DET
        ));
    }

    #[test]
    fn pypi_token_is_anchored_on_macaroon_prefix() {
        const DET: &str = "pypi_token";
        // URL slug that used to match.
        assert!(!has(
            &scan_for(
                "https://socket.dev/blog/large-scale-npm-pypi-supply-chain-attack-uncovered-2025"
            ),
            DET
        ));
        // Real shape: `pypi-AgEIcHlwaS5vcmc` + long base64 body.
        let token = format!(
            "pypi-AgEIcHlwaS5vcmc{}",
            "AiQxMjM0NTY3OC1hYmNkLWVmZ2gtaWprbC1tbm9wcXJzdHV2AAIqWzMsIjEyMzQ1Njc4LWFiY2QiXQAABiB"
                .repeat(2)
        );
        assert!(has(&scan_for(&format!("password = {token}")), DET));
        // test.pypi.org issues macaroons located at `test.pypi.org`.
        let test_token = format!(
            "pypi-AgENdGVzdC5weXBpLm9yZw{}",
            "IkMTIzNDU2NzgtYWJjZC1lZmdoLWlqa2wtbW5vcHFyc3R1dgACJFszLCIxMjM0NTY3OC1hYmNkIl0AAAYg"
                .repeat(2)
        );
        assert!(has(&scan_for(&format!("TWINE_PASSWORD={test_token}")), DET));
        // Other `pypi-` prefixed strings (an unrelated token, a slug) do not.
        assert!(!has(
            &scan_for("pypi-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghijklmnop"),
            DET
        ));
    }

    #[test]
    fn iban_requires_registry_country_and_length() {
        // A WIPO ST13 trademark id: two letters, digits, passes mod-97 by
        // chance, but `US` issues no IBANs.
        assert!(!has(&scan_for(r#"{"ST13":"US502024123456789"}"#), "iban"));
        assert!(!iban_valid("US50202412345678"));
        // Right country, wrong length.
        assert!(!iban_valid("GB82WEST123456987654321"));
        // Registry entries still validate.
        assert!(iban_valid("GB82WEST12345698765432"));
        assert!(iban_valid("DE89370400440532013000"));
        assert_eq!(iban_length_for("GB"), Some(22));
        assert_eq!(iban_length_for("US"), None);
    }

    #[test]
    fn gcp_api_key_skips_well_known_public_keys() {
        const DET: &str = "gcp_api_key";
        assert!(!has(
            &scan_for("curl 'https://www.youtube.com/youtubei/v1/player?key=AIzaSyAO_FJ2SlqU8Q4STEHLGCilw_Y9_11qcW8'"),
            DET
        ));
        assert!(!has(
            &scan_for("example: AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"),
            DET
        ));
        // Any other well-formed key still fires.
        assert!(has(
            &scan_for("key=AIzaSyA-1234567890abcdefghijklmnopqrstu"),
            DET
        ));
    }

    #[test]
    fn never_panics_on_empty() {
        let _ = scan_for("");
    }

    #[test]
    fn display_name_for_known_rules() {
        // Spot-check five representative rules across the gitleaks-derived
        // set so a careless pretty-name rename gets caught fast.
        assert_eq!(
            super::display_name_for("aws_access_key_id"),
            "AWS Access Key"
        );
        assert_eq!(super::display_name_for("openai_api_key"), "OpenAI API Key");
        assert_eq!(
            super::display_name_for("github_pat_classic"),
            "GitHub Personal Access Token (classic)"
        );
        assert_eq!(
            super::display_name_for("slack_webhook_url"),
            "Slack Webhook URL"
        );
        assert_eq!(
            super::display_name_for("stripe_live_secret_key"),
            "Stripe Secret Key (live)"
        );
        // Every rule must carry a non-empty display name — empty would mean
        // we forgot to fill one in.
        for rule in super::rules() {
            assert!(
                !rule.display_name.is_empty(),
                "rule {} missing display_name",
                rule.id
            );
        }
    }

    #[test]
    fn display_name_for_unknown_returns_empty() {
        // Stale findings from disk may carry rule ids that have since been
        // removed. We must not panic, and callers must be able to detect
        // the miss.
        assert_eq!(super::display_name_for("definitely_not_a_real_rule"), "");
    }

    #[test]
    fn vault_legacy_token_does_not_fire_on_rust_method_call() {
        let det = RegexDetector::new();
        let chunk = Chunk {
            bytes: b"let n = s.len(); let c = s.clone();",
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        assert!(
            out.iter().all(|f| f.detector_id != "vault_legacy_token"),
            "vault_legacy_token must not fire on ordinary Rust method calls"
        );
    }

    #[test]
    fn vault_legacy_token_fires_on_high_entropy_token() {
        let det = RegexDetector::new();
        let input = "VAULT_TOKEN=s.xK9mP2qR7nL4wB8vJ5cY1eT6uA3dH0fG";
        let chunk = Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        assert!(
            out.iter().any(|f| f.detector_id == "vault_legacy_token"),
            "vault_legacy_token must fire on high-entropy token"
        );
    }

    #[test]
    fn sendgrid_key_detected() {
        let det = RegexDetector::new();
        let input = "key=SG.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let chunk = Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "sendgrid_api_key"));
    }

    #[test]
    fn gitlab_pat_detected() {
        let det = RegexDetector::new();
        let input = "token: glpat-xxxxxxxxxxxxxxxxxxxx";
        let chunk = Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "gitlab_pat"));
    }

    #[test]
    fn huggingface_token_detected() {
        let det = RegexDetector::new();
        // Pattern requires exactly 37 alphanumeric chars after "hf_"
        let input = "HF_TOKEN=hf_aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJk";
        let chunk = Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "huggingface_token"));
    }

    #[test]
    fn keyword_filter_blocks_non_matching_rules() {
        use crate::keyword_filter::KeywordFilter;
        let filter = KeywordFilter::build(&[
            (0, Some(&["discord"])),
            (1, Some(&["github"])),
            (2, None), // no keyword gate
        ]);
        let mask = filter.scan("nothing relevant here");
        assert!(!KeywordFilter::rule_fires(&mask, 0));
        assert!(!KeywordFilter::rule_fires(&mask, 1));
        assert!(KeywordFilter::rule_fires(&mask, 2));
    }

    #[test]
    fn keyword_filter_with_match() {
        use crate::keyword_filter::KeywordFilter;
        let filter = KeywordFilter::build(&[(0, Some(&["discord"])), (1, Some(&["github"]))]);
        let mask = filter.scan("I use discord for my team");
        assert!(KeywordFilter::rule_fires(&mask, 0));
        assert!(!KeywordFilter::rule_fires(&mask, 1));
    }

    #[test]
    fn twilio_auth_token_fires_with_context() {
        let f = scan_for("TWILIO_AUTH_TOKEN=abcdef1234567890abcdef1234567890");
        assert!(
            f.iter().any(|f| f.detector_id == "twilio_auth_token"),
            "twilio_auth_token must fire when twilio context keyword is present"
        );
    }

    #[test]
    fn twilio_auth_token_no_context_does_not_fire() {
        let f = scan_for("some_random_hash=abcdef1234567890abcdef1234567890");
        assert!(
            !f.iter().any(|f| f.detector_id == "twilio_auth_token"),
            "twilio_auth_token must not fire without context keyword"
        );
    }

    #[test]
    fn vault_legacy_token_upgraded_version_fires_with_context() {
        let f = scan_for("vault: s.xK9mP2qR7nLwF5vB3tY8hD1jC");
        assert!(
            f.iter().any(|f| f.detector_id == "vault_legacy_token"),
            "vault_legacy_token must fire with vault context keyword"
        );
    }

    #[test]
    fn vault_legacy_token_no_context_does_not_fire() {
        let f = scan_for("s.xK9mP2qR7nLwF5vB3tY8hD1jC");
        assert!(
            !f.iter().any(|f| f.detector_id == "vault_legacy_token"),
            "vault_legacy_token must not fire without vault context"
        );
    }

    #[test]
    fn datadog_api_key_fires_with_context() {
        let f = scan_for("DD_API_KEY=abcdef1234567890abcdef1234567890");
        assert!(
            f.iter().any(|f| f.detector_id == "datadog_api_key"),
            "datadog_api_key must fire when DD_API_KEY context is present"
        );
    }

    #[test]
    fn stopword_does_not_suppress_high_specificity_rules() {
        let det = RegexDetector::new();
        let input =
            "sendgrid key: SG.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let chunk = Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&chunk, &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "sendgrid_api_key"));
    }

    // -----------------------------------------------------------------
    // Phase 2 rule coverage. Each rule below has at least one positive
    // and one negative case. All synthetic credentials carry the
    // `SANITAI_FAKE` marker in the surrounding test text so static
    // greps can confirm none are real.
    // -----------------------------------------------------------------

    fn assert_fires(input: &str, id: &str) {
        let f = scan_for(input);
        assert!(
            f.iter().any(|f| f.detector_id == id),
            "rule {id} must fire on input: {input}"
        );
    }

    fn assert_does_not_fire(input: &str, id: &str) {
        let f = scan_for(input);
        assert!(
            !f.iter().any(|f| f.detector_id == id),
            "rule {id} must NOT fire on input: {input}"
        );
    }

    #[test]
    fn github_user_to_server_token() {
        // SANITAI_FAKE — ghu_ + exactly 36 alnum
        let token = format!("ghu_{}", "A".repeat(36));
        assert_fires(&token, "github_user_to_server_token");
        // ghp_ prefix is a different rule — must not fire here.
        assert_does_not_fire(
            &format!("ghp_{}", "A".repeat(36)),
            "github_user_to_server_token",
        );
    }

    #[test]
    fn slack_webhook_url() {
        // SANITAI_FAKE — uniform-letter token so GitHub Push Protection's
        // provider-format check rejects it as a known synthetic.
        let token: String = "A".repeat(24);
        assert_fires(
            &format!("post to https://hooks.slack.com/services/T00000000/B00000000/{token} ok?"),
            "slack_webhook_url",
        );
        // hooks.example.com is not Slack — must not fire.
        assert_does_not_fire(
            &format!("https://hooks.example.com/services/T00000000/B00000000/{token}"),
            "slack_webhook_url",
        );
    }

    #[test]
    fn discord_webhook_url() {
        // SANITAI_FAKE — uniform-letter token, all-zero numeric id.
        let token: String = "A".repeat(60);
        let url = format!("https://discord.com/api/webhooks/100000000000000000/{token}");
        assert_fires(&url, "discord_webhook_url");
        // discord.com without /api/webhooks/ must not match.
        assert_does_not_fire(
            "https://discord.com/channels/123/456",
            "discord_webhook_url",
        );
    }

    #[test]
    fn mailchimp_api_key() {
        // SANITAI_FAKE — 32 zeros + -us<n>. Low entropy on purpose.
        let key: String = "0".repeat(32);
        assert_fires(&format!("mc={key}-us12 ok"), "mailchimp_api_key");
        // 32-hex without -us<n> suffix must not match.
        assert_does_not_fire(&key, "mailchimp_api_key");
    }

    #[test]
    fn brevo_api_key() {
        // SANITAI_FAKE — 64 zeros + 16-char marker.
        let payload = format!("xkeysib-{}-SANITAIFAKE12345", "0".repeat(64));
        assert_fires(&payload, "brevo_api_key");
        // Wrong prefix — must not match.
        assert_does_not_fire(
            &format!("wrongkey-{}-SANITAIFAKE12345", "0".repeat(64)),
            "brevo_api_key",
        );
    }

    #[test]
    fn square_access_token() {
        // SANITAI_FAKE — EAAA + 60 chars
        let token = format!("EAAA{}", "a".repeat(60));
        assert_fires(&format!("token={token}"), "square_access_token");
        // EAA prefix (only 3 A's) must not match.
        assert_does_not_fire(&format!("EAAa{}", "a".repeat(60)), "square_access_token");
    }

    #[test]
    fn square_oauth_secret() {
        // SANITAI_FAKE — sq0csp- + 43 chars
        let token = format!("sq0csp-{}", "a".repeat(43));
        assert_fires(&format!("secret={token}"), "square_oauth_secret");
        // sq0csb (different middle char) must not match.
        assert_does_not_fire(&format!("sq0csb-{}", "a".repeat(43)), "square_oauth_secret");
    }

    #[test]
    fn airtable_pat() {
        // SANITAI_FAKE — marker (11) + 3 zeros = 14 alnum after `pat`, then 64 zeros after dot.
        let token = format!("patSANITAIFAKE000.{}", "0".repeat(64));
        assert_fires(&token, "airtable_pat");
        // Wrong prefix length (only 13 chars after pat).
        assert_does_not_fire(
            &format!("patSANITAIFAKE00.{}", "0".repeat(64)),
            "airtable_pat",
        );
    }

    #[test]
    fn asana_pat() {
        // SANITAI_FAKE — 32-hex with entropy ≥ 3.5, not in the stopword list
        // (which suppresses the canonical `0123456789abcdef...` cycled pattern).
        let key = "1234567890abcdef1234567890abcdef";
        assert_fires(&format!("ASANA_PAT={key}"), "asana_pat");
        // No keyword — should not fire even with the right shape.
        assert_does_not_fire(key, "asana_pat");
    }

    #[test]
    fn shopify_private_app_password() {
        // SANITAI_FAKE — shppa_ + 32 zeros.
        let key: String = "0".repeat(32);
        assert_fires(
            &format!("shopify=shppa_{key}"),
            "shopify_private_app_password",
        );
        // shppa_ prefix but only 31 hex — must not match.
        assert_does_not_fire(
            &format!("shppa_{}", "0".repeat(31)),
            "shopify_private_app_password",
        );
    }

    #[test]
    fn shopify_shared_secret() {
        // SANITAI_FAKE
        let key: String = "0".repeat(32);
        assert_fires(&format!("shpss_{key}"), "shopify_shared_secret");
        // Wrong prefix.
        assert_does_not_fire(&format!("shppx_{key}"), "shopify_shared_secret");
    }

    #[test]
    fn shopify_access_token() {
        // SANITAI_FAKE
        let key: String = "0".repeat(32);
        assert_fires(&format!("shpat_{key}"), "shopify_access_token");
        assert_does_not_fire(&format!("shopat_{key}"), "shopify_access_token");
    }

    #[test]
    fn digitalocean_pat() {
        // SANITAI_FAKE — dop_v1_ + 64 hex
        let token = format!("dop_v1_{}", "a".repeat(64));
        assert_fires(&format!("DO={token}"), "digitalocean_pat");
        // 63 hex (one short) must not fire.
        assert_does_not_fire(&format!("dop_v1_{}", "a".repeat(63)), "digitalocean_pat");
    }

    #[test]
    fn digitalocean_oauth_token() {
        // SANITAI_FAKE
        let token = format!("doo_v1_{}", "f".repeat(64));
        assert_fires(&token, "digitalocean_oauth_token");
        // dop_v1_ must not be picked up as oauth.
        assert_does_not_fire(
            &format!("dop_v1_{}", "f".repeat(64)),
            "digitalocean_oauth_token",
        );
    }

    #[test]
    fn digitalocean_refresh_token() {
        // SANITAI_FAKE
        let token = format!("dor_v1_{}", "0".repeat(64));
        assert_fires(&token, "digitalocean_refresh_token");
        assert_does_not_fire(
            &format!("dor_v2_{}", "0".repeat(64)),
            "digitalocean_refresh_token",
        );
    }

    #[test]
    fn heroku_api_key() {
        // SANITAI_FAKE — HRKU- + 36 chars
        let token = format!("HRKU-{}", "A".repeat(36));
        assert_fires(&format!("token={token}"), "heroku_api_key");
        // 35 chars must not fire.
        assert_does_not_fire(&format!("HRKU-{}", "A".repeat(35)), "heroku_api_key");
    }

    #[test]
    fn cloudflare_api_token_with_keyword() {
        // SANITAI_FAKE — marker + cycled hex. Entropy is 22+ unique chars
        // across 40 (log2 ≈ 4.46), passing the rule's 4.0 threshold while
        // staying obviously synthetic to upstream scanners.
        let token = format!(
            "SANITAIFAKE{}",
            "0123456789abcdef"
                .repeat(2)
                .chars()
                .take(29)
                .collect::<String>()
        );
        assert_fires(
            &format!("CLOUDFLARE_API_TOKEN={token}"),
            "cloudflare_api_token",
        );
        // No keyword — must not fire.
        assert_does_not_fire(&format!("random={token}"), "cloudflare_api_token");
    }

    #[test]
    fn cloudflare_global_api_key_with_keyword() {
        // SANITAI_FAKE — exactly 37 hex with cloudflare keyword.
        // We use `CF_API_KEY` (unique to this rule) rather than the
        // longer `CLOUDFLARE_API_KEY` because the shared keyword
        // `CLOUDFLARE` is registered earlier (for the api_token rule)
        // and Aho-Corasick's leftmost-first scan would shadow the
        // longer pattern.
        let key: String = "0123456789abcdef".repeat(3).chars().take(37).collect();
        assert_fires(&format!("CF_API_KEY={key}"), "cloudflare_global_api_key");
        // No keyword — must not fire.
        assert_does_not_fire(&format!("hash={key}"), "cloudflare_global_api_key");
    }

    #[test]
    fn cloudflare_origin_ca_key() {
        // SANITAI_FAKE — v1.0- + 24-hex + - + 146-hex
        let token = format!("v1.0-{}-{}", "a".repeat(24), "b".repeat(146));
        assert_fires(&token, "cloudflare_origin_ca_key");
        // Wrong version prefix.
        assert_does_not_fire(
            &format!("v2.0-{}-{}", "a".repeat(24), "b".repeat(146)),
            "cloudflare_origin_ca_key",
        );
    }

    #[test]
    fn new_relic_user_api_key() {
        // SANITAI_FAKE — NRAK- + 27 [A-Z0-9]
        let token = format!("NRAK-{}", "A".repeat(27));
        assert_fires(&token, "new_relic_user_api_key");
        // Lowercase letters not allowed in payload.
        assert_does_not_fire(
            &format!("NRAK-{}", "a".repeat(27)),
            "new_relic_user_api_key",
        );
    }

    #[test]
    fn new_relic_ingest_license_key() {
        // SANITAI_FAKE
        let token = format!("NRII-{}", "a".repeat(27));
        assert_fires(&token, "new_relic_ingest_license_key");
        // 26 chars too short.
        assert_does_not_fire(
            &format!("NRII-{}", "a".repeat(26)),
            "new_relic_ingest_license_key",
        );
    }

    #[test]
    fn new_relic_browser_key() {
        // SANITAI_FAKE — NRJS- + 19 hex
        let token = format!("NRJS-{}", "abcdef0123456789abc"); // 19 hex chars
        assert_fires(&token, "new_relic_browser_key");
        // Uppercase hex not allowed by the pattern.
        assert_does_not_fire("NRJS-ABCDEF0123456789ABC", "new_relic_browser_key");
    }

    #[test]
    fn atlassian_api_token_with_keyword() {
        // SANITAI_FAKE — marker + cycled hex (24 chars total). 22 unique chars over
        // 24 → entropy ≈ 4.46 bits/byte, passing the rule's 4.0 threshold.
        let token = format!("SANITAIFAKE{}", "0123456789abc");
        assert_fires(
            &format!("ATLASSIAN_API_TOKEN={token}"),
            "atlassian_api_token",
        );
        // No keyword — must not fire.
        assert_does_not_fire(&format!("random={token}"), "atlassian_api_token");
    }

    #[test]
    fn postman_api_key() {
        // SANITAI_FAKE — PMAK- + 24 hex + - + 34 hex
        let token = format!("PMAK-{}-{}", "a".repeat(24), "b".repeat(34));
        assert_fires(&token, "postman_api_key");
        // Mismatched segment lengths.
        assert_does_not_fire(
            &format!("PMAK-{}-{}", "a".repeat(20), "b".repeat(34)),
            "postman_api_key",
        );
    }

    #[test]
    fn dockerhub_pat() {
        // SANITAI_FAKE — dckr_pat_ + 27..36 chars
        let token = format!("dckr_pat_{}", "a".repeat(30));
        assert_fires(&token, "dockerhub_pat");
        // Too short (15 chars).
        assert_does_not_fire(&format!("dckr_pat_{}", "a".repeat(15)), "dockerhub_pat");
    }

    #[test]
    fn sentry_user_token() {
        // SANITAI_FAKE — sntrys_ + long base64-ish payload
        let token = format!("sntrys_{}", "a".repeat(80));
        assert_fires(&token, "sentry_user_token");
        // Too short payload (40 chars).
        assert_does_not_fire(&format!("sntrys_{}", "a".repeat(40)), "sentry_user_token");
    }

    #[test]
    fn algolia_api_key_with_keyword() {
        // SANITAI_FAKE — 32-hex with entropy ≥ 3.5, not in the stopword list.
        let key = "1234567890abcdef1234567890abcdef";
        assert_fires(&format!("ALGOLIA_ADMIN_KEY={key}"), "algolia_api_key");
        // No keyword — must not fire.
        assert_does_not_fire(&format!("hash={key}"), "algolia_api_key");
    }

    #[test]
    fn placeholder_values_are_suppressed_by_stopwords() {
        // The string "0123456789abcdef0123456789abcdef" is shaped like a
        // valid 32-hex provider key, has high entropy, but is a doc
        // placeholder — it is in the stopword list and must be
        // suppressed for keyword-gated 32-hex rules.
        let f = scan_for("ASANA_PAT=0123456789abcdef0123456789abcdef");
        assert!(
            !f.iter().any(|f| f.detector_id == "asana_pat"),
            "asana_pat must be suppressed by stopword for hex doc placeholder"
        );
        // `deadbeef...` is another canonical filler — also stopworded.
        let f = scan_for("ALGOLIA_ADMIN_KEY=deadbeefdeadbeefdeadbeefdeadbeef");
        assert!(
            !f.iter().any(|f| f.detector_id == "algolia_api_key"),
            "algolia_api_key must be suppressed by stopword for deadbeef filler"
        );
    }

    #[test]
    fn no_hot_path_fancy_regex_and_only_expected_unanchored_rules() {
        let all = super::rules();
        for rule in all {
            assert!(
                !matches!(rule.matcher, Matcher::Fancy(_) | Matcher::FancyCap(_, _)),
                "rule {} must not use backtracking fancy_regex on the hot path",
                rule.id
            );
            if rule.keywords.is_none() {
                let allowed_unanchored = matches!(rule.matcher, Matcher::PciCard)
                    || matches!(
                        rule.id,
                        "iban" | "bitcoin_address" | "bitcoin_wif_private_key"
                    );
                assert!(
                    allowed_unanchored,
                    "rule {} has keywords: None but is not handled by precheck_unanchored",
                    rule.id
                );
            }
        }
    }

    #[test]
    fn aws_secret_access_key_linear_boundary_cases() {
        // SANITAI_FAKE — 40-char high-entropy secrets ending in `=`, `/`, `+`, and EOF.
        let s_eq = "xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2uI0oP3n=";
        let s_slash = "xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2uI0oP3n/";
        let s_plus = "xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2uI0oP3n+";
        assert_eq!(s_eq.len(), 40);
        assert_fires(
            &format!(r#""aws_secret_access_key": "{s_eq}""#),
            "aws_secret_access_key",
        );
        assert_fires(
            &format!("AWS_SECRET_KEY={s_slash}"),
            "aws_secret_access_key",
        );
        assert_fires(
            &format!("aws-sec-key => '{s_plus}'"),
            "aws_secret_access_key",
        );
        assert_fires(
            &format!("aws sec access key: {s_eq}"),
            "aws_secret_access_key",
        );
        // 41-char secret must NOT match (same as negative lookahead `(?![A-Za-z0-9/+=])`).
        assert_does_not_fire(
            &format!("AWS_SECRET_ACCESS_KEY={s_eq}X"),
            "aws_secret_access_key",
        );
    }

    #[test]
    fn credit_card_linear_scanner_filtering_and_edge_cases() {
        // Diners 4-4-4-2 format (Luhn valid: 3056 9309 0259 04)
        assert_fires("card 3056 9309 0259 04", "credit_card_diners");
        assert_fires("card 3056-9309-0259-04", "credit_card_diners");
        // Underscore before card is allowed by `(?<![./A-Za-z0-9])`.
        assert_fires("card_4242424242424242", "credit_card_visa");
        // Invalid Luhn followed by valid card in same chunk.
        assert_fires(
            "bad 4000-0000-0000-0001 good 4242-4242-4242-4242",
            "credit_card_visa",
        );
        // Overlapping group after failed Luhn.
        assert_fires("4000-4242-4242-4242-4242", "credit_card_visa");
        // Filter allowlist / denylist must honor individual PCI rules.
        let only_visa = RegexDetector::with_filter(&["credit_card_visa".to_owned()], &[]);
        assert_eq!(only_visa.active_rule_count(), 1);
        let chunk = Chunk {
            bytes: b"visa 4242424242424242 mc 5555555555554444",
            offset_map: OffsetMap::new_linear(0),
            turn_offset: 0,
            is_message_start: true,
            turn_id: tid(),
            line_in_file: None,
        };
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        only_visa.scan(&chunk, &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "credit_card_visa"));
        assert!(!out
            .iter()
            .any(|f| f.detector_id == "credit_card_mastercard"));

        let no_visa = RegexDetector::with_disabled(&["credit_card_visa".to_owned()]);
        assert_eq!(
            no_visa.active_rule_count(),
            RegexDetector::new().active_rule_count() - 1
        );
        let mut out2 = Vec::new();
        no_visa.scan(&chunk, &mut scratch, &mut out2);
        assert!(!out2.iter().any(|f| f.detector_id == "credit_card_visa"));
        assert!(out2
            .iter()
            .any(|f| f.detector_id == "credit_card_mastercard"));
    }

    #[test]
    #[ignore = "run with `cargo test --release -p sanitai-detectors bench_hot_path_throughput -- --ignored --nocapture`"]
    fn bench_hot_path_throughput() {
        use crate::transform::TransformDetector;
        use std::time::Instant;

        let regex_det = Arc::new(RegexDetector::new());
        let transform_det = TransformDetector::with_defaults(Arc::clone(&regex_det));

        // 1) Clean prose/markdown (~32 KB chunk)
        let prose_unit = "The quick brown fox jumps over the lazy dog while reviewing architecture notes, deployment checklists, and performance benchmarks for local file scanning on macOS 26.5 with Apple Silicon. ";
        let prose_chunk: String = prose_unit.repeat(32_768 / prose_unit.len() + 1);

        // 2) Realistic Rust/TS source code (~32 KB chunk)
        let code_unit = "pub fn handle_connection_request(path: &str, flags: u32) -> Result<usize, Error> {\n    // /Users/dev/Documents/git/sanitai/crates/sanitai-detectors/src/regex_detector.rs\n    let addr = 0x1a2b3c4d;\n    let commit = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";\n    let cfg = TransformDetectorConfiguration::default();\n    match flags & 0xff {\n        0 => Ok(path.len()),\n        _ => Err(Error::InvalidState),\n    }\n}\n";
        let code_chunk: String = code_unit.repeat(32_768 / code_unit.len() + 1);

        // 3) Realistic Claude Code JSONL transcript chunk (~32 KB chunk)
        let jsonl_unit = r#"{"type":"assistant","uuid":"a1b2c3d4-e5f6-7890-abcd-ef1234567890","message":{"role":"assistant","content":"Checking https://docs.example.com/en-us/api/reference and reading /Users/dev/Documents/git/project/src/handler.rs.\nThe build succeeded in 1.42s with commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.\n\"status\": \"ok\"","usage":{"input_tokens":1420,"output_tokens":385,"cache_read_input_tokens":12000}}}"#;
        let jsonl_chunk: String =
            format!("{jsonl_unit}\n").repeat(32_768 / (jsonl_unit.len() + 1) + 1);

        // 4) Unescaped JSON-heavy chunk (many \n and \" in prose)
        let escaped_unit = r#"{\"summary\": \"Fixed race condition in worker pool\\nUpdated unit tests and verified zero regressions\\nSee https://example.org/pull/1234\", \"hash\": \"deadbeef0123456789abcdef0123456789abcdef\"}"#;
        let escaped_chunk: String =
            format!("{escaped_unit}\n").repeat(32_768 / (escaped_unit.len() + 1) + 1);

        // 5) Keyword-heavy DevOps/config chunk (triggers password/docker/curl/cloudflare/etc. gates)
        let kw_unit = "const cfg = { password: process.env.DB_PASSWORD, api_key: 'your_api_key', token: getToken() };\n// docker ps && curl -s https://api.cloudflare.com/client/v4/status (email: dev@example.com)\n// Datadog metrics, Discord community, Jira ticket ABC-123, AWS Lambda timeout 30s.\n";
        let kw_chunk: String = kw_unit.repeat(32_768 / kw_unit.len() + 1);

        let workloads = [
            ("prose_32k", &prose_chunk),
            ("code_32k", &code_chunk),
            ("claude_jsonl_32k", &jsonl_chunk),
            ("json_escaped_32k", &escaped_chunk),
            ("keyword_heavy_32k", &kw_chunk),
        ];

        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        let iters = 1000usize; // ~32 MB per workload

        for (name, data) in workloads {
            let chunk = Chunk {
                bytes: data.as_bytes(),
                offset_map: OffsetMap::new_linear(0),
                turn_offset: 0,
                is_message_start: true,
                turn_id: tid(),
                line_in_file: None,
            };
            let total_mb = (data.len() * iters) as f64 / (1024.0 * 1024.0);

            let t0 = Instant::now();
            for _ in 0..iters {
                out.clear();
                regex_det.scan(&chunk, &mut scratch, &mut out);
            }
            let dt_regex = t0.elapsed().as_secs_f64();

            let t1 = Instant::now();
            for _ in 0..iters {
                out.clear();
                transform_det.scan(&chunk, &mut scratch, &mut out);
            }
            let dt_transform = t1.elapsed().as_secs_f64();

            let t2 = Instant::now();
            for _ in 0..iters {
                out.clear();
                regex_det.scan(&chunk, &mut scratch, &mut out);
                transform_det.scan(&chunk, &mut scratch, &mut out);
            }
            let dt_both = t2.elapsed().as_secs_f64();

            eprintln!(
                "{name:<18} | Regex: {:>7.1} MB/s | Transform: {:>7.1} MB/s | Combined: {:>7.1} MB/s | findings={}",
                total_mb / dt_regex,
                total_mb / dt_transform,
                total_mb / dt_both,
                out.len()
            );
        }

        // Per-rule breakdown on keyword_heavy_32k to spot any slow regexes.
        let kw_mask = regex_det.keyword_filter.scan(&kw_chunk);
        let mut timings: Vec<(&'static str, f64, usize)> = Vec::new();
        let mut mvec = Vec::new();
        for (word_idx, &word) in kw_mask.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let rule_idx = word_idx * 64 + bit;
                if rule_idx >= regex_det.rules.len() {
                    break;
                }
                let rule = &regex_det.rules[rule_idx];
                let t = Instant::now();
                let mut total_m = 0usize;
                for _ in 0..200 {
                    mvec.clear();
                    rule.matcher.find_iter(&kw_chunk, &mut mvec);
                    total_m += mvec.len();
                }
                let mb = (kw_chunk.len() * 200) as f64 / (1024.0 * 1024.0);
                timings.push((rule.id, mb / t.elapsed().as_secs_f64(), total_m / 200));
            }
        }
        timings.sort_by(|a, b| a.1.total_cmp(&b.1));
        eprintln!("--- keyword_heavy_32k per-rule speeds ---");
        for (id, mbps, matches_per_chunk) in timings {
            eprintln!(
                "  {id:<34} {:>8.1} MB/s  (matches/chunk={matches_per_chunk})",
                mbps
            );
        }
    }
}
