//! Transform-aware cascading detector.
//!
//! Decodes embedded base64 / base64url, hex, URL-encoded, gzip, and
//! JSON-escaped payloads and scans the decoded text with a wrapped
//! [`RegexDetector`]. Raw unencoded text is NOT scanned here (callers run
//! [`RegexDetector`] directly), preventing 2× duplicate findings.
//!
//! Security invariants:
//! - **Decode budget**: total decoded UTF-8 bytes are bounded by
//!   [`TransformConfig::max_decode_bytes`]. Non-UTF-8 / binary base64 blobs
//!   (e.g. embedded images) do not consume the decode budget.
//! - **Depth cap**: recursion is bounded by [`TransformConfig::max_depth`]
//!   (default 2).
//! - **Cycle detection**: an `xxhash64` of every decoded blob is recorded
//!   in a per-chunk set so fixed points short-circuit immediately.
//! - **Zero allocation of raw secrets into logs**: no `tracing` call here
//!   takes untrusted content as an argument.

use crate::regex_detector::RegexDetector;
use base64::{
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine as _,
};
use flate2::read::GzDecoder;
use sanitai_core::{
    chunk::{Chunk, DetectorScratch},
    finding::{compute_excerpt, Finding, Transform, TransformChain},
    traits::{Category, Detector},
};
use std::hash::Hasher;
use std::io::Read;
use std::ops::Range;
use std::sync::Arc;
use twox_hash::XxHash64;

fn hash64(bytes: &[u8]) -> u64 {
    let mut h = XxHash64::with_seed(0);
    h.write(bytes);
    h.finish()
}

#[derive(Debug, Clone)]
pub struct TransformConfig {
    pub max_depth: u8,
    pub max_decode_bytes: usize,
}

impl Default for TransformConfig {
    fn default() -> Self {
        Self {
            max_depth: 2,
            max_decode_bytes: 65_536,
        }
    }
}

pub struct TransformDetector {
    inner: Arc<RegexDetector>,
    config: TransformConfig,
}

impl TransformDetector {
    pub fn new(inner: Arc<RegexDetector>, config: TransformConfig) -> Self {
        Self { inner, config }
    }

    pub fn with_defaults(inner: Arc<RegexDetector>) -> Self {
        Self::new(inner, TransformConfig::default())
    }
}

// ---------------------------------------------------------------------------
// Single-pass byte classification & candidate extraction (zero regex)
// ---------------------------------------------------------------------------

const TF_B64_UPPER: u8 = 1 << 0;
const TF_B64_LOWER: u8 = 1 << 1;
const TF_B64_DIGIT: u8 = 1 << 2;
const TF_B64_PLUS: u8 = 1 << 3;
const TF_B64_SLASH: u8 = 1 << 4;
const TF_B64_URL: u8 = 1 << 5;
const TF_HEX: u8 = 1 << 6;
const TF_B64_ANY: u8 =
    TF_B64_UPPER | TF_B64_LOWER | TF_B64_DIGIT | TF_B64_PLUS | TF_B64_SLASH | TF_B64_URL;

const fn build_transform_flags() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        if b >= b'A' && b <= b'Z' {
            f |= TF_B64_UPPER;
            if b <= b'F' {
                f |= TF_HEX;
            }
        } else if b >= b'a' && b <= b'z' {
            f |= TF_B64_LOWER;
            if b <= b'f' {
                f |= TF_HEX;
            }
        } else if b >= b'0' && b <= b'9' {
            f |= TF_B64_DIGIT | TF_HEX;
        } else if b == b'+' {
            f |= TF_B64_PLUS;
        } else if b == b'/' {
            f |= TF_B64_SLASH;
        } else if b == b'-' || b == b'_' {
            f |= TF_B64_URL;
        }
        t[i] = f;
        i += 1;
    }
    t
}

const T_FLAGS: [u8; 256] = build_transform_flags();

#[inline]
fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Zero-allocation pre-filter for hex runs: returns true only if the decoded
/// bytes start with gzip magic (`1f 8b`) or could be valid >=85% printable
/// UTF-8. Rejects random SHA-256 / Git SHAs / MD5 hashes in nanoseconds before
/// allocating a decode buffer.
fn hex_candidate_could_be_printable_or_gzip(hex_bytes: &[u8]) -> bool {
    let len = hex_bytes.len();
    if len < 32 || !len.is_multiple_of(2) {
        return false;
    }
    let b0 = (hex_nibble(hex_bytes[0]) << 4) | hex_nibble(hex_bytes[1]);
    let b1 = (hex_nibble(hex_bytes[2]) << 4) | hex_nibble(hex_bytes[3]);
    if b0 == 0x1f && b1 == 0x8b {
        return true;
    }

    let total_bytes = len / 2;
    let max_bad = total_bytes * 15 / 100;
    let mut bad = 0usize;
    let mut expect_cont: u8 = 0;
    let mut i = 0usize;
    while i < len {
        let v = (hex_nibble(hex_bytes[i]) << 4) | hex_nibble(hex_bytes[i + 1]);
        if expect_cont > 0 {
            if (0x80..=0xbf).contains(&v) {
                expect_cont -= 1;
            } else {
                return false;
            }
        } else if v < 0x80 {
            if !((0x20..=0x7e).contains(&v) || matches!(v, b'\t' | b'\n' | b'\r')) {
                bad += 1;
                if bad > max_bad {
                    return false;
                }
            }
        } else if (0xc2..=0xdf).contains(&v) {
            expect_cont = 1;
        } else if (0xe0..=0xef).contains(&v) {
            expect_cont = 2;
        } else if (0xf0..=0xf4).contains(&v) {
            expect_cont = 3;
        } else {
            return false;
        }
        i += 2;
    }
    expect_cont == 0
}

#[inline]
fn b64_body_eligible(
    body: &[u8],
    mask: u8,
    slashes: u32,
    has_double_upper: bool,
    pad: usize,
) -> bool {
    let len = body.len();
    if len < 20 || len % 4 == 1 {
        return false;
    }
    if body[0] == b'/' {
        return false;
    }
    // Skip Unix/URL paths with >=2 slashes while preserving gzipped base64 (`H4s...`).
    if slashes >= 2 && !body.starts_with(b"H4s") {
        return false;
    }
    // Mixing standard (`+`/`/`) and URL-safe (`-`/`_`) alphabets is never valid base64.
    if (mask & TF_B64_URL) != 0 && (mask & (TF_B64_PLUS | TF_B64_SLASH)) != 0 {
        return false;
    }
    // Skip pure lowercase / snake_case / kebab-case / lowercase hex / numeric runs.
    if (mask & TF_B64_UPPER) == 0 {
        return false;
    }
    // Skip ALL_CAPS / SCREAMING_SNAKE_CASE constants.
    if (mask & (TF_B64_LOWER | TF_B64_DIGIT | TF_B64_PLUS | TF_B64_SLASH)) == 0 {
        return false;
    }
    // Skip pure-letter CamelCase / PascalCase identifiers (`TransformDetectorConfig`)
    // that have no digits, no base64 symbols, no padding, and no adjacent uppercase letters.
    if (mask & TF_B64_ANY) == (TF_B64_UPPER | TF_B64_LOWER) && !has_double_upper && pad == 0 {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Skip strings that look like Unix file paths (`/Users/dev/...` or 2+ `/`),
/// snake_case / kebab-case / ALL_CAPS identifiers, or pure CamelCase words so
/// base64 decoding doesn't waste work on paths and code identifiers.
#[cfg(test)]
fn skip_base64_candidate(tok: &str) -> bool {
    let body = tok.trim_end_matches('=').as_bytes();
    let pad = tok.len() - body.len();
    let mut mask = 0u8;
    let mut slashes = 0u32;
    let mut prev_upper = false;
    let mut has_double_upper = false;
    for &b in body {
        let f = T_FLAGS[b as usize];
        mask |= f;
        if b == b'/' {
            slashes += 1;
        }
        let is_upper = (f & TF_B64_UPPER) != 0;
        if is_upper && prev_upper {
            has_double_upper = true;
        }
        prev_upper = is_upper;
    }
    !b64_body_eligible(body, mask, slashes, has_double_upper, pad)
}

/// Returns `Some(s)` iff `bytes` is valid UTF-8 and at least 85% printable
/// ASCII/Unicode (excluding control characters other than whitespace).
fn printable_utf8(bytes: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(bytes).ok()?;
    if s.is_empty() {
        return None;
    }
    let mut printable = 0usize;
    let mut total = 0usize;
    for c in s.chars() {
        total += 1;
        if c.is_ascii_graphic()
            || matches!(c, ' ' | '\t' | '\n' | '\r')
            || (!c.is_ascii() && !c.is_control())
        {
            printable += 1;
        }
    }
    if total == 0 || (printable as f64 / total as f64) < 0.85 {
        None
    } else {
        Some(s)
    }
}

const GZIP_LIMIT: usize = 10 * 1024 * 1024; // 10 MB absolute ceiling

fn decode_gzip(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() < 2 || src[0] != 0x1f || src[1] != 0x8b {
        return None;
    }
    let mut dec = GzDecoder::new(src);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > GZIP_LIMIT {
                    tracing::warn!("gzip decode aborted: exceeded {} bytes", GZIP_LIMIT);
                    return None;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(out)
}

fn try_decode_base64_prechecked(tok: &str) -> Option<Vec<u8>> {
    let unpadded = tok.trim_end_matches('=');
    if unpadded.len() % 4 == 1 {
        return None;
    }
    if unpadded.contains(['-', '_']) {
        URL_SAFE_NO_PAD.decode(unpadded.as_bytes()).ok()
    } else {
        STANDARD_NO_PAD.decode(unpadded.as_bytes()).ok()
    }
}

fn try_decode_hex(tok: &str) -> Option<Vec<u8>> {
    if !tok.len().is_multiple_of(2) {
        return None;
    }
    hex::decode(tok).ok()
}

fn has_multiple_json_escapes(hay: &str) -> bool {
    let bytes = hay.as_bytes();
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            match bytes[i + 1] {
                b'n' | b'"' => {
                    hits += 1;
                    if hits >= 2 {
                        return true;
                    }
                    i += 2;
                    continue;
                }
                b'u' if i + 5 < bytes.len()
                    && bytes[i + 2] == b'0'
                    && bytes[i + 3] == b'0'
                    && bytes[i + 4].is_ascii_hexdigit()
                    && bytes[i + 5].is_ascii_hexdigit() =>
                {
                    hits += 1;
                    if hits >= 2 {
                        return true;
                    }
                    i += 6;
                    continue;
                }
                _ => {
                    i += 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

/// Fast JSON string unescape without building an offset map.
/// Copies contiguous non-backslash slices directly with `push_str` so the
/// common zero-finding path avoids both char-by-char decoding and allocating
/// a `Vec<usize>` (8× the chunk size).
fn unescape_json_fast(hay: &str) -> String {
    let bytes = hay.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut seg_start = 0usize;
    let mut i = 0usize;

    while i < len {
        if bytes[i] != b'\\' {
            i += 1;
            continue;
        }
        if i + 1 >= len {
            break;
        }
        let replacement: Option<char> = match bytes[i + 1] {
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            b'/' => Some('/'),
            b'u' if i + 5 < len => std::str::from_utf8(&bytes[i + 2..i + 6])
                .ok()
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .and_then(char::from_u32),
            _ => None,
        };
        if let Some(ch) = replacement {
            if seg_start < i {
                out.push_str(&hay[seg_start..i]);
            }
            out.push(ch);
            i += if bytes[i + 1] == b'u' { 6 } else { 2 };
            seg_start = i;
        } else {
            i += 1;
        }
    }
    if seg_start < len {
        out.push_str(&hay[seg_start..len]);
    }
    out
}

/// Build the byte-offset map corresponding to [`unescape_json_fast`] so
/// findings revealed inside unescaped JSON carry exact source spans.
/// Called lazily only when unescaped scanning actually produced findings.
fn build_json_unescape_offset_map(hay: &str) -> Vec<usize> {
    let bytes = hay.as_bytes();
    let len = bytes.len();
    let mut map = Vec::with_capacity(len + 1);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            let start = i;
            match bytes[i + 1] {
                b'n' | b'r' | b't' | b'"' | b'\\' | b'/' => {
                    map.push(start);
                    i += 2;
                    continue;
                }
                b'u' if i + 5 < len => {
                    if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                        if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                for _ in 0..ch.len_utf8() {
                                    map.push(start);
                                }
                                i += 6;
                                continue;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        map.push(i);
        i += 1;
    }
    map.push(len);
    map
}

// ---------------------------------------------------------------------------
// Cascade
// ---------------------------------------------------------------------------

struct CascadeCtx<'a> {
    inner: &'a RegexDetector,
    config: &'a TransformConfig,
    turn_id: &'a sanitai_core::turn::TurnId,
    turn_offset: usize,
    raw_hay: &'a str,
    role: Option<sanitai_core::turn::Role>,
    line_in_file: Option<u32>,
    out: &'a mut Vec<Finding>,
    scratch: &'a mut DetectorScratch,
}

impl<'a> CascadeCtx<'a> {
    fn note(&mut self, bytes: &[u8]) -> bool {
        let h = hash64(bytes);
        if !self.scratch.decode_seen.insert(h) {
            return false;
        }
        if self.scratch.decode_bytes_used + bytes.len() > self.config.max_decode_bytes {
            tracing::warn!(
                used = self.scratch.decode_bytes_used,
                limit = self.config.max_decode_bytes,
                "transform decode budget exhausted for chunk"
            );
            return false;
        }
        self.scratch.decode_bytes_used += bytes.len();
        true
    }

    /// Process raw decoded bytes (e.g. from base64 or hex): try gzip BEFORE
    /// UTF-8 validation, and only charge the decode budget for valid printable
    /// UTF-8 (or gzip expanding to printable UTF-8).
    fn handle_decoded_bytes(
        &mut self,
        decoded: Vec<u8>,
        base_chain: &TransformChain,
        transform: Transform,
        depth: u8,
        source_span: Range<usize>,
        use_source_excerpt: bool,
    ) {
        // Check gzip magic BEFORE UTF-8 decoding (gzip bytes are binary).
        if let Some(gunzipped) = decode_gzip(&decoded) {
            if let Some(s) = printable_utf8(&gunzipped) {
                if self.note(s.as_bytes()) {
                    let mut new_chain = base_chain.clone();
                    new_chain.push(transform);
                    new_chain.push(Transform::Gzip);
                    self.rescan_str(s, &new_chain, depth, source_span, use_source_excerpt);
                }
            }
            return;
        }

        if let Some(s) = printable_utf8(&decoded) {
            if self.note(s.as_bytes()) {
                let mut new_chain = base_chain.clone();
                new_chain.push(transform);
                self.rescan_str(s, &new_chain, depth, source_span, use_source_excerpt);
            }
        }
    }

    fn rescan_str(
        &mut self,
        decoded: &str,
        chain: &TransformChain,
        depth: u8,
        source_span: Range<usize>,
        use_source_excerpt: bool,
    ) {
        let mut local_out = Vec::new();
        self.inner.scan_str(
            decoded,
            self.turn_id,
            self.role.clone(),
            0,
            chain,
            self.line_in_file,
            &mut local_out,
        );
        for mut f in local_out {
            f.byte_range =
                (self.turn_offset + source_span.start)..(self.turn_offset + source_span.end);
            if use_source_excerpt {
                f.excerpt = compute_excerpt(self.raw_hay, &source_span, f.fingerprint);
            }
            self.out.push(f);
        }
        if depth < self.config.max_depth {
            self.cascade(decoded, chain, depth + 1, Some(source_span));
        }
    }

    fn cascade(
        &mut self,
        hay: &str,
        chain: &TransformChain,
        depth: u8,
        outer_span: Option<Range<usize>>,
    ) {
        if depth > self.config.max_depth || hay.is_empty() {
            return;
        }

        // Single linear pass over `hay.as_bytes()` extracting only eligible
        // base64 and hex candidates while detecting `%XX` escapes and `\`
        // escapes — zero regex calls and zero allocations on clean chunks.
        let bytes = hay.as_bytes();
        let len = bytes.len();
        let mut b64_candidates: Vec<(usize, usize)> = Vec::new();
        let mut hex_candidates: Vec<(usize, usize)> = Vec::new();
        let mut percent_escapes: usize = 0;
        let mut has_backslash = false;

        let mut b64_start = 0usize;
        let mut b64_len = 0usize;
        let mut b64_mask = 0u8;
        let mut b64_slashes = 0u32;
        let mut b64_prev_upper = false;
        let mut b64_double_upper = false;

        let mut hex_start = 0usize;
        let mut hex_len = 0usize;

        for (i, &b) in bytes.iter().enumerate() {
            let f = T_FLAGS[b as usize];
            if (f & TF_B64_ANY) != 0 {
                if b64_len == 0 {
                    b64_start = i;
                    b64_mask = f;
                    b64_slashes = u32::from(b == b'/');
                    b64_prev_upper = (f & TF_B64_UPPER) != 0;
                    b64_double_upper = false;
                    b64_len = 1;
                } else {
                    b64_mask |= f;
                    if b == b'/' {
                        b64_slashes += 1;
                    }
                    let is_upper = (f & TF_B64_UPPER) != 0;
                    if is_upper && b64_prev_upper {
                        b64_double_upper = true;
                    }
                    b64_prev_upper = is_upper;
                    b64_len += 1;
                }
                if (f & TF_HEX) != 0 {
                    if hex_len == 0 {
                        hex_start = i;
                    }
                    hex_len += 1;
                } else if hex_len >= 32 {
                    if hex_len.is_multiple_of(2)
                        && hex_candidate_could_be_printable_or_gzip(&bytes[hex_start..i])
                    {
                        hex_candidates.push((hex_start, i));
                    }
                    hex_len = 0;
                } else {
                    hex_len = 0;
                }
            } else {
                if b64_len >= 20 {
                    let pad = if b == b'=' {
                        if i + 1 < len && bytes[i + 1] == b'=' {
                            2
                        } else {
                            1
                        }
                    } else {
                        0
                    };
                    if b64_body_eligible(
                        &bytes[b64_start..i],
                        b64_mask,
                        b64_slashes,
                        b64_double_upper,
                        pad,
                    ) {
                        b64_candidates.push((b64_start, i + pad));
                    }
                }
                b64_len = 0;

                if hex_len >= 32
                    && hex_len.is_multiple_of(2)
                    && hex_candidate_could_be_printable_or_gzip(&bytes[hex_start..i])
                {
                    hex_candidates.push((hex_start, i));
                }
                hex_len = 0;

                if b == b'%'
                    && i + 2 < len
                    && (T_FLAGS[bytes[i + 1] as usize] & TF_HEX) != 0
                    && (T_FLAGS[bytes[i + 2] as usize] & TF_HEX) != 0
                {
                    percent_escapes += 1;
                } else if b == b'\\' {
                    has_backslash = true;
                }
            }
        }

        if b64_len >= 20
            && b64_body_eligible(
                &bytes[b64_start..len],
                b64_mask,
                b64_slashes,
                b64_double_upper,
                0,
            )
        {
            b64_candidates.push((b64_start, len));
        }
        if hex_len >= 32
            && hex_len.is_multiple_of(2)
            && hex_candidate_could_be_printable_or_gzip(&bytes[hex_start..len])
        {
            hex_candidates.push((hex_start, len));
        }

        // ---------------- base64 / base64url ----------------
        for (s, e) in b64_candidates {
            let tok = &hay[s..e];
            if let Some(decoded) = try_decode_base64_prechecked(tok) {
                let span = outer_span.clone().unwrap_or(s..e);
                self.handle_decoded_bytes(decoded, chain, Transform::Base64, depth, span, true);
            }
        }

        // ---------------- hex ----------------
        for (s, e) in hex_candidates {
            let tok = &hay[s..e];
            if let Some(decoded) = try_decode_hex(tok) {
                let span = outer_span.clone().unwrap_or(s..e);
                self.handle_decoded_bytes(decoded, chain, Transform::Hex, depth, span, true);
            }
        }

        // ---------------- URL percent-encoding ----------------
        if percent_escapes >= 3 {
            let decoded: Vec<u8> = percent_encoding::percent_decode_str(hay).collect();
            if decoded.as_slice() != bytes {
                if let Some(s) = printable_utf8(&decoded) {
                    if self.note(s.as_bytes()) {
                        let mut new_chain = chain.clone();
                        new_chain.push(Transform::UrlEncoded);
                        let span = outer_span.clone().unwrap_or(0..self.raw_hay.len());
                        self.rescan_str(s, &new_chain, depth, span, outer_span.is_some());
                    }
                }
            }
        }

        // ---------------- JSON-escape decoding ----------------
        if depth == 1
            && outer_span.is_none()
            && has_backslash
            && self.scratch.decode_bytes_used < self.config.max_decode_bytes
            && has_multiple_json_escapes(hay)
        {
            let unescaped = unescape_json_fast(hay);
            if unescaped != hay && self.note(unescaped.as_bytes()) {
                let mut local_out = Vec::new();
                self.inner.scan_str(
                    &unescaped,
                    self.turn_id,
                    self.role.clone(),
                    0,
                    chain,
                    self.line_in_file,
                    &mut local_out,
                );
                if !local_out.is_empty() {
                    let offset_map = build_json_unescape_offset_map(hay);
                    for mut f in local_out {
                        // Only surface findings revealed by JSON-unescaping (skip
                        // verbatim literals already scanned by RegexDetector).
                        if self.raw_hay.contains(&f.matched_raw) {
                            continue;
                        }
                        let orig_start = offset_map.get(f.byte_range.start).copied().unwrap_or(0);
                        let orig_end = offset_map
                            .get(f.byte_range.end)
                            .copied()
                            .unwrap_or(self.raw_hay.len())
                            .max(orig_start);
                        f.byte_range =
                            (self.turn_offset + orig_start)..(self.turn_offset + orig_end);
                        self.out.push(f);
                    }
                }
                if depth < self.config.max_depth {
                    self.cascade(&unescaped, chain, depth + 1, Some(0..self.raw_hay.len()));
                }
            }
        }
    }
}

impl Detector for TransformDetector {
    fn id(&self) -> &'static str {
        "transform"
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

    fn scan<'c>(&self, chunk: &Chunk<'c>, scratch: &mut DetectorScratch, out: &mut Vec<Finding>) {
        // Intentionally do NOT call `self.inner.scan(chunk, ...)` here: callers
        // run `RegexDetector` separately, and this detector only surfaces
        // findings revealed by decoding transforms.
        let hay = match std::str::from_utf8(chunk.bytes) {
            Ok(s) => s,
            Err(_) => return,
        };

        scratch.reset_for_chunk();
        let mut ctx = CascadeCtx {
            inner: &self.inner,
            config: &self.config,
            turn_id: &chunk.turn_id,
            turn_offset: chunk.turn_offset,
            raw_hay: hay,
            role: None,
            line_in_file: chunk.line_in_file,
            out,
            scratch,
        };
        let base_chain = TransformChain::default();
        ctx.cascade(hay, &base_chain, 1, None);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use flate2::{write::GzEncoder, Compression};
    use sanitai_core::chunk::OffsetMap;
    use std::io::Write;
    use std::path::PathBuf;

    fn tid() -> sanitai_core::turn::TurnId {
        (Arc::new(PathBuf::from("/tmp/t")), 0)
    }

    fn mk_chunk<'a>(input: &'a str, turn_offset: usize) -> Chunk<'a> {
        Chunk {
            bytes: input.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset,
            is_message_start: turn_offset == 0,
            turn_id: tid(),
            line_in_file: None,
        }
    }

    #[test]
    fn base64_wrapped_aws_key_detected_with_source_turn_offset() {
        let plaintext = "AKIAIOSFODNN7EXAMPLE and some more words for entropy";
        let encoded = STANDARD.encode(plaintext.as_bytes());
        let input = format!("payload: {encoded}");
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&input, 200), &mut scratch, &mut out);
        let f = out
            .iter()
            .find(|f| f.detector_id == "aws_access_key_id" && !f.transform.is_empty())
            .expect("expected base64-transformed AWS key finding");
        assert_eq!(f.byte_range, (200 + 9)..(200 + 9 + encoded.len()));
    }

    #[test]
    fn raw_secret_is_not_duplicated_by_transform_detector() {
        let input = "key=AKIAJ5Q3Z7MX4PB2LQ9K";
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(input, 0), &mut scratch, &mut out);
        assert!(
            out.is_empty(),
            "TransformDetector must not duplicate raw unencoded findings"
        );
    }

    #[test]
    fn base64url_and_low_entropy_card_and_iban_detected() {
        let card_b64 = URL_SAFE_NO_PAD.encode(b"card: 4242 4242 4242 4242");
        let iban_b64 = STANDARD.encode(b"IBAN GB82WEST12345698765432");
        let input = format!("a={card_b64} b={iban_b64}");
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&input, 0), &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "credit_card_visa"));
        assert!(out.iter().any(|f| f.detector_id == "iban"));
    }

    #[test]
    fn base64_gzip_layered_secret_detected() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"token=ghp_abcdefghijklmnopqrstuvwxyz0123456789")
            .expect("gzip write");
        let gz = enc.finish().expect("gzip finish");
        let b64 = STANDARD.encode(&gz);
        let input = format!("blob: {b64}");
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&input, 0), &mut scratch, &mut out);
        assert!(out.iter().any(|f| {
            f.detector_id == "github_pat_classic"
                && f.transform.0 == vec![Transform::Base64, Transform::Gzip]
        }));
    }

    #[test]
    fn binary_base64_blob_does_not_starve_later_secret() {
        let binary_junk: Vec<u8> = (0..4096).map(|i| ((i * 37) & 0xff) as u8).collect();
        let junk_b64 = STANDARD.encode(&binary_junk);
        let secret_b64 = STANDARD.encode(b"AKIAJ5Q3Z7MX4PB2LQ9K");
        let input = format!("img={junk_b64} key={secret_b64}");
        let det = TransformDetector::new(
            Arc::new(RegexDetector::new()),
            TransformConfig {
                max_depth: 2,
                max_decode_bytes: 128,
            },
        );
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&input, 0), &mut scratch, &mut out);
        assert!(
            out.iter().any(|f| f.detector_id == "aws_access_key_id"),
            "binary base64 must not consume decode budget"
        );
    }

    #[test]
    fn json_escaped_secret_detected() {
        let input = r#"{\"password\": \"RealJsonPass2026!\"\n\"other\": \"ok\"}"#;
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(input, 10), &mut scratch, &mut out);
        assert!(
            out.iter()
                .any(|f| f.detector_id == "generic_password_assignment"),
            "JSON-escaped password assignment must be detected"
        );
    }

    #[test]
    fn unix_paths_are_skipped_by_base64_filter() {
        assert!(skip_base64_candidate(
            "/Users/dev/Documents/git/sanitai/crates/sanitai-detectors"
        ));
        assert!(skip_base64_candidate("a/b/c/d/e/f/g/h/i/j/k"));
        assert!(skip_base64_candidate(
            "some_very_long_lowercase_identifier_name"
        ));
        assert!(skip_base64_candidate("LONG_SNAKE_CASE_ENV_VAR_NAME="));
        assert!(skip_base64_candidate("long_snake_case_identifier="));
        assert!(skip_base64_candidate("TransformDetectorConfiguration"));
        // Real base64 payloads must NOT be skipped.
        assert!(!skip_base64_candidate("NDI0MjQyNDI0MjQyNDI0Mg=="));
        assert!(!skip_base64_candidate("Y2FyZDogNDI0MiA0MjQyIDQyNDIgNDI0Mg"));
        assert!(!skip_base64_candidate("H4sIAAAAAAAA/0/0/0/0/0/0/0/0=="));
    }

    #[test]
    fn hex_encoded_secret_detected_and_random_sha256_skipped() {
        let secret_hex = hex::encode("AKIAJ5Q3Z7MX4PB2LQ9K");
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(!hex_candidate_could_be_printable_or_gzip(sha256.as_bytes()));
        assert!(hex_candidate_could_be_printable_or_gzip(
            secret_hex.as_bytes()
        ));

        let input = format!("hash={sha256} blob={secret_hex}");
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&input, 0), &mut scratch, &mut out);
        assert!(
            out.iter()
                .any(|f| f.detector_id == "aws_access_key_id"
                    && f.transform.0 == vec![Transform::Hex])
        );
    }

    #[test]
    fn json_unescape_fast_and_offset_map_stay_in_sync() {
        let raw = r#"{\"password\": \"RealJsonPass2026!\"\n\"u\": \"\u0041\"}"#;
        let unescaped = unescape_json_fast(raw);
        let map = build_json_unescape_offset_map(raw);
        assert_eq!(map.len(), unescaped.len() + 1);
        assert_eq!(
            unescaped,
            "{\"password\": \"RealJsonPass2026!\"\n\"u\": \"A\"}"
        );
        assert_eq!(map[unescaped.len()], raw.len());
    }

    #[test]
    fn url_encoded_github_pat_detected() {
        let raw = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let encoded = raw
            .replace('_', "%5F")
            .replace('a', "%61")
            .replace('b', "%62");
        let input = format!("x={encoded}");
        let det = TransformDetector::with_defaults(Arc::new(RegexDetector::new()));
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&input, 0), &mut scratch, &mut out);
        assert!(out.iter().any(|f| f.detector_id == "github_pat_classic"));
    }

    #[test]
    fn budget_halts_runaway_decoding() {
        let junk: Vec<u8> = (0..4096).map(|i| (i as u8).wrapping_mul(37)).collect();
        let encoded = STANDARD.encode(&junk);
        let det = TransformDetector::new(
            Arc::new(RegexDetector::new()),
            TransformConfig {
                max_depth: 2,
                max_decode_bytes: 128,
            },
        );
        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        det.scan(&mk_chunk(&encoded, 0), &mut scratch, &mut out);
    }
}
