//! Format-aware, atomic file redaction.
//!
//! Unlike raw byte-offset slicing (`Redactor::redact`), which breaks structured
//! conversation exports because `Finding::byte_range` is turn-relative rather
//! than raw-file-relative, this module detects the file format and applies
//! redactions safely:
//!
//! - **SQLite** (`.vscdb`/`.db`/`.sqlite` or `SQLite format 3\0` header):
//!   rejected with [`RedactError::ReadOnlyFormat`] so databases are never
//!   corrupted in place.
//! - **ZIP** (`.zip` or `PK\x03\x04` magic): rewrites `.json`, `.jsonl`, `.txt`,
//!   and `.md` entries safely while copying all other entries verbatim.
//! - **JSONL** (`.jsonl` or multi-line JSON objects): parses each line as JSON,
//!   recursively redacts `Value::String` nodes longest-first, and re-serializes
//!   modified lines as single-line JSON (falling back to literal replacement on
//!   corrupt lines).
//! - **JSON** (`.json` or valid JSON object/array): parses as JSON, recursively
//!   redacts `Value::String` nodes longest-first, and re-serializes as valid
//!   pretty-printed JSON.
//! - **Plain text** (non-binary UTF-8): uses exact `byte_range` when in-bounds
//!   and verified against `matched_raw`, otherwise replaces literal occurrences
//!   longest-first without ever slicing mismatched offsets.
//! - **Binary** (NUL bytes or invalid UTF-8): rejected with
//!   [`RedactError::BinaryFile`].

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use sanitai_core::finding::Finding;
use serde_json::Value;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

use crate::Redactor;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const ZIP_LOCAL_FILE_MAGIC: &[u8; 4] = b"PK\x03\x04";
const ZIP_EMPTY_ARCHIVE_MAGIC: &[u8; 4] = b"PK\x05\x06";

/// Errors produced by format-aware redaction.
#[derive(Debug, thiserror::Error)]
pub enum RedactError {
    #[error(
        "SQLite database {0} cannot be safely redacted in place; delete or rotate the exposed credentials directly"
    )]
    ReadOnlyFormat(String),
    #[error("binary file {0} cannot be redacted as text")]
    BinaryFile(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ZIP archive error: {0}")]
    Zip(String),
}

/// Detected container/document format of a redacted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactedFormat {
    Jsonl,
    Json,
    Zip,
    PlainText,
}

/// Summary returned after redacting a buffer or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactFileReport {
    pub replacements: usize,
    pub format: RedactedFormat,
}

/// Redact raw file bytes in a format-safe manner without touching the
/// filesystem.
pub fn redact_bytes(
    path: &Path,
    raw: &[u8],
    findings: &[Finding],
    redactor: &mut Redactor,
) -> Result<(Vec<u8>, RedactFileReport), RedactError> {
    if is_sqlite(path, raw) {
        return Err(RedactError::ReadOnlyFormat(path.display().to_string()));
    }

    let selected = select_findings_for_path(path, findings);
    let pairs = build_replacement_pairs(&selected, redactor);
    let pair_refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(s, r)| (s.as_str(), r.as_str()))
        .collect();

    if is_zip(path, raw) {
        let (out, replacements) = redact_zip(raw, &pair_refs)?;
        return Ok((
            out,
            RedactFileReport {
                replacements,
                format: RedactedFormat::Zip,
            },
        ));
    }

    if raw.contains(&0u8) {
        return Err(RedactError::BinaryFile(path.display().to_string()));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| RedactError::BinaryFile(path.display().to_string()))?;

    let ext = lower_ext(path);
    if ext.as_deref() == Some("jsonl") || ext.as_deref() == Some("ndjson") {
        let (out, replacements) = redact_jsonl(text, &pair_refs)?;
        return Ok((
            out.into_bytes(),
            RedactFileReport {
                replacements,
                format: RedactedFormat::Jsonl,
            },
        ));
    }

    if ext.as_deref() == Some("json") {
        let (out, replacements) = redact_json_strict(text, &pair_refs)?;
        return Ok((
            out.into_bytes(),
            RedactFileReport {
                replacements,
                format: RedactedFormat::Json,
            },
        ));
    }

    if looks_like_jsonl(text) {
        let (out, replacements) = redact_jsonl(text, &pair_refs)?;
        return Ok((
            out.into_bytes(),
            RedactFileReport {
                replacements,
                format: RedactedFormat::Jsonl,
            },
        ));
    }

    if let Some((out, replacements)) = try_redact_json_auto(text, &pair_refs)? {
        return Ok((
            out.into_bytes(),
            RedactFileReport {
                replacements,
                format: RedactedFormat::Json,
            },
        ));
    }

    let (out, replacements) = redact_plain_text(text, &selected, &pairs);
    Ok((
        out.into_bytes(),
        RedactFileReport {
            replacements,
            format: RedactedFormat::PlainText,
        },
    ))
}

/// Read `input`, redact it safely according to its format, and atomically write
/// the result to `output` (safe when `input == output`).
pub fn redact_file(
    input: &Path,
    output: &Path,
    findings: &[Finding],
    redactor: &mut Redactor,
) -> Result<RedactFileReport, RedactError> {
    let input_meta = std::fs::metadata(input)?;
    let raw = std::fs::read(input)?;
    let (redacted, report) = redact_bytes(input, &raw, findings, redactor)?;
    write_atomic(output, &redacted, Some(input_meta.permissions()))?;
    tracing::debug!(
        replacements = report.replacements,
        format = ?report.format,
        "redacted file atomically"
    );
    Ok(report)
}

// ---------------------------------------------------------------------------
// Format detection helpers
// ---------------------------------------------------------------------------

fn lower_ext(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
}

fn is_sqlite(path: &Path, raw: &[u8]) -> bool {
    if raw.starts_with(SQLITE_MAGIC) {
        return true;
    }
    matches!(
        lower_ext(path).as_deref(),
        Some("vscdb" | "db" | "sqlite" | "sqlite3")
    )
}

fn is_zip(path: &Path, raw: &[u8]) -> bool {
    raw.starts_with(ZIP_LOCAL_FILE_MAGIC)
        || raw.starts_with(ZIP_EMPTY_ARCHIVE_MAGIC)
        || lower_ext(path).as_deref() == Some("zip")
}

/// Heuristic for extensionless / `.log` JSONL files: at least two non-empty
/// lines, does not parse as a single JSON value, and its first non-empty line
/// is a valid JSON object.
fn looks_like_jsonl(text: &str) -> bool {
    let mut non_empty = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = non_empty.next() else {
        return false;
    };
    let Some(second) = non_empty.next() else {
        return false;
    };
    if !first.starts_with('{') || !second.starts_with('{') {
        return false;
    }
    if serde_json::from_str::<Value>(text).is_ok() {
        return false;
    }
    matches!(serde_json::from_str::<Value>(first), Ok(Value::Object(_)))
}

// ---------------------------------------------------------------------------
// Finding filtering & consistent replacement table
// ---------------------------------------------------------------------------

fn select_findings_for_path<'a>(path: &Path, findings: &'a [Finding]) -> Vec<&'a Finding> {
    let non_empty: Vec<&'a Finding> = findings
        .iter()
        .filter(|f| !f.matched_raw.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Vec::new();
    }

    let canon_target = std::fs::canonicalize(path).ok();
    let target_str = path.to_string_lossy();
    let matched: Vec<&'a Finding> = non_empty
        .iter()
        .copied()
        .filter(|f| {
            let fp = f.turn_id.0.as_path();
            if fp == path {
                return true;
            }
            let fp_str = fp.to_string_lossy();
            if !target_str.is_empty() && fp_str.starts_with(target_str.as_ref()) {
                let rest = &fp_str[target_str.len()..];
                if rest.starts_with("::") || rest.starts_with('/') || rest.starts_with('\\') {
                    return true;
                }
            }
            if let Some(ref ct) = canon_target {
                if let Ok(cf) = std::fs::canonicalize(fp) {
                    if cf == *ct {
                        return true;
                    }
                }
            }
            false
        })
        .collect();

    if !matched.is_empty() {
        return matched;
    }

    // If caller already filtered findings to a single source (e.g. an in-memory
    // `redact_bytes` call or copied file whose path differs from `turn_id`),
    // apply them. If findings span multiple unrelated files, apply none.
    let first_path = non_empty[0].turn_id.0.as_path();
    if non_empty
        .iter()
        .all(|f| f.turn_id.0.as_path() == first_path)
    {
        return non_empty;
    }
    Vec::new()
}

/// Build deduplicated `(secret, replacement)` pairs sorted longest-secret-first
/// while computing replacements in original finding order so `VaultRef`
/// counters and `Hash` outputs stay deterministic and consistent.
fn build_replacement_pairs(
    findings: &[&Finding],
    redactor: &mut Redactor,
) -> Vec<(String, String)> {
    let mut seen: HashMap<String, String> = HashMap::new();
    for f in findings {
        if f.matched_raw.is_empty() {
            continue;
        }
        if !seen.contains_key(&f.matched_raw) {
            let repl = redactor.replacement_for_finding(f);
            seen.insert(f.matched_raw.clone(), repl);
        }
    }
    let mut pairs: Vec<(String, String)> = seen.into_iter().collect();
    // Longest-first avoids partial sub-replacements; tie-break lexicographically
    // for deterministic ordering.
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    pairs
}

// ---------------------------------------------------------------------------
// Single-pass non-overlapping string replacement
// ---------------------------------------------------------------------------

/// Replace all non-overlapping occurrences of `pairs` (sorted longest-first) in
/// `input` in a single left-to-right pass so a shorter secret can never match
/// inside a previously emitted replacement string.
///
/// Returns `None` when zero replacements occurred (avoiding allocation).
fn replace_secrets_in_str(input: &str, pairs: &[(&str, &str)]) -> Option<(String, usize)> {
    if pairs.is_empty() || input.is_empty() {
        return None;
    }

    let mut next_match: Vec<Option<usize>> = pairs.iter().map(|(sec, _)| input.find(sec)).collect();
    if next_match.iter().all(Option::is_none) {
        return None;
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut replacements = 0usize;

    loop {
        // Choose the earliest match; on equal start byte, prefer the smallest
        // index in `pairs` (which is the longest secret).
        let mut best: Option<(usize, usize)> = None;
        for (idx, pos) in next_match.iter().enumerate() {
            if let Some(start) = *pos {
                match best {
                    None => best = Some((idx, start)),
                    Some((_, best_start)) if start < best_start => best = Some((idx, start)),
                    _ => {}
                }
            }
        }

        let Some((best_idx, best_start)) = best else {
            break;
        };
        let (sec, repl) = pairs[best_idx];
        out.push_str(&input[cursor..best_start]);
        out.push_str(repl);
        replacements += 1;
        cursor = best_start + sec.len();

        for (idx, slot) in next_match.iter_mut().enumerate() {
            if let Some(pos) = *slot {
                if pos < cursor {
                    *slot = input[cursor..].find(pairs[idx].0).map(|off| cursor + off);
                }
            }
        }
    }

    out.push_str(&input[cursor..]);
    Some((out, replacements))
}

// ---------------------------------------------------------------------------
// JSON / JSONL / ZIP / PlainText redactors
// ---------------------------------------------------------------------------

fn redact_json_value(val: &mut Value, pairs: &[(&str, &str)]) -> usize {
    match val {
        Value::String(s) => {
            if let Some((replaced, count)) = replace_secrets_in_str(s, pairs) {
                *s = replaced;
                count
            } else {
                0
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .map(|item| redact_json_value(item, pairs))
            .sum(),
        Value::Object(map) => map.values_mut().map(|v| redact_json_value(v, pairs)).sum(),
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

fn redact_json_strict(text: &str, pairs: &[(&str, &str)]) -> Result<(String, usize), RedactError> {
    let mut val: Value = serde_json::from_str(text)?;
    let count = redact_json_value(&mut val, pairs);
    if count == 0 {
        return Ok((text.to_string(), 0));
    }
    let mut serialized = serde_json::to_string_pretty(&val)?;
    if text.ends_with('\n') {
        serialized.push('\n');
    }
    Ok((serialized, count))
}

fn try_redact_json_auto(
    text: &str,
    pairs: &[(&str, &str)],
) -> Result<Option<(String, usize)>, RedactError> {
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return Ok(None);
    }
    let Ok(mut val) = serde_json::from_str::<Value>(text) else {
        return Ok(None);
    };
    if !matches!(val, Value::Object(_) | Value::Array(_)) {
        return Ok(None);
    }
    let count = redact_json_value(&mut val, pairs);
    if count == 0 {
        return Ok(Some((text.to_string(), 0)));
    }
    let mut serialized = serde_json::to_string_pretty(&val)?;
    if text.ends_with('\n') {
        serialized.push('\n');
    }
    Ok(Some((serialized, count)))
}

fn redact_jsonl(text: &str, pairs: &[(&str, &str)]) -> Result<(String, usize), RedactError> {
    let mut out = String::with_capacity(text.len());
    let mut total_replacements = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let (without_lf, had_lf) = match raw_line.strip_suffix('\n') {
            Some(s) => (s, true),
            None => (raw_line, false),
        };
        let (line, had_cr) = match without_lf.strip_suffix('\r') {
            Some(s) => (s, true),
            None => (without_lf, false),
        };

        if line.trim().is_empty() {
            out.push_str(line);
        } else if let Ok(mut val) = serde_json::from_str::<Value>(line) {
            let count = redact_json_value(&mut val, pairs);
            if count > 0 {
                let serialized = serde_json::to_string(&val)?;
                out.push_str(&serialized);
                total_replacements += count;
            } else {
                // Untouched valid JSON line stays byte-for-byte identical.
                out.push_str(line);
            }
        } else if let Some((replaced, count)) = replace_secrets_in_str(line, pairs) {
            // Corrupt/non-JSON line fallback: safe literal-string redaction.
            out.push_str(&replaced);
            total_replacements += count;
        } else {
            out.push_str(line);
        }

        if had_cr {
            out.push('\r');
        }
        if had_lf {
            out.push('\n');
        }
    }

    Ok((out, total_replacements))
}

fn redact_zip(raw: &[u8], pairs: &[(&str, &str)]) -> Result<(Vec<u8>, usize), RedactError> {
    let mut archive =
        ZipArchive::new(Cursor::new(raw)).map_err(|e| RedactError::Zip(e.to_string()))?;
    let mut writer = ZipWriter::new(Cursor::new(Vec::with_capacity(raw.len())));
    let mut total_replacements = 0usize;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| RedactError::Zip(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| RedactError::Zip(e.to_string()))?
            .into_owned();
        let mut opts = SimpleFileOptions::default().compression_method(entry.compression());
        if let Some(dt) = entry.last_modified() {
            opts = opts.last_modified_time(dt);
        }
        if let Some(mode) = entry.unix_mode() {
            opts = opts.unix_permissions(mode);
        }

        if entry.is_dir() {
            writer
                .add_directory(name, opts)
                .map_err(|e| RedactError::Zip(e.to_string()))?;
            continue;
        }

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;

        let entry_ext = lower_ext(Path::new(&name));
        let final_bytes = match entry_ext.as_deref() {
            Some("json") => {
                if !buf.contains(&0u8) {
                    if let Ok(s) = std::str::from_utf8(&buf) {
                        if let Ok((out, count)) = redact_json_strict(s, pairs) {
                            total_replacements += count;
                            out.into_bytes()
                        } else if let Some((out, count)) = replace_secrets_in_str(s, pairs) {
                            total_replacements += count;
                            out.into_bytes()
                        } else {
                            buf
                        }
                    } else {
                        buf
                    }
                } else {
                    buf
                }
            }
            Some("jsonl" | "ndjson") => {
                if !buf.contains(&0u8) {
                    if let Ok(s) = std::str::from_utf8(&buf) {
                        let (out, count) = redact_jsonl(s, pairs)?;
                        total_replacements += count;
                        out.into_bytes()
                    } else {
                        buf
                    }
                } else {
                    buf
                }
            }
            Some("txt" | "md") => {
                if !buf.contains(&0u8) {
                    if let Ok(s) = std::str::from_utf8(&buf) {
                        if let Some((out, count)) = replace_secrets_in_str(s, pairs) {
                            total_replacements += count;
                            out.into_bytes()
                        } else {
                            buf
                        }
                    } else {
                        buf
                    }
                } else {
                    buf
                }
            }
            _ => buf,
        };

        writer
            .start_file(name, opts)
            .map_err(|e| RedactError::Zip(e.to_string()))?;
        writer.write_all(&final_bytes)?;
    }

    let cursor = writer
        .finish()
        .map_err(|e| RedactError::Zip(e.to_string()))?;
    Ok((cursor.into_inner(), total_replacements))
}

fn redact_plain_text(
    text: &str,
    selected: &[&Finding],
    pairs: &[(String, String)],
) -> (String, usize) {
    if selected.is_empty() || pairs.is_empty() || text.is_empty() {
        return (text.to_string(), 0);
    }

    let repl_by_secret: HashMap<&str, &str> = pairs
        .iter()
        .map(|(sec, repl)| (sec.as_str(), repl.as_str()))
        .collect();

    // Collect verified exact-offset spans first, and track secrets whose
    // findings had mismatched/turn-relative offsets for literal fallback.
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    let mut fallback_secrets: Vec<(&str, &str)> = Vec::new();

    for f in selected {
        let Some(&repl) = repl_by_secret.get(f.matched_raw.as_str()) else {
            continue;
        };
        let range = f.byte_range.clone();
        if range.start < range.end && text.get(range.clone()) == Some(f.matched_raw.as_str()) {
            spans.push((range.start, range.end, repl));
        } else if !fallback_secrets
            .iter()
            .any(|(sec, _)| *sec == f.matched_raw.as_str())
        {
            fallback_secrets.push((f.matched_raw.as_str(), repl));
        }
    }

    // Sort fallback secrets longest-first so longer matches win over prefixes.
    fallback_secrets.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));

    // Find literal occurrences for fallback findings without colliding with
    // verified exact spans.
    for (sec, repl) in fallback_secrets {
        let mut search_from = 0usize;
        while let Some(rel) = text[search_from..].find(sec) {
            let start = search_from + rel;
            let end = start + sec.len();
            spans.push((start, end, repl));
            search_from = end;
        }
    }

    if spans.is_empty() {
        return (text.to_string(), 0);
    }

    // Sort by start ascending, then longest span first so a longer match at the
    // same offset takes precedence.
    spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0))));

    // Emit non-overlapping replacements in a single pass.
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut replacements = 0usize;

    for (start, end, repl) in spans {
        if start < cursor {
            // Overlaps an already-emitted span; skip to keep output clean.
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(repl);
        cursor = end;
        replacements += 1;
    }
    out.push_str(&text[cursor..]);
    (out, replacements)
}

// ---------------------------------------------------------------------------
// Atomic file persistence
// ---------------------------------------------------------------------------

fn write_atomic(
    output: &Path,
    bytes: &[u8],
    preserve_perms: Option<std::fs::Permissions>,
) -> Result<(), RedactError> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sanitai");

    let (mut tmp_file, tmp_path) = create_unique_sibling(parent, file_name)?;

    let write_res: Result<(), std::io::Error> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = preserve_perms.unwrap_or_else(|| std::fs::Permissions::from_mode(0o600));
            tmp_file.set_permissions(perms)?;
        }
        #[cfg(not(unix))]
        let _ = preserve_perms;

        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(RedactError::Io(err));
    }

    if let Err(err) = std::fs::rename(&tmp_path, output) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(RedactError::Io(err));
    }

    Ok(())
}

fn create_unique_sibling(
    parent: &Path,
    base_name: &str,
) -> Result<(std::fs::File, PathBuf), std::io::Error> {
    for attempt in 0u32..16 {
        let suffix = random_hex_suffix(attempt);
        let candidate = parent.join(format!(".{base_name}.sanitai-tmp-{suffix}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to create unique temporary file for atomic redaction",
    ))
}

fn random_hex_suffix(attempt: u32) -> String {
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_err() {
        let pid = std::process::id() as u64;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mixed = pid
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(nanos)
            .wrapping_add(attempt as u64);
        buf = mixed.to_le_bytes();
    }
    let mut out = String::with_capacity(16);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::config::RedactMode;
    use sanitai_core::finding::{Confidence, SpanKind, TransformChain};
    use std::sync::Arc;

    fn make_finding_at(
        path: &Path,
        detector_id: &'static str,
        start: usize,
        end: usize,
        raw: &str,
    ) -> Finding {
        let pb = path.to_path_buf();
        let fingerprint =
            sanitai_core::finding::compute_fingerprint(raw.as_bytes(), detector_id, path, 0);
        Finding {
            turn_id: (Arc::new(pb), 0),
            detector_id,
            byte_range: start..end,
            matched_raw: raw.to_string(),
            transform: TransformChain::default(),
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: sanitai_core::Category::Secret,
            entropy_score: 0.0,
            context_class: sanitai_core::ContextClass::Unclassified,
            fingerprint,
            line_in_file: None,
            excerpt: String::new(),
        }
    }

    #[test]
    fn jsonl_redacts_line_50_with_pem_and_quotes_leaving_line_1_untouched() {
        let path = Path::new("/tmp/claude-session.jsonl");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\"quoted\"\\slash\n-----END RSA PRIVATE KEY-----";
        let api_key = "sk-ant-api03-SUPERSECRETKEY1234567890";

        let mut lines = Vec::new();
        // Deliberate custom key order on line 1 so we verify it is untouched byte-for-byte.
        let line1 = r#"{"zeta":1,"alpha":"hello world","type":"user"}"#.to_string();
        lines.push(line1.clone());
        for i in 2..=60 {
            if i == 50 {
                let obj = serde_json::json!({
                    "type": "user",
                    "line": i,
                    "message": {
                        "role": "user",
                        "content": format!("Here is my key {api_key} and PEM:\n{pem}\nend")
                    }
                });
                lines.push(serde_json::to_string(&obj).expect("serialize line 50"));
            } else {
                let obj = serde_json::json!({
                    "type": "assistant",
                    "line": i,
                    "message": { "role": "assistant", "content": format!("Normal message {i}") }
                });
                lines.push(serde_json::to_string(&obj).expect("serialize normal line"));
            }
        }
        let raw_text = format!("{}\n", lines.join("\n"));

        // Deliberately pass turn-relative (NOT raw-file-relative!) byte ranges.
        let findings = vec![
            make_finding_at(path, "anthropic_api_key", 15, 52, api_key),
            make_finding_at(path, "rsa_private_key", 62, 62 + pem.len(), pem),
        ];

        let mut redactor = Redactor::new(RedactMode::MaskWithType);
        let (out_bytes, report) = redact_bytes(path, raw_text.as_bytes(), &findings, &mut redactor)
            .expect("jsonl redaction succeeds");

        assert_eq!(report.format, RedactedFormat::Jsonl);
        assert_eq!(report.replacements, 2);

        let out_str = std::str::from_utf8(&out_bytes).expect("valid utf-8");
        assert!(
            !out_str.contains(api_key),
            "API key must be completely removed"
        );
        assert!(
            !out_str.contains("MIIEowIBAAKCAQEA"),
            "PEM body must be completely removed"
        );

        let out_lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(out_lines.len(), 60);
        assert_eq!(
            out_lines[0], line1,
            "line 1 must remain byte-for-byte untouched"
        );

        // Every single line must parse as 100% valid JSON.
        for (idx, line) in out_lines.iter().enumerate() {
            let parsed: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("line {} is not valid JSON: {e}", idx + 1));
            if idx + 1 == 50 {
                let content = parsed["message"]["content"]
                    .as_str()
                    .expect("content string");
                assert!(content.contains("[ANTHROPIC_API_KEY]"));
                assert!(content.contains("[RSA_PRIVATE_KEY]"));
            }
        }
    }

    #[test]
    fn jsonl_corrupt_line_falls_back_to_literal_redaction() {
        let path = Path::new("/tmp/mixed.jsonl");
        let secret = "ghp_1234567890abcdef1234567890abcdef1234";
        let raw = format!(
            "{{\"ok\":true}}\nNOT VALID JSON {secret} trailing\n{{\"msg\":\"{secret}\"}}\n"
        );
        let findings = vec![make_finding_at(path, "github_pat", 0, 5, secret)];

        let mut redactor = Redactor::new(RedactMode::Mask);
        let (out_bytes, report) =
            redact_bytes(path, raw.as_bytes(), &findings, &mut redactor).expect("succeeds");

        assert_eq!(report.format, RedactedFormat::Jsonl);
        assert_eq!(report.replacements, 2);
        let out = std::str::from_utf8(&out_bytes).expect("utf-8");
        assert!(!out.contains(secret));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], r#"{"ok":true}"#);
        assert_eq!(lines[1], "NOT VALID JSON [REDACTED] trailing");
        let parsed: Value = serde_json::from_str(lines[2]).expect("line 3 valid json");
        assert_eq!(parsed["msg"], "[REDACTED]");
    }

    #[test]
    fn json_export_redacts_nested_strings_and_stays_valid_json() {
        let path = Path::new("/tmp/conversations.json");
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let doc = serde_json::json!([
            {
                "title": "Deploy",
                "mapping": {
                    "node1": {
                        "message": {
                            "content": {
                                "parts": [
                                    format!("export AWS_ACCESS_KEY_ID=\"{secret}\""),
                                    "no secret here"
                                ]
                            }
                        }
                    }
                }
            }
        ]);
        let raw = serde_json::to_string_pretty(&doc).expect("serialize");
        let findings = vec![make_finding_at(path, "aws_access_key", 0, 20, secret)];

        let mut redactor = Redactor::new(RedactMode::VaultRef);
        let (out_bytes, report) =
            redact_bytes(path, raw.as_bytes(), &findings, &mut redactor).expect("json redaction");

        assert_eq!(report.format, RedactedFormat::Json);
        assert_eq!(report.replacements, 1);

        let out_str = std::str::from_utf8(&out_bytes).expect("utf-8");
        assert!(!out_str.contains(secret));
        let parsed: Value = serde_json::from_str(out_str).expect("must be valid JSON");
        assert_eq!(
            parsed[0]["mapping"]["node1"]["message"]["content"]["parts"][0],
            "export AWS_ACCESS_KEY_ID=\"${VAULT:aws_access_key_1}\""
        );
    }

    #[test]
    fn zip_export_redacts_conversations_json_and_preserves_other_entries() {
        let secret = "sk-live-secret-token-9876543210";
        let conversations = serde_json::json!([
            {"id": "1", "text": format!("token is {secret} and again {secret}")}
        ]);
        let binary_asset: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x00, 0x01, 0x02, 0xFF];

        let mut zip_buf = Vec::new();
        {
            let mut w = ZipWriter::new(Cursor::new(&mut zip_buf));
            let opts = SimpleFileOptions::default();
            w.start_file("conversations.json", opts)
                .expect("start conversations.json");
            w.write_all(
                serde_json::to_string(&conversations)
                    .expect("json")
                    .as_bytes(),
            )
            .expect("write conversations.json");
            w.start_file("notes.txt", opts).expect("start notes.txt");
            w.write_all(format!("Note: {secret}").as_bytes())
                .expect("write notes.txt");
            w.start_file("avatar.png", opts).expect("start avatar.png");
            w.write_all(&binary_asset).expect("write avatar.png");
            w.finish().expect("finish zip");
        }

        let path = Path::new("/tmp/chatgpt-export.zip");
        let findings = vec![make_finding_at(
            Path::new("/tmp/chatgpt-export.zip::conversations.json"),
            "stripe_key",
            0,
            secret.len(),
            secret,
        )];

        let mut redactor = Redactor::new(RedactMode::Hash);
        let (out_bytes, report) =
            redact_bytes(path, &zip_buf, &findings, &mut redactor).expect("zip redaction");

        assert_eq!(report.format, RedactedFormat::Zip);
        assert_eq!(report.replacements, 3);

        let mut archive = ZipArchive::new(Cursor::new(out_bytes)).expect("valid output zip");
        assert_eq!(archive.len(), 3);

        let mut conv_str = String::new();
        archive
            .by_name("conversations.json")
            .expect("conversations.json present")
            .read_to_string(&mut conv_str)
            .expect("read conversations.json");
        assert!(!conv_str.contains(secret));
        let parsed: Value = serde_json::from_str(&conv_str).expect("valid JSON inside zip");
        let redacted_text = parsed[0]["text"].as_str().expect("text");
        // Both occurrences must share the exact same deterministic [sha256:...] hash!
        let parts: Vec<&str> = redacted_text.split(" and again ").collect();
        assert_eq!(parts.len(), 2);
        let hash1 = parts[0].strip_prefix("token is ").expect("prefix");
        assert!(hash1.starts_with("[sha256:"));
        assert_eq!(hash1, parts[1], "Hash replacement must be consistent");

        let mut note_str = String::new();
        archive
            .by_name("notes.txt")
            .expect("notes.txt present")
            .read_to_string(&mut note_str)
            .expect("read notes.txt");
        assert_eq!(note_str, format!("Note: {hash1}"));

        let mut png_bytes = Vec::new();
        archive
            .by_name("avatar.png")
            .expect("avatar.png present")
            .read_to_end(&mut png_bytes)
            .expect("read avatar.png");
        assert_eq!(
            png_bytes, binary_asset,
            "binary entry must be copied verbatim"
        );
    }

    #[test]
    fn sqlite_vscdb_returns_read_only_format_error() {
        let mut raw = b"SQLite format 3\0".to_vec();
        raw.extend_from_slice(&[0u8; 84]);
        let path = Path::new("/tmp/state.vscdb");
        let mut redactor = Redactor::new(RedactMode::Mask);
        let err = redact_bytes(path, &raw, &[], &mut redactor)
            .expect_err("SQLite must return ReadOnlyFormat");
        assert!(matches!(err, RedactError::ReadOnlyFormat(_)));

        // Extension detection also rejects even if file is empty.
        let err2 = redact_bytes(Path::new("/tmp/history.sqlite"), b"", &[], &mut redactor)
            .expect_err("sqlite extension must return ReadOnlyFormat");
        assert!(matches!(err2, RedactError::ReadOnlyFormat(_)));
    }

    #[test]
    fn binary_file_returns_binary_error() {
        let raw = vec![0x7F, b'E', b'L', b'F', 0x00, 0x02, 0xFF];
        let mut redactor = Redactor::new(RedactMode::Mask);
        let err = redact_bytes(Path::new("/tmp/blob.bin"), &raw, &[], &mut redactor)
            .expect_err("binary must return BinaryFile");
        assert!(matches!(err, RedactError::BinaryFile(_)));
    }

    #[test]
    fn plain_text_uses_exact_span_or_safe_literal_fallback() {
        let path = Path::new("/tmp/notes.txt");
        let text = "key1=SECRET_ALPHA_12345\nkey2=SECRET_BETA_67890\n";
        let alpha_start = text.find("SECRET_ALPHA_12345").expect("present");
        let f_exact = make_finding_at(
            path,
            "generic_key",
            alpha_start,
            alpha_start + "SECRET_ALPHA_12345".len(),
            "SECRET_ALPHA_12345",
        );
        // Deliberately wrong byte_range for BETA (e.g. turn-relative offset).
        let f_mismatched = make_finding_at(path, "generic_key", 0, 5, "SECRET_BETA_67890");

        let mut redactor = Redactor::new(RedactMode::Mask);
        let (out, report) = redact_bytes(
            path,
            text.as_bytes(),
            &[f_exact, f_mismatched],
            &mut redactor,
        )
        .expect("plain text redaction");

        assert_eq!(report.format, RedactedFormat::PlainText);
        assert_eq!(report.replacements, 2);
        assert_eq!(
            std::str::from_utf8(&out).expect("utf-8"),
            "key1=[REDACTED]\nkey2=[REDACTED]\n"
        );
    }

    #[test]
    fn longest_first_avoids_partial_sub_replacement_and_re_redaction() {
        let path = Path::new("/tmp/chat.jsonl");
        let long_secret = "abcdef_LONGER_SECRET_9999";
        let short_secret = "abcdef";
        let raw = format!("{{\"text\":\"{long_secret}\"}}\n");
        let findings = vec![
            make_finding_at(path, "short_det", 0, 6, short_secret),
            make_finding_at(path, "long_det", 0, long_secret.len(), long_secret),
        ];

        // Partial mode keeps "abcdef[REDACTED]" — the shorter secret "abcdef"
        // MUST NOT match inside the emitted replacement!
        let mut redactor = Redactor::new(RedactMode::Partial);
        let (out, report) =
            redact_bytes(path, raw.as_bytes(), &findings, &mut redactor).expect("ok");

        assert_eq!(report.replacements, 1);
        let parsed: Value = serde_json::from_slice(&out).expect("valid json");
        assert_eq!(parsed["text"], "abcdef[REDACTED]");
    }

    #[test]
    fn redact_file_in_place_is_atomic_and_filters_by_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("session.jsonl");
        let other = dir.path().join("other.jsonl");
        let secret_target = "AKIAIOSFODNN7TARGET1";
        let secret_other = "AKIAIOSFODNN7OTHER99";

        let initial = format!(
            "{{\"line\":1,\"text\":\"clean\"}}\n{{\"line\":2,\"text\":\"{secret_target} and {secret_other}\"}}\n"
        );
        std::fs::write(&target, &initial).expect("write target");

        let findings = vec![
            make_finding_at(&target, "aws_access_key", 0, 20, secret_target),
            make_finding_at(&other, "aws_access_key", 0, 20, secret_other),
        ];

        let mut redactor = Redactor::new(RedactMode::Mask);
        let report = redact_file(&target, &target, &findings, &mut redactor)
            .expect("atomic in-place redact");

        assert_eq!(report.format, RedactedFormat::Jsonl);
        assert_eq!(report.replacements, 1);

        let after = std::fs::read_to_string(&target).expect("read back");
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines[0], r#"{"line":1,"text":"clean"}"#);
        let v: Value = serde_json::from_str(lines[1]).expect("valid json");
        assert_eq!(
            v["text"],
            format!("[REDACTED] and {secret_other}"),
            "findings for other.jsonl must not be applied to target"
        );

        // Verify no leftover temp files in directory.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1, "no temporary sibling file should remain");
    }
}
