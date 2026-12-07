//! Shared lightweight helpers used across `sanitai-parsers`.
//!
//! Kept dependency-free (no chrono, no html parser crate) and panic-free under
//! `#![deny(clippy::unwrap_used)]`.

#![deny(clippy::unwrap_used)]

use serde::{Deserialize, Deserializer};

/// Serde deserializer that treats JSON `null` as `T::default()`.
///
/// `#[serde(default)]` alone only handles *missing* fields; when an export
/// contains `"parts": null` or `"children": null`, serde errors unless this
/// helper is attached via `#[serde(default, deserialize_with = "deserialize_null_default")]`.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// Extract a Unix timestamp in seconds from a JSON value.
///
/// Accepts:
/// - Integer seconds (e.g. `1700000000`) or milliseconds (`>= 100_000_000_000`, divided by 1000)
/// - Floating-point seconds or milliseconds
/// - ISO-8601 strings (e.g. `"2026-09-15T12:34:56.789Z"`, `"2026-09-15T14:34:56+02:00"`)
pub(crate) fn extract_timestamp(v: Option<&serde_json::Value>) -> Option<i64> {
    let v = v?;
    if let Some(n) = v.as_i64() {
        return Some(normalize_unix_ts(n));
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() {
            return Some(normalize_unix_ts(f as i64));
        }
        return None;
    }
    if let Some(s) = v.as_str() {
        return parse_iso8601_to_unix(s);
    }
    None
}

/// Normalize a numeric Unix timestamp: values `>= 100_000_000_000` (1e11,
/// i.e. > year 5138 in seconds, or >= 1973 in milliseconds) are treated as
/// milliseconds and converted to seconds.
pub(crate) fn normalize_unix_ts(n: i64) -> i64 {
    if n.abs() >= 100_000_000_000 {
        n / 1000
    } else {
        n
    }
}

/// Lightweight, dependency-free ISO-8601 / RFC-3339 timestamp parser returning
/// Unix epoch seconds.
///
/// Supports forms such as:
/// - `2026-09-15T12:34:56Z`
/// - `2026-09-15T12:34:56.789Z`
/// - `2026-09-15T12:34:56+02:00`
/// - `2026-09-15T12:34:56-0500`
/// - `2026-09-15 12:34:56.123456` (space separator, assumed UTC)
pub(crate) fn parse_iso8601_to_unix(s: &str) -> Option<i64> {
    let s = s.trim();
    let bytes = s.as_bytes();
    // Minimum length: "YYYY-MM-DDTHH:MM:SS" = 19 bytes.
    if bytes.len() < 19 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: i64 = parse_digits(&bytes[0..4])?;
    let month: i64 = parse_digits(&bytes[5..7])?;
    let day: i64 = parse_digits(&bytes[8..10])?;
    let hour: i64 = parse_digits(&bytes[11..13])?;
    let minute: i64 = parse_digits(&bytes[14..16])?;
    let second: i64 = parse_digits(&bytes[17..19])?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    // Skip optional fractional seconds `.123456` or `,123456`.
    let mut rest = &bytes[19..];
    if rest.first() == Some(&b'.') || rest.first() == Some(&b',') {
        rest = &rest[1..];
        let frac_len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return None;
        }
        rest = &rest[frac_len..];
    }

    // Parse optional timezone offset.
    let tz_offset_secs: i64 = if rest.is_empty() || rest == b"Z" || rest == b"z" {
        0
    } else if rest[0] == b'+' || rest[0] == b'-' {
        let sign: i64 = if rest[0] == b'+' { 1 } else { -1 };
        let tz = &rest[1..];
        let (tz_h, tz_m) = if tz.len() == 5 && tz[2] == b':' {
            (parse_digits(&tz[0..2])?, parse_digits(&tz[3..5])?)
        } else if tz.len() == 4 {
            (parse_digits(&tz[0..2])?, parse_digits(&tz[2..4])?)
        } else if tz.len() == 2 {
            (parse_digits(&tz[0..2])?, 0)
        } else {
            return None;
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_sub(tz_offset_secs)?;
    Some(secs)
}

fn parse_digits(slice: &[u8]) -> Option<i64> {
    if slice.is_empty() || !slice.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in slice {
        acc = acc * 10 + i64::from(b - b'0');
    }
    Some(acc)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Strip HTML tags and decode common HTML entities into clean plain text.
///
/// Block-level tags (`<br>`, `<p>`, `</p>`, `<div>`, `</div>`, `<li>`, `</tr>`,
/// `</h1..h6>`, `</pre>`) insert newlines so adjacent paragraphs or code blocks
/// don't glue together. Text content (including secrets) is preserved verbatim.
pub(crate) fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut chars = html.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '<' {
            let mut tag = String::new();
            let mut closed = false;
            for tc in chars.by_ref() {
                if tc == '>' {
                    closed = true;
                    break;
                }
                tag.push(tc);
            }
            if !closed {
                // Unclosed `<` — not a valid tag; preserve literally.
                out.push('<');
                out.push_str(&tag);
                continue;
            }
            let tag_name = tag
                .trim()
                .trim_start_matches('/')
                .split(|ch: char| ch.is_ascii_whitespace() || ch == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_block = matches!(
                tag_name.as_str(),
                "br" | "p"
                    | "div"
                    | "li"
                    | "tr"
                    | "pre"
                    | "blockquote"
                    | "hr"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
            );
            if is_block && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
        } else if c == '&' {
            let mut entity = String::new();
            let mut found_semi = false;
            // HTML entities are short (<= 12 chars); don't swallow whole lines on bare `&`.
            let mut lookahead = chars.clone();
            for _ in 0..12 {
                match lookahead.next() {
                    Some(';') => {
                        found_semi = true;
                        break;
                    }
                    Some(ec) if ec.is_ascii_alphanumeric() || ec == '#' => {
                        entity.push(ec);
                    }
                    _ => break,
                }
            }
            if found_semi && !entity.is_empty() {
                if let Some(decoded) = decode_html_entity(&entity) {
                    // Advance the real iterator past the entity + `;`.
                    for _ in 0..=entity.len() {
                        chars.next();
                    }
                    out.push(decoded);
                    continue;
                }
            }
            out.push('&');
        } else {
            out.push(c);
        }
    }

    // Collapse runs of more than two consecutive newlines while preserving text.
    let mut cleaned = String::with_capacity(out.len());
    let mut newline_run = 0usize;
    for ch in out.chars() {
        if ch == '\n' {
            newline_run += 1;
            if newline_run <= 2 {
                cleaned.push('\n');
            }
        } else {
            newline_run = 0;
            cleaned.push(ch);
        }
    }
    cleaned.trim().to_owned()
}

fn decode_html_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

/// Returns `true` if `head` (up to 4KB prefix of a file) looks like valid UTF-8
/// text rather than binary data.
///
/// Rejects any slice containing a NUL byte (`0x00`) or invalid UTF-8 sequences,
/// while tolerating a multi-byte UTF-8 character cut mid-sequence at the very
/// end of a 4KB prefix buffer.
pub(crate) fn is_likely_utf8_text(head: &[u8]) -> bool {
    if head.is_empty() {
        return true;
    }
    if head.contains(&0) {
        return false;
    }
    match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && head.len() >= 4096,
    }
}

/// Return the first non-empty UTF-8 line (lossy) from a file header slice.
pub(crate) fn first_non_empty_line(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .map(ToOwned::to_owned)
}

/// Helper to check whether a JSON text snippet contains a JSON object key `"key":`.
pub(crate) fn contains_json_key(s: &str, key: &str) -> bool {
    let needle_tight = format!("\"{key}\":");
    let needle_spaced = format!("\"{key}\" :");
    s.contains(&needle_tight) || s.contains(&needle_spaced)
}

/// Append `piece` onto `out` separated by `'\n'` if both are non-empty.
pub(crate) fn push_line(out: &mut String, piece: &str) {
    if piece.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(piece);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso8601_utc_and_offsets() {
        assert_eq!(parse_iso8601_to_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_to_unix("2026-09-15T12:34:56.789Z"),
            Some(1_789_475_696)
        );
        // Same instant expressed with +02:00 offset
        assert_eq!(
            parse_iso8601_to_unix("2026-09-15T14:34:56+02:00"),
            Some(1_789_475_696)
        );
        // Leap day 2024-02-29T00:00:00Z -> 1709164800
        assert_eq!(
            parse_iso8601_to_unix("2024-02-29T00:00:00Z"),
            Some(1_709_164_800)
        );
        assert_eq!(parse_iso8601_to_unix("not-a-timestamp"), None);
    }

    #[test]
    fn normalizes_unix_ms_to_seconds() {
        let ms = serde_json::json!(1_730_000_000_123i64);
        assert_eq!(extract_timestamp(Some(&ms)), Some(1_730_000_000));
        let secs = serde_json::json!(1_700_000_000i64);
        assert_eq!(extract_timestamp(Some(&secs)), Some(1_700_000_000));
    }

    #[test]
    fn strips_html_tags_and_decodes_entities() {
        let html = "<p>Use key <code>AKIA&amp;123</code></p><br><div>&lt;ok&gt; &#39;hi&#39;</div>";
        assert_eq!(strip_html_tags(html), "Use key AKIA&123\n<ok> 'hi'");
    }

    #[test]
    fn utf8_text_detection_rejects_binary_and_handles_split_char() {
        assert!(is_likely_utf8_text(b"hello world\n"));
        assert!(!is_likely_utf8_text(b"SQLite format 3\0"));
        assert!(!is_likely_utf8_text(&[0xff, 0xfe, 0x01]));
        // 4095 ASCII bytes + first byte of a 2-byte UTF-8 sequence (0xC3)
        let mut buf = vec![b'a'; 4095];
        buf.push(0xC3);
        assert!(is_likely_utf8_text(&buf));
    }
}
