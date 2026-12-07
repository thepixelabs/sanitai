//! Display-width-aware string clipping, padding, and wrapping helpers.
//!
//! All TUI column layout MUST measure terminal columns with [`unicode_width`]
//! rather than UTF-8 byte lengths (`str::len`) or scalar counts (`chars().count()`),
//! so multi-byte symbols (`▸`, `×`, `─`, `·`, `…`) and wide characters never
//! shift columns or panic on non-char-boundary slices.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Terminal display width of `s` in columns.
#[inline]
pub fn display_width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Hard-clip `s` to at most `max_width` terminal columns without ever slicing
/// mid-UTF-8 character.
pub fn clip_str(s: &str, max_width: usize) -> &str {
    if max_width == 0 {
        return "";
    }
    let mut width = 0usize;
    for (byte_idx, ch) in s.char_indices() {
        let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
        if width + cw > max_width {
            return &s[..byte_idx];
        }
        width += cw;
    }
    s
}

/// Format `s` to occupy exactly `width` terminal columns: pads with ASCII
/// spaces when shorter, truncates and appends `…` when wider.
pub fn fixed_width(s: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let cur = display_width(s);
    if cur <= width {
        let mut out = String::with_capacity(s.len() + (width - cur));
        out.push_str(s);
        for _ in cur..width {
            out.push(' ');
        }
        return out;
    }
    if width == 1 {
        return "\u{2026}".to_owned();
    }
    let clipped = clip_str(s, width.saturating_sub(1));
    let mut out = String::with_capacity(clipped.len() + 4);
    out.push_str(clipped);
    out.push('\u{2026}');
    let final_w = display_width(&out);
    for _ in final_w..width {
        out.push(' ');
    }
    out
}

/// Wrap `text` into lines each at most `max_width` terminal columns wide.
/// Preserves explicit newlines and breaks long unspaced tokens cleanly on
/// char boundaries so nothing overflows the right edge.
pub fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    if max_width == 0 {
        return Vec::new();
    }
    let mut lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let sanitized = raw_line.trim_end_matches('\r');
        if sanitized.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        let mut cur_w = 0usize;
        for ch in sanitized.chars() {
            let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
            if cur_w + cw > max_width && cur_w > 0 {
                lines.push(std::mem::take(&mut current));
                cur_w = 0;
            }
            if cw <= max_width {
                current.push(ch);
                cur_w += cw;
            }
        }
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_str_never_splits_multibyte_chars() {
        let s = "  abc \u{00b7} clean \u{00b7} 3 files";
        for w in 0..=40 {
            let clipped = clip_str(s, w);
            assert!(display_width(clipped) <= w);
            assert!(std::str::from_utf8(clipped.as_bytes()).is_ok());
        }
    }

    #[test]
    fn fixed_width_handles_multibyte_symbols_with_exact_display_width() {
        assert_eq!(display_width(&fixed_width(" \u{25b8}", 2)), 2);
        assert_eq!(display_width(&fixed_width("\u{00d7}47", 5)), 5);
        assert_eq!(display_width(&fixed_width("\u{2014}", 4)), 4);
        let truncated = fixed_width("very_long_detector_name_here", 10);
        assert_eq!(display_width(&truncated), 10);
        assert!(truncated.ends_with('\u{2026}'));
    }

    #[test]
    fn fixed_width_handles_wide_cjk_chars() {
        let s = "秘密鍵secret";
        let out = fixed_width(s, 6);
        assert_eq!(display_width(&out), 6);
    }

    #[test]
    fn wrap_text_breaks_long_unspaced_strings() {
        let wrapped = wrap_text("abcdefghij", 4);
        assert_eq!(wrapped, vec!["abcd", "efgh", "ij"]);
    }
}
