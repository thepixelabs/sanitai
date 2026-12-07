//! SanitAI header banner combining Nix the Raccoon (half-block true-color
//! pixel art) with the modern geometric block-letter `SanitAI` wordmark,
//! version/privacy subtitle, and live tagline strip.
//!
//! Narrow terminals (`area.width < 64`) gracefully switch to a compact 2-row
//! header (`◉‿◉ SANITAI vX.Y.Z` + tagline) without panicking or clipping.

use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Style},
};

use crate::mascot::{
    render_compact_ratatui, render_mascot_ratatui, render_wordmark_ratatui, MascotMood,
    BRAND_ACID_GREEN, MASCOT_COLS, WORDMARK_GAP,
};
use crate::menu::{COLOR_BG, COLOR_MUTED};
use crate::text::{clip_str, display_width};

/// Width below which we switch to the compact 2-row header (`◉‿◉ SANITAI vX.Y.Z`).
pub const NARROW_FALLBACK_WIDTH: u16 = 64;

/// Total rows the banner occupies (7 rows = 20×14 half-block Nix alongside
/// 5-row block wordmark + subtitle row + live tagline row).
pub const BANNER_HEIGHT: u16 = 7;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Banner renderer. Lightweight value type kept in `App` so callers keep a
/// stable API across screens.
#[derive(Debug, Default, Clone, Copy)]
pub struct Banner;

impl Banner {
    pub fn new() -> Self {
        Self
    }

    /// Draw the banner with [`MascotMood::Normal`].
    #[allow(dead_code)]
    pub fn render(&self, area: Rect, buf: &mut Buffer, tagline: &str) {
        self.render_with_mood(area, buf, tagline, MascotMood::Normal);
    }

    /// Draw the banner with a live reactive [`MascotMood`].
    ///
    /// Layout inside `area` (width >= 64, height >= 5):
    /// - cols `[0..20)`, rows `[0..7)`: half-block true-color Nix the Raccoon
    /// - cols `[22..)`, rows `[0..5)`: gradient block-letter `SanitAI` wordmark
    /// - cols `[22..)`, row `5`: `● v{VERSION} · 100% local · offline · sandboxed`
    /// - cols `[22..)`, row `6`: live `tagline`
    pub fn render_with_mood(&self, area: Rect, buf: &mut Buffer, tagline: &str, mood: MascotMood) {
        buf.set_style(area, Style::default().bg(COLOR_BG));

        if area.height == 0 || area.width == 0 {
            return;
        }

        if area.width < NARROW_FALLBACK_WIDTH || area.height < 5 {
            render_compact_ratatui(area, buf, VERSION, tagline, mood);
            return;
        }

        render_mascot_ratatui(area, buf, area.left(), area.top(), mood);

        let text_x = area
            .left()
            .saturating_add(MASCOT_COLS as u16)
            .saturating_add(WORDMARK_GAP);
        if text_x >= area.right() {
            return;
        }
        let text_w = (area.right() - text_x) as usize;

        render_wordmark_ratatui(area, buf, text_x, area.top());

        // Row 5: status dot + version/privacy subtitle.
        let subtitle_row = area.top().saturating_add(5);
        if subtitle_row < area.bottom() {
            let dot = "\u{25cf} ";
            let dot_clipped = clip_str(dot, text_w);
            buf.set_string(
                text_x,
                subtitle_row,
                dot_clipped,
                Style::default()
                    .fg(Color::Rgb(
                        BRAND_ACID_GREEN.0,
                        BRAND_ACID_GREEN.1,
                        BRAND_ACID_GREEN.2,
                    ))
                    .bg(COLOR_BG),
            );
            let dot_w = display_width(dot_clipped) as u16;
            let sub_x = text_x.saturating_add(dot_w);
            if sub_x < area.right() {
                let sub =
                    format!("v{VERSION} \u{00b7} 100% local \u{00b7} offline \u{00b7} sandboxed");
                let sub_avail = (area.right() - sub_x) as usize;
                let sub_clipped = clip_str(&sub, sub_avail);
                buf.set_string(
                    sub_x,
                    subtitle_row,
                    sub_clipped,
                    Style::default().fg(COLOR_MUTED).bg(COLOR_BG),
                );
            }
        }

        // Row 6: live tagline.
        let tagline_row = area.top().saturating_add(6);
        if tagline_row < area.bottom() {
            let clipped_tag = clip_str(tagline, text_w);
            buf.set_string(
                text_x,
                tagline_row,
                clipped_tag,
                Style::default().fg(COLOR_MUTED).bg(COLOR_BG),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_text(buf: &Buffer, area: Rect, y: u16) -> String {
        let mut out = String::new();
        for x in area.left()..area.right() {
            if let Some(cell) = buf.cell((x, y)) {
                out.push_str(cell.symbol());
            }
        }
        out
    }

    #[test]
    fn banner_render_narrow_falls_back_to_compact_header() {
        let banner = Banner::new();
        let area = Rect {
            x: 0,
            y: 0,
            width: 40, // < NARROW_FALLBACK_WIDTH
            height: 7,
        };
        let mut buf = Buffer::empty(area);
        banner.render(area, &mut buf, "Ready.");

        let r0 = row_text(&buf, area, 0);
        let r1 = row_text(&buf, area, 1);
        assert!(
            r0.contains("SANITAI"),
            "narrow header must show SANITAI; got: {r0:?}"
        );
        assert!(
            r0.contains("\u{25c9}\u{203f}\u{25c9}"),
            "narrow header must show mascot kaomoji; got: {r0:?}"
        );
        assert!(
            r1.contains("Ready."),
            "narrow header row 1 must contain tagline; got: {r1:?}"
        );
    }

    #[test]
    fn banner_render_wide_draws_mascot_and_block_wordmark() {
        let banner = Banner::new();
        let area = Rect {
            x: 0,
            y: 0,
            width: 80,
            height: BANNER_HEIGHT,
        };
        let mut buf = Buffer::empty(area);
        banner.render_with_mood(area, &mut buf, "Ready.", MascotMood::Scanning);

        let r0 = row_text(&buf, area, 0);
        assert!(
            r0.contains('\u{2588}') || r0.contains('\u{2584}') || r0.contains('\u{2580}'),
            "wide banner must draw block geometry; got: {r0:?}"
        );

        let r5 = row_text(&buf, area, 5);
        assert!(
            r5.contains("100% local"),
            "row 5 must show version/privacy subtitle; got: {r5:?}"
        );
    }

    #[test]
    fn banner_render_tagline_appears_on_last_row() {
        let banner = Banner::new();
        let area = Rect {
            x: 0,
            y: 0,
            width: 80,
            height: BANNER_HEIGHT,
        };
        let mut buf = Buffer::empty(area);
        banner.render(area, &mut buf, "Ready.");

        let last_row = row_text(&buf, area, area.height - 1);
        assert!(
            last_row.contains("Ready."),
            "tagline row must contain the tagline text; got: {last_row:?}"
        );
    }

    #[test]
    fn banner_render_zero_and_tiny_areas_do_not_panic() {
        let banner = Banner::new();
        for (w, h) in [(0, 0), (1, 1), (10, 2), (63, 7), (64, 5), (64, 7)] {
            let area = Rect {
                x: 0,
                y: 0,
                width: w,
                height: h,
            };
            let mut buf = Buffer::empty(Rect {
                x: 0,
                y: 0,
                width: w.max(1),
                height: h.max(1),
            });
            banner.render_with_mood(area, &mut buf, "Ready.", MascotMood::Alert);
        }
    }
}
