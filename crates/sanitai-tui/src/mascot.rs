//! Half-block true-color ANSI pixel-art mascot ("Nix the Raccoon") and modern
//! Unicode block-letter `SanitAI` wordmark.
//!
//! Renders a 20×14 pixel grid into 20 columns × 7 terminal rows using Unicode
//! half-blocks (`▀`, `▄`, `█`), paired side-by-side with a 5-row geometric
//! block-letter `SanitAI` wordmark styled with SanitAI's purple → magenta →
//! acid-green palette.
//!
//! Shared between the ratatui banner (`banner.rs`) and interactive TTY CLI
//! headers (`render_ansi_welcome`, `render_ansi_compact`).

use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
};

use crate::menu::{COLOR_BG, COLOR_MUTED};
use crate::text::clip_str;

/// Width of the Nix pixel sprite in terminal columns.
pub const MASCOT_COLS: usize = 20;
/// Height of the Nix pixel sprite in pixels (two pixels per terminal row).
pub const MASCOT_PIXEL_ROWS: usize = 14;
/// Height of the rendered Nix sprite in terminal rows (`MASCOT_PIXEL_ROWS / 2`).
pub const MASCOT_ROWS: usize = 7;
/// Gap between Nix and the wordmark block.
pub const WORDMARK_GAP: u16 = 2;

/// Brand purple `#CF62F0` — start of the `Sanit` wordmark gradient.
pub const BRAND_PURPLE: (u8, u8, u8) = (207, 98, 240);
/// Brand magenta `#E056B0` — end of the `Sanit` wordmark gradient.
pub const BRAND_MAGENTA: (u8, u8, u8) = (224, 86, 176);
/// Brand acid-green `#39FF14` — scanner glow and `AI` highlight.
pub const BRAND_ACID_GREEN: (u8, u8, u8) = (57, 255, 20);
/// Brand hot-pink `#FF4DAA` — alert highlight.
pub const BRAND_ALERT_PINK: (u8, u8, u8) = (255, 77, 170);
/// Brand amber `#F8D44E` — aviator goggle lens highlight.
pub const BRAND_AMBER: (u8, u8, u8) = (248, 212, 78);
/// Muted silver-gray for CLI ANSI subtitles.
const ANSI_MUTED: (u8, u8, u8) = (154, 158, 176);

/// Emotional/operational state reflected in Nix's aviator goggles, badge, and scanner wand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MascotMood {
    #[default]
    Normal,
    Scanning,
    Clean,
    Alert,
}

/// 5-row geometric Unicode block-letter `SanitAI` wordmark (34 columns wide).
/// Columns `0..24` spell `Sanit`, column `24` is a separator space, and columns
/// `25..34` spell `AI`.
pub const WORDMARK_ROWS: [&str; 5] = [
    "\u{2584}\u{2588}\u{2588}\u{2588}\u{2588}             \u{2580}  \u{2588}   \u{2584}\u{2588}\u{2588}\u{2588}\u{2584} \u{2588}\u{2588}\u{2588}",
    "\u{2588}\u{2580}    \u{2584}\u{2588}\u{2588}\u{2588}\u{2584} \u{2588}\u{2584}\u{2588}\u{2588}\u{2584} \u{2588} \u{2588}\u{2588}\u{2588}\u{2588} \u{2588}   \u{2588}  \u{2588} ",
    "\u{2580}\u{2588}\u{2588}\u{2588}\u{2584}  \u{2584}\u{2584}\u{2584}\u{2588} \u{2588}\u{2580}  \u{2588} \u{2588}  \u{2588}   \u{2588}\u{2588}\u{2588}\u{2588}\u{2588}  \u{2588} ",
    "    \u{2588} \u{2588}   \u{2588} \u{2588}   \u{2588} \u{2588}  \u{2588}   \u{2588}   \u{2588}  \u{2588} ",
    "\u{2588}\u{2588}\u{2588}\u{2588}\u{2580} \u{2580}\u{2588}\u{2588}\u{2588}\u{2588} \u{2588}   \u{2588} \u{2588}  \u{2580}\u{2588}\u{2588} \u{2588}   \u{2588} \u{2588}\u{2588}\u{2588}",
];

/// Column index where `AI` begins inside [`WORDMARK_ROWS`].
const WORDMARK_AI_START_COL: usize = 25;
/// Width of `Sanit` prefix in [`WORDMARK_ROWS`] for gradient interpolation.
const WORDMARK_SANIT_COLS: usize = 24;

const GRID_NORMAL: [&str; MASCOT_PIXEL_ROWS] = [
    "....e........e......",
    "...eie.ffff.eie.....",
    "...effhhhhhhffe.....",
    "..hhmgggmmgggmhh....",
    ".hhmgwplmmwplgmhh...",
    "..mmglllmmlllgmm....",
    "..hhmgggmmgggmhh..tt",
    "...hhfssssssfhh..dtt",
    "....ffssnnssff...tdd",
    ".....ddssssdd...dtt.",
    "....vvvvccvvvv..td..",
    "....vvavccvvvv.dt...",
    ".....vvvccbaabvd....",
    ".....ee....ee.......",
];

const GRID_SCANNING: [&str; MASCOT_PIXEL_ROWS] = [
    "....e........e......",
    "...eie.ffff.eie.....",
    "...effhhhhhhffe.....",
    "..hhmgggmmgggmhh....",
    ".hhmgwalmmwalgmhh...",
    "..mmgblbmmblbgmm....",
    "..hhmgggmmgggmhh..tt",
    "...hhfssssssfhh..dtt",
    "....ffssnnssff...tdd",
    ".....ddssssdd...dtt.",
    "....vvvvccvvvv..td..",
    "....vvavccvvvv.dt...",
    ".....vvvccaaaavd....",
    ".....ee....ee.......",
];

const GRID_CLEAN: [&str; MASCOT_PIXEL_ROWS] = [
    "....e........e......",
    "...eie.ffff.eie.....",
    "...effhhhhhhffe.....",
    "..hhmgggmmgggmhh....",
    ".hhmgwpwmmwpwgmhh...",
    "..mmglalmmlalgmm....",
    "..hhmgggmmgggmhh..tt",
    "...hhfssssssfhh..dtt",
    "....ffssnnssff...tdd",
    ".....ddssssdd...dtt.",
    "....vvvvccvvvv..td..",
    "...avvvvccvvvva.dt..",
    ".....vvvccvvvvdd....",
    ".....ee....ee.......",
];

const GRID_ALERT: [&str; MASCOT_PIXEL_ROWS] = [
    "....e........e......",
    "...eie.ffff.eie.....",
    "...effhhhhhhffe.....",
    "..hhmgggmmgggmhh....",
    ".hhmgkplmmkplgmhh...",
    "..mmgklkmmklkgmm....",
    "..hhmgggmmgggmhh..tt",
    "...hhfssssssfhh..dtt",
    "....ffssnnssff...tdd",
    ".....ddssssdd...dtt.",
    "....vvvvccvvvv..td..",
    "....vvkvccvvvv.dt...",
    ".....vvvcckkkkvd....",
    ".....ee....ee.......",
];

/// Map a single palette code byte to its true-color RGB value, or `None` for transparency.
fn palette_rgb(code: u8) -> Option<(u8, u8, u8)> {
    match code {
        b'e' => Some((68, 56, 52)),    // dark ear tips / paws
        b'i' => Some((222, 180, 162)), // warm inner ear
        b'f' => Some((152, 132, 118)), // warm taupe fur
        b'h' => Some((198, 180, 166)), // cheek/forehead fluff highlight
        b'd' => Some((102, 88, 80)),   // shaded fur / dark tail stripe
        b'm' => Some((34, 30, 42)),    // deep charcoal bandit mask
        b'g' => Some((206, 152, 32)),  // warm brass aviator goggle rim
        b'l' => Some((248, 212, 78)),  // golden amber goggle lens
        b'w' => Some((255, 252, 232)), // white-gold specular glint
        b'p' => Some((36, 22, 18)),    // warm dark eye pupil
        b's' => Some((240, 230, 218)), // ivory cream muzzle
        b'n' => Some((24, 22, 30)),    // cute button nose
        b'v' => Some((44, 52, 68)),    // dark slate hoodie/vest
        b'c' => Some((76, 88, 112)),   // hoodie zipper/highlight
        b'a' => Some((57, 255, 20)),   // acid-green scanner glow (#39FF14)
        b'b' => Some((28, 168, 28)),   // emerald mid-glow
        b'k' => Some((255, 77, 170)),  // hot-pink alert accent (#FF4DAA)
        b't' => Some((184, 166, 150)), // light tail stripe
        _ => None,
    }
}

fn grid_for_mood(mood: MascotMood) -> &'static [&'static str; MASCOT_PIXEL_ROWS] {
    match mood {
        MascotMood::Normal => &GRID_NORMAL,
        MascotMood::Scanning => &GRID_SCANNING,
        MascotMood::Clean => &GRID_CLEAN,
        MascotMood::Alert => &GRID_ALERT,
    }
}

/// One rendered terminal cell from two stacked half-block pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HalfBlockCell {
    glyph: char,
    fg: Option<(u8, u8, u8)>,
    bg: Option<(u8, u8, u8)>,
}

fn combine_pixels(top: Option<(u8, u8, u8)>, bottom: Option<(u8, u8, u8)>) -> HalfBlockCell {
    match (top, bottom) {
        (None, None) => HalfBlockCell {
            glyph: ' ',
            fg: None,
            bg: None,
        },
        (Some(t), Some(b)) if t == b => HalfBlockCell {
            glyph: '\u{2588}', // █
            fg: Some(t),
            bg: None,
        },
        (Some(t), Some(b)) => HalfBlockCell {
            glyph: '\u{2580}', // ▀ (fg = top, bg = bottom)
            fg: Some(t),
            bg: Some(b),
        },
        (Some(t), None) => HalfBlockCell {
            glyph: '\u{2580}', // ▀
            fg: Some(t),
            bg: None,
        },
        (None, Some(b)) => HalfBlockCell {
            glyph: '\u{2584}', // ▄
            fg: Some(b),
            bg: None,
        },
    }
}

fn sprite_cell(mood: MascotMood, row: usize, col: usize) -> HalfBlockCell {
    let grid = grid_for_mood(mood);
    let top_row = grid.get(row * 2).map(|s| s.as_bytes()).unwrap_or(&[]);
    let bot_row = grid.get(row * 2 + 1).map(|s| s.as_bytes()).unwrap_or(&[]);
    let top = top_row.get(col).copied().and_then(palette_rgb);
    let bot = bot_row.get(col).copied().and_then(palette_rgb);
    combine_pixels(top, bot)
}

/// Linear true-color gradient across the `SanitAI` wordmark:
/// purple `#CF62F0` → magenta `#E056B0` across `Sanit`, acid-green `#39FF14` on `AI`.
fn wordmark_col_rgb(col: usize) -> (u8, u8, u8) {
    if col >= WORDMARK_AI_START_COL {
        return BRAND_ACID_GREEN;
    }
    let denom = WORDMARK_SANIT_COLS.saturating_sub(1).max(1);
    let t = col.min(denom);
    let lerp = |a: u8, b: u8| -> u8 {
        let a_i = a as i32;
        let b_i = b as i32;
        (a_i + (b_i - a_i) * (t as i32) / (denom as i32)).clamp(0, 255) as u8
    };
    (
        lerp(BRAND_PURPLE.0, BRAND_MAGENTA.0),
        lerp(BRAND_PURPLE.1, BRAND_MAGENTA.1),
        lerp(BRAND_PURPLE.2, BRAND_MAGENTA.2),
    )
}

/// Render the 20×7 half-block Nix pixel sprite into a ratatui [`Buffer`] starting
/// at `(origin_x, origin_y)`, clipped cleanly to `area`.
pub fn render_mascot_ratatui(
    area: Rect,
    buf: &mut Buffer,
    origin_x: u16,
    origin_y: u16,
    mood: MascotMood,
) {
    let mut glyph_buf = [0u8; 4];
    for row in 0..MASCOT_ROWS {
        let y = origin_y.saturating_add(row as u16);
        if y >= area.bottom() {
            break;
        }
        for col in 0..MASCOT_COLS {
            let x = origin_x.saturating_add(col as u16);
            if x >= area.right() {
                break;
            }
            let cell = sprite_cell(mood, row, col);
            let mut style = Style::default().bg(COLOR_BG);
            if let Some((r, g, b)) = cell.fg {
                style = style.fg(Color::Rgb(r, g, b));
            }
            if let Some((r, g, b)) = cell.bg {
                style = style.bg(Color::Rgb(r, g, b));
            }
            let sym = cell.glyph.encode_utf8(&mut glyph_buf);
            buf.set_string(x, y, sym, style);
        }
    }
}

/// Render the 5-row gradient block-letter `SanitAI` wordmark into a ratatui
/// [`Buffer`] starting at `(origin_x, origin_y)`, clipped cleanly to `area`.
pub fn render_wordmark_ratatui(area: Rect, buf: &mut Buffer, origin_x: u16, origin_y: u16) {
    let mut glyph_buf = [0u8; 4];
    for (row_idx, line) in WORDMARK_ROWS.iter().enumerate() {
        let y = origin_y.saturating_add(row_idx as u16);
        if y >= area.bottom() {
            break;
        }
        for (col_idx, ch) in line.chars().enumerate() {
            let x = origin_x.saturating_add(col_idx as u16);
            if x >= area.right() {
                break;
            }
            if ch == ' ' {
                continue;
            }
            let (r, g, b) = wordmark_col_rgb(col_idx);
            let style = Style::default().fg(Color::Rgb(r, g, b)).bg(COLOR_BG);
            let sym = ch.encode_utf8(&mut glyph_buf);
            buf.set_string(x, y, sym, style);
        }
    }
}

/// Render the compact 2-row narrow-terminal header (`◉‿◉ SANITAI vX.Y.Z` + tagline).
pub fn render_compact_ratatui(
    area: Rect,
    buf: &mut Buffer,
    version: &str,
    tagline: &str,
    mood: MascotMood,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let y0 = area.top();
    let mut x = area.left();
    let right = area.right();

    let face_rgb = match mood {
        MascotMood::Normal => BRAND_AMBER,
        MascotMood::Scanning | MascotMood::Clean => BRAND_ACID_GREEN,
        MascotMood::Alert => BRAND_ALERT_PINK,
    };

    let segments: [(&str, Style); 5] = [
        (
            "\u{25c9}\u{203f}\u{25c9}",
            Style::default()
                .fg(Color::Rgb(face_rgb.0, face_rgb.1, face_rgb.2))
                .bg(COLOR_BG),
        ),
        (" ", Style::default().bg(COLOR_BG)),
        (
            "SANIT",
            Style::default()
                .fg(Color::Rgb(BRAND_PURPLE.0, BRAND_PURPLE.1, BRAND_PURPLE.2))
                .bg(COLOR_BG)
                .add_modifier(Modifier::BOLD),
        ),
        (
            "AI",
            Style::default()
                .fg(Color::Rgb(
                    BRAND_ACID_GREEN.0,
                    BRAND_ACID_GREEN.1,
                    BRAND_ACID_GREEN.2,
                ))
                .bg(COLOR_BG)
                .add_modifier(Modifier::BOLD),
        ),
        (" ", Style::default().bg(COLOR_BG)),
    ];

    for (text, style) in segments {
        if x >= right {
            break;
        }
        let avail = (right - x) as usize;
        let clipped = clip_str(text, avail);
        buf.set_string(x, y0, clipped, style);
        x = x.saturating_add(crate::text::display_width(clipped) as u16);
    }

    if x < right {
        let ver = format!("v{version}");
        let avail = (right - x) as usize;
        let clipped = clip_str(&ver, avail);
        buf.set_string(
            x,
            y0,
            clipped,
            Style::default().fg(COLOR_MUTED).bg(COLOR_BG),
        );
    }

    if area.height >= 2 {
        let clipped_tag = clip_str(tagline, area.width as usize);
        buf.set_string(
            area.left(),
            area.top().saturating_add(1),
            clipped_tag,
            Style::default().fg(COLOR_MUTED).bg(COLOR_BG),
        );
    }
}

/// Format a single row of Nix as true-color ANSI escape sequences (without trailing reset).
fn render_ansi_sprite_row(mood: MascotMood, row: usize) -> String {
    let mut out = String::with_capacity(MASCOT_COLS * 24);
    let mut last_fg: Option<(u8, u8, u8)> = None;
    let mut last_bg: Option<(u8, u8, u8)> = None;

    for col in 0..MASCOT_COLS {
        let cell = sprite_cell(mood, row, col);
        if cell.fg != last_fg || cell.bg != last_bg {
            if cell.fg.is_none() && cell.bg.is_none() {
                out.push_str("\x1b[0m");
            } else {
                if cell.bg != last_bg {
                    match cell.bg {
                        Some((r, g, b)) => {
                            out.push_str(&format!("\x1b[48;2;{r};{g};{b}m"));
                        }
                        None => {
                            // Clear background back to terminal default without wiping fg.
                            out.push_str("\x1b[49m");
                        }
                    }
                }
                if cell.fg != last_fg {
                    match cell.fg {
                        Some((r, g, b)) => {
                            out.push_str(&format!("\x1b[38;2;{r};{g};{b}m"));
                        }
                        None => {
                            out.push_str("\x1b[39m");
                        }
                    }
                }
            }
            last_fg = cell.fg;
            last_bg = cell.bg;
        }
        out.push(cell.glyph);
    }
    if last_fg.is_some() || last_bg.is_some() {
        out.push_str("\x1b[0m");
    }
    out
}

/// Format one row of the gradient block-letter `SanitAI` wordmark with true-color ANSI.
fn render_ansi_wordmark_row(row_idx: usize) -> String {
    let Some(line) = WORDMARK_ROWS.get(row_idx) else {
        return String::new();
    };
    let mut out = String::with_capacity(line.len() * 12);
    let mut last_rgb: Option<(u8, u8, u8)> = None;
    for (col_idx, ch) in line.chars().enumerate() {
        if ch == ' ' {
            if last_rgb.is_some() {
                out.push_str("\x1b[0m");
                last_rgb = None;
            }
            out.push(' ');
        } else {
            let rgb = wordmark_col_rgb(col_idx);
            if last_rgb != Some(rgb) {
                out.push_str(&format!("\x1b[38;2;{};{};{}m", rgb.0, rgb.1, rgb.2));
                last_rgb = Some(rgb);
            }
            out.push(ch);
        }
    }
    out
}

/// Render the 7-row true-color ANSI welcome header: Nix the Raccoon + gradient
/// block-letter `SanitAI` wordmark + subtitle (`v{version} · 100% local · offline · sandboxed`).
///
/// Every line terminates cleanly with `\x1b[0m` so terminal colors never bleed.
pub fn render_ansi_welcome(version: &str) -> String {
    let mut lines = Vec::with_capacity(MASCOT_ROWS);
    let (gr, gg, gb) = BRAND_ACID_GREEN;
    let (mr, mg, mb) = ANSI_MUTED;

    for row in 0..MASCOT_ROWS {
        let mut line = render_ansi_sprite_row(MascotMood::Normal, row);
        match row {
            0..=4 => {
                line.push_str("  ");
                line.push_str(&render_ansi_wordmark_row(row));
                line.push_str("\x1b[0m");
            }
            5 => {
                line.push_str(&format!(
                    "  \x1b[38;2;{gr};{gg};{gb}m\u{25cf}\x1b[0m \x1b[38;2;{mr};{mg};{mb}mv{version} \u{00b7} 100% local \u{00b7} offline \u{00b7} sandboxed\x1b[0m"
                ));
            }
            _ => {
                line.push_str(&format!(
                    "  \x1b[38;2;{mr};{mg};{mb}mFind & redact secrets in AI chats and transcripts.\x1b[0m"
                ));
            }
        }
        lines.push(line);
    }

    lines.join("\n")
}

/// Render a compact single-line true-color ANSI header for interactive TTY
/// subcommands (`sanitai scan`, `sanitai discover`).
pub fn render_ansi_compact(version: &str, subtitle: &str) -> String {
    let (ar, ag, ab) = BRAND_AMBER;
    let (pr, pg, pb) = BRAND_PURPLE;
    let (gr, gg, gb) = BRAND_ACID_GREEN;
    let (mr, mg, mb) = ANSI_MUTED;

    let mut out = format!(
        "\x1b[38;2;{ar};{ag};{ab}m\u{25c9}\u{203f}\u{25c9}\x1b[0m \x1b[1;38;2;{pr};{pg};{pb}mSanit\x1b[38;2;{gr};{gg};{gb}mAI\x1b[0m \x1b[38;2;{mr};{mg};{mb}mv{version}\x1b[0m"
    );
    if !subtitle.is_empty() {
        out.push_str(&format!(
            " \x1b[38;2;{mr};{mg};{mb}m\u{00b7} {subtitle}\x1b[0m"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_mood_grids_are_exact_20x14_ascii() {
        for mood in [
            MascotMood::Normal,
            MascotMood::Scanning,
            MascotMood::Clean,
            MascotMood::Alert,
        ] {
            let grid = grid_for_mood(mood);
            assert_eq!(grid.len(), MASCOT_PIXEL_ROWS, "mood {mood:?} row count");
            for (r, line) in grid.iter().enumerate() {
                assert_eq!(
                    line.len(),
                    MASCOT_COLS,
                    "mood {mood:?} row {r} must be 20 cols"
                );
                assert!(line.is_ascii(), "mood {mood:?} row {r} must be ASCII");
            }
        }
    }

    #[test]
    fn wordmark_rows_have_consistent_width() {
        let first_w = WORDMARK_ROWS[0].chars().count();
        assert_eq!(first_w, 34);
        for (idx, row) in WORDMARK_ROWS.iter().enumerate() {
            assert_eq!(
                row.chars().count(),
                first_w,
                "wordmark row {idx} width mismatch"
            );
        }
    }

    #[test]
    fn mood_grids_visibly_differ_for_each_mood() {
        let n = render_ansi_sprite_row(MascotMood::Normal, 2);
        let s = render_ansi_sprite_row(MascotMood::Scanning, 2);
        let c = render_ansi_sprite_row(MascotMood::Clean, 2);
        let a = render_ansi_sprite_row(MascotMood::Alert, 2);
        assert_ne!(n, s);
        assert_ne!(n, c);
        assert_ne!(n, a);
        assert_ne!(s, a);
    }

    #[test]
    fn render_ansi_welcome_has_7_lines_reset_and_version() {
        let welcome = render_ansi_welcome("0.5.1");
        let lines: Vec<&str> = welcome.lines().collect();
        assert_eq!(lines.len(), 7, "welcome banner must be exactly 7 lines");
        for (i, line) in lines.iter().enumerate() {
            assert!(
                line.ends_with("\x1b[0m"),
                "line {i} must end with ANSI reset: {line:?}"
            );
        }
        assert!(welcome.contains("v0.5.1"));
        assert!(welcome.contains("100% local"));
        assert!(welcome.contains("\u{2580}") || welcome.contains("\u{2584}"));
        assert!(welcome.contains("\x1b[38;2;57;255;20m"));
    }

    #[test]
    fn render_ansi_compact_is_single_line_with_reset() {
        let line = render_ansi_compact("0.5.1", "scanning 12 files");
        assert!(!line.contains('\n'));
        assert!(line.ends_with("\x1b[0m"));
        assert!(line.contains("Sanit"));
        assert!(line.contains("AI"));
        assert!(line.contains("v0.5.1"));
        assert!(line.contains("scanning 12 files"));
    }
}
