use ratatui::{buffer::Buffer, layout::Rect, style::Style, widgets::Widget};

use crate::menu::{COLOR_BG, COLOR_FG, COLOR_FOCUS, COLOR_MUTED, COLOR_WARN};
use crate::text::{clip_str, fixed_width};

// ---------------------------------------------------------------------------
// HelpOverlay — centered, scrollable popup drawn on top of the active screen
// ---------------------------------------------------------------------------

pub struct HelpOverlay {
    pub scroll: usize,
}

impl HelpOverlay {
    pub fn row_count() -> usize {
        content_rows().len()
    }
}

impl Widget for &HelpOverlay {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let popup = centered_rect(68, 30, area);

        if popup.width < 8 || popup.height < 5 {
            return;
        }

        buf.set_style(popup, Style::default().bg(COLOR_BG));

        render_border(popup, buf);
        render_content(popup, buf, self.scroll);
    }
}

// ---------------------------------------------------------------------------
// Border
// ---------------------------------------------------------------------------

fn render_border(area: Rect, buf: &mut Buffer) {
    let border_style = Style::default().fg(COLOR_FOCUS).bg(COLOR_BG);
    let w = area.width as usize;
    let x0 = area.left();
    let x1 = area.right().saturating_sub(1);
    let y0 = area.top();
    let y1 = area.bottom().saturating_sub(1);

    let title = " Help ";
    let inner_width = w.saturating_sub(2);
    let title_pad_total = inner_width.saturating_sub(title.len());
    let pad_left = title_pad_total / 2;
    let pad_right = title_pad_total - pad_left;
    let top_line = if inner_width >= title.len() {
        format!(
            "\u{2554}{}{}{}\u{2557}",
            "\u{2550}".repeat(pad_left),
            title,
            "\u{2550}".repeat(pad_right),
        )
    } else {
        format!("\u{2554}{}\u{2557}", "\u{2550}".repeat(inner_width))
    };
    buf.set_string(x0, y0, &top_line, border_style);

    let bottom_line = format!("\u{255a}{}\u{255d}", "\u{2550}".repeat(inner_width));
    buf.set_string(x0, y1, &bottom_line, border_style);

    for y in (y0 + 1)..y1 {
        buf.set_string(x0, y, "\u{2551}", border_style);
        buf.set_string(x1, y, "\u{2551}", border_style);
    }
}

// ---------------------------------------------------------------------------
// Content
// ---------------------------------------------------------------------------

struct Row {
    key: Option<&'static str>,
    desc: &'static str,
}

fn content_rows() -> Vec<Row> {
    vec![
        Row { key: None, desc: "Menu & Navigation" },
        Row { key: None, desc: "\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}" },
        Row { key: Some("j / \u{2193}"), desc: "Move down" },
        Row { key: Some("k / \u{2191}"), desc: "Move up" },
        Row { key: Some("Enter"), desc: "Select / confirm" },
        Row { key: Some("p"), desc: "Scan a custom file, folder, or .zip (Menu)" },
        Row { key: Some("q / Esc"), desc: "Go back / cancel / quit" },
        Row { key: None, desc: "" },
        Row { key: None, desc: "Results" },
        Row { key: None, desc: "\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}" },
        Row { key: Some("Enter"), desc: "Toggle finding detail pane (open by default)" },
        Row { key: Some("J / K"), desc: "Scroll detail pane (also PgUp / PgDn)" },
        Row { key: Some("v"), desc: "Reveal / mask secret value in-place" },
        Row { key: Some("a"), desc: "Filter by AI provider (Claude, Antigravity, ...)" },
        Row { key: Some("Tab"), desc: "Toggle Educational / DocQuote / TestValue" },
        Row { key: Some("0/1/2/3"), desc: "Min confidence: 0 all, 1 High, 2 Med, 3 Low" },
        Row { key: Some("g"), desc: "Toggle grouped secrets / every occurrence" },
        Row { key: Some("f"), desc: "Suppress / un-suppress finding fingerprint" },
        Row { key: Some("o"), desc: "Open file at line in editor ($VISUAL/$EDITOR)" },
        Row { key: Some("c"), desc: "Copy finding fingerprint to clipboard" },
        Row { key: Some("R"), desc: "Redact selected file (format-safe .sanitized)" },
        Row { key: Some("i"), desc: "Ignore file or project folder in future scans" },
        Row { key: Some("e"), desc: "Export safe JSON report (no raw secrets)" },
        Row { key: Some("Esc"), desc: "Close detail pane, or return to Menu" },
        Row { key: None, desc: "" },
        Row { key: None, desc: "Settings" },
        Row { key: None, desc: "\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}" },
        Row { key: Some("Tab"), desc: "Switch General / Rules / Ignore tabs" },
        Row { key: Some("Space/Enter"), desc: "Toggle setting & save to config.toml" },
        Row { key: Some("a / d"), desc: "Add / delete pattern on Ignore tab" },
        Row { key: None, desc: "" },
        Row { key: None, desc: "General" },
        Row { key: None, desc: "\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}" },
        Row { key: Some("?"), desc: "Open / close this help modal" },
    ]
}

fn render_content(area: Rect, buf: &mut Buffer, scroll: usize) {
    let content_x = area.left().saturating_add(2);
    // Keep 1 space margin before right border `║`.
    let inner_w = area.width.saturating_sub(4) as usize;
    if inner_w == 0 {
        return;
    }

    let y_start = area.top().saturating_add(1);
    let y_end_border = area.bottom().saturating_sub(1);
    let footer_row = y_end_border.saturating_sub(1);
    let viewport_rows = footer_row.saturating_sub(y_start) as usize;

    let rows = content_rows();
    let max_scroll = rows.len().saturating_sub(viewport_rows);
    let clamped_scroll = scroll.min(max_scroll);

    for (idx, row) in rows
        .iter()
        .skip(clamped_scroll)
        .take(viewport_rows)
        .enumerate()
    {
        let y = y_start.saturating_add(idx as u16);
        match row.key {
            None => {
                if row.desc.is_empty() {
                    continue;
                } else if row.desc.starts_with('\u{2500}') {
                    buf.set_string(
                        content_x,
                        y,
                        clip_str(row.desc, inner_w),
                        Style::default().fg(COLOR_MUTED).bg(COLOR_BG),
                    );
                } else {
                    buf.set_string(
                        content_x,
                        y,
                        clip_str(row.desc, inner_w),
                        Style::default().fg(COLOR_FOCUS).bg(COLOR_BG),
                    );
                }
            }
            Some(key) => {
                const KEY_COL_W: usize = 13;
                let key_col = fixed_width(key, KEY_COL_W.min(inner_w));
                buf.set_string(
                    content_x,
                    y,
                    clip_str(&key_col, inner_w),
                    Style::default().fg(COLOR_WARN).bg(COLOR_BG),
                );
                if inner_w > KEY_COL_W {
                    let desc_avail = inner_w - KEY_COL_W;
                    buf.set_string(
                        content_x.saturating_add(KEY_COL_W as u16),
                        y,
                        clip_str(row.desc, desc_avail),
                        Style::default().fg(COLOR_FG).bg(COLOR_BG),
                    );
                }
            }
        }
    }

    if footer_row > y_start && footer_row < y_end_border {
        let footer = if rows.len() > viewport_rows {
            format!(
                "j/k scroll ({}-{}/{})  \u{00b7}  ? / Esc close",
                clamped_scroll + 1,
                (clamped_scroll + viewport_rows).min(rows.len()),
                rows.len()
            )
        } else {
            "Press ? or Esc to close".to_owned()
        };
        buf.set_string(
            content_x,
            footer_row,
            clip_str(&footer, inner_w),
            Style::default().fg(COLOR_MUTED).bg(COLOR_BG),
        );
    }
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect {
        x,
        y,
        width: w,
        height: h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_overlay_never_overwrites_right_border_even_on_narrow_screen() {
        let area = Rect::new(0, 0, 44, 18);
        let mut buf = Buffer::empty(area);
        let overlay = HelpOverlay { scroll: 0 };
        (&overlay).render(area, &mut buf);

        let right_x = area.right() - 1;
        for y in 1..(area.height - 1) {
            assert_eq!(
                buf.cell((right_x, y)).map(|c| c.symbol()),
                Some("\u{2551}"),
                "row {y} overwrote right border"
            );
        }
    }

    #[test]
    fn help_overlay_scrolls_to_bottom_sections() {
        let area = Rect::new(0, 0, 72, 16);
        let mut buf = Buffer::empty(area);
        let overlay = HelpOverlay { scroll: 30 };
        (&overlay).render(area, &mut buf);
        let mut text = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                if let Some(c) = buf.cell((x, y)) {
                    text.push_str(c.symbol());
                }
            }
        }
        assert!(text.contains("Settings") || text.contains("config.toml"));
    }
}
