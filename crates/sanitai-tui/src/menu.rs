use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::Span,
    widgets::{Block, Borders, Widget},
};

use crate::text::clip_str;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuItem {
    Scan,
    ScanPath,
    Results,
    Report,
    Scrub,
    Settings,
    Help,
    Quit,
}

pub struct Menu {
    pub items: Vec<(MenuItem, &'static str, bool)>, // (variant, label, is_active)
    pub state: ratatui::widgets::ListState,
    /// When `Some`, the user is typing a custom file/folder/ZIP path to scan.
    pub path_input: Option<String>,
    has_results: bool,
}

impl Default for Menu {
    fn default() -> Self {
        Self::new()
    }
}

impl Menu {
    pub fn new() -> Self {
        let mut menu = Self {
            items: Vec::new(),
            state: ratatui::widgets::ListState::default(),
            path_input: None,
            has_results: false,
        };
        menu.rebuild_items(None);
        menu.state.select(Some(0));
        menu
    }

    /// Show or hide the `"results"` shortcut based on whether a live scan is
    /// loaded in `App::last_scan`. Preserves the currently highlighted item
    /// when possible.
    pub fn set_has_results(&mut self, has_results: bool) {
        if self.has_results == has_results {
            return;
        }
        let prev = self.selected_item();
        self.has_results = has_results;
        self.rebuild_items(prev);
    }

    fn rebuild_items(&mut self, preserve: Option<MenuItem>) {
        let mut items = vec![
            (MenuItem::Scan, "scan", true),
            (MenuItem::ScanPath, "scan path\u{2026}", true),
        ];
        if self.has_results {
            items.push((MenuItem::Results, "results", true));
        }
        items.extend([
            (MenuItem::Report, "report", true),
            (MenuItem::Scrub, "redact", true),
            (MenuItem::Settings, "settings", true),
            (MenuItem::Help, "help", true),
            (MenuItem::Quit, "quit", true),
        ]);
        self.items = items;
        if let Some(target) = preserve {
            if let Some(idx) = self.items.iter().position(|(m, _, _)| *m == target) {
                self.state.select(Some(idx));
                return;
            }
        }
        let cur = self.state.selected().unwrap_or(0);
        let clamped = cur.min(self.items.len().saturating_sub(1));
        self.state.select(Some(clamped));
    }

    pub fn is_typing_path(&self) -> bool {
        self.path_input.is_some()
    }

    pub fn begin_path_input(&mut self) {
        self.path_input = Some(String::new());
    }

    pub fn push_path_char(&mut self, c: char) {
        if let Some(buf) = self.path_input.as_mut() {
            buf.push(c);
        }
    }

    pub fn pop_path_char(&mut self) {
        if let Some(buf) = self.path_input.as_mut() {
            buf.pop();
        }
    }

    pub fn cancel_path_input(&mut self) {
        self.path_input = None;
    }

    pub fn take_path_input(&mut self) -> Option<String> {
        self.path_input.take()
    }

    pub fn selected_item(&self) -> Option<MenuItem> {
        self.state
            .selected()
            .and_then(|i| self.items.get(i))
            .map(|(m, _, _)| *m)
    }

    pub fn move_down(&mut self) {
        if self.items.is_empty() {
            return;
        }
        let i = self.state.selected().unwrap_or(0);
        let next = (i + 1) % self.items.len();
        self.state.select(Some(next));
    }

    pub fn move_up(&mut self) {
        if self.items.is_empty() {
            return;
        }
        let i = self.state.selected().unwrap_or(0);
        let prev = if i == 0 { self.items.len() - 1 } else { i - 1 };
        self.state.select(Some(prev));
    }
}

// Color constants (SanitAI palette)
pub const COLOR_BG: Color = Color::Indexed(233); // midnight navy
pub const COLOR_FG: Color = Color::Indexed(230); // warm ivory
pub const COLOR_FOCUS: Color = Color::Indexed(51); // electric cyan
pub const COLOR_MUTED: Color = Color::Indexed(241); // medium gray
pub const COLOR_SAFE: Color = Color::Indexed(85); // mint green
pub const COLOR_WARN: Color = Color::Indexed(222); // amber
pub const COLOR_DANGER: Color = Color::Indexed(210); // coral red

impl Widget for &mut Menu {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let block = Block::default()
            .title(Span::styled(
                " SanitAI ",
                Style::default()
                    .fg(COLOR_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(COLOR_MUTED))
            .style(Style::default().bg(COLOR_BG));

        let inner = block.inner(area);
        block.render(area, buf);

        if inner.width == 0 || inner.height == 0 {
            return;
        }

        let max_w = inner.width as usize;

        for (idx, (_, label, is_active)) in self.items.iter().enumerate() {
            let is_selected = self.state.selected() == Some(idx) && !self.is_typing_path();
            let row = inner.top().saturating_add(1).saturating_add(idx as u16);

            if row >= inner.bottom() {
                break;
            }

            let (prefix, style) = if is_selected && *is_active {
                (
                    " \u{25b8} ",
                    Style::default()
                        .fg(COLOR_FOCUS)
                        .add_modifier(Modifier::BOLD),
                )
            } else if is_selected && !is_active {
                (" \u{25b8} ", Style::default().fg(COLOR_MUTED))
            } else if *is_active {
                ("   ", Style::default().fg(COLOR_FG))
            } else {
                ("   ", Style::default().fg(COLOR_MUTED))
            };

            let text = format!("{prefix}{label}");
            buf.set_string(inner.left(), row, clip_str(&text, max_w), style);
        }

        // Inline path prompt when "scan path…" (or `p`) is active.
        if let Some(ref input) = self.path_input {
            let prompt_row = inner.bottom().saturating_sub(2).max(inner.top());
            let hint_row = inner.bottom().saturating_sub(1);
            let prompt = format!("  AI chats path (file, folder, .zip): {input}\u{2588}");
            buf.set_string(
                inner.left(),
                prompt_row,
                clip_str(&prompt, max_w),
                Style::default().fg(COLOR_WARN).add_modifier(Modifier::BOLD),
            );
            if hint_row > prompt_row && hint_row < inner.bottom() {
                let hint = "  ~/ supported  \u{00b7}  Enter scan  \u{00b7}  Esc cancel";
                buf.set_string(
                    inner.left(),
                    hint_row,
                    clip_str(hint, max_w),
                    Style::default().fg(COLOR_MUTED),
                );
            }
        } else {
            let hint_row = inner.bottom().saturating_sub(1);
            if hint_row > inner.top().saturating_add(self.items.len() as u16) {
                let hint = "  p scan custom path  \u{00b7}  ? shortcuts";
                buf.set_string(
                    inner.left(),
                    hint_row,
                    clip_str(hint, max_w),
                    Style::default().fg(COLOR_MUTED),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_item_appears_only_when_has_results() {
        let mut menu = Menu::new();
        assert!(!menu.items.iter().any(|(m, _, _)| *m == MenuItem::Results));
        assert!(menu.items.iter().any(|(m, _, _)| *m == MenuItem::ScanPath));
        assert!(menu
            .items
            .iter()
            .any(|(m, _, active)| *m == MenuItem::Report && *active));

        menu.set_has_results(true);
        assert!(menu.items.iter().any(|(m, _, _)| *m == MenuItem::Results));

        menu.set_has_results(false);
        assert!(!menu.items.iter().any(|(m, _, _)| *m == MenuItem::Results));
    }
}
