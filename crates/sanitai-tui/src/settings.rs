use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    widgets::Widget,
};
use sanitai_core::{config::RedactMode, finding::Confidence};
use sanitai_detectors::{list_builtin_rules, RuleInfo};

use crate::menu::{
    COLOR_BG, COLOR_DANGER, COLOR_FG, COLOR_FOCUS, COLOR_MUTED, COLOR_SAFE, COLOR_WARN,
};
use crate::text::{clip_str, display_width, fixed_width, wrap_text};

const COLOR_LOW: Color = Color::Indexed(228);

// ---------------------------------------------------------------------------
// AppSettings — persisted config state (owned by App)
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppSettings {
    /// When true, the Results detail pane shows the literal credential value
    /// (`Finding.matched_raw`). Default false — loaded from `tui.reveal_secrets`.
    pub reveal_secrets: bool,
    /// Redaction strategy used by the Redact screen and the Results-screen
    /// `R` shortcut. Loaded from `redact.mode`.
    pub redact_mode: RedactMode,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            reveal_secrets: false,
            redact_mode: RedactMode::Mask,
        }
    }
}

// ---------------------------------------------------------------------------
// SettingsTab
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    General,
    Rules,
    Ignore,
}

// ---------------------------------------------------------------------------
// SettingsScreen
// ---------------------------------------------------------------------------

/// Number of items in the General tab (reveal_secrets, redact_mode).
const GENERAL_ITEM_COUNT: usize = 2;

pub struct SettingsScreen {
    pub settings: AppSettings,
    pub active_tab: SettingsTab,
    pub general_cursor: usize,
    /// Status message under the General items (e.g. "Saved to …").
    pub general_status: String,
    /// Live built-in detector rule inventory.
    pub rules: Vec<RuleInfo>,
    /// Allowlist from `scan.detectors` (empty = all enabled unless disabled).
    pub enabled_detectors: Vec<String>,
    /// Denylist from `policy.disable_detectors`.
    pub disabled_detectors: Vec<String>,
    pub rules_cursor: usize,
    pub rules_scroll: usize,
    /// `policy.ignore_patterns` as currently persisted.
    pub ignore_patterns: Vec<String>,
    pub ignore_cursor: usize,
    pub ignore_scroll: usize,
    /// `Some` while the user is typing a new pattern on the Ignore tab.
    pub ignore_input: Option<String>,
    /// One-line status under the list ("saved to …", "invalid pattern …").
    pub ignore_status: String,
}

impl SettingsScreen {
    pub fn new(settings: AppSettings) -> Self {
        Self::with_config(settings, Vec::new(), Vec::new(), Vec::new())
    }

    pub fn with_ignore_patterns(settings: AppSettings, ignore_patterns: Vec<String>) -> Self {
        Self::with_config(settings, ignore_patterns, Vec::new(), Vec::new())
    }

    pub fn with_config(
        settings: AppSettings,
        ignore_patterns: Vec<String>,
        enabled_detectors: Vec<String>,
        disabled_detectors: Vec<String>,
    ) -> Self {
        Self {
            settings,
            active_tab: SettingsTab::General,
            general_cursor: 0,
            general_status: String::new(),
            rules: list_builtin_rules(),
            enabled_detectors,
            disabled_detectors,
            rules_cursor: 0,
            rules_scroll: 0,
            ignore_patterns,
            ignore_cursor: 0,
            ignore_scroll: 0,
            ignore_input: None,
            ignore_status: String::new(),
        }
    }

    /// True if a built-in rule is active under current config (`scan.detectors` + `policy.disable_detectors`).
    pub fn is_rule_enabled(&self, id: &str) -> bool {
        if self.disabled_detectors.iter().any(|d| d == id) {
            return false;
        }
        if !self.enabled_detectors.is_empty() {
            return self.enabled_detectors.iter().any(|e| e == id);
        }
        true
    }

    // ----- Ignore tab -----------------------------------------------------

    pub fn is_typing(&self) -> bool {
        self.ignore_input.is_some()
    }

    pub fn begin_ignore_input(&mut self) {
        self.ignore_input = Some(String::new());
        self.ignore_status =
            "Type a glob or a path fragment, Enter to save, Esc to cancel".to_owned();
    }

    pub fn push_ignore_char(&mut self, c: char) {
        if let Some(buf) = self.ignore_input.as_mut() {
            buf.push(c);
        }
    }

    pub fn pop_ignore_char(&mut self) {
        if let Some(buf) = self.ignore_input.as_mut() {
            buf.pop();
        }
    }

    pub fn cancel_ignore_input(&mut self) {
        self.ignore_input = None;
        self.ignore_status.clear();
    }

    /// Persist the typed pattern. Returns the pattern when one was added so
    /// the caller can update its own copy.
    pub fn commit_ignore_input(&mut self) -> Option<String> {
        let pattern = self.ignore_input.take()?.trim().to_owned();
        if pattern.is_empty() {
            self.ignore_status.clear();
            return None;
        }
        match sanitai_core::config::add_ignore_pattern(&pattern) {
            Ok((path, true)) => {
                self.ignore_patterns.push(pattern.clone());
                self.ignore_cursor = self.ignore_patterns.len().saturating_sub(1);
                self.ignore_status = format!("Saved to {}", path.display());
                Some(pattern)
            }
            Ok((_, false)) => {
                self.ignore_status = "Already in the list".to_owned();
                None
            }
            Err(e) => {
                self.ignore_status = format!("Not saved: {e}");
                None
            }
        }
    }

    /// Remove the selected pattern from the config. Returns it on success.
    pub fn remove_selected_ignore(&mut self) -> Option<String> {
        let pattern = self.ignore_patterns.get(self.ignore_cursor)?.clone();
        match sanitai_core::config::remove_ignore_pattern(&pattern) {
            Ok((path, _)) => {
                self.ignore_patterns.remove(self.ignore_cursor);
                if self.ignore_cursor >= self.ignore_patterns.len() {
                    self.ignore_cursor = self.ignore_patterns.len().saturating_sub(1);
                }
                self.ignore_status = format!("Removed; saved to {}", path.display());
                Some(pattern)
            }
            Err(e) => {
                self.ignore_status = format!("Not removed: {e}");
                None
            }
        }
    }

    pub fn next_tab(&mut self) {
        self.active_tab = match self.active_tab {
            SettingsTab::General => SettingsTab::Rules,
            SettingsTab::Rules => SettingsTab::Ignore,
            SettingsTab::Ignore => SettingsTab::General,
        };
    }

    pub fn move_down(&mut self) {
        match self.active_tab {
            SettingsTab::General => {
                if GENERAL_ITEM_COUNT > 0 {
                    self.general_cursor = (self.general_cursor + 1) % GENERAL_ITEM_COUNT;
                }
            }
            SettingsTab::Rules => {
                if self.rules_cursor + 1 < self.rules.len() {
                    self.rules_cursor += 1;
                }
            }
            SettingsTab::Ignore => {
                if self.ignore_cursor + 1 < self.ignore_patterns.len() {
                    self.ignore_cursor += 1;
                }
            }
        }
    }

    pub fn move_up(&mut self) {
        match self.active_tab {
            SettingsTab::General => {
                if GENERAL_ITEM_COUNT > 0 {
                    self.general_cursor = if self.general_cursor == 0 {
                        GENERAL_ITEM_COUNT - 1
                    } else {
                        self.general_cursor - 1
                    };
                }
            }
            SettingsTab::Rules => {
                self.rules_cursor = self.rules_cursor.saturating_sub(1);
            }
            SettingsTab::Ignore => {
                self.ignore_cursor = self.ignore_cursor.saturating_sub(1);
            }
        }
    }

    /// Activate the currently-selected General item. Boolean toggles flip;
    /// the redact-mode item cycles through all five `RedactMode` variants
    /// in order `Mask → MaskWithType → Hash → Partial → VaultRef → Mask`.
    /// Returns `true` when a General setting changed.
    pub fn toggle_selected(&mut self) -> bool {
        if self.active_tab != SettingsTab::General {
            return false;
        }
        match self.general_cursor {
            0 => {
                self.settings.reveal_secrets = !self.settings.reveal_secrets;
                true
            }
            1 => {
                self.settings.redact_mode = cycle_redact_mode(&self.settings.redact_mode);
                true
            }
            _ => false,
        }
    }
}

/// Pure helper so the cycle order is unit-testable without a SettingsScreen.
fn cycle_redact_mode(current: &RedactMode) -> RedactMode {
    match current {
        RedactMode::Mask => RedactMode::MaskWithType,
        RedactMode::MaskWithType => RedactMode::Hash,
        RedactMode::Hash => RedactMode::Partial,
        RedactMode::Partial => RedactMode::VaultRef,
        RedactMode::VaultRef => RedactMode::Mask,
    }
}

fn redact_mode_label(mode: &RedactMode) -> &'static str {
    match mode {
        RedactMode::Mask => "Mask",
        RedactMode::MaskWithType => "MaskWithType",
        RedactMode::Hash => "Hash",
        RedactMode::Partial => "Partial",
        RedactMode::VaultRef => "VaultRef",
    }
}

// ---------------------------------------------------------------------------
// Widget impl
// ---------------------------------------------------------------------------

impl Widget for &mut SettingsScreen {
    fn render(self, area: Rect, buf: &mut Buffer) {
        buf.set_style(area, Style::default().bg(COLOR_BG));

        if area.height == 0 || area.width == 0 {
            return;
        }

        let mut row = area.top();

        // Title.
        if row < area.bottom() {
            buf.set_string(
                area.left(),
                row,
                clip_str("  Settings", area.width as usize),
                Style::default()
                    .fg(COLOR_FOCUS)
                    .add_modifier(Modifier::BOLD),
            );
            row += 1;
        }

        // Tab bar.
        if row < area.bottom() {
            let general_style = tab_style(self.active_tab == SettingsTab::General);
            let rules_style = tab_style(self.active_tab == SettingsTab::Rules);
            let ignore_style = tab_style(self.active_tab == SettingsTab::Ignore);

            let mut x = area.left().saturating_add(2);
            let right = area.right();
            for (label, style) in [
                ("[ General ]", general_style),
                ("  [ Rules ]", rules_style),
                ("  [ Ignore ]", ignore_style),
            ] {
                if x >= right {
                    break;
                }
                let clipped = clip_str(label, (right - x) as usize);
                buf.set_string(x, row, clipped, style);
                x = x.saturating_add(display_width(clipped) as u16);
            }
            row += 1;
        }

        // Separator.
        if row < area.bottom() {
            let sep = "\u{2500}".repeat(area.width as usize);
            buf.set_string(area.left(), row, &sep, Style::default().fg(COLOR_MUTED));
            row += 1;
        }

        let footer_row = area.bottom().saturating_sub(1);
        let content_bottom = footer_row;

        match self.active_tab {
            SettingsTab::General => {
                render_general(self, area, row, content_bottom, buf);
            }
            SettingsTab::Rules => {
                render_rules(self, area, row, content_bottom, buf);
            }
            SettingsTab::Ignore => {
                render_ignore(self, area, row, content_bottom, buf);
            }
        }

        // Footer.
        if footer_row >= area.top() && footer_row < area.bottom() {
            let hints = match (self.active_tab, self.is_typing()) {
                (SettingsTab::Ignore, true) => "  Enter save  \u{00b7}  Esc cancel",
                (SettingsTab::Ignore, false) => {
                    "  Tab switch tabs  \u{00b7}  j/k scroll  \u{00b7}  a add  \u{00b7}  d delete  \u{00b7}  q back"
                }
                (SettingsTab::Rules, _) => {
                    "  Tab switch tabs  \u{00b7}  j/k scroll rules  \u{00b7}  q back"
                }
                (SettingsTab::General, _) => {
                    "  Tab switch tabs  \u{00b7}  j/k navigate  \u{00b7}  Space/Enter toggle  \u{00b7}  q back"
                }
            };
            buf.set_string(
                area.left(),
                footer_row,
                clip_str(hints, area.width as usize),
                Style::default().fg(COLOR_MUTED),
            );
        }
    }
}

fn tab_style(active: bool) -> Style {
    if active {
        Style::default()
            .fg(COLOR_FOCUS)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(COLOR_MUTED)
    }
}

fn render_general(screen: &SettingsScreen, area: Rect, top: u16, bottom: u16, buf: &mut Buffer) {
    if top >= bottom {
        return;
    }

    let mut row = top;

    row = render_general_item(
        buf,
        area,
        row,
        bottom,
        screen.general_cursor == 0,
        "Reveal secret values",
        if screen.settings.reveal_secrets {
            "[on ]"
        } else {
            "[off]"
        },
        if screen.settings.reveal_secrets {
            COLOR_WARN
        } else {
            COLOR_SAFE
        },
        "Shows the literal credential in the finding detail pane (also toggleable with v on Results). Off by default.",
    );

    if row >= bottom {
        return;
    }

    let mode_label = redact_mode_label(&screen.settings.redact_mode);
    row = render_general_item(
        buf,
        area,
        row,
        bottom,
        screen.general_cursor == 1,
        "Redaction mode",
        &format!("[{mode_label}]"),
        COLOR_FOCUS,
        "Mask = [REDACTED], MaskWithType = [DETECTOR_ID], Hash = [sha256:xxxxxxxx], Partial = first 6 chars + [REDACTED], VaultRef = ${VAULT:detector_N}",
    );

    if !screen.general_status.is_empty() && row < bottom {
        let x = area.left().saturating_add(4);
        let avail = area.right().saturating_sub(x) as usize;
        buf.set_string(
            x,
            row,
            clip_str(&screen.general_status, avail),
            Style::default().fg(COLOR_SAFE),
        );
    }
}

/// Render one General-tab item with wrapped, area-clipped help lines.
#[allow(clippy::too_many_arguments)]
fn render_general_item(
    buf: &mut Buffer,
    area: Rect,
    top: u16,
    bottom: u16,
    selected: bool,
    label: &str,
    value_str: &str,
    value_color: Color,
    help: &str,
) -> u16 {
    if top >= bottom {
        return top;
    }
    let prefix = if selected { "\u{25b8} " } else { "  " };
    let prefix_style = Style::default().fg(if selected { COLOR_FOCUS } else { COLOR_FG });
    let value_style = Style::default().fg(value_color);
    let label_style = Style::default().fg(COLOR_FG);

    let x = area.left().saturating_add(4);
    let right = area.right();
    if x >= right {
        return top.saturating_add(1);
    }

    let mut cx = x;
    for (text, style) in [
        (prefix, prefix_style),
        (label, label_style),
        ("  ", label_style),
        (value_str, value_style),
    ] {
        if cx >= right {
            break;
        }
        let clipped = clip_str(text, (right - cx) as usize);
        buf.set_string(cx, top, clipped, style);
        cx = cx.saturating_add(display_width(clipped) as u16);
    }

    let mut row = top.saturating_add(1);
    let help_x = x.saturating_add(2);
    let help_w = right.saturating_sub(help_x) as usize;
    if help_w > 0 {
        for line in wrap_text(help, help_w) {
            if row >= bottom {
                return row;
            }
            buf.set_string(
                help_x,
                row,
                clip_str(&line, help_w),
                Style::default().fg(COLOR_MUTED),
            );
            row = row.saturating_add(1);
        }
    }
    row.saturating_add(1)
}

fn render_rules(screen: &mut SettingsScreen, area: Rect, top: u16, bottom: u16, buf: &mut Buffer) {
    if top >= bottom || area.width == 0 {
        return;
    }

    let left = area.left();
    let width = area.width as usize;
    let total = screen.rules.len();
    let enabled = screen
        .rules
        .iter()
        .filter(|r| screen.is_rule_enabled(r.id))
        .count();

    let header = format!(
        "  Built-in detectors ({total} total \u{00b7} {enabled} enabled \u{00b7} configure via policy.disable_detectors)"
    );
    buf.set_string(
        left,
        top,
        clip_str(&header, width),
        Style::default().fg(COLOR_MUTED),
    );

    let list_top = top.saturating_add(1);
    if list_top >= bottom {
        return;
    }

    // Reserve 1 bottom line for the selected rule's rationale when room allows.
    let show_rationale = bottom.saturating_sub(list_top) >= 4;
    let list_bottom = if show_rationale {
        bottom.saturating_sub(1)
    } else {
        bottom
    };
    let visible_rows = list_bottom.saturating_sub(list_top) as usize;

    if visible_rows == 0 || screen.rules.is_empty() {
        return;
    }

    let cursor = screen
        .rules_cursor
        .min(screen.rules.len().saturating_sub(1));
    screen.rules_cursor = cursor;
    if cursor < screen.rules_scroll {
        screen.rules_scroll = cursor;
    } else if cursor >= screen.rules_scroll + visible_rows {
        screen.rules_scroll = cursor + 1 - visible_rows;
    }

    for (offset, rule) in screen
        .rules
        .iter()
        .skip(screen.rules_scroll)
        .take(visible_rows)
        .enumerate()
    {
        let idx = screen.rules_scroll + offset;
        let is_selected = idx == cursor;
        let is_on = screen.is_rule_enabled(rule.id);
        let y = list_top.saturating_add(offset as u16);

        let mut x = left;
        let right = area.right();
        macro_rules! put {
            ($text:expr, $style:expr) => {{
                let s: &str = $text;
                if x < right {
                    let clipped = clip_str(s, (right - x) as usize);
                    buf.set_string(x, y, clipped, $style);
                    #[allow(unused_assignments)]
                    {
                        x = x.saturating_add(display_width(clipped) as u16);
                    }
                }
            }};
        }

        if is_selected {
            put!(" \u{25b8} ", Style::default().fg(COLOR_FOCUS));
        } else {
            put!("   ", Style::default().fg(COLOR_MUTED));
        }

        if is_on {
            put!("[on ] ", Style::default().fg(COLOR_SAFE));
        } else {
            put!("[off] ", Style::default().fg(COLOR_DANGER));
        }

        let (conf_lbl, conf_style) = match rule.confidence {
            Confidence::High => (
                "HIGH ",
                Style::default()
                    .fg(COLOR_DANGER)
                    .add_modifier(Modifier::BOLD),
            ),
            Confidence::Medium => ("MED  ", Style::default().fg(COLOR_WARN)),
            Confidence::Low => ("LOW  ", Style::default().fg(COLOR_LOW)),
        };
        put!(
            conf_lbl,
            if is_on {
                conf_style
            } else {
                Style::default().fg(COLOR_MUTED)
            }
        );

        let id_style = if !is_on {
            Style::default().fg(COLOR_MUTED)
        } else if is_selected {
            Style::default()
                .fg(COLOR_FOCUS)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(COLOR_FG)
        };
        put!(&fixed_width(rule.id, 30), id_style);
        put!(" ", Style::default().fg(COLOR_MUTED));
        put!(rule.display_name, Style::default().fg(COLOR_MUTED));
    }

    if show_rationale {
        if let Some(sel) = screen.rules.get(cursor) {
            let rat_line = format!("  Why: {}", sel.rationale);
            buf.set_string(
                left,
                list_bottom,
                clip_str(&rat_line, width),
                Style::default().fg(COLOR_MUTED),
            );
        }
    }
}

/// The Ignore tab: persisted `policy.ignore_patterns` with viewport scrolling
/// and an inline input row while adding.
fn render_ignore(screen: &mut SettingsScreen, area: Rect, top: u16, bottom: u16, buf: &mut Buffer) {
    let left = area.left();
    let width = area.width as usize;
    let mut row = top;
    let put = |buf: &mut Buffer, row: u16, text: &str, style: Style| {
        buf.set_string(left, row, clip_str(text, width), style);
    };
    if row >= bottom {
        return;
    }
    let config_path = sanitai_core::config::global_config_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(config path unavailable)".to_owned());
    put(
        buf,
        row,
        &format!("  Files matching these patterns are skipped. Stored in {config_path}"),
        Style::default().fg(COLOR_MUTED),
    );
    row += 1;
    if row < bottom {
        put(
            buf,
            row,
            "  `*` matches across `/`; a pattern without wildcards matches any path containing it.",
            Style::default().fg(COLOR_MUTED),
        );
        row += 1;
    }
    if row < bottom {
        row += 1; // spacer
    }

    // Reserve space at the bottom for input row and/or status line.
    let reserve_input = u16::from(screen.ignore_input.is_some());
    let reserve_status = u16::from(!screen.ignore_status.is_empty());
    let list_bottom = bottom
        .saturating_sub(reserve_input)
        .saturating_sub(reserve_status);

    if screen.ignore_patterns.is_empty() && screen.ignore_input.is_none() && row < list_bottom {
        put(
            buf,
            row,
            "  (no ignore patterns yet \u{2014} press a to add one, or i on a result)",
            Style::default().fg(COLOR_MUTED),
        );
        row += 1;
    } else if !screen.ignore_patterns.is_empty() && row < list_bottom {
        let visible_rows = list_bottom.saturating_sub(row) as usize;
        let cursor = screen
            .ignore_cursor
            .min(screen.ignore_patterns.len().saturating_sub(1));
        screen.ignore_cursor = cursor;
        if cursor < screen.ignore_scroll {
            screen.ignore_scroll = cursor;
        } else if cursor >= screen.ignore_scroll + visible_rows {
            screen.ignore_scroll = cursor + 1 - visible_rows;
        }

        for (offset, pattern) in screen
            .ignore_patterns
            .iter()
            .skip(screen.ignore_scroll)
            .take(visible_rows)
            .enumerate()
        {
            let idx = screen.ignore_scroll + offset;
            let selected = idx == cursor && !screen.is_typing();
            let prefix = if selected { " \u{25b8} " } else { "   " };
            let style = if selected {
                Style::default()
                    .fg(COLOR_FOCUS)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(COLOR_FG)
            };
            put(buf, row, &format!("{prefix}{pattern}"), style);
            row += 1;
        }
    }

    if let Some(input) = &screen.ignore_input {
        let input_row = row.min(bottom.saturating_sub(reserve_status.saturating_add(1)));
        if input_row < bottom {
            put(
                buf,
                input_row,
                &format!(" + {input}\u{2588}"),
                Style::default().fg(COLOR_WARN).add_modifier(Modifier::BOLD),
            );
            row = input_row.saturating_add(1);
        }
    }
    if !screen.ignore_status.is_empty() && row < bottom {
        let status_row = bottom.saturating_sub(1).max(row);
        if status_row < bottom {
            put(
                buf,
                status_row,
                &format!("  {}", screen.ignore_status),
                Style::default().fg(COLOR_SAFE),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_on_redact_mode_cycles_through_all_five() {
        let mut s = SettingsScreen::new(AppSettings::default());
        s.move_down();
        assert_eq!(s.general_cursor, 1);

        assert!(matches!(s.settings.redact_mode, RedactMode::Mask));
        s.toggle_selected();
        assert!(matches!(s.settings.redact_mode, RedactMode::MaskWithType));
        s.toggle_selected();
        assert!(matches!(s.settings.redact_mode, RedactMode::Hash));
        s.toggle_selected();
        assert!(matches!(s.settings.redact_mode, RedactMode::Partial));
        s.toggle_selected();
        assert!(matches!(s.settings.redact_mode, RedactMode::VaultRef));
        s.toggle_selected();
        assert!(
            matches!(s.settings.redact_mode, RedactMode::Mask),
            "must wrap back to Mask after VaultRef"
        );
    }

    #[test]
    fn space_on_reveal_secrets_only_toggles_that_field() {
        let mut s = SettingsScreen::new(AppSettings::default());
        assert_eq!(s.general_cursor, 0);
        assert!(!s.settings.reveal_secrets);
        let mode_before = s.settings.redact_mode;

        s.toggle_selected();
        assert!(s.settings.reveal_secrets);
        assert_eq!(s.settings.redact_mode, mode_before);

        s.toggle_selected();
        assert!(!s.settings.reveal_secrets);
        assert_eq!(s.settings.redact_mode, mode_before);
    }

    #[test]
    fn cursor_navigation_reaches_both_items() {
        let mut s = SettingsScreen::new(AppSettings::default());
        assert_eq!(s.general_cursor, 0);
        s.move_down();
        assert_eq!(s.general_cursor, 1);
        s.move_down();
        assert_eq!(s.general_cursor, 0);
        s.move_up();
        assert_eq!(s.general_cursor, 1);
    }

    #[test]
    fn cycle_redact_mode_helper_is_pure() {
        assert_eq!(
            cycle_redact_mode(&RedactMode::Mask),
            RedactMode::MaskWithType
        );
        assert_eq!(
            cycle_redact_mode(&RedactMode::MaskWithType),
            RedactMode::Hash
        );
        assert_eq!(cycle_redact_mode(&RedactMode::Hash), RedactMode::Partial);
        assert_eq!(
            cycle_redact_mode(&RedactMode::Partial),
            RedactMode::VaultRef
        );
        assert_eq!(cycle_redact_mode(&RedactMode::VaultRef), RedactMode::Mask);
    }

    #[test]
    fn redact_mode_labels_match_user_facing_names() {
        assert_eq!(redact_mode_label(&RedactMode::Mask), "Mask");
        assert_eq!(redact_mode_label(&RedactMode::MaskWithType), "MaskWithType");
        assert_eq!(redact_mode_label(&RedactMode::Hash), "Hash");
        assert_eq!(redact_mode_label(&RedactMode::Partial), "Partial");
        assert_eq!(redact_mode_label(&RedactMode::VaultRef), "VaultRef");
    }

    #[test]
    fn rules_tab_lists_live_builtin_rules_and_scrolls() {
        let mut s = SettingsScreen::with_config(
            AppSettings::default(),
            vec![],
            vec![],
            vec!["aws_access_key_id".to_owned()],
        );
        assert!(!s.rules.is_empty(), "must load built-in detector rules");
        assert!(!s.is_rule_enabled("aws_access_key_id"));
        s.active_tab = SettingsTab::Rules;
        for _ in 0..15 {
            s.move_down();
        }
        assert!(s.rules_cursor > 0);

        let area = Rect::new(0, 0, 90, 12);
        let mut buf = Buffer::empty(area);
        s.render(area, &mut buf);
        assert!(s.rules_scroll > 0);
    }

    #[test]
    fn ignore_tab_scrolls_when_many_patterns() {
        let patterns: Vec<String> = (0..25).map(|i| format!("*/proj-{i}/*")).collect();
        let mut s = SettingsScreen::with_ignore_patterns(AppSettings::default(), patterns);
        s.active_tab = SettingsTab::Ignore;
        for _ in 0..20 {
            s.move_down();
        }
        let area = Rect::new(0, 0, 80, 12);
        let mut buf = Buffer::empty(area);
        s.render(area, &mut buf);
        assert!(s.ignore_scroll > 0);
    }
}
