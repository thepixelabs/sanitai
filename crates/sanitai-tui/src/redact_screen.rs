use crate::menu::{
    COLOR_BG, COLOR_DANGER, COLOR_FG, COLOR_FOCUS, COLOR_MUTED, COLOR_SAFE, COLOR_WARN,
};
use crate::suppressions::Suppressions;
use crate::text::{clip_str, display_width, fixed_width};
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    widgets::Widget,
};
use sanitai_core::{
    config::RedactMode,
    finding::{Confidence, Finding},
};
use sanitai_redactor::{redact_file, RedactError, Redactor};
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactPhase {
    List,
    Confirm,
    Done,
}

pub struct RedactResult {
    pub output_path: PathBuf,
    pub finding_count: usize,
    pub success: bool,
    pub message: String,
}

pub struct RedactScreen {
    pub findings: Vec<Finding>,
    pub selected: usize,
    /// Viewport row offset (in display rows including file separators).
    pub scroll: usize,
    pub phase: RedactPhase,
    pub last_result: Option<RedactResult>,
    /// Active redaction mode shown in the confirmation dialog.
    pub redact_mode: RedactMode,
}

/// Human-readable description of what each [`RedactMode`] writes into the file.
pub fn redact_mode_description(mode: RedactMode) -> &'static str {
    match mode {
        RedactMode::Mask => "[REDACTED]",
        RedactMode::MaskWithType => "[DETECTOR_ID]",
        RedactMode::Hash => "[sha256:xxxxxxxx]",
        RedactMode::Partial => "first 6 chars + [REDACTED]",
        RedactMode::VaultRef => "${VAULT:detector_N}",
    }
}

/// Format a [`RedactError`] into a crisp user-facing message for the TUI.
pub fn format_redact_error(err: &RedactError) -> String {
    match err {
        RedactError::ReadOnlyFormat(path) => format!(
            "Read-only SQLite database ({path}) cannot be redacted — rotate or delete the secret in the app."
        ),
        RedactError::BinaryFile(path) => format!("Binary file ({path}) cannot be redacted as text."),
        RedactError::Io(e) => format!("I/O error: {e}"),
        RedactError::Json(e) => format!("JSON error: {e}"),
        RedactError::Zip(e) => format!("ZIP error: {e}"),
    }
}

// ---------------------------------------------------------------------------
// Impl
// ---------------------------------------------------------------------------

impl RedactScreen {
    pub fn new(findings: Vec<Finding>) -> Self {
        Self::with_mode(findings, RedactMode::Mask)
    }

    pub fn with_mode(mut findings: Vec<Finding>, redact_mode: RedactMode) -> Self {
        // Group findings contiguously by file path (tie-break by turn index, then line).
        findings.sort_by(|a, b| {
            a.turn_id
                .0
                .cmp(&b.turn_id.0)
                .then_with(|| a.turn_id.1.cmp(&b.turn_id.1))
                .then_with(|| a.line_in_file.cmp(&b.line_in_file))
        });
        Self {
            findings,
            selected: 0,
            scroll: 0,
            phase: RedactPhase::List,
            last_result: None,
            redact_mode,
        }
    }

    pub fn move_down(&mut self) {
        if !self.findings.is_empty() {
            self.selected = (self.selected + 1).min(self.findings.len() - 1);
        }
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn begin_confirm(&mut self) {
        if self.findings.is_empty() {
            return;
        }
        let idx = self.selected.min(self.findings.len().saturating_sub(1));
        self.selected = idx;
        let file_arc = Arc::clone(&self.findings[idx].turn_id.0);
        let has_live_secret = self
            .findings
            .iter()
            .filter(|f| f.turn_id.0 == file_arc)
            .any(|f| !f.matched_raw.is_empty());
        if !has_live_secret {
            self.last_result = Some(RedactResult {
                output_path: PathBuf::new(),
                finding_count: 0,
                success: false,
                message: "Cannot redact historical scan \u{2014} re-run a live scan to redact."
                    .to_owned(),
            });
            self.phase = RedactPhase::Done;
            return;
        }
        self.phase = RedactPhase::Confirm;
    }

    pub fn cancel_confirm(&mut self) {
        self.phase = RedactPhase::List;
    }

    /// Execute format-safe redaction on the selected file using `sanitai_redactor::redact_file`,
    /// excluding any findings suppressed in `suppressions`.
    pub fn execute_redact(&mut self, mode: RedactMode, suppressions: &Suppressions) {
        self.redact_mode = mode;

        if self.findings.is_empty() {
            self.last_result = Some(RedactResult {
                output_path: PathBuf::new(),
                finding_count: 0,
                success: false,
                message: "No findings to redact.".to_owned(),
            });
            self.phase = RedactPhase::Done;
            return;
        }

        let idx = self.selected.min(self.findings.len().saturating_sub(1));
        let file_arc: Arc<PathBuf> = Arc::clone(&self.findings[idx].turn_id.0);
        let file_path: &Path = file_arc.as_ref();

        let file_findings: Vec<Finding> = self
            .findings
            .iter()
            .filter(|f| {
                f.turn_id.0 == file_arc
                    && !f.matched_raw.is_empty()
                    && !suppressions.is_suppressed(&f.fingerprint_hex())
            })
            .cloned()
            .collect();

        if file_findings.is_empty() {
            self.last_result = Some(RedactResult {
                output_path: PathBuf::new(),
                finding_count: 0,
                success: false,
                message: "No active live findings in that file (historical or all suppressed)."
                    .to_owned(),
            });
            self.phase = RedactPhase::Done;
            return;
        }

        let mut out_path = file_path.as_os_str().to_owned();
        out_path.push(".sanitized");
        let out_path = PathBuf::from(out_path);

        let mut redactor = Redactor::new(mode);
        let result = match redact_file(file_path, &out_path, &file_findings, &mut redactor) {
            Ok(report) => RedactResult {
                output_path: out_path,
                finding_count: report.replacements,
                success: true,
                message: format!("{:?}", report.format),
            },
            Err(e) => RedactResult {
                output_path: out_path,
                finding_count: 0,
                success: false,
                message: format_redact_error(&e),
            },
        };

        self.last_result = Some(result);
        self.phase = RedactPhase::Done;
    }
}

// ---------------------------------------------------------------------------
// Widget
// ---------------------------------------------------------------------------

impl Widget for &mut RedactScreen {
    fn render(self, area: Rect, buf: &mut Buffer) {
        buf.set_style(area, Style::default().bg(COLOR_BG).fg(COLOR_FG));

        match self.phase {
            RedactPhase::List => render_list(area, buf, self),
            RedactPhase::Confirm => render_confirm(area, buf, self),
            RedactPhase::Done => render_done(area, buf, self),
        }
    }
}

// ---------------------------------------------------------------------------
// Phase::List
// ---------------------------------------------------------------------------

enum DisplayRow {
    Separator(String),
    Finding(usize),
}

fn build_display_rows(findings: &[Finding]) -> Vec<DisplayRow> {
    let mut rows = Vec::with_capacity(findings.len() + 8);
    let mut last_file: Option<&Path> = None;
    for (idx, f) in findings.iter().enumerate() {
        let this_file = f.turn_id.0.as_path();
        if last_file != Some(this_file) {
            if last_file.is_some() {
                let basename = this_file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("?");
                rows.push(DisplayRow::Separator(format!(
                    "  \u{2500}\u{2500} {} \u{2500}{}",
                    basename,
                    "\u{2500}".repeat(24)
                )));
            }
            last_file = Some(this_file);
        }
        rows.push(DisplayRow::Finding(idx));
    }
    rows
}

fn render_list(area: Rect, buf: &mut Buffer, screen: &mut RedactScreen) {
    if area.height == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    let title_area = chunks[0];
    let list_area = chunks[1];
    let footer_area = chunks[2];

    buf.set_style(title_area, Style::default().bg(COLOR_BG));
    let title = format!(
        "  Redact \u{2014} select a file to sanitize  (mode: {})",
        redact_mode_description(screen.redact_mode)
    );
    buf.set_string(
        title_area.left(),
        title_area.top(),
        clip_str(&title, title_area.width as usize),
        Style::default()
            .fg(COLOR_FOCUS)
            .add_modifier(Modifier::BOLD),
    );

    buf.set_style(footer_area, Style::default().bg(COLOR_BG));
    let footer = "  j/k scroll  \u{00b7}  Enter confirm redact  \u{00b7}  q back";
    buf.set_string(
        footer_area.left(),
        footer_area.top(),
        clip_str(footer, footer_area.width as usize),
        Style::default().fg(COLOR_MUTED),
    );

    if screen.findings.is_empty() {
        if list_area.height > 0 {
            let msg = "  No findings to redact. Run a scan first.";
            let mid_y = list_area.top() + list_area.height / 2;
            buf.set_string(
                list_area.left(),
                mid_y,
                clip_str(msg, list_area.width as usize),
                Style::default().fg(COLOR_MUTED),
            );
        }
        return;
    }

    let visible_rows = list_area.height as usize;
    if visible_rows == 0 {
        return;
    }

    let display_rows = build_display_rows(&screen.findings);
    let selected_display_row = display_rows
        .iter()
        .position(|r| matches!(r, DisplayRow::Finding(idx) if *idx == screen.selected))
        .unwrap_or(0);

    // Keep the selected finding inside the viewport.
    if selected_display_row < screen.scroll {
        screen.scroll = selected_display_row;
    } else if selected_display_row >= screen.scroll + visible_rows {
        screen.scroll = selected_display_row + 1 - visible_rows;
    }

    for (offset, drow) in display_rows
        .iter()
        .skip(screen.scroll)
        .take(visible_rows)
        .enumerate()
    {
        let y = list_area.top().saturating_add(offset as u16);
        match drow {
            DisplayRow::Separator(sep) => {
                buf.set_string(
                    list_area.left(),
                    y,
                    clip_str(sep, list_area.width as usize),
                    Style::default().fg(COLOR_MUTED),
                );
            }
            DisplayRow::Finding(idx) => {
                if let Some(finding) = screen.findings.get(*idx) {
                    render_list_row(list_area, buf, finding, *idx == screen.selected, y);
                }
            }
        }
    }
}

#[allow(unused_assignments)]
fn render_list_row(area: Rect, buf: &mut Buffer, finding: &Finding, is_selected: bool, y: u16) {
    let mut x = area.left();
    let right = area.right();

    macro_rules! put {
        ($text:expr, $style:expr) => {{
            let s: &str = $text;
            if x < right {
                let available = (right - x) as usize;
                let clipped = clip_str(s, available);
                buf.set_string(x, y, clipped, $style);
                x = x.saturating_add(display_width(clipped) as u16);
            }
        }};
    }

    // Selection prefix: 2 terminal columns
    if is_selected {
        put!(" \u{25b8}", Style::default().fg(COLOR_FOCUS));
    } else {
        put!("  ", Style::default().fg(COLOR_MUTED));
    }

    // Severity badge: 6 columns
    let (badge, badge_style) = severity_badge(&finding.confidence);
    put!(badge, badge_style);
    put!(" ", Style::default().fg(COLOR_FG));

    // Detector name: 24 columns
    let detector = fixed_width(finding.detector_id, 24);
    put!(&detector, Style::default().fg(COLOR_FG));
    put!(" ", Style::default().fg(COLOR_FG));

    // Filename: 24 columns
    let filename = {
        let basename = Path::new(finding.turn_id.0.as_ref())
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?");
        fixed_width(basename, 24)
    };
    put!(&filename, Style::default().fg(COLOR_MUTED));
    put!(" ", Style::default().fg(COLOR_FG));

    // Location
    let loc_str = match finding.line_in_file {
        Some(n) => format!("L{n}"),
        None => format!("msg {}", finding.turn_id.1),
    };
    put!(&loc_str, Style::default().fg(COLOR_MUTED));
}

// ---------------------------------------------------------------------------
// Phase::Confirm
// ---------------------------------------------------------------------------

fn render_confirm(area: Rect, buf: &mut Buffer, screen: &RedactScreen) {
    const BOX_W: u16 = 68;
    const BOX_H: u16 = 14;

    if screen.findings.is_empty() || area.width < 12 || area.height < 6 {
        return;
    }

    let idx = screen.selected.min(screen.findings.len().saturating_sub(1));
    let file_arc = Arc::clone(&screen.findings[idx].turn_id.0);
    let file_findings: Vec<&Finding> = screen
        .findings
        .iter()
        .filter(|f| f.turn_id.0 == file_arc)
        .collect();

    let basename = file_arc.file_name().and_then(|n| n.to_str()).unwrap_or("?");
    let out_name = format!("{}.sanitized", basename);
    let count = file_findings.len();
    let mode_desc = redact_mode_description(screen.redact_mode);

    let dialog_w = BOX_W.min(area.width);
    let dialog_h = BOX_H.min(area.height);
    let dialog_x = area
        .left()
        .saturating_add(area.width.saturating_sub(dialog_w) / 2);
    let dialog_y = area
        .top()
        .saturating_add(area.height.saturating_sub(dialog_h) / 2);

    for dy in 0..dialog_h {
        buf.set_style(
            Rect::new(dialog_x, dialog_y + dy, dialog_w, 1),
            Style::default().bg(COLOR_BG),
        );
    }

    draw_box(buf, dialog_x, dialog_y, dialog_w, dialog_h);

    let ix = dialog_x + 2;
    let inner_w = (dialog_w.saturating_sub(4)) as usize;
    let inner_bottom = dialog_y.saturating_add(dialog_h.saturating_sub(1));

    // Row 1: "Redact: <filename>"
    if dialog_y + 1 < inner_bottom {
        let y = dialog_y + 1;
        buf.set_string(ix, y, "Redact: ", Style::default().fg(COLOR_WARN));
        let fx = ix + 8;
        let available = inner_w.saturating_sub(8);
        buf.set_string(
            fx,
            y,
            clip_str(basename, available),
            Style::default().fg(COLOR_FG).add_modifier(Modifier::BOLD),
        );
    }

    // Row 2: "<N> finding(s) will be replaced with <actual mode description>"
    if dialog_y + 2 < inner_bottom {
        let y = dialog_y + 2;
        let count_style = if count > 0 {
            Style::default().fg(COLOR_DANGER)
        } else {
            Style::default().fg(COLOR_FG)
        };
        let plural = if count == 1 { "" } else { "s" };
        let msg = format!("{count} finding{plural} will be replaced with {mode_desc}");
        buf.set_string(ix, y, clip_str(&msg, inner_w), count_style);
    }

    // Row 4: "Output: <out_name>"
    if dialog_y + 4 < inner_bottom {
        let y = dialog_y + 4;
        buf.set_string(ix, y, "Output: ", Style::default().fg(COLOR_FG));
        let fx = ix + 8;
        let available = inner_w.saturating_sub(8);
        buf.set_string(
            fx,
            y,
            clip_str(&out_name, available),
            Style::default().fg(COLOR_SAFE),
        );
    }

    // Row 5: "Original file will NOT be modified."
    if dialog_y + 5 < inner_bottom {
        let y = dialog_y + 5;
        buf.set_string(
            ix,
            y,
            clip_str("Original file will NOT be modified.", inner_w),
            Style::default()
                .fg(COLOR_MUTED)
                .add_modifier(Modifier::ITALIC),
        );
    }

    // Row 7..10: detector list box (only if dialog is tall enough)
    if dialog_y + 10 < inner_bottom {
        let y = dialog_y + 7;
        let list_w = inner_w.saturating_sub(2);
        let header_label = " Detectors ";
        let dashes_right = list_w.saturating_sub(1).saturating_sub(header_label.len());
        let top_border = format!(
            "\u{250c}\u{2500}{}{}\u{2510}",
            header_label,
            "\u{2500}".repeat(dashes_right)
        );
        buf.set_string(
            ix,
            y,
            clip_str(&top_border, inner_w),
            Style::default().fg(COLOR_MUTED),
        );

        let list_inner_x = ix + 2;
        let list_inner_w = inner_w.saturating_sub(4);
        for (i, f) in file_findings.iter().take(2).enumerate() {
            let row_y = dialog_y + 8 + i as u16;
            let entry = format!("{}  (msg {})", f.detector_id, f.turn_id.1);
            buf.set_string(
                list_inner_x,
                row_y,
                clip_str(&entry, list_inner_w),
                Style::default().fg(COLOR_MUTED),
            );
            buf.set_string(ix, row_y, "\u{2502}", Style::default().fg(COLOR_MUTED));
            let right_border_x = ix.saturating_add(inner_w.saturating_sub(1) as u16);
            if right_border_x < area.right() {
                buf.set_string(
                    right_border_x,
                    row_y,
                    "\u{2502}",
                    Style::default().fg(COLOR_MUTED),
                );
            }
        }

        let bot_y = dialog_y + 10;
        let bottom_border = format!("\u{2514}{}\u{2518}", "\u{2500}".repeat(list_w));
        buf.set_string(
            ix,
            bot_y,
            clip_str(&bottom_border, inner_w),
            Style::default().fg(COLOR_MUTED),
        );
    }

    // Bottom interior row: "[ y  confirm ]    [ n  cancel ]"
    let btn_y = inner_bottom.saturating_sub(1);
    if btn_y > dialog_y {
        let confirm_label = "[ y  confirm ]";
        let cancel_label = "[ n  cancel ]";
        let total = confirm_label.len() + 4 + cancel_label.len();
        let pad = inner_w.saturating_sub(total) / 2;
        let cx = ix.saturating_add(pad as u16);
        buf.set_string(
            cx,
            btn_y,
            clip_str(confirm_label, area.right().saturating_sub(cx) as usize),
            Style::default().fg(COLOR_SAFE).add_modifier(Modifier::BOLD),
        );
        let nx = cx.saturating_add(confirm_label.len() as u16 + 4);
        if nx < area.right() {
            buf.set_string(
                nx,
                btn_y,
                clip_str(cancel_label, area.right().saturating_sub(nx) as usize),
                Style::default().fg(COLOR_DANGER),
            );
        }
    }
}

fn draw_box(buf: &mut Buffer, x: u16, y: u16, w: u16, h: u16) {
    if w < 2 || h < 2 {
        return;
    }
    let style = Style::default().fg(COLOR_FOCUS);
    let right = x + w - 1;
    let bottom = y + h - 1;

    buf.set_string(x, y, "\u{256d}", style);
    for dx in 1..(w - 1) {
        buf.set_string(x + dx, y, "\u{2500}", style);
    }
    buf.set_string(right, y, "\u{256e}", style);

    buf.set_string(x, bottom, "\u{2570}", style);
    for dx in 1..(w - 1) {
        buf.set_string(x + dx, bottom, "\u{2500}", style);
    }
    buf.set_string(right, bottom, "\u{256f}", style);

    for dy in 1..(h - 1) {
        buf.set_string(x, y + dy, "\u{2502}", style);
        buf.set_string(right, y + dy, "\u{2502}", style);
    }
}

// ---------------------------------------------------------------------------
// Phase::Done
// ---------------------------------------------------------------------------

fn render_done(area: Rect, buf: &mut Buffer, screen: &RedactScreen) {
    let Some(ref result) = screen.last_result else {
        return;
    };
    if area.height == 0 {
        return;
    }

    let content_h = 5u16;
    let start_y = area
        .top()
        .saturating_add(area.height.saturating_sub(content_h) / 2);

    let ix = area.left().saturating_add(4);
    let available_w = area.width.saturating_sub(8) as usize;
    let bottom = area.bottom();

    if result.success {
        if start_y < bottom {
            buf.set_string(
                ix,
                start_y,
                clip_str("Done. Sanitized copy written to:", available_w),
                Style::default().fg(COLOR_FG),
            );
        }
        if start_y + 1 < bottom {
            let path_str = result.output_path.to_string_lossy();
            buf.set_string(
                ix,
                start_y + 1,
                clip_str(&path_str, available_w),
                Style::default().fg(COLOR_SAFE),
            );
        }
        if start_y + 3 < bottom {
            let plural = if result.finding_count == 1 { "" } else { "s" };
            let count_msg = format!(
                "{} replacement{} written ({}).",
                result.finding_count, plural, result.message
            );
            buf.set_string(
                ix,
                start_y + 3,
                clip_str(&count_msg, available_w),
                Style::default().fg(COLOR_FG),
            );
        }
    } else {
        if start_y < bottom {
            buf.set_string(
                ix,
                start_y,
                clip_str("Redaction refused or failed:", available_w),
                Style::default().fg(COLOR_FG),
            );
        }
        let wrapped = crate::text::wrap_text(&result.message, available_w.max(16));
        for (i, line) in wrapped.into_iter().take(3).enumerate() {
            let row_y = start_y.saturating_add(1 + i as u16);
            if row_y >= bottom.saturating_sub(1) {
                break;
            }
            buf.set_string(
                ix,
                row_y,
                clip_str(&line, available_w),
                Style::default().fg(COLOR_DANGER),
            );
        }
    }

    let footer_y = area.bottom().saturating_sub(1);
    buf.set_string(
        area.left(),
        footer_y,
        clip_str("  (any key to return)", area.width as usize),
        Style::default().fg(COLOR_MUTED),
    );
}

fn severity_badge(confidence: &Confidence) -> (&'static str, Style) {
    const COLOR_LOW: ratatui::style::Color = ratatui::style::Color::Indexed(228);
    match confidence {
        Confidence::High => (
            "  HIGH",
            Style::default()
                .fg(COLOR_DANGER)
                .add_modifier(Modifier::BOLD),
        ),
        Confidence::Medium => ("  MED ", Style::default().fg(COLOR_WARN)),
        Confidence::Low => ("  LOW ", Style::default().fg(COLOR_LOW)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::finding::{ContextClass, SpanKind, TransformChain};
    use sanitai_core::traits::Category;

    fn mk_finding(path: &Path, raw: &str, turn: usize) -> Finding {
        let fp = sanitai_core::finding::compute_fingerprint(
            raw.as_bytes(),
            "aws_access_key",
            path,
            turn,
        );
        Finding {
            turn_id: (Arc::new(path.to_path_buf()), turn),
            detector_id: "aws_access_key",
            byte_range: 0..raw.len(),
            matched_raw: raw.to_owned(),
            transform: TransformChain::default(),
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Secret,
            entropy_score: 4.0,
            context_class: ContextClass::RealPaste,
            fingerprint: fp,
            line_in_file: Some((turn + 1) as u32),
            excerpt: String::new(),
        }
    }

    #[test]
    fn begin_confirm_is_guarded_when_empty_or_historical() {
        let mut empty = RedactScreen::new(Vec::new());
        empty.begin_confirm();
        assert_eq!(empty.phase, RedactPhase::List);

        let hist_f = mk_finding(Path::new("/tmp/hist.jsonl"), "", 0);
        let mut hist = RedactScreen::new(vec![hist_f]);
        hist.begin_confirm();
        assert_eq!(hist.phase, RedactPhase::Done);
        assert!(hist
            .last_result
            .as_ref()
            .is_some_and(|r| !r.success && r.message.contains("historical")));
    }

    #[test]
    fn execute_redact_is_format_safe_on_jsonl_and_respects_suppressions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("chat.jsonl");
        let k1 = "AKIAJ5Q3Z7MX4PB2LQ9K";
        let k2 = "AKIAJ5Q3Z7MX4PB2LQ9Z";
        let content = format!("{{\"msg\":\"use {k1}\"}}\n{{\"msg\":\"keep {k2}\"}}\n");
        std::fs::write(&path, &content).expect("write");

        let f1 = mk_finding(&path, k1, 0);
        let f2 = mk_finding(&path, k2, 1);
        let mut sup = Suppressions::default();
        sup.toggle(&f2.fingerprint_hex());

        let mut rs = RedactScreen::with_mode(vec![f1, f2], RedactMode::MaskWithType);
        rs.execute_redact(RedactMode::MaskWithType, &sup);
        let res = rs.last_result.as_ref().expect("result");
        assert!(res.success, "expected success, got: {}", res.message);
        let out = std::fs::read_to_string(&res.output_path).expect("read out");
        // Must remain valid JSONL with k1 replaced by [AWS_ACCESS_KEY] and suppressed k2 untouched
        for line in out.lines() {
            let v: serde_json::Value = serde_json::from_str(line).expect("valid JSONL line");
            assert!(v.is_object());
        }
        assert!(out.contains("[AWS_ACCESS_KEY]"));
        assert!(!out.contains(k1));
        assert!(out.contains(k2));
    }

    #[test]
    fn execute_redact_surfaces_readonly_sqlite_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("state.vscdb");
        std::fs::write(&db, b"SQLite format 3\0payload").expect("write");
        let f = mk_finding(&db, "AKIAJ5Q3Z7MX4PB2LQ9K", 0);
        let mut rs = RedactScreen::new(vec![f]);
        rs.execute_redact(RedactMode::Mask, &Suppressions::default());
        let res = rs.last_result.as_ref().expect("result");
        assert!(!res.success);
        assert!(
            res.message.contains("SQLite"),
            "must mention read-only SQLite; got: {}",
            res.message
        );
    }

    #[test]
    fn list_viewport_scrolls_to_keep_selected_row_visible() {
        let findings: Vec<Finding> = (0..30)
            .map(|i| mk_finding(Path::new(&format!("/tmp/f{i}.jsonl")), "secret", i))
            .collect();
        let mut rs = RedactScreen::new(findings);
        for _ in 0..25 {
            rs.move_down();
        }
        let area = Rect::new(0, 0, 80, 10);
        let mut buf = Buffer::empty(area);
        rs.render(area, &mut buf);
        assert!(
            rs.scroll > 0,
            "viewport must scroll down when cursor moves past bottom"
        );
    }

    #[test]
    fn confirm_dialog_displays_active_redact_mode() {
        let f = mk_finding(Path::new("/tmp/a.jsonl"), "AKIAJ5Q3Z7MX4PB2LQ9K", 0);
        let mut rs = RedactScreen::with_mode(vec![f], RedactMode::MaskWithType);
        rs.begin_confirm();
        let area = Rect::new(0, 0, 80, 20);
        let mut buf = Buffer::empty(area);
        rs.render(area, &mut buf);
        let mut full = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                if let Some(c) = buf.cell((x, y)) {
                    full.push_str(c.symbol());
                }
            }
        }
        assert!(
            full.contains("[DETECTOR_ID]"),
            "confirm dialog must reflect active RedactMode::MaskWithType"
        );
    }
}
