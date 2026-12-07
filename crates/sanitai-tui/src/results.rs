use crate::app::ResultsFilter;
use crate::menu::{
    COLOR_BG, COLOR_DANGER, COLOR_FG, COLOR_FOCUS, COLOR_MUTED, COLOR_SAFE, COLOR_WARN,
};
use crate::scan_runner::ScanSummary;
use crate::source_info::{resolve_provenance, shorten_home_path, FindingProvenance};
use crate::suppressions::Suppressions;
use crate::text::{clip_str, display_width, fixed_width, wrap_text};
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::Widget,
};
use sanitai_core::finding::{Confidence, ContextClass, FindingGroup};
use sanitai_core::turn::Role;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

/// Return sorted distinct human AI provider names present in `summary`
/// (used by the `a` keypress to cycle AI provider filtering).
pub fn distinct_providers(summary: &ScanSummary) -> Vec<&'static str> {
    let mut set = BTreeSet::new();
    for f in &summary.findings {
        let p = resolve_provenance(&f.turn_id.0, &summary.provenance).provider;
        set.insert(p);
    }
    set.into_iter().collect()
}

/// The rows the Results table shows, in display order: filtered, grouped by
/// secret (unless the filter asks for every occurrence), High → Medium → Low.
///
/// This is the single source of truth for "what is row N" — the renderer
/// and the key handlers in `app.rs` (suppress / open / copy) both go through
/// it, so the cursor always acts on the row the user sees.
pub fn visible_groups<'a>(
    summary: &'a ScanSummary,
    filter: Option<&ResultsFilter>,
) -> Vec<FindingGroup<'a>> {
    let filtered = summary
        .findings
        .iter()
        .filter(|f| filter.map(|fl| fl.matches(f)).unwrap_or(true));
    let mut groups: Vec<FindingGroup<'a>> =
        if filter.map(|fl| fl.show_every_occurrence).unwrap_or(false) {
            filtered
                .map(|f| FindingGroup {
                    representative: f,
                    occurrences: vec![f],
                })
                .collect()
        } else {
            sanitai_core::finding::group_by_secret(filtered)
        };
    groups.sort_by_key(|g| match g.confidence() {
        Confidence::High => 0u8,
        Confidence::Medium => 1,
        Confidence::Low => 2,
    });
    groups
}

// Pale yellow for LOW severity — one step softer than amber.
const COLOR_LOW: Color = Color::Indexed(228);
// Cool cyan for AI provider badges so Claude / Antigravity / OpenCode / Cursor pop visually.
const COLOR_PROVIDER: Color = Color::Indexed(81);

pub struct ResultsWidget<'a> {
    pub summary: &'a ScanSummary,
    /// Selected row index (always; renderer derives viewport offset).
    pub scroll: usize,
    /// Optional display filter — when `None`, every finding is shown.
    pub filter: Option<&'a ResultsFilter>,
    /// On-disk suppression set, for strikethrough rendering and `[suppressed]`
    /// tags. Lookups are by 8-char fingerprint hex.
    pub suppressions: &'a Suppressions,
    /// When true, devote the bottom half (clamped 10..=16 rows) of the body
    /// to a scrollable detail pane for the currently-selected finding.
    pub detail_open: bool,
    /// Vertical line scroll offset inside the open detail pane.
    pub detail_scroll: usize,
    /// When true, the detail pane includes the literal credential value
    /// (`Finding.matched_raw`). Toggled in-place via `v` or in Settings.
    pub reveal_secrets: bool,
}

impl Widget for &ResultsWidget<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        buf.set_style(area, Style::default().bg(COLOR_BG).fg(COLOR_FG));

        let sorted = visible_groups(self.summary, self.filter);

        let findings_high = sorted
            .iter()
            .filter(|g| matches!(g.confidence(), Confidence::High))
            .count();
        let findings_medium = sorted
            .iter()
            .filter(|g| matches!(g.confidence(), Confidence::Medium))
            .count();
        let findings_low = sorted
            .iter()
            .filter(|g| matches!(g.confidence(), Confidence::Low))
            .count();
        let total = findings_high + findings_medium + findings_low;
        let occurrences: usize = sorted.iter().map(|g| g.count()).sum();
        let hidden_count = self.summary.findings.len().saturating_sub(occurrences);
        let grouped = !self
            .filter
            .map(|f| f.show_every_occurrence)
            .unwrap_or(false);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .split(area);

        let summary_area = chunks[0];
        let body_area = chunks[1];
        let keybinds_area = chunks[2];

        render_summary_bar(
            summary_area,
            buf,
            self.summary,
            total,
            occurrences,
            hidden_count,
            grouped,
            findings_high,
            findings_medium,
            findings_low,
            self.filter,
        );

        if self.detail_open && !sorted.is_empty() && body_area.height >= 12 {
            let pane_height = (body_area.height / 2).clamp(10, 16).min(body_area.height);
            let table_height = body_area.height.saturating_sub(pane_height);
            let table_area = Rect {
                x: body_area.x,
                y: body_area.y,
                width: body_area.width,
                height: table_height,
            };
            let detail_area = Rect {
                x: body_area.x,
                y: body_area.y.saturating_add(table_height),
                width: body_area.width,
                height: pane_height,
            };
            render_findings_table(
                table_area,
                buf,
                &sorted,
                self.scroll,
                self.suppressions,
                &self.summary.provenance,
            );
            if let Some(group) = sorted.get(self.scroll.min(sorted.len().saturating_sub(1))) {
                render_detail_pane(
                    detail_area,
                    buf,
                    group,
                    self.suppressions,
                    self.reveal_secrets,
                    self.detail_scroll,
                    &self.summary.provenance,
                    &self.summary.vault_labels,
                );
            }
        } else {
            render_findings_table(
                body_area,
                buf,
                &sorted,
                self.scroll,
                self.suppressions,
                &self.summary.provenance,
            );
        }
        render_keybinds_bar(keybinds_area, buf, self.detail_open, self.reveal_secrets);
    }
}

/// Short human description of the active filter state when non-default or hiding rows.
fn filter_tag(filter: Option<&ResultsFilter>) -> String {
    let Some(fl) = filter else {
        return String::new();
    };
    let sev = match fl.min_confidence {
        Some(Confidence::High) => "H",
        Some(Confidence::Medium) => "M+",
        Some(Confidence::Low) => "L+",
        None => "all",
    };
    let ctx = if fl.show_all_context {
        "all-ctx"
    } else {
        "real"
    };
    if let Some(ref prov) = fl.provider_filter {
        format!("[{prov} · {ctx}/{sev} · a/Tab/0-3]")
    } else {
        format!("[{ctx}/{sev} · Tab/0-3]")
    }
}

/// Render the single-line summary bar.
#[allow(clippy::too_many_arguments)]
fn render_summary_bar(
    area: Rect,
    buf: &mut Buffer,
    summary: &ScanSummary,
    total: usize,
    occurrences: usize,
    hidden_count: usize,
    grouped: bool,
    findings_high: usize,
    findings_medium: usize,
    findings_low: usize,
    filter: Option<&ResultsFilter>,
) {
    buf.set_style(area, Style::default().bg(COLOR_BG));
    if area.height == 0 || area.width == 0 {
        return;
    }

    if total == 0 {
        if hidden_count > 0 {
            let msg = format!(
                "  0 visible \u{00b7} {} hidden {} \u{00b7} {} files \u{00b7} {}ms",
                hidden_count,
                filter_tag(filter),
                summary.total_files,
                summary.duration_ms
            );
            buf.set_string(
                area.left(),
                area.top(),
                clip_str(&msg, area.width as usize),
                Style::default().fg(COLOR_WARN),
            );
        } else {
            let msg = format!(
                "  Clean. {} files scanned in {}ms \u{2014} nothing found.",
                summary.total_files, summary.duration_ms
            );
            buf.set_string(
                area.left(),
                area.top(),
                clip_str(&msg, area.width as usize),
                Style::default().fg(COLOR_SAFE),
            );
        }
        return;
    }

    let mut x = area.left();
    let y = area.top();
    let right = area.right();

    macro_rules! put {
        ($text:expr, $style:expr) => {{
            let s: &str = $text;
            if x < right {
                let available = (right - x) as usize;
                let clipped = clip_str(s, available);
                buf.set_string(x, y, clipped, $style);
                #[allow(unused_assignments)]
                {
                    x = x.saturating_add(display_width(clipped) as u16);
                }
            }
        }};
    }

    let prefix = if grouped && occurrences != total {
        format!(
            "  {} secret{} ({} places): ",
            total,
            if total == 1 { "" } else { "s" },
            occurrences
        )
    } else {
        format!("  {} finding{}: ", total, if total == 1 { "" } else { "s" })
    };
    put!(&prefix, Style::default().fg(COLOR_FG));

    if findings_high > 0 {
        let seg = format!("{} HIGH ", findings_high);
        put!(
            &seg,
            Style::default()
                .fg(COLOR_DANGER)
                .add_modifier(Modifier::BOLD)
        );
    }

    if findings_medium > 0 {
        let seg = format!("{} MED ", findings_medium);
        put!(&seg, Style::default().fg(COLOR_WARN));
    }

    if findings_low > 0 {
        let seg = format!("{} LOW ", findings_low);
        put!(&seg, Style::default().fg(COLOR_LOW));
    }

    let ignored_note = if summary.ignored_files > 0 {
        format!(" \u{00b7} {} ignored", summary.ignored_files)
    } else {
        String::new()
    };
    let hidden_note = if hidden_count > 0 {
        let ai_prefix = filter
            .and_then(|f| f.provider_filter.as_deref())
            .map(|p| format!(" \u{00b7} AI: {p}"))
            .unwrap_or_default();
        format!("{ai_prefix} \u{00b7} {hidden_count} hidden [a/Tab/0-3]")
    } else {
        let tag = filter_tag(filter);
        if tag.is_empty() {
            String::new()
        } else {
            format!(" \u{00b7} {tag}")
        }
    };
    let suffix = format!(
        "\u{00b7} {} files{}{} \u{00b7} {}ms",
        summary.total_files, ignored_note, hidden_note, summary.duration_ms
    );
    put!(&suffix, Style::default().fg(COLOR_MUTED));
}

/// Render the findings table with a crisp column header row.
fn render_findings_table(
    area: Rect,
    buf: &mut Buffer,
    findings: &[FindingGroup<'_>],
    selected: usize,
    suppressions: &Suppressions,
    provenance: &HashMap<PathBuf, FindingProvenance>,
) {
    if area.height == 0 {
        return;
    }

    buf.set_style(area, Style::default().bg(COLOR_BG));

    if findings.is_empty() {
        return;
    }

    // Reserve row 0 of the table for the column header when we have at least 2 rows.
    let (header_rows, data_top) = if area.height >= 2 {
        let header = format!(
            "  {}  {} {} {} {} {}",
            fixed_width("Sev", 4),
            fixed_width("AI Tool", 12),
            fixed_width("Project / Chat", 20),
            fixed_width("Secret Type", 24),
            fixed_width("Secret / Count", 22),
            "Where",
        );
        buf.set_string(
            area.left(),
            area.top(),
            clip_str(&header, area.width as usize),
            Style::default()
                .fg(COLOR_MUTED)
                .add_modifier(Modifier::UNDERLINED),
        );
        (1usize, area.top().saturating_add(1))
    } else {
        (0usize, area.top())
    };

    let visible_rows = (area.height as usize).saturating_sub(header_rows);
    if visible_rows == 0 {
        return;
    }

    let max_idx = findings.len().saturating_sub(1);
    let cursor = selected.min(max_idx);
    let offset = cursor.saturating_sub(visible_rows.saturating_sub(1));

    for (row_idx, group) in findings.iter().skip(offset).take(visible_rows).enumerate() {
        let absolute_idx = offset + row_idx;
        let is_selected = absolute_idx == cursor;
        let y = data_top + row_idx as u16;
        render_finding_row(area, buf, group, y, is_selected, suppressions, provenance);
    }
}

/// Render one finding row with display-width-aligned human columns:
/// `▸ HIGH  Claude Code  sanitai              AWS Access Key           ×3 AKIA••••MPLE        L47`
fn render_finding_row(
    area: Rect,
    buf: &mut Buffer,
    group: &FindingGroup<'_>,
    y: u16,
    is_selected: bool,
    suppressions: &Suppressions,
    provenance: &HashMap<PathBuf, FindingProvenance>,
) {
    let finding = group.representative;
    let prov = resolve_provenance(&finding.turn_id.0, provenance);
    let mut x = area.left();
    let right = area.right();

    let suppressed = suppressions.is_suppressed(&finding.fingerprint_hex());
    let dimmed = is_dimmed_context(&finding.context_class);

    let base_style = if suppressed {
        Style::default()
            .fg(COLOR_MUTED)
            .add_modifier(Modifier::CROSSED_OUT)
    } else if dimmed {
        Style::default().fg(COLOR_MUTED)
    } else {
        Style::default().fg(COLOR_FG)
    };
    let muted_style = if suppressed {
        Style::default()
            .fg(COLOR_MUTED)
            .add_modifier(Modifier::CROSSED_OUT)
    } else {
        Style::default().fg(COLOR_MUTED)
    };
    let provider_style = if suppressed || dimmed {
        muted_style
    } else {
        Style::default().fg(COLOR_PROVIDER)
    };

    macro_rules! put {
        ($text:expr, $style:expr) => {{
            let s: &str = $text;
            if x < right {
                let available = (right - x) as usize;
                let clipped = clip_str(s, available);
                buf.set_string(x, y, clipped, $style);
                #[allow(unused_assignments)]
                {
                    x = x.saturating_add(display_width(clipped) as u16);
                }
            }
        }};
    }

    // Selection prefix: 2 terminal columns ("  " or " ▸")
    if is_selected {
        put!(" \u{25b8}", Style::default().fg(COLOR_FOCUS));
    } else {
        put!("  ", Style::default().fg(COLOR_MUTED));
    }

    // Severity badge: 4 columns ("HIGH", "MED ", "LOW ") + 2 spaces
    let (badge, badge_style) = if dimmed || suppressed {
        (severity_text(&finding.confidence), muted_style)
    } else {
        severity_badge(&finding.confidence)
    };
    put!(badge, badge_style);
    put!("  ", base_style);

    // AI Tool: 12 columns
    put!(&fixed_width(prov.provider, 12), provider_style);
    put!(" ", base_style);

    // Project / Chat: 20 columns
    let proj_style = if is_selected && !suppressed && !dimmed {
        Style::default().fg(COLOR_FG).add_modifier(Modifier::BOLD)
    } else {
        base_style
    };
    put!(&fixed_width(&prov.project, 20), proj_style);
    put!(" ", base_style);

    // Secret Type: 24 columns
    let detector_label = {
        let pretty = sanitai_detectors::display_name_for(finding.detector_id);
        if pretty.is_empty() {
            finding.detector_id
        } else {
            pretty
        }
    };
    put!(&fixed_width(detector_label, 24), base_style);
    put!(" ", base_style);

    // Count + Masked Secret Preview: 22 columns (never leaks raw secret)
    let masked_preview = if finding.matched_raw.is_empty() {
        format!("[{}]", finding.fingerprint_hex())
    } else {
        sanitai_core::mask_secret(&finding.matched_raw)
    };
    let preview_col = if group.count() > 1 {
        let cnt = format!("\u{d7}{}", group.count());
        format!("{cnt:<4} {masked_preview}")
    } else {
        masked_preview
    };
    put!(&fixed_width(&preview_col, 22), muted_style);
    put!(" ", base_style);

    // Location: `Lnnn` or `msg N`
    let location_str = location_label(finding);
    put!(&location_str, muted_style);

    // Non-real context tag only when shown (dimmed rows under Tab)
    if dimmed {
        let (ctx_text, ctx_style) =
            context_class_label(&finding.context_class, base_style, dimmed, suppressed);
        put!(" [", muted_style);
        put!(ctx_text, ctx_style);
        put!("]", muted_style);
    }

    if suppressed {
        put!(" ", base_style);
        put!(
            "[suppressed]",
            Style::default()
                .fg(COLOR_MUTED)
                .add_modifier(Modifier::ITALIC)
        );
    }
}

/// Build all wrapped detail lines for a finding group so both rendering and
/// scroll clamping share the exact same line layout.
fn build_detail_lines(
    group: &FindingGroup<'_>,
    reveal_secrets: bool,
    content_width: usize,
    provenance: &HashMap<PathBuf, FindingProvenance>,
    vault_labels: &HashMap<String, String>,
) -> Vec<(String, Style)> {
    let finding = group.representative;
    let prov = resolve_provenance(&finding.turn_id.0, provenance);

    let confidence_text = match finding.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };
    let role_text = role_label_human(&finding.role);
    let context_text = context_class_full(&finding.context_class);
    let transform_chain = if finding.transform.is_empty() {
        "(none)".to_owned()
    } else {
        finding
            .transform
            .0
            .iter()
            .map(|t| format!("{t:?}").to_lowercase())
            .collect::<Vec<_>>()
            .join(" \u{2192} ")
    };

    let project_field = {
        let mut extras = Vec::new();
        if let Some(ref dir) = prov.project_dir {
            extras.push(dir.clone());
        }
        if let Some(ref br) = prov.git_branch {
            extras.push(format!("branch: {br}"));
        }
        if extras.is_empty() {
            prov.project.clone()
        } else {
            format!("{}  ({})", prov.project, extras.join(" \u{00b7} "))
        }
    };

    let chat_field = match &prov.session_date {
        Some(dt) => format!("{}  ({dt})", prov.conversation),
        None => prov.conversation.clone(),
    };

    let detector_field = {
        let pretty = sanitai_detectors::display_name_for(finding.detector_id);
        if pretty.is_empty() {
            finding.detector_id.to_owned()
        } else {
            format!("{pretty}  ({})", finding.detector_id)
        }
    };
    let location_field = match finding.line_in_file {
        Some(n) => format!(
            "Line {n} \u{00b7} msg {} \u{00b7} {role_text}",
            finding.turn_id.1
        ),
        None => format!("msg {} \u{00b7} {role_text}", finding.turn_id.1),
    };
    let excerpt_field = if finding.excerpt.is_empty() {
        "(unavailable)".to_owned()
    } else {
        finding.excerpt.clone()
    };

    let match_field = if finding.matched_raw.is_empty() {
        "[not stored \u{2014} historical scan]".to_owned()
    } else if reveal_secrets {
        finding.matched_raw.clone()
    } else {
        format!(
            "{}  (masked \u{2014} press v to reveal)",
            sanitai_core::mask_secret(&finding.matched_raw)
        )
    };
    let why_field = sanitai_detectors::rationale_for(finding.detector_id).to_owned();

    let seen_field = {
        let files = group.file_count();
        let mut others: Vec<String> = group
            .occurrences
            .iter()
            .skip(1)
            .take(4)
            .map(|f| {
                let p = resolve_provenance(&f.turn_id.0, provenance);
                format!("{} / {} ({})", p.provider, p.project, location_label(f))
            })
            .collect();
        if group.count() > 5 {
            others.push(format!("+{} more", group.count() - 5));
        }
        let tail = if others.is_empty() {
            String::new()
        } else {
            format!("  \u{2014}  {}", others.join(", "))
        };
        format!(
            "\u{d7}{} in {} chat{}{tail}",
            group.count(),
            files,
            if files == 1 { "" } else { "s" }
        )
    };

    let mut fields: Vec<(&str, String)> = vec![
        ("AI Tool", prov.provider.to_owned()),
        ("Project", project_field),
        ("Chat", chat_field),
        ("Secret", match_field),
    ];
    if let Some(vault_item) = vault_labels.get(&finding.fingerprint_hex()) {
        fields.push(("Vault Item", format!("\"{vault_item}\"")));
    }
    fields.extend([
        ("Detector", detector_field),
        ("Why", why_field),
        ("Excerpt", excerpt_field),
        ("Location", location_field),
        ("Seen", seen_field),
        ("File", shorten_home_path(&finding.turn_id.0)),
        (
            "Details",
            format!(
                "{context_text} \u{00b7} {confidence_text} confidence \u{00b7} {:.2} bits/byte",
                finding.entropy_score
            ),
        ),
        (
            "Technical",
            format!(
                "fp={} \u{00b7} bytes={}..{} \u{00b7} transforms={transform_chain}",
                finding.fingerprint_hex(),
                finding.byte_range.start,
                finding.byte_range.end
            ),
        ),
    ]);

    const PREFIX_W: usize = 15; // "  " + 12-char label + " "
    let val_width = content_width.saturating_sub(PREFIX_W).max(16);
    let cont_indent = " ".repeat(PREFIX_W);

    let mut rendered: Vec<(String, Style)> = Vec::new();
    for (label, value) in fields {
        let style = match label {
            "Secret" => {
                if reveal_secrets && !finding.matched_raw.is_empty() {
                    Style::default().fg(COLOR_WARN).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(COLOR_MUTED)
                }
            }
            "AI Tool" => Style::default()
                .fg(COLOR_PROVIDER)
                .add_modifier(Modifier::BOLD),
            "Vault Item" => Style::default().fg(COLOR_SAFE).add_modifier(Modifier::BOLD),
            "Details" | "Technical" | "File" => Style::default().fg(COLOR_MUTED),
            _ => Style::default().fg(COLOR_FG),
        };

        let wrapped = wrap_text(&value, val_width);
        for (i, chunk) in wrapped.into_iter().enumerate() {
            if i == 0 {
                rendered.push((format!("  {:<12} {}", label, chunk), style));
            } else {
                rendered.push((format!("{cont_indent}{chunk}"), style));
            }
        }
    }
    rendered.push((
        "  Actions: v reveal \u{00b7} a filter AI \u{00b7} f suppress \u{00b7} o open \u{00b7} R redact \u{00b7} Enter toggle"
            .to_owned(),
        Style::default().fg(COLOR_MUTED),
    ));
    rendered
}

/// Render the scrollable bottom-pane detail view for the selected finding.
#[allow(clippy::too_many_arguments)]
fn render_detail_pane(
    area: Rect,
    buf: &mut Buffer,
    group: &FindingGroup<'_>,
    suppressions: &Suppressions,
    reveal_secrets: bool,
    detail_scroll: usize,
    provenance: &HashMap<PathBuf, FindingProvenance>,
    vault_labels: &HashMap<String, String>,
) {
    let finding = group.representative;
    let prov = resolve_provenance(&finding.turn_id.0, provenance);
    if area.height == 0 || area.width == 0 {
        return;
    }
    buf.set_style(area, Style::default().bg(COLOR_BG));

    // Top separator line.
    let sep_y = area.top();
    let sep = "\u{2500}".repeat(area.width as usize);
    buf.set_string(area.left(), sep_y, &sep, Style::default().fg(COLOR_MUTED));

    let left = area.left().saturating_add(2);
    let content_w = area.width.saturating_sub(2) as usize;
    let header_y = area.top().saturating_add(1);
    let bottom = area.bottom();
    if header_y >= bottom {
        return;
    }

    let body_top = header_y.saturating_add(1);
    let viewport_rows = bottom.saturating_sub(body_top) as usize;

    let rendered = build_detail_lines(group, reveal_secrets, content_w, provenance, vault_labels);
    let total_lines = rendered.len();
    let max_scroll = total_lines.saturating_sub(viewport_rows);
    let clamped_scroll = detail_scroll.min(max_scroll);

    let suppressed = suppressions.is_suppressed(&finding.fingerprint_hex());
    let base_title = if suppressed {
        format!(
            "  Detail \u{00b7} {} \u{00b7} {} (suppressed)",
            prov.provider, prov.project
        )
    } else {
        format!(
            "  Detail \u{00b7} {} \u{00b7} {}",
            prov.provider, prov.project
        )
    };
    let scroll_hint = if total_lines > viewport_rows && viewport_rows > 0 {
        let end_line = (clamped_scroll + viewport_rows).min(total_lines);
        format!(
            "{base_title}  [J/K scroll \u{00b7} {}-{}/{}]",
            clamped_scroll + 1,
            end_line,
            total_lines
        )
    } else {
        base_title
    };
    buf.set_string(
        left,
        header_y,
        clip_str(&scroll_hint, content_w),
        Style::default()
            .fg(COLOR_FOCUS)
            .add_modifier(Modifier::BOLD),
    );

    for (idx, (line, style)) in rendered
        .iter()
        .skip(clamped_scroll)
        .take(viewport_rows)
        .enumerate()
    {
        let y = body_top.saturating_add(idx as u16);
        if y >= bottom {
            break;
        }
        buf.set_string(left, y, clip_str(line, content_w), *style);
    }
}

/// Render the single-line keybinds bar.
fn render_keybinds_bar(area: Rect, buf: &mut Buffer, detail_open: bool, reveal_secrets: bool) {
    buf.set_style(area, Style::default().bg(COLOR_BG));
    if area.height == 0 || area.width == 0 {
        return;
    }
    let reveal_lbl = if reveal_secrets { "v hide" } else { "v reveal" };
    let extra = if detail_open {
        " \u{00b7} J/K detail"
    } else {
        " \u{00b7} Enter detail"
    };
    let hints = format!(
        "  {reveal_lbl} \u{00b7} a ai \u{00b7} Tab ctx \u{00b7} 0-3 sev \u{00b7} R redact \u{00b7} o open \u{00b7} f suppress \u{00b7} i ignore \u{00b7} ? help{extra}"
    );
    buf.set_string(
        area.left(),
        area.top(),
        clip_str(&hints, area.width as usize),
        Style::default().fg(COLOR_MUTED),
    );
}

fn severity_badge(confidence: &Confidence) -> (&'static str, Style) {
    match confidence {
        Confidence::High => (
            "HIGH",
            Style::default()
                .fg(COLOR_DANGER)
                .add_modifier(Modifier::BOLD),
        ),
        Confidence::Medium => ("MED ", Style::default().fg(COLOR_WARN)),
        Confidence::Low => ("LOW ", Style::default().fg(COLOR_LOW)),
    }
}

fn severity_text(confidence: &Confidence) -> &'static str {
    match confidence {
        Confidence::High => "HIGH",
        Confidence::Medium => "MED ",
        Confidence::Low => "LOW ",
    }
}

fn role_label_human(role: &Option<Role>) -> &'static str {
    match role {
        Some(Role::User) => "you (user)",
        Some(Role::Assistant) => "assistant",
        Some(Role::System) => "system",
        Some(Role::Tool) => "tool output",
        None => "unknown role",
    }
}

fn context_class_label(
    cc: &ContextClass,
    base_style: Style,
    row_dimmed: bool,
    suppressed: bool,
) -> (&'static str, Style) {
    let muted_style = if suppressed {
        Style::default()
            .fg(COLOR_MUTED)
            .add_modifier(Modifier::CROSSED_OUT)
    } else {
        Style::default().fg(COLOR_MUTED)
    };

    match cc {
        ContextClass::RealPaste => {
            let style = if row_dimmed { muted_style } else { base_style };
            ("RealPaste", style)
        }
        ContextClass::Educational => ("Educational", muted_style),
        ContextClass::DocumentationQuote => ("DocQuote", muted_style),
        ContextClass::ModelHallucination => ("Halluc.", muted_style),
        ContextClass::TestValue => ("TestValue", muted_style),
        ContextClass::Unclassified => ("\u{2014}", muted_style),
    }
}

fn context_class_full(cc: &ContextClass) -> &'static str {
    match cc {
        ContextClass::RealPaste => "RealPaste",
        ContextClass::Educational => "Educational",
        ContextClass::DocumentationQuote => "DocumentationQuote",
        ContextClass::ModelHallucination => "ModelHallucination",
        ContextClass::TestValue => "TestValue (vendor-published example)",
        ContextClass::Unclassified => "Unclassified",
    }
}

fn is_dimmed_context(cc: &ContextClass) -> bool {
    matches!(
        cc,
        ContextClass::Educational
            | ContextClass::DocumentationQuote
            | ContextClass::ModelHallucination
            | ContextClass::TestValue
    )
}

fn location_label(finding: &sanitai_core::finding::Finding) -> String {
    match finding.line_in_file {
        Some(n) => format!("L{n}"),
        None => format!("msg {}", finding.turn_id.1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::finding::{Finding, SpanKind, TransformChain};
    use sanitai_core::traits::Category;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn mk_finding(raw: &str, conf: Confidence, cc: ContextClass, excerpt: &str) -> Finding {
        let path = PathBuf::from(
            "/Users/alice/.claude/projects/-Users-alice-Documents-git-sanitai/7e8a9c4b-1234-5678-90ab-cdef12345678.jsonl",
        );
        let fp = sanitai_core::finding::compute_fingerprint(
            raw.as_bytes(),
            "aws_access_key_id",
            &path,
            0,
        );
        Finding {
            turn_id: (Arc::new(path), 0),
            detector_id: "aws_access_key_id",
            byte_range: 0..raw.len(),
            matched_raw: raw.to_owned(),
            transform: TransformChain::default(),
            confidence: conf,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: Some(Role::User),
            category: Category::Secret,
            entropy_score: 4.1,
            context_class: cc,
            fingerprint: fp,
            line_in_file: Some(12),
            excerpt: excerpt.to_owned(),
        }
    }

    fn row_string(buf: &Buffer, area: Rect, y: u16) -> String {
        let mut s = String::new();
        for x in area.left()..area.right() {
            if let Some(c) = buf.cell((x, y)) {
                s.push_str(c.symbol());
            }
        }
        s
    }

    #[test]
    fn selected_and_unselected_rows_align_at_identical_columns() {
        let summary = ScanSummary {
            scan_id: "align".to_owned(),
            started_at_ns: 0,
            total_files: 1,
            total_turns: 2,
            findings_high: 2,
            findings_medium: 0,
            findings_low: 0,
            duration_ms: 5,
            paths: vec![],
            findings: vec![
                mk_finding(
                    "AKIAJ5Q3Z7MX4PB2LQ9K",
                    Confidence::High,
                    ContextClass::RealPaste,
                    "",
                ),
                mk_finding(
                    "AKIAJ5Q3Z7MX4PB2LQ9Z",
                    Confidence::High,
                    ContextClass::RealPaste,
                    "",
                ),
            ],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: HashMap::new(),
            vault_labels: HashMap::new(),
        };
        let area = Rect::new(0, 0, 120, 10);
        let mut buf = Buffer::empty(area);
        let suppressions = Suppressions::default();
        let filter = ResultsFilter::default();
        let w = ResultsWidget {
            summary: &summary,
            scroll: 0,
            filter: Some(&filter),
            suppressions: &suppressions,
            detail_open: false,
            detail_scroll: 0,
            reveal_secrets: false,
        };
        (&w).render(area, &mut buf);

        // Row 1 is the column header; rows 2 and 3 are finding 0 (selected) and 1 (unselected).
        let hdr = row_string(&buf, area, 1);
        assert!(hdr.contains("AI Tool") && hdr.contains("Project / Chat"));
        let r0 = row_string(&buf, area, 2);
        let r1 = row_string(&buf, area, 3);
        let ai_col_0 = r0.find("Claude Code").map(|i| r0[..i].chars().count());
        let ai_col_1 = r1.find("Claude Code").map(|i| r1[..i].chars().count());
        assert_eq!(
            ai_col_0, ai_col_1,
            "AI Tool column drifted between selected and unselected rows:\nr0={r0:?}\nr1={r1:?}"
        );

        let proj_col_0 = r0.find("sanitai").map(|i| r0[..i].chars().count());
        let proj_col_1 = r1.find("sanitai").map(|i| r1[..i].chars().count());
        assert_eq!(proj_col_0, proj_col_1, "project column drifted");
        assert!(
            !r0.contains("7e8a9c4b"),
            "table row should show decoded project name, not cryptic UUID filename: {r0:?}"
        );
    }

    #[test]
    fn summary_bar_shows_hidden_count_and_keybinds_list_shortcuts() {
        let summary = ScanSummary {
            scan_id: "sum".to_owned(),
            started_at_ns: 0,
            total_files: 10,
            total_turns: 20,
            findings_high: 1,
            findings_medium: 1,
            findings_low: 0,
            duration_ms: 42,
            paths: vec![],
            findings: vec![
                mk_finding(
                    "AKIAJ5Q3Z7MX4PB2LQ9K",
                    Confidence::High,
                    ContextClass::RealPaste,
                    "",
                ),
                mk_finding(
                    "AKIAJ5Q3Z7MX4PB2LQ9Z",
                    Confidence::Medium,
                    ContextClass::Educational,
                    "",
                ),
            ],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: HashMap::new(),
            vault_labels: HashMap::new(),
        };
        let area = Rect::new(0, 0, 120, 12);
        let mut buf = Buffer::empty(area);
        let suppressions = Suppressions::default();
        let filter = ResultsFilter::default();
        let w = ResultsWidget {
            summary: &summary,
            scroll: 0,
            filter: Some(&filter),
            suppressions: &suppressions,
            detail_open: false,
            detail_scroll: 0,
            reveal_secrets: false,
        };
        (&w).render(area, &mut buf);

        let bar = row_string(&buf, area, 0);
        assert!(
            bar.contains("1 hidden"),
            "summary bar must report hidden count; got: {bar:?}"
        );
        assert!(
            bar.contains("Tab/0-3"),
            "summary bar must hint filter keys; got: {bar:?}"
        );

        let kb = row_string(&buf, area, area.height - 1);
        for expected in [
            "v reveal",
            "a ai",
            "Tab ctx",
            "0-3 sev",
            "R redact",
            "o open",
            "f suppress",
            "i ignore",
            "? help",
        ] {
            assert!(
                kb.contains(expected),
                "keybinds bar missing {expected:?}; got: {kb:?}"
            );
        }
    }

    #[test]
    fn detail_pane_shows_ai_project_chat_vault_and_masks_until_revealed() {
        let long_excerpt = "a".repeat(200);
        let secret = "AKIAJ5Q3Z7MX4PB2LQ9K";
        let f = mk_finding(
            secret,
            Confidence::High,
            ContextClass::RealPaste,
            &long_excerpt,
        );
        let mut vault_labels = HashMap::new();
        vault_labels.insert(f.fingerprint_hex(), "Prod AWS Root · access key".to_owned());
        let summary = ScanSummary {
            scan_id: "det".to_owned(),
            started_at_ns: 0,
            total_files: 1,
            total_turns: 1,
            findings_high: 1,
            findings_medium: 0,
            findings_low: 0,
            duration_ms: 5,
            paths: vec![],
            findings: vec![f],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: HashMap::new(),
            vault_labels,
        };
        let area = Rect::new(0, 0, 100, 26);
        let suppressions = Suppressions::default();
        let filter = ResultsFilter::default();

        // Masked by default, showing AI Tool, Project, Chat, and Vault Item immediately
        let mut buf_masked = Buffer::empty(area);
        let w_masked = ResultsWidget {
            summary: &summary,
            scroll: 0,
            filter: Some(&filter),
            suppressions: &suppressions,
            detail_open: true,
            detail_scroll: 0,
            reveal_secrets: false,
        };
        (&w_masked).render(area, &mut buf_masked);
        let full_masked: String = (0..area.height)
            .map(|y| row_string(&buf_masked, area, y))
            .collect();
        assert!(
            !full_masked.contains(secret),
            "masked detail must not expose full secret"
        );
        assert!(full_masked.contains("Claude Code"));
        assert!(full_masked.contains("sanitai"));
        assert!(full_masked.contains("Prod AWS Root"));
        assert!(full_masked.contains("press v to reveal"));

        // Revealed with `v`
        let mut buf_rev = Buffer::empty(area);
        let w_rev = ResultsWidget {
            summary: &summary,
            scroll: 0,
            filter: Some(&filter),
            suppressions: &suppressions,
            detail_open: true,
            detail_scroll: 0,
            reveal_secrets: true,
        };
        (&w_rev).render(area, &mut buf_rev);
        let full_rev: String = (0..area.height)
            .map(|y| row_string(&buf_rev, area, y))
            .collect();
        assert!(
            full_rev.contains(secret),
            "revealed detail must display literal secret"
        );

        // Scrolling deeper reaches technical footer without panicking
        let mut buf_scrolled = Buffer::empty(area);
        let w_scrolled = ResultsWidget {
            summary: &summary,
            scroll: 0,
            filter: Some(&filter),
            suppressions: &suppressions,
            detail_open: true,
            detail_scroll: 8,
            reveal_secrets: false,
        };
        (&w_scrolled).render(area, &mut buf_scrolled);
        let full_scrolled: String = (0..area.height)
            .map(|y| row_string(&buf_scrolled, area, y))
            .collect();
        assert!(full_scrolled.contains("fp=") || full_scrolled.contains("Actions:"));
    }
}
