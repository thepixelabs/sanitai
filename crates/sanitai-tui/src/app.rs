use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use crossbeam_channel::Receiver;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    buffer::Buffer,
    layout::Rect,
    style::{Modifier, Style},
    widgets::Widget,
    Terminal,
};
use sanitai_core::finding::Confidence;

use crate::{
    banner::Banner,
    export::write_json_report,
    help::HelpOverlay,
    layout::{main_layout, subscreen_layout},
    mascot::MascotMood,
    menu::{Menu, MenuItem, COLOR_BG, COLOR_FG, COLOR_FOCUS, COLOR_MUTED, COLOR_SAFE, COLOR_WARN},
    open_in_editor::{self, EditorResolution, ProcessEnv},
    redact_screen::{format_redact_error, RedactPhase, RedactScreen},
    results::ResultsWidget,
    scan_runner::{run_scan_progress, ScanProgressEvent, ScanSummary},
    settings::{AppSettings, SettingsScreen, SettingsTab},
    suppressions::Suppressions,
    text::{clip_str, display_width},
};

// Tagline rotation — these used to be Nix's launch lines. They survive as the
// muted single-row strip below the wordmark; the personality stays, the
// character art is gone.
const NIX_LAUNCH_LINES: &[&str] = &[
    "Watching.",
    "Ready.",
    "Go ahead.",
    "When you're ready.",
    "Not on my watch.",
];

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum AppState {
    Menu,
    Scanning,
    Results,
    Settings,
    Redact,
}

/// State captured when the user presses `R` on the Results screen — the
/// file path to redact and the number of findings in that file. Stored
/// once at the moment of the keystroke so the prompt's text is stable
/// across re-renders even if the user's selection moves later. (It can't
/// move while the prompt is up, but we still cache to keep the y/n
/// handler simple.)
#[derive(Debug, Clone)]
pub(crate) struct ResultsRedactPrompt {
    pub file: PathBuf,
    pub finding_count: usize,
}

/// The `i` prompt: which scope to add to `policy.ignore_patterns`.
#[derive(Debug, Clone)]
pub(crate) struct ResultsIgnorePrompt {
    pub file: PathBuf,
    /// The "project" folder: the directory directly under
    /// `~/.claude/projects` for Claude Code transcripts, else the parent.
    pub folder: PathBuf,
}

/// Format the Menu footer label for the most recent scan, including `LOW`
/// whenever `findings_low > 0`.
fn format_last_scan_label(
    high: usize,
    med: usize,
    low: usize,
    duration_ms: u64,
    files: Option<usize>,
) -> String {
    let total = high + med + low;
    if total == 0 {
        match files {
            Some(f) => format!("Last scan: clean \u{00b7} {duration_ms}ms \u{00b7} {f} files"),
            None => format!("Last scan: clean \u{00b7} {duration_ms}ms"),
        }
    } else if low > 0 {
        format!(
            "Last scan: {high} HIGH \u{00b7} {med} MED \u{00b7} {low} LOW \u{00b7} {duration_ms}ms"
        )
    } else {
        format!("Last scan: {high} HIGH \u{00b7} {med} MED \u{00b7} {duration_ms}ms")
    }
}

/// Clean user-entered custom path text (trim whitespace + surrounding quotes, expand `~/`).
fn resolve_user_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed)
        .trim();
    if unquoted.is_empty() {
        return None;
    }
    Some(sanitai_engine::expand_tilde(unquoted))
}

/// The folder an `i` prompt offers to ignore for `file`.
pub(crate) fn ignore_folder_for(file: &std::path::Path) -> PathBuf {
    if let Some(home) = dirs_next::home_dir() {
        let projects = home.join(".claude").join("projects");
        if let Ok(rest) = file.strip_prefix(&projects) {
            if let Some(first) = rest.components().next() {
                return projects.join(first.as_os_str());
            }
        }
    }
    file.parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| file.to_path_buf())
}

/// Glob that ignores everything under `folder`.
pub(crate) fn ignore_pattern_for_folder(folder: &std::path::Path) -> String {
    format!("{}/*", folder.display())
}

/// Active filters for the results view.
#[derive(Debug, Clone)]
pub struct ResultsFilter {
    /// When true, show all context classes including Educational,
    /// DocumentationQuote and TestValue. Default false: those are hidden to
    /// reduce noise.
    pub show_all_context: bool,
    /// Minimum confidence to show. None = show all. Defaults to Medium: Low
    /// is where localhost dev credentials and other "technically a secret"
    /// matches land, and they are one keypress (`3` / `0`) away.
    pub min_confidence: Option<sanitai_core::finding::Confidence>,
    /// When false (default) rows are one-per-distinct-secret with a `×N`
    /// occurrence count; when true every occurrence gets its own row.
    pub show_every_occurrence: bool,
    /// Optional AI provider filter (e.g. `Some("Claude Code")`), cycled via `a`.
    pub provider_filter: Option<String>,
}

impl Default for ResultsFilter {
    fn default() -> Self {
        Self {
            show_all_context: false,
            min_confidence: Some(sanitai_core::finding::Confidence::Medium),
            show_every_occurrence: false,
            provider_filter: None,
        }
    }
}

impl ResultsFilter {
    pub fn matches(&self, finding: &sanitai_core::finding::Finding) -> bool {
        // Context class filter
        if !self.show_all_context {
            use sanitai_core::finding::ContextClass;
            match &finding.context_class {
                ContextClass::Educational
                | ContextClass::DocumentationQuote
                | ContextClass::ModelHallucination
                | ContextClass::TestValue => return false,
                _ => {}
            }
        }

        // Confidence floor filter
        if let Some(min_conf) = &self.min_confidence {
            let level = |c: &sanitai_core::finding::Confidence| -> u8 {
                match c {
                    sanitai_core::finding::Confidence::High => 2,
                    sanitai_core::finding::Confidence::Medium => 1,
                    sanitai_core::finding::Confidence::Low => 0,
                }
            };
            if level(&finding.confidence) < level(min_conf) {
                return false;
            }
        }

        // AI provider filter (e.g. Claude Code / Antigravity / OpenCode / Cursor)
        if let Some(ref wanted) = self.provider_filter {
            let prov = crate::source_info::infer_provenance_from_path(&finding.turn_id.0);
            if prov.provider != wanted.as_str() {
                return false;
            }
        }

        true
    }
}

struct App {
    menu: Menu,
    state: AppState,
    /// Single-row tagline displayed in the muted strip below the wordmark.
    /// Rotated on state transitions to keep the brand voice without a mascot.
    current_tagline: String,
    banner: Banner,
    last_scan: Option<ScanSummary>,
    last_scan_label: Option<String>,
    should_quit: bool,
    // Per-screen state
    results_scroll: usize,
    /// Whether the bottom-pane finding detail view is currently open.
    results_detail_open: bool,
    /// Vertical line scroll offset inside the Results detail pane.
    results_detail_scroll: usize,
    /// When `Some`, the Results screen is showing the inline `R` redact
    /// confirmation row at the bottom of the body.
    results_redact_prompt: Option<ResultsRedactPrompt>,
    /// Inline `i` prompt on the Results view: ignore this file or its folder.
    results_ignore_prompt: Option<ResultsIgnorePrompt>,
    /// `policy.ignore_patterns` as loaded from the config file at startup and
    /// extended by `i` / Settings → Ignore during this session.
    ignore_patterns: Vec<String>,
    /// `scan.detectors` allowlist from config (for Settings → Rules display).
    enabled_detectors: Vec<String>,
    /// `policy.disable_detectors` denylist from config (for Settings → Rules display).
    disabled_detectors: Vec<String>,
    settings_screen: SettingsScreen,
    redact_screen: Option<RedactScreen>,
    /// Live progress state while a scan is running.
    scan_progress: Option<ScanProgress>,
    // Overlays
    show_help: bool,
    help_scroll: usize,
    // User preferences
    app_settings: AppSettings,
    /// Active filters for the results view.
    filter: ResultsFilter,
    /// Persistent set of suppressed finding fingerprints.
    suppressions: Suppressions,
    /// When a terminal editor (`vim`/`nvim`/`nano`/`helix`/`emacs`) is requested,
    /// queued here so `run_loop` can cleanly leave alternate screen & raw mode,
    /// run the editor synchronously, and redraw the TUI afterward.
    pending_terminal_editor: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// ScanProgress — live state for the in-flight scan
// ---------------------------------------------------------------------------

const TAIL_LEN: usize = 8;
const THROUGHPUT_WINDOW: Duration = Duration::from_secs(3);

#[derive(Clone)]
struct FileTailEntry {
    name: String,
    size: u64,
    findings: usize,
    skipped: bool,
}

#[derive(Clone, Copy)]
struct ThroughputSample {
    at: Instant,
    bytes: u64,
}

struct ScanProgress {
    rx: Receiver<ScanProgressEvent>,
    cancel: Arc<AtomicBool>,
    started_at: Instant,
    total_files: usize,
    total_bytes: u64,
    processed_files: usize,
    processed_bytes: u64,
    findings_count: usize,
    skipped_files: usize,
    tail: VecDeque<FileTailEntry>,
    samples: VecDeque<ThroughputSample>,
    plan_received: bool,
    cancel_requested: bool,
    current_file: Option<PathBuf>,
}

impl ScanProgress {
    fn spawn(
        ignore: sanitai_core::config::IgnoreMatcher,
        paths_override: Option<Vec<PathBuf>>,
    ) -> Self {
        let (tx, rx) = crossbeam_channel::unbounded();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_thread = Arc::clone(&cancel);

        let started_at_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        // Ephemeral in-memory session ID (used only if user exports a JSON report).
        let scan_id = format!("{:016x}", started_at_ns as u64);

        std::thread::spawn(move || {
            run_scan_progress(
                scan_id,
                started_at_ns,
                tx,
                cancel_thread,
                ignore,
                paths_override,
            );
        });

        Self {
            rx,
            cancel,
            started_at: Instant::now(),
            total_files: 0,
            total_bytes: 0,
            processed_files: 0,
            processed_bytes: 0,
            findings_count: 0,
            skipped_files: 0,
            tail: VecDeque::with_capacity(TAIL_LEN),
            samples: VecDeque::with_capacity(64),
            plan_received: false,
            cancel_requested: false,
            current_file: None,
        }
    }

    fn request_cancel(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.cancel_requested = true;
    }

    fn drain(&mut self) -> Option<ScanSummary> {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                ScanProgressEvent::Plan {
                    total_files,
                    total_bytes,
                    project_name: _,
                } => {
                    self.total_files = total_files;
                    self.total_bytes = total_bytes;
                    self.plan_received = true;
                }
                ScanProgressEvent::FileStart { path, size: _ } => {
                    self.current_file = Some(path);
                }
                ScanProgressEvent::FileDone {
                    path,
                    size,
                    findings,
                    ms: _,
                } => {
                    self.processed_bytes = self.processed_bytes.saturating_add(size);
                    self.processed_files = self.processed_files.saturating_add(1);
                    self.findings_count = self.findings_count.saturating_add(findings);
                    self.push_tail(&path, size, findings, false);
                    self.record_sample();
                    self.current_file = Some(path);
                }
                ScanProgressEvent::FileSkipped { path, size } => {
                    self.processed_bytes = self.processed_bytes.saturating_add(size);
                    self.processed_files = self.processed_files.saturating_add(1);
                    self.skipped_files = self.skipped_files.saturating_add(1);
                    self.push_tail(&path, size, 0, true);
                    self.record_sample();
                    self.current_file = None;
                }
                ScanProgressEvent::Done(summary) => {
                    return Some(*summary);
                }
                ScanProgressEvent::Error(e) => {
                    tracing::warn!("scan worker error: {e}");
                }
            }
        }
        None
    }

    fn push_tail(&mut self, path: &std::path::Path, size: u64, findings: usize, skipped: bool) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        if self.tail.len() == TAIL_LEN {
            self.tail.pop_front();
        }
        self.tail.push_back(FileTailEntry {
            name,
            size,
            findings,
            skipped,
        });
    }

    fn record_sample(&mut self) {
        let now = Instant::now();
        self.samples.push_back(ThroughputSample {
            at: now,
            bytes: self.processed_bytes,
        });
        let cutoff = now.checked_sub(THROUGHPUT_WINDOW);
        while self.samples.len() > 1 {
            let drop = match (self.samples.front(), cutoff) {
                (Some(s), Some(c)) => s.at < c,
                _ => false,
            };
            if drop {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    fn bytes_per_sec(&self) -> Option<f64> {
        if self.samples.len() < 2 {
            return None;
        }
        let first = self.samples.front()?;
        let last = self.samples.back()?;
        let elapsed = last.at.duration_since(first.at).as_secs_f64();
        if elapsed <= 0.0 {
            return None;
        }
        Some((last.bytes.saturating_sub(first.bytes)) as f64 / elapsed)
    }

    fn files_per_sec(&self) -> Option<f64> {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        if elapsed <= 0.0 || self.processed_files == 0 {
            return None;
        }
        Some(self.processed_files as f64 / elapsed)
    }

    fn eta_seconds(&self) -> Option<u64> {
        let bps = self.bytes_per_sec()?;
        if bps <= 0.0 {
            return None;
        }
        let remaining = self.total_bytes.saturating_sub(self.processed_bytes);
        Some((remaining as f64 / bps) as u64)
    }

    fn fraction(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        (self.processed_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
    }
}

impl App {
    fn new() -> Self {
        let minute = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs()
            / 60;
        let line = NIX_LAUNCH_LINES[(minute as usize) % NIX_LAUNCH_LINES.len()];

        let cfg = match sanitai_core::config::load_config() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("config load failed, using defaults: {e}");
                sanitai_core::config::SanitaiConfig::default()
            }
        };

        let app_settings = AppSettings {
            reveal_secrets: cfg.tui.reveal_secrets,
            redact_mode: cfg.redact.mode,
        };
        let ignore_patterns = cfg.policy.ignore_patterns;
        let enabled_detectors = cfg.scan.detectors;
        let disabled_detectors = cfg.policy.disable_detectors;
        let settings_screen = SettingsScreen::with_config(
            app_settings.clone(),
            ignore_patterns.clone(),
            enabled_detectors.clone(),
            disabled_detectors.clone(),
        );

        Self {
            menu: Menu::new(),
            state: AppState::Menu,
            current_tagline: line.to_owned(),
            banner: Banner::new(),
            last_scan: None,
            last_scan_label: None,
            should_quit: false,
            results_scroll: 0,
            results_detail_open: false,
            results_detail_scroll: 0,
            results_redact_prompt: None,
            results_ignore_prompt: None,
            ignore_patterns,
            enabled_detectors,
            disabled_detectors,
            settings_screen,
            redact_screen: None,
            scan_progress: None,
            show_help: false,
            help_scroll: 0,
            app_settings,
            filter: ResultsFilter::default(),
            suppressions: Suppressions::load(),
            pending_terminal_editor: None,
        }
    }

    fn mascot_mood(&self) -> MascotMood {
        match self.state {
            AppState::Menu | AppState::Settings => MascotMood::Normal,
            AppState::Scanning => MascotMood::Scanning,
            AppState::Results => {
                let visible = self
                    .last_scan
                    .as_ref()
                    .map(|s| crate::results::visible_groups(s, Some(&self.filter)).len())
                    .unwrap_or(0);
                if visible == 0 {
                    MascotMood::Clean
                } else {
                    MascotMood::Alert
                }
            }
            AppState::Redact => match self.redact_screen.as_ref() {
                Some(rs)
                    if rs.phase == RedactPhase::Done
                        && rs.last_result.as_ref().is_some_and(|r| r.success) =>
                {
                    MascotMood::Clean
                }
                Some(rs) if !rs.findings.is_empty() => MascotMood::Alert,
                _ => MascotMood::Normal,
            },
        }
    }

    fn start_scan(&mut self, paths_override: Option<Vec<PathBuf>>) {
        self.state = AppState::Scanning;
        self.current_tagline = if paths_override.is_some() {
            "Scanning target path\u{2026}".to_owned()
        } else {
            "On it.".to_owned()
        };
        self.scan_progress = Some(ScanProgress::spawn(
            sanitai_core::config::IgnoreMatcher::new(&self.ignore_patterns),
            paths_override,
        ));
    }

    fn handle_key(&mut self, code: KeyCode) {
        // Help overlay intercepts everything when open.
        if self.show_help {
            match code {
                KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => {
                    self.show_help = false;
                    self.help_scroll = 0;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    let max = HelpOverlay::row_count().saturating_sub(1);
                    self.help_scroll = (self.help_scroll + 1).min(max);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.help_scroll = self.help_scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    let max = HelpOverlay::row_count().saturating_sub(1);
                    self.help_scroll = (self.help_scroll + 8).min(max);
                }
                KeyCode::PageUp => {
                    self.help_scroll = self.help_scroll.saturating_sub(8);
                }
                _ => {}
            }
            return;
        }

        match self.state {
            AppState::Menu => {
                if self.menu.is_typing_path() {
                    match code {
                        KeyCode::Enter => {
                            let raw = self.menu.path_input.clone().unwrap_or_default();
                            match resolve_user_path(&raw) {
                                None => {
                                    self.menu.cancel_path_input();
                                }
                                Some(path) if path.exists() => {
                                    let _ = self.menu.take_path_input();
                                    self.start_scan(Some(vec![path]));
                                }
                                Some(path) => {
                                    self.current_tagline =
                                        format!("Path not found: {}", path.display());
                                }
                            }
                        }
                        KeyCode::Esc => {
                            self.menu.cancel_path_input();
                        }
                        KeyCode::Backspace => self.menu.pop_path_char(),
                        KeyCode::Char(c) => self.menu.push_path_char(c),
                        _ => {}
                    }
                    return;
                }
                match code {
                    KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
                    KeyCode::Char('j') | KeyCode::Down => self.menu.move_down(),
                    KeyCode::Char('k') | KeyCode::Up => self.menu.move_up(),
                    KeyCode::Char('p') => self.menu.begin_path_input(),
                    KeyCode::Char('?') => {
                        self.help_scroll = 0;
                        self.show_help = true;
                    }
                    KeyCode::Enter => self.activate_selected(),
                    _ => {}
                }
            }

            AppState::Scanning => match code {
                KeyCode::Char('q') | KeyCode::Esc => {
                    if let Some(ref mut sp) = self.scan_progress {
                        sp.request_cancel();
                        self.current_tagline = "Cancelling\u{2026}".to_owned();
                    }
                }
                _ => {}
            },

            AppState::Results => {
                if self.results_redact_prompt.is_some() {
                    match code {
                        KeyCode::Char('y') | KeyCode::Char('Y') => {
                            self.execute_results_redact();
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            self.results_redact_prompt = None;
                        }
                        _ => {}
                    }
                    return;
                }
                if self.results_ignore_prompt.is_some() {
                    match code {
                        KeyCode::Char('p') | KeyCode::Char('P') => {
                            self.execute_results_ignore(true)
                        }
                        KeyCode::Char('f') | KeyCode::Char('F') => {
                            self.execute_results_ignore(false)
                        }
                        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('n') => {
                            self.results_ignore_prompt = None;
                        }
                        _ => {}
                    }
                    return;
                }

                match code {
                    KeyCode::Char('q') => {
                        self.results_detail_open = false;
                        self.results_detail_scroll = 0;
                        self.state = AppState::Menu;
                    }
                    KeyCode::Esc => {
                        if self.results_detail_open {
                            self.results_detail_open = false;
                            self.results_detail_scroll = 0;
                        } else {
                            self.state = AppState::Menu;
                        }
                    }
                    KeyCode::Char('j') | KeyCode::Down => {
                        let max = self
                            .last_scan
                            .as_ref()
                            .map(|s| {
                                crate::results::visible_groups(s, Some(&self.filter))
                                    .len()
                                    .saturating_sub(1)
                            })
                            .unwrap_or(0);
                        let next = (self.results_scroll + 1).min(max);
                        if next != self.results_scroll {
                            self.results_scroll = next;
                            self.results_detail_scroll = 0;
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        let prev = self.results_scroll.saturating_sub(1);
                        if prev != self.results_scroll {
                            self.results_scroll = prev;
                            self.results_detail_scroll = 0;
                        }
                    }
                    KeyCode::Char('J') => {
                        if self.results_detail_open {
                            self.results_detail_scroll =
                                self.results_detail_scroll.saturating_add(1);
                        }
                    }
                    KeyCode::Char('K') => {
                        if self.results_detail_open {
                            self.results_detail_scroll =
                                self.results_detail_scroll.saturating_sub(1);
                        }
                    }
                    KeyCode::PageDown => {
                        if self.results_detail_open {
                            self.results_detail_scroll =
                                self.results_detail_scroll.saturating_add(6);
                        }
                    }
                    KeyCode::PageUp => {
                        if self.results_detail_open {
                            self.results_detail_scroll =
                                self.results_detail_scroll.saturating_sub(6);
                        }
                    }
                    KeyCode::Enter => {
                        self.results_detail_open = !self.results_detail_open;
                        self.results_detail_scroll = 0;
                    }
                    KeyCode::Char('v') => {
                        self.app_settings.reveal_secrets = !self.app_settings.reveal_secrets;
                        self.settings_screen.settings.reveal_secrets =
                            self.app_settings.reveal_secrets;
                        if !self.results_detail_open {
                            self.results_detail_open = true;
                            self.results_detail_scroll = 0;
                        }
                        self.current_tagline = if self.app_settings.reveal_secrets {
                            "Secret values revealed (v to mask).".to_owned()
                        } else {
                            "Secret values masked.".to_owned()
                        };
                    }
                    KeyCode::Char('?') => {
                        self.help_scroll = 0;
                        self.show_help = true;
                    }
                    KeyCode::Char('e') => {
                        self.export_json_report();
                    }
                    KeyCode::Tab => {
                        self.filter.show_all_context = !self.filter.show_all_context;
                        self.results_scroll = 0;
                        self.results_detail_scroll = 0;
                    }
                    KeyCode::Char('a') => {
                        if let Some(ref summary) = self.last_scan {
                            let providers = crate::results::distinct_providers(summary);
                            if providers.is_empty() {
                                self.filter.provider_filter = None;
                            } else {
                                let next = match self.filter.provider_filter.as_deref() {
                                    None => Some(providers[0].to_owned()),
                                    Some(cur) => {
                                        let pos = providers.iter().position(|p| *p == cur);
                                        match pos {
                                            Some(idx) if idx + 1 < providers.len() => {
                                                Some(providers[idx + 1].to_owned())
                                            }
                                            _ => None,
                                        }
                                    }
                                };
                                self.filter.provider_filter = next;
                                self.current_tagline = match self.filter.provider_filter.as_deref()
                                {
                                    Some(p) => format!("Filter: {p} only (a to cycle)"),
                                    None => "Filter: all AI providers".to_owned(),
                                };
                            }
                            self.results_scroll = 0;
                            self.results_detail_scroll = 0;
                        }
                    }
                    KeyCode::Char('f') => self.toggle_selected_suppression(),
                    KeyCode::Char('g') => {
                        self.filter.show_every_occurrence = !self.filter.show_every_occurrence;
                        self.results_scroll = 0;
                        self.results_detail_scroll = 0;
                    }
                    KeyCode::Char('o') => self.open_selected_in_editor(),
                    KeyCode::Char('c') => self.copy_selected_fingerprint(),
                    KeyCode::Char('R') => self.begin_results_redact_prompt(),
                    KeyCode::Char('i') => self.begin_results_ignore_prompt(),
                    KeyCode::Char('1') => {
                        self.filter.min_confidence = Some(Confidence::High);
                        self.results_scroll = 0;
                        self.results_detail_scroll = 0;
                    }
                    KeyCode::Char('2') => {
                        self.filter.min_confidence = Some(Confidence::Medium);
                        self.results_scroll = 0;
                        self.results_detail_scroll = 0;
                    }
                    KeyCode::Char('3') => {
                        self.filter.min_confidence = Some(Confidence::Low);
                        self.results_scroll = 0;
                        self.results_detail_scroll = 0;
                    }
                    KeyCode::Char('0') => {
                        self.filter.min_confidence = None;
                        self.results_scroll = 0;
                        self.results_detail_scroll = 0;
                    }
                    _ => {}
                }
            }

            AppState::Settings => {
                if self.settings_screen.is_typing() {
                    match code {
                        KeyCode::Enter => {
                            if let Some(p) = self.settings_screen.commit_ignore_input() {
                                self.ignore_patterns.push(p);
                            }
                        }
                        KeyCode::Esc => self.settings_screen.cancel_ignore_input(),
                        KeyCode::Backspace => self.settings_screen.pop_ignore_char(),
                        KeyCode::Char(c) => self.settings_screen.push_ignore_char(c),
                        _ => {}
                    }
                    return;
                }
                match code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        self.app_settings = self.settings_screen.settings.clone();
                        self.state = AppState::Menu;
                    }
                    KeyCode::Tab => self.settings_screen.next_tab(),
                    KeyCode::Char('j') | KeyCode::Down => self.settings_screen.move_down(),
                    KeyCode::Char('k') | KeyCode::Up => self.settings_screen.move_up(),
                    KeyCode::Char('a')
                        if self.settings_screen.active_tab == SettingsTab::Ignore =>
                    {
                        self.settings_screen.begin_ignore_input()
                    }
                    KeyCode::Char('d') | KeyCode::Delete
                        if self.settings_screen.active_tab == SettingsTab::Ignore =>
                    {
                        if let Some(p) = self.settings_screen.remove_selected_ignore() {
                            self.ignore_patterns.retain(|x| x != &p);
                        }
                    }
                    KeyCode::Char(' ') | KeyCode::Enter => {
                        if self.settings_screen.toggle_selected() {
                            self.app_settings = self.settings_screen.settings.clone();
                            match sanitai_core::config::save_tui_settings(
                                self.app_settings.redact_mode,
                                self.app_settings.reveal_secrets,
                            ) {
                                Ok(path) => {
                                    self.settings_screen.general_status =
                                        format!("Saved to {}", path.display());
                                }
                                Err(e) => {
                                    tracing::warn!("save_tui_settings failed: {e}");
                                    self.settings_screen.general_status = format!("Not saved: {e}");
                                }
                            }
                        }
                    }
                    KeyCode::Char('?') => {
                        self.help_scroll = 0;
                        self.show_help = true;
                    }
                    _ => {}
                }
            }

            AppState::Redact => {
                if let Some(ref mut rs) = self.redact_screen {
                    match rs.phase {
                        RedactPhase::List => match code {
                            KeyCode::Char('q') | KeyCode::Esc => {
                                self.state = AppState::Menu;
                            }
                            KeyCode::Char('j') | KeyCode::Down => rs.move_down(),
                            KeyCode::Char('k') | KeyCode::Up => rs.move_up(),
                            KeyCode::Enter => rs.begin_confirm(),
                            KeyCode::Char('?') => {
                                self.help_scroll = 0;
                                self.show_help = true;
                            }
                            _ => {}
                        },
                        RedactPhase::Confirm => match code {
                            KeyCode::Char('y') | KeyCode::Char('Y') => {
                                rs.execute_redact(self.app_settings.redact_mode, &self.suppressions)
                            }
                            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                                rs.cancel_confirm()
                            }
                            _ => {}
                        },
                        RedactPhase::Done => {
                            rs.phase = RedactPhase::List;
                        }
                    }
                }
            }
        }
    }

    /// Resolve the currently-selected finding in the Results view, applying
    /// the same filter + sort as the widget so the user's `f` / `o` / `c`
    /// keys act on the row their cursor is actually on.
    ///
    /// Returns a clone — borrowing through `last_scan` would force the caller
    /// to drop the borrow before mutating `self.suppressions` etc., and
    /// Findings are cheap-ish to clone (`detector_id` is `&'static str`,
    /// `turn_id.0` is an `Arc`, the matched_raw is the only allocation).
    fn selected_finding(&self) -> Option<sanitai_core::finding::Finding> {
        let summary = self.last_scan.as_ref()?;
        let groups = crate::results::visible_groups(summary, Some(&self.filter));
        groups
            .get(self.results_scroll)
            .map(|g| g.representative.clone())
    }

    /// Fingerprints of every occurrence behind the selected row — one entry
    /// when rows are ungrouped, N when the row stands for a secret seen N
    /// times. Suppression acts on all of them so the secret disappears from
    /// the ungrouped view too.
    fn selected_fingerprints(&self) -> Vec<String> {
        let Some(summary) = self.last_scan.as_ref() else {
            return Vec::new();
        };
        let groups = crate::results::visible_groups(summary, Some(&self.filter));
        groups
            .get(self.results_scroll)
            .map(|g| g.occurrences.iter().map(|f| f.fingerprint_hex()).collect())
            .unwrap_or_default()
    }

    fn toggle_selected_suppression(&mut self) {
        let Some(finding) = self.selected_finding() else {
            self.current_tagline = "No finding selected.".to_owned();
            return;
        };
        let fp = finding.fingerprint_hex();
        let all = self.selected_fingerprints();
        let now_suppressed = if all.len() > 1 {
            let target = !self.suppressions.is_suppressed(&fp);
            self.suppressions
                .set_all(all.iter().map(String::as_str), target);
            target
        } else {
            self.suppressions.toggle(&fp)
        };
        let places = if all.len() > 1 {
            format!(" ({} places)", all.len())
        } else {
            String::new()
        };
        self.current_tagline = if now_suppressed {
            format!("Suppressed [{fp}]{places}.")
        } else {
            format!("Un-suppressed [{fp}].")
        };
    }

    fn open_selected_in_editor(&mut self) {
        let Some(finding) = self.selected_finding() else {
            self.current_tagline = "No finding selected.".to_owned();
            return;
        };
        let path = finding.turn_id.0.as_ref().clone();
        if open_in_editor::is_binary_db_path(&path) {
            self.current_tagline =
                "Cannot open binary SQLite database in a text editor \u{2014} press v to preview."
                    .to_owned();
            return;
        }
        let line = match finding.line_in_file {
            Some(n) => n as usize,
            None => finding.turn_id.1.saturating_add(1),
        };
        match open_in_editor::resolve(&path, line, &ProcessEnv, &open_in_editor::ProcessWhich) {
            EditorResolution::Spawn(argv) => {
                if open_in_editor::is_terminal_editor(&argv) {
                    self.pending_terminal_editor = Some(argv);
                } else {
                    match open_in_editor::spawn(&argv) {
                        Ok(()) => {
                            let display_bin = argv.first().cloned().unwrap_or_default();
                            self.current_tagline = format!("Opened in {}.", basename(&display_bin));
                        }
                        Err(e) => {
                            tracing::warn!("editor spawn failed: {e}");
                            let display_bin = argv.first().cloned().unwrap_or_default();
                            self.current_tagline =
                                format!("Could not launch {}: {e}", basename(&display_bin));
                        }
                    }
                }
            }
            EditorResolution::NoEditor => {
                self.current_tagline =
                    "No editor found. Set $VISUAL or install code/cursor/subl/vim.".to_owned();
            }
        }
    }

    fn export_json_report(&mut self) {
        let Some(ref summary) = self.last_scan else {
            self.current_tagline = "Run a scan first before exporting a report.".to_owned();
            return;
        };
        let dir = match std::env::current_dir() {
            Ok(d) => d,
            Err(e) => {
                self.current_tagline = format!("Cannot determine working directory: {e}");
                return;
            }
        };
        match write_json_report(summary, &self.suppressions, &dir) {
            Ok(path) => {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("report.json");
                self.current_tagline = format!(
                    "Exported JSON report to {name} ({} findings, no raw secrets).",
                    summary.findings.len()
                );
            }
            Err(e) => {
                tracing::warn!("JSON report export failed: {e}");
                self.current_tagline = format!("Export failed: {e}");
            }
        }
    }

    fn copy_selected_fingerprint(&mut self) {
        let Some(finding) = self.selected_finding() else {
            self.current_tagline = "No finding selected.".to_owned();
            return;
        };
        let fp = finding.fingerprint_hex();
        match arboard::Clipboard::new() {
            Ok(mut cb) => match cb.set_text(fp.clone()) {
                Ok(()) => self.current_tagline = format!("Copied [{fp}]."),
                Err(e) => {
                    tracing::warn!("clipboard set_text failed: {e}");
                    self.current_tagline = "Clipboard unavailable.".to_owned();
                }
            },
            Err(e) => {
                tracing::warn!("clipboard init failed: {e}");
                self.current_tagline = "Clipboard unavailable.".to_owned();
            }
        }
    }

    /// Capture the current selection's file path and the count of findings
    /// in that same file (the redactor operates per-file, matching the
    /// existing Redact-screen semantics), then arm the inline `R` prompt.
    ///
    /// Refuses with a tagline when the selected finding looks historical —
    /// either an empty `byte_range` (start == end) or an empty `matched_raw`.
    /// Both signal a row reconstructed from the SQLite store rather than a
    /// live scan, and the redactor would either no-op or write an empty
    /// replacement that corrupts the source file. The user is steered to
    /// re-run the scan instead.
    /// `i` on a Results row: offer to ignore the finding's project folder or
    /// just its file. Nothing is written until the user picks a scope.
    fn begin_results_ignore_prompt(&mut self) {
        let Some(finding) = self.selected_finding() else {
            self.current_tagline = "No finding selected.".to_owned();
            return;
        };
        let file = finding.turn_id.0.as_ref().clone();
        let folder = ignore_folder_for(&file);
        self.results_ignore_prompt = Some(ResultsIgnorePrompt { file, folder });
    }

    /// Persist the chosen ignore pattern to the global config and drop every
    /// finding it covers from the current results so the effect is instant;
    /// the next scan skips those files entirely.
    fn execute_results_ignore(&mut self, whole_folder: bool) {
        let Some(prompt) = self.results_ignore_prompt.take() else {
            return;
        };
        let pattern = if whole_folder {
            ignore_pattern_for_folder(&prompt.folder)
        } else {
            prompt.file.display().to_string()
        };
        match sanitai_core::config::add_ignore_pattern(&pattern) {
            Ok((path, added)) => {
                if added {
                    self.ignore_patterns.push(pattern.clone());
                }
                let matcher =
                    sanitai_core::config::IgnoreMatcher::new(std::slice::from_ref(&pattern));
                let removed = self
                    .last_scan
                    .as_mut()
                    .map(|s| {
                        let before = s.findings.len();
                        s.findings
                            .retain(|f| !matcher.is_ignored(f.turn_id.0.as_ref()));
                        before - s.findings.len()
                    })
                    .unwrap_or(0);
                self.results_scroll = 0;
                let target = if whole_folder {
                    &prompt.folder
                } else {
                    &prompt.file
                };
                let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                self.current_tagline = format!(
                    "Ignoring {name} \u{2014} {removed} finding(s) removed; saved to {}.",
                    path.display()
                );
            }
            Err(e) => {
                self.current_tagline = format!("Could not save ignore pattern: {e}");
            }
        }
    }

    fn begin_results_redact_prompt(&mut self) {
        let Some(finding) = self.selected_finding() else {
            self.current_tagline = "No finding selected.".to_owned();
            return;
        };
        if finding.byte_range.start == finding.byte_range.end || finding.matched_raw.is_empty() {
            self.current_tagline =
                "Cannot redact historical scan \u{2014} re-run to redact.".to_owned();
            return;
        }
        let file = finding.turn_id.0.as_ref().clone();
        let finding_count = self
            .last_scan
            .as_ref()
            .map(|s| {
                s.findings
                    .iter()
                    .filter(|f| {
                        f.turn_id.0.as_ref() == &file
                            && !f.matched_raw.is_empty()
                            && !self.suppressions.is_suppressed(&f.fingerprint_hex())
                    })
                    .count()
            })
            .unwrap_or(0);
        if finding_count == 0 {
            self.current_tagline =
                "All findings in that file are suppressed \u{2014} nothing to redact.".to_owned();
            return;
        }
        self.results_redact_prompt = Some(ResultsRedactPrompt {
            file,
            finding_count,
        });
    }

    /// Run format-safe `sanitai_redactor::redact_file` on the prompted file using
    /// `app_settings.redact_mode`, excluding suppressed findings, and writing
    /// `<file>.sanitized`.
    fn execute_results_redact(&mut self) {
        let Some(prompt) = self.results_redact_prompt.take() else {
            return;
        };
        let Some(ref summary) = self.last_scan else {
            self.current_tagline = "No scan loaded.".to_owned();
            return;
        };

        let file_findings: Vec<sanitai_core::finding::Finding> = summary
            .findings
            .iter()
            .filter(|f| {
                f.turn_id.0.as_ref() == &prompt.file
                    && !f.matched_raw.is_empty()
                    && !self.suppressions.is_suppressed(&f.fingerprint_hex())
            })
            .cloned()
            .collect();

        if file_findings.is_empty() {
            self.current_tagline = "No active findings in that file to redact.".to_owned();
            return;
        }

        let mut out_path = prompt.file.as_os_str().to_owned();
        out_path.push(".sanitized");
        let out_path = PathBuf::from(out_path);

        let mut redactor = sanitai_redactor::Redactor::new(self.app_settings.redact_mode);
        match sanitai_redactor::redact_file(&prompt.file, &out_path, &file_findings, &mut redactor)
        {
            Ok(report) => {
                let basename = out_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("output");
                let n = report.replacements;
                self.current_tagline = format!(
                    "Wrote {} redaction{} to {}.",
                    n,
                    if n == 1 { "" } else { "s" },
                    basename
                );
            }
            Err(e) => {
                tracing::warn!(path = %prompt.file.display(), "redact_file failed: {e}");
                self.current_tagline = format_redact_error(&e);
            }
        }
    }

    fn activate_selected(&mut self) {
        match self.menu.selected_item() {
            Some(MenuItem::Scan) => {
                self.start_scan(None);
            }
            Some(MenuItem::ScanPath) => {
                self.menu.begin_path_input();
            }
            Some(MenuItem::Results) => {
                if let Some(ref s) = self.last_scan {
                    self.results_detail_open = !s.findings.is_empty();
                    self.results_detail_scroll = 0;
                    self.state = AppState::Results;
                } else {
                    self.current_tagline = "Run a scan first.".to_owned();
                }
            }
            Some(MenuItem::Scrub) => {
                let findings = self
                    .last_scan
                    .as_ref()
                    .map(|s| {
                        s.findings
                            .iter()
                            .filter(|f| !self.suppressions.is_suppressed(&f.fingerprint_hex()))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                self.redact_screen = Some(RedactScreen::with_mode(
                    findings,
                    self.app_settings.redact_mode,
                ));
                self.state = AppState::Redact;
            }
            Some(MenuItem::Settings) => {
                self.settings_screen = SettingsScreen::with_config(
                    self.app_settings.clone(),
                    self.ignore_patterns.clone(),
                    self.enabled_detectors.clone(),
                    self.disabled_detectors.clone(),
                );
                self.state = AppState::Settings;
            }
            Some(MenuItem::Help) => {
                self.help_scroll = 0;
                self.show_help = true;
            }
            Some(MenuItem::Report) => {
                self.export_json_report();
            }
            Some(MenuItem::Quit) => {
                self.should_quit = true;
            }
            _ => {}
        }
    }

    /// Called once the worker has emitted its terminal `Done` event. Updates
    /// tagline and footer label in RAM (never persists scan results to disk)
    /// and transitions to the Results screen.
    fn finalize_scan(&mut self, summary: ScanSummary) {
        let total = summary.findings_high + summary.findings_medium + summary.findings_low;
        if summary.cancelled {
            self.current_tagline = "Scan cancelled.".to_owned();
            self.last_scan_label = Some(format!(
                "Cancelled at {} files \u{00b7} {}ms",
                summary.total_files, summary.duration_ms
            ));
        } else if total == 0 {
            self.current_tagline = "Clean. Sleep well.".to_owned();
            self.last_scan_label = Some(format_last_scan_label(
                0,
                0,
                0,
                summary.duration_ms,
                Some(summary.total_files),
            ));
        } else {
            self.current_tagline = format!("Found {}. Look at this.", total);
            self.last_scan_label = Some(format_last_scan_label(
                summary.findings_high,
                summary.findings_medium,
                summary.findings_low,
                summary.duration_ms,
                Some(summary.total_files),
            ));
        }

        let has_findings = !summary.findings.is_empty();
        self.filter.provider_filter = None;
        self.results_scroll = 0;
        self.results_detail_open = has_findings;
        self.results_detail_scroll = 0;
        self.last_scan = Some(summary);
        self.menu.set_has_results(true);
        self.scan_progress = None;
        self.state = AppState::Results;
    }
}

/// Best-effort filename extraction. Used only for the "Opened in <name>"
/// tagline — never for path resolution — so it tolerates any input shape.
fn basename(s: &str) -> String {
    std::path::Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(s)
        .to_owned()
}

/// Render the inline `R` confirmation prompt at the bottom of the Results
/// body. One row, painted with `COLOR_WARN` so it visually stands out
/// against the rest of the screen. Falls back gracefully if the body area
/// is too narrow or has zero height.
fn render_results_redact_prompt(area: Rect, buf: &mut Buffer, prompt: &ResultsRedactPrompt) {
    if area.height == 0 {
        return;
    }
    let row = area.bottom().saturating_sub(1);
    // Wipe the row so any prior content (e.g. the widget's own help line)
    // doesn't bleed through.
    buf.set_style(
        Rect {
            x: area.left(),
            y: row,
            width: area.width,
            height: 1,
        },
        Style::default().bg(COLOR_BG),
    );

    let basename = prompt
        .file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("?");
    let plural = if prompt.finding_count == 1 { "" } else { "s" };
    let text = format!(
        "  Redact {} finding{} in {}? [y/n]",
        prompt.finding_count, plural, basename
    );
    buf.set_string(
        area.left(),
        row,
        clip_str(&text, area.width as usize),
        Style::default().fg(COLOR_WARN).add_modifier(Modifier::BOLD),
    );
}

fn render_results_ignore_prompt(area: Rect, buf: &mut Buffer, prompt: &ResultsIgnorePrompt) {
    if area.height == 0 {
        return;
    }
    let row = area.bottom().saturating_sub(1);
    buf.set_style(
        Rect {
            x: area.left(),
            y: row,
            width: area.width,
            height: 1,
        },
        Style::default().bg(COLOR_BG),
    );
    let name = |p: &PathBuf| {
        p.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_owned()
    };
    let text = format!(
        "  Ignore in future scans:  [p] project folder {}   [f] this file {}   [Esc] cancel",
        name(&prompt.folder),
        name(&prompt.file)
    );
    buf.set_string(
        area.left(),
        row,
        clip_str(&text, area.width as usize),
        Style::default().fg(COLOR_WARN).add_modifier(Modifier::BOLD),
    );
}

/// Render the Menu screen's bottom footer bar (never rendered on sub-screens,
/// which each draw their own dedicated footer).
fn render_footer(area: Rect, buf: &mut Buffer, last_scan: Option<&str>) {
    buf.set_style(area, Style::default().bg(COLOR_BG).fg(COLOR_MUTED));
    if area.height == 0 || area.width == 0 {
        return;
    }

    let hints =
        "  \u{2191}\u{2193}/jk navigate \u{2502} Enter select \u{2502} p path \u{2502} ? help \u{2502} q quit";
    let hints_clipped = clip_str(hints, area.width as usize);
    buf.set_string(
        area.left(),
        area.top(),
        hints_clipped,
        Style::default().fg(COLOR_MUTED),
    );

    if let Some(label) = last_scan {
        let label_w = display_width(label) as u16;
        let hints_w = display_width(hints_clipped) as u16;
        if label_w.saturating_add(hints_w).saturating_add(4) < area.width {
            let x = area.right().saturating_sub(label_w + 1);
            buf.set_string(x, area.top(), label, Style::default().fg(COLOR_FOCUS));
        }
    }
}

/// Live scan progress body — gauge, file/byte counters, rolling throughput,
/// EWMA-based ETA, and a scrolling tail of the most recently scanned files.
/// Reads only `ScanProgress` state; the worker thread populates that via
/// `drain()` on each render tick.
fn render_scanning_body(area: Rect, buf: &mut Buffer, progress: &ScanProgress) {
    buf.set_style(area, Style::default().bg(COLOR_BG));

    if area.height == 0 {
        return;
    }

    let left = area.left().saturating_add(2);
    let mut y = area.top().saturating_add(1);

    // Title.
    let title = if progress.cancel_requested {
        "  Cancelling\u{2026}"
    } else if !progress.plan_received {
        "  Discovering conversation files\u{2026}"
    } else {
        "  Scanning conversation histories"
    };
    buf.set_string(
        left,
        y,
        title,
        Style::default()
            .fg(COLOR_FOCUS)
            .add_modifier(Modifier::BOLD),
    );
    y = y.saturating_add(2);

    // Progress bar.
    let bar_width: u16 = area.width.saturating_sub(8).min(60);
    let pct = progress.fraction();
    let filled = ((bar_width as f64) * pct).round() as u16;
    let mut bar = String::with_capacity(bar_width as usize);
    for i in 0..bar_width {
        bar.push(if i < filled { '\u{2588}' } else { '\u{2591}' });
    }
    buf.set_string(left, y, &bar, Style::default().fg(COLOR_FOCUS));
    let pct_label = format!("  {:>3}%", (pct * 100.0).round() as u32);
    buf.set_string(
        left.saturating_add(bar_width),
        y,
        &pct_label,
        Style::default().fg(COLOR_FG).add_modifier(Modifier::BOLD),
    );
    y = y.saturating_add(2);

    // Counters.
    let counters = format!(
        "  {processed_files}/{total_files} files \u{00b7} {processed_b} / {total_b} \u{00b7} {findings} findings",
        processed_files = progress.processed_files,
        total_files = progress.total_files,
        processed_b = format_bytes(progress.processed_bytes),
        total_b = format_bytes(progress.total_bytes),
        findings = progress.findings_count,
    );
    buf.set_string(left, y, &counters, Style::default().fg(COLOR_FG));
    y = y.saturating_add(1);

    // Throughput + ETA.
    let bps = progress.bytes_per_sec().unwrap_or(0.0);
    let fps = progress.files_per_sec().unwrap_or(0.0);
    let eta = match progress.eta_seconds() {
        Some(_) if progress.cancel_requested => "\u{2014}".to_owned(),
        Some(s) => format_eta(s),
        None => "calculating\u{2026}".to_owned(),
    };
    let elapsed = format_eta(progress.started_at.elapsed().as_secs());
    let throughput_line = format!(
        "  {bps}/s \u{00b7} {fps:.1} files/s \u{00b7} elapsed {elapsed} \u{00b7} ETA {eta}",
        bps = format_bytes(bps as u64),
    );
    buf.set_string(left, y, &throughput_line, Style::default().fg(COLOR_MUTED));
    y = y.saturating_add(2);

    // Recent files panel.
    buf.set_string(
        left,
        y,
        "  Recent files",
        Style::default()
            .fg(COLOR_FOCUS)
            .add_modifier(Modifier::BOLD),
    );
    y = y.saturating_add(1);
    let sep = "\u{2500}".repeat(area.width.saturating_sub(4) as usize);
    buf.set_string(left, y, &sep, Style::default().fg(COLOR_MUTED));
    y = y.saturating_add(1);

    let max_rows = area.bottom().saturating_sub(y).saturating_sub(2);
    for (i, entry) in progress
        .tail
        .iter()
        .rev()
        .take(max_rows as usize)
        .enumerate()
    {
        let row_y = y.saturating_add(i as u16);
        let row = format_tail_row(entry, area.width.saturating_sub(4));
        let style = if entry.skipped {
            Style::default().fg(COLOR_MUTED)
        } else if entry.findings > 0 {
            Style::default().fg(COLOR_WARN)
        } else {
            Style::default().fg(COLOR_SAFE)
        };
        buf.set_string(left, row_y, &row, style);
    }

    // Cancel hint at the bottom of the body.
    let footer_y = area.bottom().saturating_sub(1);
    buf.set_string(
        left,
        footer_y,
        "  q / Esc to cancel",
        Style::default().fg(COLOR_MUTED),
    );
}

fn format_bytes(b: u64) -> String {
    const KB: u64 = 1_000;
    const MB: u64 = 1_000_000;
    const GB: u64 = 1_000_000_000;
    if b >= GB {
        format!("{:.2} GB", b as f64 / GB as f64)
    } else if b >= MB {
        format!("{:.1} MB", b as f64 / MB as f64)
    } else if b >= KB {
        format!("{:.1} KB", b as f64 / KB as f64)
    } else {
        format!("{} B", b)
    }
}

fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

fn format_tail_row(entry: &FileTailEntry, width: u16) -> String {
    let prefix = if entry.skipped {
        "  \u{00b7} "
    } else if entry.findings > 0 {
        "  \u{2716} "
    } else {
        "  \u{2713} "
    };
    let size = format_bytes(entry.size);
    let suffix = if entry.skipped {
        format!("[{}, skipped]", size)
    } else if entry.findings > 0 {
        format!(
            "[{}, {} finding{}]",
            size,
            entry.findings,
            if entry.findings == 1 { "" } else { "s" }
        )
    } else {
        format!("[{}, clean]", size)
    };
    let max_name =
        (width as usize).saturating_sub(prefix.chars().count() + suffix.chars().count() + 2);
    let name: String = if entry.name.chars().count() > max_name {
        let truncated: String = entry
            .name
            .chars()
            .take(max_name.saturating_sub(1))
            .collect();
        format!("{}\u{2026}", truncated)
    } else {
        entry.name.clone()
    };
    format!("{prefix}{name}  {suffix}")
}

/// Install a panic hook that restores the terminal before printing the panic.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        default_hook(info);
    }));
}

/// Public entry point called from sanitai-cli (`sanitai tui`).
pub fn run() -> Result<()> {
    run_with_paths(Vec::new())
}

/// Public entry point that immediately launches a custom-path scan when
/// `initial_paths` is non-empty (`sanitai tui [PATH...]`).
pub fn run_with_paths(initial_paths: Vec<PathBuf>) -> Result<()> {
    install_panic_hook();

    let sandbox = sanitai_sandbox::create_sandbox();
    if let Err(e) = sandbox.apply_permissive() {
        tracing::warn!("TUI sandbox (permissive) failed, continuing without: {e}");
    }

    let mut app = App::new();
    if !initial_paths.is_empty() {
        app.start_scan(Some(initial_paths));
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

fn run_loop(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, app: &mut App) -> Result<()> {
    loop {
        if app.state == AppState::Scanning {
            if let Some(ref mut sp) = app.scan_progress {
                if let Some(summary) = sp.drain() {
                    app.finalize_scan(summary);
                }
            }
        }

        let mood = app.mascot_mood();

        terminal.draw(|frame| {
            let area = frame.area();
            let buf = frame.buffer_mut();

            buf.set_style(area, Style::default().bg(COLOR_BG));

            match app.state {
                AppState::Menu => {
                    let (banner_area, body_area, footer_area) = main_layout(area);
                    app.banner
                        .render_with_mood(banner_area, buf, &app.current_tagline, mood);
                    app.menu.render(body_area, buf);
                    render_footer(footer_area, buf, app.last_scan_label.as_deref());
                }

                AppState::Results => {
                    let (banner_area, body_area) = subscreen_layout(area);
                    app.banner
                        .render_with_mood(banner_area, buf, &app.current_tagline, mood);
                    if let Some(ref summary) = app.last_scan {
                        let widget = ResultsWidget {
                            summary,
                            scroll: app.results_scroll,
                            filter: Some(&app.filter),
                            suppressions: &app.suppressions,
                            detail_open: app.results_detail_open,
                            detail_scroll: app.results_detail_scroll,
                            reveal_secrets: app.app_settings.reveal_secrets,
                        };
                        (&widget).render(body_area, buf);
                    }
                    if let Some(ref prompt) = app.results_redact_prompt {
                        render_results_redact_prompt(body_area, buf, prompt);
                    }
                    if let Some(ref prompt) = app.results_ignore_prompt {
                        render_results_ignore_prompt(body_area, buf, prompt);
                    }
                }

                AppState::Settings => {
                    let (banner_area, body_area) = subscreen_layout(area);
                    app.banner
                        .render_with_mood(banner_area, buf, &app.current_tagline, mood);
                    app.settings_screen.render(body_area, buf);
                }

                AppState::Redact => {
                    let (banner_area, body_area) = subscreen_layout(area);
                    app.banner
                        .render_with_mood(banner_area, buf, &app.current_tagline, mood);
                    if let Some(ref mut rs) = app.redact_screen {
                        rs.render(body_area, buf);
                    }
                }

                AppState::Scanning => {
                    let (banner_area, body_area) = subscreen_layout(area);
                    app.banner
                        .render_with_mood(banner_area, buf, &app.current_tagline, mood);
                    if let Some(ref sp) = app.scan_progress {
                        render_scanning_body(body_area, buf, sp);
                    }
                }
            }

            if app.show_help {
                let overlay = HelpOverlay {
                    scroll: app.help_scroll,
                };
                (&overlay).render(area, buf);
            }
        })?;

        let poll_ms = if app.state == AppState::Scanning {
            33
        } else {
            100
        };
        if event::poll(Duration::from_millis(poll_ms))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key.code);
                }
            }
        }

        // Terminal editor handoff (vim/nvim/nano/helix/emacs): cleanly suspend
        // TUI mode, run synchronously inheriting stdio, then restore and force
        // a full redraw.
        if let Some(argv) = app.pending_terminal_editor.take() {
            let display_bin = argv.first().cloned().unwrap_or_default();
            disable_raw_mode()?;
            execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
            terminal.show_cursor()?;

            let run_res = open_in_editor::run_terminal_editor(&argv);

            execute!(terminal.backend_mut(), EnterAlternateScreen)?;
            enable_raw_mode()?;
            terminal.clear()?;

            match run_res {
                Ok(_) => {
                    app.current_tagline = format!("Closed {}.", basename(&display_bin));
                }
                Err(e) => {
                    tracing::warn!("terminal editor failed: {e}");
                    app.current_tagline =
                        format!("Could not launch {}: {e}", basename(&display_bin));
                }
            }
        }

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod filter_tests {
    use super::ResultsFilter;
    use sanitai_core::finding::{Confidence, ContextClass, Finding, SpanKind, TransformChain};
    use sanitai_core::traits::Category;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn sample_finding() -> Finding {
        let path = PathBuf::from("/tmp/x");
        let fingerprint =
            sanitai_core::finding::compute_fingerprint(b"abcd", "test_rule", &path, 0);
        Finding {
            turn_id: (Arc::new(path), 0),
            detector_id: "test_rule",
            byte_range: 0..4,
            matched_raw: "abcd".to_owned(),
            transform: TransformChain::default(),
            confidence: Confidence::Medium,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Secret,
            entropy_score: 2.0,
            context_class: ContextClass::Unclassified,
            fingerprint,
            line_in_file: None,
            excerpt: String::new(),
        }
    }

    #[test]
    fn results_filter_hides_educational_by_default() {
        let mut f1 = sample_finding();
        f1.context_class = ContextClass::RealPaste;
        let mut f2 = sample_finding();
        f2.context_class = ContextClass::Educational;

        let filter = ResultsFilter::default();
        assert!(
            filter.matches(&f1),
            "RealPaste should be visible by default"
        );
        assert!(
            !filter.matches(&f2),
            "Educational should be hidden by default"
        );
    }

    #[test]
    fn results_filter_hides_documentation_quote_by_default() {
        let mut f = sample_finding();
        f.context_class = ContextClass::DocumentationQuote;
        let filter = ResultsFilter::default();
        assert!(!filter.matches(&f));
    }

    #[test]
    fn results_filter_show_all_shows_educational() {
        let mut f = sample_finding();
        f.context_class = ContextClass::Educational;
        let filter = ResultsFilter {
            show_all_context: true,
            ..Default::default()
        };
        assert!(
            filter.matches(&f),
            "Educational should be visible with show_all_context"
        );
    }

    #[test]
    fn results_filter_confidence_gate() {
        let mut f = sample_finding();
        f.confidence = Confidence::Low;

        let filter = ResultsFilter {
            show_all_context: true,
            min_confidence: Some(Confidence::Medium),
            show_every_occurrence: false,
            provider_filter: None,
        };
        assert!(
            !filter.matches(&f),
            "Low confidence should be hidden when min is Medium"
        );

        let filter2 = ResultsFilter {
            show_all_context: true,
            min_confidence: Some(Confidence::Low),
            show_every_occurrence: false,
            provider_filter: None,
        };
        assert!(
            filter2.matches(&f),
            "Low confidence should be visible when min is Low"
        );
    }

    /// `i` offers the Claude Code *project* directory for transcripts under
    /// `~/.claude/projects`, and the parent directory for anything else.
    #[test]
    fn ignore_folder_is_project_dir_for_claude_code_else_parent() {
        use crate::app::{ignore_folder_for, ignore_pattern_for_folder};
        let home = dirs_next::home_dir().expect("home dir");
        let projects = home.join(".claude").join("projects");
        let file = projects
            .join("-Users-me-Documents-git-sanitai")
            .join("session")
            .join("subagents")
            .join("agent-1.jsonl");
        assert_eq!(
            ignore_folder_for(&file),
            projects.join("-Users-me-Documents-git-sanitai")
        );
        assert_eq!(
            ignore_pattern_for_folder(&projects.join("-Users-me-Documents-git-sanitai")),
            format!(
                "{}/*",
                projects.join("-Users-me-Documents-git-sanitai").display()
            )
        );
        let other = std::path::Path::new(
            "/Users/me/Library/Application Support/Cursor/User/workspaceStorage/abc/state.vscdb",
        );
        assert_eq!(
            ignore_folder_for(other),
            std::path::PathBuf::from(
                "/Users/me/Library/Application Support/Cursor/User/workspaceStorage/abc"
            )
        );
        // The pattern produced for a folder matches files beneath it and
        // nothing beside it.
        let m = sanitai_core::config::IgnoreMatcher::new(&[ignore_pattern_for_folder(
            &projects.join("-Users-me-Documents-git-sanitai"),
        )]);
        assert!(m.is_ignored(&file));
        assert!(!m.is_ignored(
            &projects
                .join("-Users-me-Documents-git-other")
                .join("s.jsonl")
        ));
    }

    /// One secret echoed across three turns and two files is one row when
    /// grouped (with the occurrence count), three rows when ungrouped.
    #[test]
    fn results_groups_repeated_secret_into_one_row() {
        let mk = |file: &str, turn: usize, raw: &str| {
            let path = std::path::PathBuf::from(file);
            let fingerprint = sanitai_core::finding::compute_fingerprint(
                raw.as_bytes(),
                "postgres_url",
                &path,
                turn,
            );
            let mut f = sample_finding();
            f.turn_id = (std::sync::Arc::new(path), turn);
            f.detector_id = "postgres_url";
            f.matched_raw = raw.to_owned();
            f.fingerprint = fingerprint;
            f
        };
        let summary = crate::scan_runner::ScanSummary {
            scan_id: "t".to_owned(),
            started_at_ns: 0,
            total_files: 2,
            total_turns: 3,
            findings_high: 4,
            findings_medium: 0,
            findings_low: 0,
            duration_ms: 0,
            paths: vec![],
            findings: vec![
                mk("/a.jsonl", 1, "postgres://u:p@h/db"),
                mk("/a.jsonl", 2, "postgres://u:p@h/db"),
                mk("/b.jsonl", 3, "postgres://u:p@h/db"),
                mk("/b.jsonl", 4, "postgres://other:pw@h/db"),
            ],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: std::collections::HashMap::new(),
            vault_labels: std::collections::HashMap::new(),
        };
        let grouped = ResultsFilter::default();
        let rows = crate::results::visible_groups(&summary, Some(&grouped));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].count(), 3);
        assert_eq!(rows[0].file_count(), 2);
        assert_eq!(rows[1].count(), 1);

        let flat = ResultsFilter {
            show_every_occurrence: true,
            ..ResultsFilter::default()
        };
        let rows = crate::results::visible_groups(&summary, Some(&flat));
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|g| g.count() == 1));
    }
}

#[cfg(test)]
mod results_redact_tests {
    //! Tests for the R-from-Results inline confirmation flow.
    //!
    //! These tests construct an `App` directly via struct-literal so they
    //! sidestep `App::new()` (which would touch the user's real history
    //! store). The cost is a verbose setup helper; the benefit is that
    //! every test runs hermetically against a tempdir source file.
    //!
    //! We verify three things end-to-end:
    //! 1. Pressing `R` on Results lands the app in the redact-confirm
    //!    sub-state with the correct file + finding count captured.
    //! 2. Pressing `y` runs the configured `RedactMode` against the file
    //!    (we check the on-disk output for mode-specific markers).
    //! 3. Pressing `n` cancels without writing.
    use super::*;
    use crossterm::event::KeyCode;
    use sanitai_core::config::RedactMode;
    use sanitai_core::finding::{Confidence, ContextClass, Finding, SpanKind, TransformChain};
    use sanitai_core::traits::Category;
    use std::sync::Arc;

    /// Build a minimal `Finding` whose byte_range points at a substring
    /// in `content`. Caller-supplied `start..end` must be on char
    /// boundaries; we trust the test author here.
    fn finding_in(path: &std::path::Path, content: &str, needle: &str) -> Finding {
        let start = content.find(needle).expect("needle in content");
        let end = start + needle.len();
        let arc = Arc::new(path.to_path_buf());
        let fingerprint =
            sanitai_core::finding::compute_fingerprint(needle.as_bytes(), "test_rule", path, 0);
        Finding {
            turn_id: (arc, 0),
            detector_id: "test_rule",
            byte_range: start..end,
            matched_raw: needle.to_owned(),
            transform: TransformChain::default(),
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Secret,
            entropy_score: 0.0,
            context_class: ContextClass::Unclassified,
            fingerprint,
            line_in_file: None,
            excerpt: String::new(),
        }
    }

    /// Construct an `App` with hand-populated state, bypassing `App::new()`.
    /// Returns the App configured for `AppState::Results` with one finding
    /// pointing at `source_path`. The corresponding ScanSummary is stored
    /// so `selected_finding()` returns the test's finding.
    fn app_with_results(
        source_path: &std::path::Path,
        content: &str,
        needle: &str,
        redact_mode: RedactMode,
    ) -> App {
        let settings = AppSettings {
            redact_mode,
            ..AppSettings::default()
        };
        let settings_screen = SettingsScreen::new(settings.clone());

        let f = finding_in(source_path, content, needle);

        let summary = ScanSummary {
            scan_id: "test".to_owned(),
            started_at_ns: 0,
            total_files: 1,
            total_turns: 1,
            findings_high: 1,
            findings_medium: 0,
            findings_low: 0,
            duration_ms: 1,
            paths: vec![source_path.to_path_buf()],
            findings: vec![f],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: std::collections::HashMap::new(),
            vault_labels: std::collections::HashMap::new(),
        };

        App {
            menu: Menu::new(),
            state: AppState::Results,
            current_tagline: String::new(),
            banner: Banner::new(),
            last_scan: Some(summary),
            last_scan_label: None,
            should_quit: false,
            results_scroll: 0,
            results_detail_open: false,
            results_detail_scroll: 0,
            results_redact_prompt: None,
            results_ignore_prompt: None,
            ignore_patterns: Vec::new(),
            enabled_detectors: Vec::new(),
            disabled_detectors: Vec::new(),
            settings_screen,
            redact_screen: None,
            scan_progress: None,
            show_help: false,
            help_scroll: 0,
            app_settings: settings,
            filter: ResultsFilter::default(),
            suppressions: Suppressions::default(),
            pending_terminal_editor: None,
        }
    }

    /// Pressing `R` on the Results screen arms the inline prompt with
    /// the selected finding's file and the count of findings in that
    /// file.
    #[test]
    fn shift_r_lands_in_confirm_sub_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conv.jsonl");
        std::fs::write(&path, "secret: AKIAFAKE12345EXAMPLE\n").unwrap();
        let mut app = app_with_results(
            &path,
            "secret: AKIAFAKE12345EXAMPLE\n",
            "AKIAFAKE12345EXAMPLE",
            RedactMode::Mask,
        );

        assert!(app.results_redact_prompt.is_none(), "no prompt before R");
        app.handle_key(KeyCode::Char('R'));
        let prompt = app
            .results_redact_prompt
            .as_ref()
            .expect("R should arm the inline prompt");
        assert_eq!(prompt.file, path);
        assert_eq!(prompt.finding_count, 1);
    }

    /// Pressing `y` while the prompt is up runs the redactor with the
    /// configured mode and writes `<file>.sanitized`. We use Mask here
    /// because its replacement is a fixed string (`[REDACTED]`) that's
    /// trivial to assert.
    #[test]
    fn y_runs_redactor_with_configured_mode_mask() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conv.jsonl");
        let content = "key=AKIAFAKE12345EXAMPLE end\n";
        std::fs::write(&path, content).unwrap();
        let mut app = app_with_results(&path, content, "AKIAFAKE12345EXAMPLE", RedactMode::Mask);

        app.handle_key(KeyCode::Char('R'));
        app.handle_key(KeyCode::Char('y'));

        // Prompt should be cleared; output file should exist with the
        // mask replacement applied.
        assert!(app.results_redact_prompt.is_none(), "y clears the prompt");
        let out_path = path.with_extension("jsonl.sanitized");
        let written = std::fs::read_to_string(&out_path).expect("output written");
        assert_eq!(written, "key=[REDACTED] end\n");
        assert!(
            app.current_tagline.contains("Wrote 1 redaction"),
            "tagline should announce the redaction; got: {}",
            app.current_tagline
        );
    }

    /// Pressing `y` with `RedactMode::VaultRef` produces the
    /// vault-style placeholder. Proves the `app_settings.redact_mode`
    /// value is the one actually plumbed to `Redactor::new` rather
    /// than a hard-coded default.
    #[test]
    fn y_runs_redactor_with_configured_mode_vaultref() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conv.jsonl");
        let content = "key=AKIAFAKE12345EXAMPLE end\n";
        std::fs::write(&path, content).unwrap();
        let mut app =
            app_with_results(&path, content, "AKIAFAKE12345EXAMPLE", RedactMode::VaultRef);

        app.handle_key(KeyCode::Char('R'));
        app.handle_key(KeyCode::Char('y'));

        let out_path = path.with_extension("jsonl.sanitized");
        let written = std::fs::read_to_string(&out_path).expect("output written");
        assert!(
            written.contains("${VAULT:test_rule_1}"),
            "expected VaultRef placeholder; got: {written:?}"
        );
    }

    /// Pressing `n` while the prompt is up cancels — no file is written
    /// and the prompt is cleared.
    #[test]
    fn n_cancels_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conv.jsonl");
        let content = "key=AKIAFAKE12345EXAMPLE end\n";
        std::fs::write(&path, content).unwrap();
        let mut app = app_with_results(&path, content, "AKIAFAKE12345EXAMPLE", RedactMode::Mask);

        app.handle_key(KeyCode::Char('R'));
        assert!(app.results_redact_prompt.is_some());
        app.handle_key(KeyCode::Char('n'));

        assert!(app.results_redact_prompt.is_none(), "n clears the prompt");
        let out_path = path.with_extension("jsonl.sanitized");
        assert!(!out_path.exists(), "n must not write the .sanitized output");
    }

    /// While the prompt is up, navigation keys (jk, Tab, etc.) must not
    /// act on the underlying Results view. The prompt absorbs everything
    /// except y/n/Esc.
    #[test]
    fn prompt_absorbs_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("conv.jsonl");
        std::fs::write(&path, "k\n").unwrap();
        let mut app = app_with_results(&path, "k\n", "k", RedactMode::Mask);

        app.handle_key(KeyCode::Char('R'));
        let scroll_before = app.results_scroll;
        app.handle_key(KeyCode::Char('j')); // would normally scroll
        app.handle_key(KeyCode::Tab); // would normally toggle filter
                                      // Prompt must still be up; scroll and filter must be unchanged.
        assert!(app.results_redact_prompt.is_some());
        assert_eq!(app.results_scroll, scroll_before);
        assert!(!app.filter.show_all_context);
    }
}

#[cfg(test)]
mod group_tests {
    //! Headless tests for the grouped Results view: `g` toggles one row
    //! per secret / per occurrence, `j`/`k` are bounded by the visible
    //! rows, and `f` on a grouped row suppresses every occurrence.
    use super::*;
    use crossterm::event::KeyCode;
    use sanitai_core::finding::{Confidence, ContextClass, Finding, SpanKind, TransformChain};
    use sanitai_core::traits::Category;
    use std::sync::Arc;

    fn mk(file: &str, turn: usize, raw: &str, conf: Confidence) -> Finding {
        let path = std::path::PathBuf::from(file);
        let fingerprint =
            sanitai_core::finding::compute_fingerprint(raw.as_bytes(), "postgres_url", &path, turn);
        Finding {
            turn_id: (Arc::new(path), turn),
            detector_id: "postgres_url",
            byte_range: 0..raw.len(),
            matched_raw: raw.to_owned(),
            transform: TransformChain::default(),
            confidence: conf,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Credential,
            entropy_score: 4.0,
            context_class: ContextClass::RealPaste,
            fingerprint,
            line_in_file: Some(turn as u32 + 1),
            excerpt: String::new(),
        }
    }

    /// Three sightings of one secret (two files) plus one distinct secret:
    /// 2 grouped rows, 4 ungrouped rows.
    fn app_with_grouped_results() -> App {
        let settings = AppSettings::default();
        let settings_screen = SettingsScreen::new(settings.clone());
        let summary = ScanSummary {
            scan_id: "grp".to_owned(),
            started_at_ns: 0,
            total_files: 2,
            total_turns: 4,
            findings_high: 3,
            findings_medium: 1,
            findings_low: 0,
            duration_ms: 1,
            paths: vec![],
            findings: vec![
                mk("/a.jsonl", 0, "postgres://u:p@h/db", Confidence::High),
                mk("/a.jsonl", 1, "postgres://u:p@h/db", Confidence::High),
                mk("/b.jsonl", 2, "postgres://u:p@h/db", Confidence::High),
                mk("/b.jsonl", 3, "postgres://o:x@h/db", Confidence::Medium),
            ],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: std::collections::HashMap::new(),
            vault_labels: std::collections::HashMap::new(),
        };
        App {
            menu: Menu::new(),
            state: AppState::Results,
            current_tagline: String::new(),
            banner: Banner::new(),
            last_scan: Some(summary),
            last_scan_label: None,
            should_quit: false,
            results_scroll: 0,
            results_detail_open: false,
            results_detail_scroll: 0,
            results_redact_prompt: None,
            results_ignore_prompt: None,
            ignore_patterns: Vec::new(),
            enabled_detectors: Vec::new(),
            disabled_detectors: Vec::new(),
            settings_screen,
            redact_screen: None,
            scan_progress: None,
            show_help: false,
            help_scroll: 0,
            app_settings: settings,
            filter: ResultsFilter::default(),
            suppressions: Suppressions::default(),
            pending_terminal_editor: None,
        }
    }

    #[test]
    fn j_is_bounded_by_visible_rows_and_g_resets_cursor() {
        let mut app = app_with_grouped_results();
        for _ in 0..10 {
            app.handle_key(KeyCode::Char('j'));
        }
        assert_eq!(app.results_scroll, 1, "grouped view has 2 rows");
        let last = app.selected_finding().expect("last grouped row selects");
        assert_eq!(last.matched_raw, "postgres://o:x@h/db");
        // Enter on the last row opens detail; the selection is unchanged.
        app.handle_key(KeyCode::Enter);
        assert!(app.results_detail_open);
        assert_eq!(
            app.selected_finding().unwrap().matched_raw,
            "postgres://o:x@h/db"
        );

        app.handle_key(KeyCode::Char('g'));
        assert!(app.filter.show_every_occurrence);
        assert_eq!(app.results_scroll, 0, "g resets the cursor");
        for _ in 0..10 {
            app.handle_key(KeyCode::Char('j'));
        }
        assert_eq!(app.results_scroll, 3, "ungrouped view has 4 rows");
        assert!(app.selected_finding().is_some());

        // Back to grouped: cursor 3 would be out of range, so it resets.
        app.handle_key(KeyCode::Char('g'));
        assert!(!app.filter.show_every_occurrence);
        assert_eq!(app.results_scroll, 0);
        assert!(app.selected_finding().is_some());
    }

    #[test]
    fn f_on_grouped_row_suppresses_every_occurrence() {
        let mut app = app_with_grouped_results();
        let fps: Vec<String> = app.last_scan.as_ref().unwrap().findings[..3]
            .iter()
            .map(|f| f.fingerprint_hex())
            .collect();
        let other = app.last_scan.as_ref().unwrap().findings[3].fingerprint_hex();

        app.handle_key(KeyCode::Char('f'));
        for fp in &fps {
            assert!(
                app.suppressions.is_suppressed(fp),
                "{fp} must be suppressed"
            );
        }
        assert!(!app.suppressions.is_suppressed(&other));
        assert!(
            app.current_tagline.contains("(3 places)"),
            "tagline must report the occurrence count; got: {}",
            app.current_tagline
        );

        // Ungrouped, all three rows are struck through, the fourth is not.
        app.handle_key(KeyCode::Char('g'));
        let summary = app.last_scan.as_ref().unwrap();
        let rows = crate::results::visible_groups(summary, Some(&app.filter));
        assert_eq!(rows.len(), 4);
        let struck: Vec<bool> = rows
            .iter()
            .map(|g| {
                app.suppressions
                    .is_suppressed(&g.representative.fingerprint_hex())
            })
            .collect();
        assert_eq!(struck, vec![true, true, true, false]);

        // `f` again on the grouped row un-suppresses all of them.
        app.handle_key(KeyCode::Char('g'));
        app.handle_key(KeyCode::Char('f'));
        for fp in &fps {
            assert!(!app.suppressions.is_suppressed(fp));
        }
        assert!(app.current_tagline.starts_with("Un-suppressed"));
    }
}

#[cfg(test)]
mod results_interaction_tests {
    //! Tests for live Results interactions: `v` reveal + detail scroll,
    //! `a` AI provider filtering, last-scan label formatting, and SQLite editor refusal.
    use super::*;
    use crossterm::event::KeyCode;
    use sanitai_core::finding::{ContextClass, Finding, SpanKind, TransformChain};
    use sanitai_core::traits::Category;
    use sanitai_core::turn::Role;

    fn bare_results_app(findings: Vec<Finding>) -> App {
        let settings = AppSettings::default();
        let settings_screen = SettingsScreen::new(settings.clone());
        let has_findings = !findings.is_empty();
        let summary = ScanSummary {
            scan_id: "live-test".to_owned(),
            started_at_ns: 0,
            total_files: findings.len(),
            total_turns: findings.len(),
            findings_high: findings
                .iter()
                .filter(|f| matches!(f.confidence, Confidence::High))
                .count(),
            findings_medium: findings
                .iter()
                .filter(|f| matches!(f.confidence, Confidence::Medium))
                .count(),
            findings_low: findings
                .iter()
                .filter(|f| matches!(f.confidence, Confidence::Low))
                .count(),
            duration_ms: 5,
            paths: vec![],
            findings,
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: std::collections::HashMap::new(),
            vault_labels: std::collections::HashMap::new(),
        };
        App {
            menu: Menu::new(),
            state: AppState::Results,
            current_tagline: String::new(),
            banner: Banner::new(),
            last_scan: Some(summary),
            last_scan_label: None,
            should_quit: false,
            results_scroll: 0,
            results_detail_open: has_findings,
            results_detail_scroll: 0,
            results_redact_prompt: None,
            results_ignore_prompt: None,
            ignore_patterns: Vec::new(),
            enabled_detectors: Vec::new(),
            disabled_detectors: Vec::new(),
            settings_screen,
            redact_screen: None,
            scan_progress: None,
            show_help: false,
            help_scroll: 0,
            app_settings: settings,
            filter: ResultsFilter::default(),
            suppressions: crate::suppressions::Suppressions::default(),
            pending_terminal_editor: None,
        }
    }

    fn mk_finding(path: PathBuf, raw: &str) -> Finding {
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
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: Some(Role::User),
            category: Category::Secret,
            entropy_score: 4.2,
            context_class: ContextClass::RealPaste,
            fingerprint: fp,
            line_in_file: Some(11),
            excerpt: "ctx [FP:deadbeef] more".to_owned(),
        }
    }

    #[test]
    fn results_v_toggles_reveal_and_opens_detail_and_jk_scrolls_detail() {
        let mut app = bare_results_app(vec![
            mk_finding(PathBuf::from("/tmp/a.jsonl"), "AKIAJ5Q3Z7MX4PB2LQ9K"),
            mk_finding(PathBuf::from("/tmp/b.jsonl"), "AKIAJ5Q3Z7MX4PB2LQ9Z"),
        ]);
        assert!(!app.app_settings.reveal_secrets);
        // Detail pane opens by default when findings exist; close it first to verify `v` re-opens it.
        assert!(app.results_detail_open);
        app.handle_key(KeyCode::Enter);
        assert!(!app.results_detail_open);

        app.handle_key(KeyCode::Char('v'));
        assert!(app.app_settings.reveal_secrets);
        assert!(app.results_detail_open);
        assert_eq!(app.mascot_mood(), MascotMood::Alert);

        app.handle_key(KeyCode::Char('J'));
        app.handle_key(KeyCode::Char('J'));
        assert_eq!(app.results_detail_scroll, 2);
        app.handle_key(KeyCode::Char('K'));
        assert_eq!(app.results_detail_scroll, 1);

        // Moving row resets detail scroll
        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.results_detail_scroll, 0);

        app.handle_key(KeyCode::Char('v'));
        assert!(!app.app_settings.reveal_secrets);
    }

    #[test]
    fn a_key_cycles_ai_provider_filter() {
        let p_claude = PathBuf::from(
            "/Users/alice/.claude/projects/-Users-alice-Documents-git-sanitai/abc12345.jsonl",
        );
        let p_agy = PathBuf::from(
            "/Users/alice/.gemini/antigravity-cli/brain/00000000/.system_generated/logs/transcript.jsonl",
        );
        let mut app = bare_results_app(vec![
            mk_finding(p_claude, "AKIAJ5Q3Z7MX4PB2LQ9K"),
            mk_finding(p_agy, "AKIAJ5Q3Z7MX4PB2LQ9Z"),
        ]);

        assert_eq!(
            crate::results::visible_groups(app.last_scan.as_ref().unwrap(), Some(&app.filter))
                .len(),
            2
        );
        // First `a` selects Antigravity (sorted alphabetically before Claude Code).
        app.handle_key(KeyCode::Char('a'));
        assert_eq!(app.filter.provider_filter.as_deref(), Some("Antigravity"));
        assert_eq!(
            crate::results::visible_groups(app.last_scan.as_ref().unwrap(), Some(&app.filter))
                .len(),
            1
        );
        // Second `a` selects Claude Code.
        app.handle_key(KeyCode::Char('a'));
        assert_eq!(app.filter.provider_filter.as_deref(), Some("Claude Code"));
        assert_eq!(
            crate::results::visible_groups(app.last_scan.as_ref().unwrap(), Some(&app.filter))
                .len(),
            1
        );
        // Third `a` resets to all providers.
        app.handle_key(KeyCode::Char('a'));
        assert_eq!(app.filter.provider_filter, None);
        assert_eq!(
            crate::results::visible_groups(app.last_scan.as_ref().unwrap(), Some(&app.filter))
                .len(),
            2
        );
    }

    #[test]
    fn last_scan_label_includes_low_when_nonzero() {
        let with_low = format_last_scan_label(1, 2, 3, 45, None);
        assert!(with_low.contains("1 HIGH"));
        assert!(with_low.contains("2 MED"));
        assert!(with_low.contains("3 LOW"));

        let without_low = format_last_scan_label(1, 2, 0, 45, None);
        assert!(!without_low.contains("LOW"));

        let clean = format_last_scan_label(0, 0, 0, 12, Some(5));
        assert!(clean.contains("clean"));
        assert!(clean.contains("5 files"));
    }

    #[test]
    fn open_in_editor_refuses_binary_sqlite_database() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("state.vscdb");
        std::fs::write(&db_path, b"SQLite format 3\0").unwrap();
        let settings = AppSettings::default();
        let settings_screen = SettingsScreen::new(settings.clone());
        let fp =
            sanitai_core::finding::compute_fingerprint(b"secret", "aws_access_key", &db_path, 0);
        let finding = Finding {
            turn_id: (Arc::new(db_path.clone()), 0),
            detector_id: "aws_access_key",
            byte_range: 0..6,
            matched_raw: "secret".to_owned(),
            transform: TransformChain::default(),
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Secret,
            entropy_score: 3.0,
            context_class: ContextClass::RealPaste,
            fingerprint: fp,
            line_in_file: None,
            excerpt: String::new(),
        };
        let summary = ScanSummary {
            scan_id: "db".to_owned(),
            started_at_ns: 0,
            total_files: 1,
            total_turns: 1,
            findings_high: 1,
            findings_medium: 0,
            findings_low: 0,
            duration_ms: 1,
            paths: vec![db_path],
            findings: vec![finding],
            cancelled: false,
            ignored_files: 0,
            project_name: None,
            provenance: std::collections::HashMap::new(),
            vault_labels: std::collections::HashMap::new(),
        };
        let mut app = App {
            menu: Menu::new(),
            state: AppState::Results,
            current_tagline: String::new(),
            banner: Banner::new(),
            last_scan: Some(summary),
            last_scan_label: None,
            should_quit: false,
            results_scroll: 0,
            results_detail_open: false,
            results_detail_scroll: 0,
            results_redact_prompt: None,
            results_ignore_prompt: None,
            ignore_patterns: Vec::new(),
            enabled_detectors: Vec::new(),
            disabled_detectors: Vec::new(),
            settings_screen,
            redact_screen: None,
            scan_progress: None,
            show_help: false,
            help_scroll: 0,
            app_settings: settings,
            filter: ResultsFilter::default(),
            suppressions: Suppressions::default(),
            pending_terminal_editor: None,
        };

        app.handle_key(KeyCode::Char('o'));
        assert!(app.pending_terminal_editor.is_none());
        assert!(
            app.current_tagline.contains("SQLite"),
            "must refuse opening binary DB; got: {}",
            app.current_tagline
        );
    }
}
