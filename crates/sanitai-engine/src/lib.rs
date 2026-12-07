//! Unified, parallel scanning pipeline shared by `sanitai-cli` and `sanitai-tui`.
//!
//! Strictly scans AI conversation histories and exports (Claude Code, Claude
//! Desktop/Web, ChatGPT, Cursor, VS Code Copilot, Gemini CLI, Antigravity,
//! Codex CLI, OpenCode, Cline/Roo, Aider, MCP configs, and `.zip` exports) —
//! never arbitrary non-conversation source or project files.

#![deny(clippy::unwrap_used)]

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rayon::prelude::*;
use sanitai_core::{
    chunk::{ChunkerConfig, DetectorScratch},
    chunker::chunk_turn,
    config::{Profile, SanitaiConfig},
    finding::{
        compute_multi_redacted_excerpt, dedupe_by_fingerprint, Confidence, ContextClass, Finding,
    },
    traits::{Detector, Reconciler},
    turn::{Role, SourceKind, Turn, TurnMeta},
    CoreError,
};
use sanitai_detectors::{
    ContextClassifier, CrossTurnConfig, CrossTurnCorrelator, CustomRulesDetector, RegexDetector,
    SpanReconciler, TransformConfig, TransformDetector, VaultDetector, VaultIndexDetector,
    VaultIndexStatus, VaultStats, WatchlistDetector,
};
use sanitai_parsers::{is_candidate_ai_file, stream_file_turns, DiscoveredSource};

/// Maximum turns held in memory per batch while streaming huge JSONL files
/// (e.g. 300 MB Claude Code transcripts) so peak RAM stays tiny under Rayon.
const STREAM_BATCH_TURNS: usize = 256;

/// Configuration for building a [`ScanPipeline`].
#[derive(Debug, Clone)]
pub struct PipelineOptions {
    pub enabled_detectors: Vec<String>,
    pub disabled_detectors: Vec<String>,
    pub extra_rules_dirs: Vec<PathBuf>,
    pub watchlist_paths: Vec<PathBuf>,
    pub op_items_json: Option<String>,
    /// Ephemeral zero-disk password-manager export/stream bytes (`--vault`).
    pub vault_bytes: Option<Vec<u8>>,
    /// Automatically load the opt-in one-way local `vault.idx` if present.
    pub use_vault_index: bool,
    pub include_synthetic: bool,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            enabled_detectors: Vec::new(),
            disabled_detectors: Vec::new(),
            extra_rules_dirs: Vec::new(),
            watchlist_paths: Vec::new(),
            op_items_json: None,
            vault_bytes: None,
            use_vault_index: true,
            include_synthetic: false,
        }
    }
}

impl PipelineOptions {
    /// Derive defaults from [`SanitaiConfig`], expanding leading `~/` on paths.
    pub fn from_config(cfg: &SanitaiConfig) -> Self {
        Self {
            enabled_detectors: cfg.scan.detectors.clone(),
            disabled_detectors: cfg.policy.disable_detectors.clone(),
            extra_rules_dirs: cfg
                .policy
                .extra_rules_dirs
                .iter()
                .map(|s| expand_tilde(s))
                .collect(),
            watchlist_paths: cfg
                .policy
                .watchlist_files
                .iter()
                .map(|s| expand_tilde(s))
                .collect(),
            op_items_json: None,
            vault_bytes: None,
            use_vault_index: true,
            include_synthetic: false,
        }
    }
}

/// Outcome of scanning a single file path.
#[derive(Debug)]
pub struct FileScanResult {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub parser_id: Option<&'static str>,
    pub skipped: bool,
    pub turns: usize,
    pub parse_errors: usize,
    pub findings: Vec<Finding>,
    pub elapsed_ms: u64,
}

/// Outcome of a single file inside [`ScanPipeline::scan_files_parallel`].
pub type ParallelScanOutcome = Result<FileScanResult, (PathBuf, u64, CoreError)>;

/// Live progress snapshot emitted during [`ScanPipeline::scan_files_parallel`].
#[derive(Debug, Clone)]
pub struct ParallelFileEvent {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub skipped: bool,
    pub findings_count: usize,
    pub elapsed_ms: u64,
    pub files_done: usize,
    pub total_files: usize,
    pub bytes_done: u64,
    pub total_bytes: u64,
}

/// Shared, thread-safe (`Send + Sync`) scan pipeline used by CLI and TUI.
pub struct ScanPipeline {
    regex: Arc<RegexDetector>,
    detectors: Vec<Arc<dyn Detector>>,
    vault_detector: Option<Arc<VaultDetector>>,
    vault_index: Option<Arc<VaultIndexDetector>>,
    vault_stats: Option<VaultStats>,
    chunker_cfg: ChunkerConfig,
    reconciler: SpanReconciler,
    classifier: ContextClassifier,
    include_synthetic: bool,
    custom_rule_count: usize,
    watchlist_entry_count: usize,
}

impl ScanPipeline {
    /// Construct a pipeline from options. Invalid custom rules, vault exports,
    /// or unreadable explicit watchlist files return an error.
    pub fn new(opts: PipelineOptions) -> Result<Self, CoreError> {
        let regex = Arc::new(RegexDetector::with_filter(
            &opts.enabled_detectors,
            &opts.disabled_detectors,
        ));
        let mut detectors: Vec<Arc<dyn Detector>> = vec![
            Arc::clone(&regex) as Arc<dyn Detector>,
            Arc::new(TransformDetector::new(
                Arc::clone(&regex),
                TransformConfig::default(),
            )),
        ];

        let mut custom_rule_count = 0usize;
        let existing_rule_dirs: Vec<PathBuf> = opts
            .extra_rules_dirs
            .into_iter()
            .filter(|d| d.exists())
            .collect();
        if !existing_rule_dirs.is_empty() {
            let custom = CustomRulesDetector::load_from_dirs(&existing_rule_dirs)
                .map_err(|e| CoreError::Config(format!("custom rules error: {e}")))?;
            custom_rule_count = custom.len();
            if !custom.is_empty() {
                detectors.push(Arc::new(custom));
            }
        }

        let mut watchlist_entry_count = 0usize;
        if let Some(ref op_json) = opts.op_items_json {
            let wl = WatchlistDetector::from_op_items_json(op_json)
                .map_err(|e| CoreError::Config(format!("1Password items JSON error: {e}")))?;
            watchlist_entry_count += wl.len();
            if !wl.is_empty() {
                detectors.push(Arc::new(wl));
            }
        }
        for wl_path in &opts.watchlist_paths {
            let raw = std::fs::read_to_string(wl_path).map_err(|e| {
                CoreError::Config(format!("cannot read watchlist {}: {e}", wl_path.display()))
            })?;
            let trimmed = raw.trim_start();
            let wl = if trimmed.starts_with('[') || trimmed.starts_with('{') {
                WatchlistDetector::from_op_items_json(&raw).map_err(|e| {
                    CoreError::Config(format!(
                        "invalid 1Password JSON in {}: {e}",
                        wl_path.display()
                    ))
                })?
            } else {
                WatchlistDetector::from_plain_text(&raw)
            };
            watchlist_entry_count += wl.len();
            if !wl.is_empty() {
                detectors.push(Arc::new(wl));
            }
        }

        // Ephemeral zero-disk universal password-manager vault (`--vault`).
        let mut vault_detector: Option<Arc<VaultDetector>> = None;
        let mut vault_stats: Option<VaultStats> = None;
        if let Some(mut bytes) = opts.vault_bytes {
            let parsed = VaultDetector::from_bytes(&bytes);
            zeroize::Zeroize::zeroize(&mut bytes);
            let (vd, stats) =
                parsed.map_err(|e| CoreError::Config(format!("vault parse error: {e}")))?;
            let arc = Arc::new(vd);
            if !arc.is_empty() {
                detectors.push(Arc::clone(&arc) as Arc<dyn Detector>);
            }
            vault_detector = Some(arc);
            vault_stats = Some(stats);
        }

        // Opt-in persistent one-way hashed vault index (`vault.idx`).
        let mut vault_index: Option<Arc<VaultIndexDetector>> = None;
        if opts.use_vault_index {
            match VaultIndexDetector::load_default() {
                Ok(Some(idx)) if !idx.is_empty() => {
                    let arc = Arc::new(idx);
                    detectors.push(Arc::clone(&arc) as Arc<dyn Detector>);
                    vault_index = Some(arc);
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("ignoring unreadable vault index: {e}");
                }
            }
        }

        Ok(Self {
            regex,
            detectors,
            vault_detector,
            vault_index,
            vault_stats,
            chunker_cfg: ChunkerConfig::default(),
            reconciler: SpanReconciler,
            classifier: ContextClassifier::with_defaults(),
            include_synthetic: opts.include_synthetic,
            custom_rule_count,
            watchlist_entry_count,
        })
    }

    pub fn custom_rule_count(&self) -> usize {
        self.custom_rule_count
    }

    pub fn watchlist_entry_count(&self) -> usize {
        self.watchlist_entry_count
    }

    pub fn vault_stats(&self) -> Option<VaultStats> {
        self.vault_stats
    }

    pub fn vault_index_status(&self) -> Option<VaultIndexStatus> {
        self.vault_index.as_ref().map(|v| v.status())
    }

    /// Look up the safe vault item title/field label (e.g. `"Prod AWS Root · password"`)
    /// for a vault match, if either `--vault` or `vault.idx` matched it.
    pub fn describe_vault_match(&self, matched_raw: &str) -> Option<String> {
        if let Some(ref vd) = self.vault_detector {
            if let Some(label) = vd.item_label_for_secret(matched_raw) {
                return Some(label);
            }
        }
        if let Some(ref vi) = self.vault_index {
            if let Some(label) = vi.label_for_secret(matched_raw) {
                return Some(label.to_owned());
            }
        }
        None
    }

    /// Scan a single AI conversation file using streaming bounded turn batches
    /// so 300 MB+ transcripts never blow up RAM.
    pub fn scan_file(&self, path: &Path) -> Result<FileScanResult, CoreError> {
        let start = std::time::Instant::now();
        let size_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);

        let mut all_findings: Vec<Finding> = Vec::new();
        let mut scratch = DetectorScratch::default();
        let mut correlator =
            CrossTurnCorrelator::new(Arc::clone(&self.regex), CrossTurnConfig::default());
        // Carry the last turn of the previous batch as 1-turn backward context
        // for `ContextClassifier` across batch boundaries.
        let mut prev_tail: Option<Turn> = None;

        let summary = stream_file_turns(path, STREAM_BATCH_TURNS, |batch| {
            let mut window_turns: Vec<Turn> = Vec::with_capacity(batch.len() + 1);
            let offset = if let Some(prev) = prev_tail.take() {
                window_turns.push(prev);
                1usize
            } else {
                0usize
            };
            window_turns.extend_from_slice(batch);

            let mut batch_findings =
                self.scan_turn_slice(&window_turns[offset..], &mut scratch, &mut correlator);
            for f in &mut batch_findings {
                // Temporarily shift `turn_id.1` into `window_turns` coordinates
                // so `ContextClassifier` inspects the right neighbor turns.
                let orig_idx = f.turn_id.1;
                if let Some(local_idx) = window_turns.iter().position(|t| t.id.1 == orig_idx) {
                    f.turn_id.1 = local_idx;
                    f.context_class = self.classifier.classify(f, &window_turns);
                    f.turn_id.1 = orig_idx;
                }
            }
            all_findings.extend(batch_findings);
            prev_tail = window_turns.pop();
        })?;

        let Some(summary) = summary else {
            return Ok(FileScanResult {
                path: path.to_path_buf(),
                size_bytes,
                parser_id: None,
                skipped: true,
                turns: 0,
                parse_errors: 0,
                findings: Vec::new(),
                elapsed_ms: start.elapsed().as_millis() as u64,
            });
        };

        dedupe_by_fingerprint(&mut all_findings);
        if !self.include_synthetic {
            all_findings.retain(|f| !f.is_synthetic());
        }

        Ok(FileScanResult {
            path: path.to_path_buf(),
            size_bytes,
            parser_id: Some(summary.parser_id),
            skipped: false,
            turns: summary.total_turns,
            parse_errors: summary.parse_errors,
            findings: all_findings,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Scan many files in parallel across all CPU cores with Rayon, scheduling
    /// the largest files first (LPT) to avoid single-file tail stragglers.
    ///
    /// Calls `on_event` after each file finishes (from worker threads) so CLI
    /// and TUI can render real-time progress and throughput.
    pub fn scan_files_parallel<F>(
        &self,
        paths: &[PathBuf],
        cancel: Option<&AtomicBool>,
        on_event: F,
    ) -> Vec<ParallelScanOutcome>
    where
        F: Fn(ParallelFileEvent) + Sync + Send,
    {
        // Stat upfront and sort largest-first so 300 MB files run immediately in
        // parallel instead of straggling alone at the end.
        let mut work: Vec<(usize, PathBuf, u64)> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                (i, p.clone(), sz)
            })
            .collect();
        let total_files = work.len();
        let total_bytes: u64 = work.iter().map(|(_, _, sz)| *sz).sum();
        work.sort_by(|a, b| b.2.cmp(&a.2));

        let files_done = AtomicUsize::new(0);
        let bytes_done = AtomicU64::new(0);

        let mut indexed_results: Vec<(usize, ParallelScanOutcome)> = work
            .into_par_iter()
            .filter_map(|(orig_idx, path, sz)| {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return None;
                }
                let outcome = self.scan_file(&path);
                let done = files_done.fetch_add(1, Ordering::Relaxed) + 1;
                let bytes = bytes_done.fetch_add(sz, Ordering::Relaxed) + sz;
                match outcome {
                    Ok(res) => {
                        on_event(ParallelFileEvent {
                            path: path.clone(),
                            size_bytes: sz,
                            skipped: res.skipped,
                            findings_count: res.findings.len(),
                            elapsed_ms: res.elapsed_ms,
                            files_done: done,
                            total_files,
                            bytes_done: bytes,
                            total_bytes,
                        });
                        Some((orig_idx, Ok(res)))
                    }
                    Err(e) => {
                        on_event(ParallelFileEvent {
                            path: path.clone(),
                            size_bytes: sz,
                            skipped: true,
                            findings_count: 0,
                            elapsed_ms: 0,
                            files_done: done,
                            total_files,
                            bytes_done: bytes,
                            total_bytes,
                        });
                        Some((orig_idx, Err((path, sz, e))))
                    }
                }
            })
            .collect();

        // Restore deterministic input ordering for reproducible output.
        indexed_results.sort_by_key(|(idx, _)| *idx);
        indexed_results.into_iter().map(|(_, r)| r).collect()
    }

    /// Scan raw text read from stdin as a single `Role::User` turn.
    pub fn scan_stdin_text(&self, content: String) -> Vec<Finding> {
        let len = content.len() as u64;
        let turn = Turn {
            id: (Arc::new(PathBuf::from("<stdin>")), 0),
            role: Role::User,
            content,
            byte_range: 0..len,
            source: SourceKind::Stdin,
            meta: TurnMeta {
                line_in_file: Some(1),
                ..TurnMeta::default()
            },
        };
        self.scan_turns(&[turn])
    }

    /// Scan a slice of turns (used by stdin and tests).
    pub fn scan_turns(&self, turns: &[Turn]) -> Vec<Finding> {
        let mut scratch = DetectorScratch::default();
        let mut correlator =
            CrossTurnCorrelator::new(Arc::clone(&self.regex), CrossTurnConfig::default());
        let mut all_findings = self.scan_turn_slice(turns, &mut scratch, &mut correlator);
        dedupe_by_fingerprint(&mut all_findings);
        for f in &mut all_findings {
            f.context_class = self.classifier.classify(f, turns);
        }
        if !self.include_synthetic {
            all_findings.retain(|f| !f.is_synthetic());
        }
        all_findings
    }

    fn scan_turn_slice(
        &self,
        turns: &[Turn],
        scratch: &mut DetectorScratch,
        correlator: &mut CrossTurnCorrelator,
    ) -> Vec<Finding> {
        let mut all_findings: Vec<Finding> = Vec::new();
        for turn in turns {
            let mut turn_findings: Vec<Finding> = Vec::new();
            for chunk in chunk_turn(turn, &self.chunker_cfg) {
                scratch.reset_for_chunk();
                for det in &self.detectors {
                    det.scan(&chunk, scratch, &mut turn_findings);
                }
            }
            for f in &mut turn_findings {
                if f.role.is_none() {
                    f.role = Some(turn.role.clone());
                }
            }
            let cross = correlator.push_turn(turn);
            turn_findings.extend(cross);

            let mut reconciled = self
                .reconciler
                .reconcile(0..turn.content.len(), turn_findings);

            let all_ranges: Vec<Range<usize>> = reconciled
                .iter()
                .filter(|f| f.transform.is_empty())
                .map(|f| f.byte_range.clone())
                .collect();
            for f in &mut reconciled {
                if f.transform.is_empty() && f.byte_range.end <= turn.content.len() {
                    f.excerpt = compute_multi_redacted_excerpt(
                        &turn.content,
                        &f.byte_range,
                        f.fingerprint,
                        &all_ranges,
                    );
                }
            }
            all_findings.extend(reconciled);
        }
        all_findings
    }
}

/// Map `config.scan.confidence_threshold` and `config.scan.profile` to the
/// minimum [`Confidence`] level to display.
pub fn config_min_confidence(cfg: &SanitaiConfig) -> Confidence {
    if cfg.scan.profile == Profile::Compliance && cfg.scan.confidence_threshold >= 0.50 {
        return Confidence::Low;
    }
    if cfg.scan.confidence_threshold >= 0.85 {
        Confidence::High
    } else if cfg.scan.confidence_threshold >= 0.50 {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

/// True if `actual` meets or exceeds the minimum `min` confidence threshold.
pub fn confidence_passes(actual: &Confidence, min: &Confidence) -> bool {
    match (actual, min) {
        (_, Confidence::Low) => true,
        (Confidence::Low, Confidence::Medium | Confidence::High) => false,
        (Confidence::Medium, Confidence::Medium) => true,
        (Confidence::Medium, Confidence::High) => false,
        (Confidence::High, _) => true,
    }
}

/// True when a finding's context class is shown in the default human view
/// (without `--show-all`).
pub fn is_default_visible_context(cc: &ContextClass) -> bool {
    !matches!(
        cc,
        ContextClass::Educational
            | ContextClass::DocumentationQuote
            | ContextClass::ModelHallucination
            | ContextClass::TestValue
    )
}

/// Expand explicit CLI/TUI paths into **candidate AI conversation files only**,
/// skipping noisy VCS/build trees (`.git`, `node_modules`, `target`, `.venv`,
/// etc.) and never collecting regular source/media/lock files.
pub fn expand_scan_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        ".venv",
        "__pycache__",
        ".next",
        ".nuxt",
        "dist",
        "build",
    ];
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let walker = walkdir::WalkDir::new(p)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() > 0 && e.file_type().is_dir() {
                        if let Some(name) = e.file_name().to_str() {
                            return !SKIP_DIRS.contains(&name);
                        }
                    }
                    true
                });
            for entry in walker.flatten() {
                if entry.file_type().is_file() && is_candidate_ai_file(entry.path()) {
                    out.push(entry.into_path());
                }
            }
        } else {
            out.push(p.clone());
        }
    }
    out
}

/// Parse human duration strings like `24h`, `7d`, `2w`, `30m`, `1y` for `--since`.
pub fn parse_duration_since(spec: &str) -> Result<Duration, CoreError> {
    let trimmed = spec.trim();
    if trimmed.len() < 2 {
        return Err(CoreError::Config(format!(
            "invalid --since duration {spec:?}; expected e.g. 24h, 7d, 30d, 2w, 1y"
        )));
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = num_str.parse().map_err(|_| {
        CoreError::Config(format!(
            "invalid --since duration {spec:?}; expected a positive integer followed by m/h/d/w/y"
        ))
    })?;
    if value == 0 {
        return Err(CoreError::Config(
            "--since duration must be greater than zero".to_owned(),
        ));
    }
    let secs_per_unit: u64 = match unit.to_ascii_lowercase().as_str() {
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        "y" => 365 * 86_400,
        _ => {
            return Err(CoreError::Config(format!(
                "unsupported --since unit {unit:?}; use m, h, d, w, or y"
            )));
        }
    };
    Ok(Duration::from_secs(value.saturating_mul(secs_per_unit)))
}

/// Drop files older than `max_age` based on filesystem mtime. Returns skipped count.
pub fn filter_paths_since(paths: &mut Vec<PathBuf>, max_age: Duration) -> usize {
    let cutoff = SystemTime::now()
        .checked_sub(max_age)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let before = paths.len();
    paths.retain(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map(|mtime| mtime >= cutoff)
            .unwrap_or(true)
    });
    before - paths.len()
}

/// Filter auto-discovered sources by provider names (e.g. `claude`, `opencode`,
/// `antigravity`, `cursor`, `copilot`, `gemini`, `codex`, `cline`, `mcp`).
pub fn filter_discovered_by_sources(
    sources: &mut Vec<DiscoveredSource>,
    filters: &[String],
) -> usize {
    if filters.is_empty() {
        return 0;
    }
    let needles: Vec<String> = filters
        .iter()
        .flat_map(|f| f.split(','))
        .map(|s| s.trim().to_ascii_lowercase().replace(['-', '_'], ""))
        .filter(|s| !s.is_empty())
        .collect();
    if needles.is_empty() {
        return 0;
    }
    let before = sources.len();
    sources.retain(|s| source_kind_matches(&s.kind, &needles));
    before - sources.len()
}

fn source_kind_matches(kind: &SourceKind, needles: &[String]) -> bool {
    let aliases: &[&str] = match kind {
        SourceKind::ClaudeCode => &["claude", "claudecode"],
        SourceKind::ClaudeDesktop => &["claude", "claudedesktop"],
        SourceKind::ClaudeWeb => &["claude", "claudeweb"],
        SourceKind::ChatGpt => &["chatgpt", "openai"],
        SourceKind::CodexCli => &["codex", "codexcli"],
        SourceKind::GeminiCli => &["gemini", "geminicli"],
        SourceKind::Antigravity => &["antigravity", "agy", "gemini"],
        SourceKind::GitHubCopilot => &["copilot", "githubcopilot", "vscode"],
        SourceKind::Cursor => &["cursor"],
        SourceKind::OpenCode => &["opencode"],
        SourceKind::Cline => &["cline", "roo", "roocode"],
        SourceKind::Aider => &["aider"],
        SourceKind::McpConfig => &["mcp", "mcpconfig"],
        SourceKind::Generic => &["generic"],
        SourceKind::Stdin => &["stdin"],
    };
    needles.iter().any(|n| aliases.iter().any(|a| *a == n))
}

/// Expand leading `~/` to the current user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs_next::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::{NamedTempFile, TempDir};

    #[test]
    fn adjacent_secrets_never_leak_into_excerpts() {
        let mut f = NamedTempFile::with_suffix(".jsonl").expect("tmp");
        let k1 = "AKIAJ5Q3Z7MX4PB2LQ9K";
        let k2 = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
        writeln!(
            f,
            r#"{{"type":"user","sessionId":"s1","message":{{"role":"user","content":"AWS={k1}\nGH={k2}"}}}}"#
        )
        .expect("write");

        let pipe = ScanPipeline::new(PipelineOptions {
            use_vault_index: false,
            ..Default::default()
        })
        .expect("pipeline");
        let res = pipe.scan_file(f.path()).expect("scan");
        assert!(res.findings.len() >= 2, "expected both keys found");
        for finding in &res.findings {
            assert!(!finding.excerpt.contains(k1));
            assert!(!finding.excerpt.contains(k2));
        }
    }

    #[test]
    fn expand_scan_paths_skips_regular_code_files_and_keeps_ai_conversations() {
        let dir = TempDir::new().expect("tmp");
        std::fs::write(dir.path().join("main.rs"), "fn main() {}").expect("write");
        std::fs::write(dir.path().join(".env"), "SECRET=123456789").expect("write");
        std::fs::write(dir.path().join("README.md"), "# hi").expect("write");
        let claude = dir.path().join("session.jsonl");
        std::fs::write(
            &claude,
            r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"hi"}}"#,
        )
        .expect("write");

        let found = expand_scan_paths(&[dir.path().to_path_buf()]);
        assert_eq!(found, vec![claude]);
    }

    #[test]
    fn universal_vault_catches_context_free_lastpass_password_in_claude_chat() {
        let csv = b"url,username,password,totp,extra,name,grouping,fav\nhttps://prod.internal,ops,sUnfl0wer!94#lake,,,Prod DB Admin,,0\n";
        let mut f = NamedTempFile::with_suffix(".jsonl").expect("tmp");
        writeln!(
            f,
            r#"{{"type":"user","sessionId":"s1","message":{{"role":"user","content":"try logging in with sUnfl0wer!94#lake right now"}}}}"#
        )
        .expect("write");

        let pipe = ScanPipeline::new(PipelineOptions {
            vault_bytes: Some(csv.to_vec()),
            use_vault_index: false,
            ..Default::default()
        })
        .expect("pipeline");
        let res = pipe.scan_file(f.path()).expect("scan");
        assert!(
            res.findings
                .iter()
                .any(|f| f.detector_id == "vault_password_match"),
            "expected vault_password_match; got {:?}",
            res.findings
                .iter()
                .map(|f| f.detector_id)
                .collect::<Vec<_>>()
        );
        let label = pipe.describe_vault_match("sUnfl0wer!94#lake");
        assert!(label.as_deref().unwrap_or("").contains("Prod DB Admin"));
    }

    #[test]
    fn parses_since_durations() {
        assert_eq!(
            parse_duration_since("24h").expect("ok"),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_duration_since("7d").expect("ok"),
            Duration::from_secs(7 * 86_400)
        );
        assert_eq!(
            parse_duration_since("2w").expect("ok"),
            Duration::from_secs(14 * 86_400)
        );
        assert!(parse_duration_since("0d").is_err());
        assert!(parse_duration_since("abc").is_err());
    }

    #[test]
    fn reconciler_prefers_specific_rule_over_generic_assignment() {
        let pipe = ScanPipeline::new(PipelineOptions {
            use_vault_index: false,
            ..Default::default()
        })
        .expect("pipeline");
        let findings =
            pipe.scan_stdin_text("api_key=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789".to_owned());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "github_pat_classic");
    }
}
