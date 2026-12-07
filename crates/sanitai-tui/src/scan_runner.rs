//! Background scan worker powered by the unified `sanitai_engine::ScanPipeline`.
//!
//! Strictly scans AI conversation histories and exports (Claude Code/Desktop/Web,
//! ChatGPT, Cursor, VS Code Copilot, Gemini CLI, Antigravity, Codex CLI, OpenCode,
//! Cline/Roo, Aider, MCP configs, and `.zip` exports) in parallel across all CPU
//! cores — never regular project/source files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crossbeam_channel::Sender;
use sanitai_core::{
    config::{load_config, IgnoreMatcher, SanitaiConfig},
    finding::{dedupe_by_fingerprint, Confidence, Finding},
};
use sanitai_engine::{expand_scan_paths, PipelineOptions, ScanPipeline};
use sanitai_parsers::discover_all;

use crate::source_info::{enrich_provenance_for_findings, FindingProvenance};

pub struct ScanSummary {
    pub scan_id: String,
    pub started_at_ns: i64,
    /// Number of files actually scanned (not planned total when cancelled).
    pub total_files: usize,
    pub total_turns: usize,
    pub findings_high: usize,
    pub findings_medium: usize,
    pub findings_low: usize,
    pub duration_ms: u64,
    pub paths: Vec<PathBuf>,
    /// All findings retained so the caller can write them to the store.
    pub findings: Vec<Finding>,
    /// True if the user cancelled the scan before it completed.
    pub cancelled: bool,
    /// Files discovered but skipped by `policy.ignore_patterns`.
    pub ignored_files: usize,
    /// Best-effort inferred project name (from `.git` root, `.claude/projects/`, or custom target).
    pub project_name: Option<String>,
    /// Enriched AI provider / project / conversation provenance keyed by file path.
    pub provenance: HashMap<PathBuf, FindingProvenance>,
    /// Safe password-manager vault item labels keyed by 8-char finding fingerprint hex.
    pub vault_labels: HashMap<String, String>,
}

/// Events sent from the worker thread back to the UI thread during a scan.
#[allow(dead_code)] // some fields are wire-only; the UI is free to ignore them
pub enum ScanProgressEvent {
    Plan {
        total_files: usize,
        total_bytes: u64,
        project_name: Option<String>,
    },
    FileStart {
        path: PathBuf,
        size: u64,
    },
    FileDone {
        path: PathBuf,
        size: u64,
        findings: usize,
        ms: u64,
    },
    /// File was discovered/visited but had no recognised parser (e.g. binary).
    /// Bytes still count toward processed_bytes so the gauge advances honestly.
    FileSkipped {
        path: PathBuf,
        size: u64,
    },
    Done(Box<ScanSummary>),
    Error(String),
}

/// Run a scan (auto-discovery when `paths_override` is `None`, or custom path
/// scanning when `Some`), emitting progress events to `tx`.
///
/// Uses the caller-supplied `scan_id` and `started_at_ns` so `App`, `Store`,
/// and `ScanSummary` share one consistent identity.
pub fn run_scan_progress(
    scan_id: String,
    started_at_ns: i64,
    tx: Sender<ScanProgressEvent>,
    cancel: Arc<AtomicBool>,
    ignore: IgnoreMatcher,
    paths_override: Option<Vec<PathBuf>>,
) {
    let start = Instant::now();
    let cfg = load_config().unwrap_or_default();
    run_scan_with_config(
        scan_id,
        started_at_ns,
        start,
        &cfg,
        tx,
        cancel,
        ignore,
        paths_override,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_scan_with_config(
    scan_id: String,
    started_at_ns: i64,
    start: Instant,
    cfg: &SanitaiConfig,
    tx: Sender<ScanProgressEvent>,
    cancel: Arc<AtomicBool>,
    ignore: IgnoreMatcher,
    paths_override: Option<Vec<PathBuf>>,
) {
    let mut paths: Vec<PathBuf> = match paths_override.as_deref() {
        Some(custom) => expand_scan_paths(custom),
        None => {
            let home = dirs_next::home_dir().unwrap_or_else(|| PathBuf::from("."));
            discover_all(&home).into_iter().map(|d| d.path).collect()
        }
    };

    let ignored_files = ignore.retain_allowed(&mut paths);
    let project_name = infer_project_name(&paths, paths_override.as_deref());

    let sizes: Vec<u64> = paths
        .iter()
        .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .collect();
    let total_bytes: u64 = sizes.iter().sum();

    let _ = tx.send(ScanProgressEvent::Plan {
        total_files: paths.len(),
        total_bytes,
        project_name: project_name.clone(),
    });

    let opts = PipelineOptions::from_config(cfg);

    let pipeline = match ScanPipeline::new(opts) {
        Ok(p) => p,
        Err(e) => {
            let _ = tx.send(ScanProgressEvent::Error(format!(
                "config pipeline error ({e}); using built-in rules"
            )));
            match ScanPipeline::new(PipelineOptions::default()) {
                Ok(p) => p,
                Err(e2) => {
                    let _ = tx.send(ScanProgressEvent::Error(format!(
                        "failed to initialise scan pipeline: {e2}"
                    )));
                    let summary = ScanSummary {
                        scan_id,
                        started_at_ns,
                        total_files: 0,
                        total_turns: 0,
                        findings_high: 0,
                        findings_medium: 0,
                        findings_low: 0,
                        duration_ms: start.elapsed().as_millis() as u64,
                        paths: Vec::new(),
                        findings: Vec::new(),
                        cancelled: false,
                        ignored_files,
                        project_name,
                        provenance: HashMap::new(),
                        vault_labels: HashMap::new(),
                    };
                    let _ = tx.send(ScanProgressEvent::Done(Box::new(summary)));
                    return;
                }
            }
        }
    };

    // Scan all candidate AI conversation files in parallel across all CPU cores
    // (LPT largest-first scheduling), streaming live progress events to the TUI.
    let tx_cb = tx.clone();
    let outcomes = pipeline.scan_files_parallel(&paths, Some(cancel.as_ref()), |ev| {
        if ev.skipped {
            let _ = tx_cb.send(ScanProgressEvent::FileSkipped {
                path: ev.path,
                size: ev.size_bytes,
            });
        } else {
            let _ = tx_cb.send(ScanProgressEvent::FileDone {
                path: ev.path,
                size: ev.size_bytes,
                findings: ev.findings_count,
                ms: ev.elapsed_ms,
            });
        }
    });

    let cancelled = cancel.load(Ordering::Relaxed);
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut scanned_paths: Vec<PathBuf> = Vec::new();
    let mut files_scanned = 0usize;
    let mut total_turns = 0usize;

    for outcome in outcomes {
        match outcome {
            Ok(res) if res.skipped => {}
            Ok(res) => {
                files_scanned += 1;
                total_turns += res.turns;
                scanned_paths.push(res.path);
                all_findings.extend(res.findings);
            }
            Err((path, _sz, e)) => {
                tracing::debug!(path = %path.display(), error = %e, "skipping file");
            }
        }
    }

    // Deduplicate findings globally across all files before tallying counts.
    dedupe_by_fingerprint(&mut all_findings);

    // Enrich human-readable AI tool / project / conversation metadata ONLY for
    // files that actually produced findings, and look up any vault item labels.
    let provenance = enrich_provenance_for_findings(&all_findings);
    let mut vault_labels = HashMap::new();
    for f in &all_findings {
        if !f.matched_raw.is_empty() {
            if let Some(label) = pipeline.describe_vault_match(&f.matched_raw) {
                vault_labels.insert(f.fingerprint_hex(), label);
            }
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;

    let findings_high = all_findings
        .iter()
        .filter(|f| matches!(f.confidence, Confidence::High))
        .count();
    let findings_medium = all_findings
        .iter()
        .filter(|f| matches!(f.confidence, Confidence::Medium))
        .count();
    let findings_low = all_findings
        .iter()
        .filter(|f| matches!(f.confidence, Confidence::Low))
        .count();

    let summary = ScanSummary {
        scan_id,
        started_at_ns,
        total_files: files_scanned,
        total_turns,
        findings_high,
        findings_medium,
        findings_low,
        duration_ms,
        paths: scanned_paths,
        findings: all_findings,
        cancelled,
        ignored_files,
        project_name,
        provenance,
        vault_labels,
    };

    let _ = tx.send(ScanProgressEvent::Done(Box::new(summary)));
}

/// Infer a concise project name for history records by checking:
/// 1. `.git` root walking upward from scanned paths
/// 2. `.claude/projects/<name>/` segment
/// 3. Explicit custom target's basename (when user ran custom-path scan)
pub fn infer_project_name(paths: &[PathBuf], paths_override: Option<&[PathBuf]>) -> Option<String> {
    if let Some(custom) = paths_override {
        for p in custom {
            if let Some(git_name) = find_git_root_name(p) {
                return Some(git_name);
            }
        }
    }

    for path in paths {
        if let Some(git_name) = find_git_root_name(path) {
            return Some(git_name);
        }
    }

    for path in paths {
        if let Some(claude_proj) = infer_claude_project(path) {
            return Some(claude_proj);
        }
    }

    if let Some(custom) = paths_override {
        if custom.len() == 1 {
            return custom[0]
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
    }

    None
}

fn find_git_root_name(path: &Path) -> Option<String> {
    let mut current = if path.is_file() { path.parent()? } else { path };
    loop {
        if current.join(".git").exists() {
            return current
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        match current.parent() {
            Some(parent) => current = parent,
            None => return None,
        }
    }
}

fn infer_claude_project(path: &Path) -> Option<String> {
    let s = path.to_string_lossy();
    let marker = ".claude/projects/";
    if let Some(idx) = s.find(marker) {
        let after = &s[idx + marker.len()..];
        let seg = after.split('/').next().filter(|n| !n.is_empty())?;
        return Some(seg.to_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_path_scan_skips_regular_files_and_scans_ai_conversations() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".git")).expect("git marker");
        // Regular project files must NEVER be scanned — AI conversations only.
        let env_file = dir.path().join(".env");
        std::fs::write(&env_file, "AWS_KEY=AKIAJ5Q3Z7MX4PB2LQ9K\n").expect("write env");
        let codex_file = dir.path().join("rollout.jsonl");
        std::fs::write(
            &codex_file,
            r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"}]}}"#,
        )
        .expect("write codex");

        let (tx, rx) = crossbeam_channel::unbounded();
        let cancel = Arc::new(AtomicBool::new(false));
        let cfg = SanitaiConfig::default();

        run_scan_with_config(
            "01TESTSCANID".to_owned(),
            12345,
            Instant::now(),
            &cfg,
            tx,
            cancel,
            IgnoreMatcher::default(),
            Some(vec![dir.path().to_path_buf()]),
        );

        let mut summary = None;
        while let Ok(ev) = rx.try_recv() {
            if let ScanProgressEvent::Done(s) = ev {
                summary = Some(*s);
            }
        }
        let s = summary.expect("Done event");
        assert_eq!(s.scan_id, "01TESTSCANID");
        assert_eq!(s.started_at_ns, 12345);
        assert_eq!(
            s.total_files, 1,
            "only the AI conversation jsonl must be scanned (.env skipped)"
        );
        assert!(
            !s.findings
                .iter()
                .any(|f| f.detector_id == "aws_access_key_id"),
            ".env must be skipped and never produce findings"
        );
        assert!(
            s.findings
                .iter()
                .any(|f| f.detector_id == "github_pat_classic"),
            "expected github_pat_classic from codex parser"
        );
        assert!(s.project_name.is_some());
    }

    #[test]
    fn cancelled_scan_reports_actual_files_scanned_not_planned_total() {
        let dir = tempfile::tempdir().expect("tempdir");
        for i in 0..5 {
            std::fs::write(
                dir.path().join(format!("session_{i}.jsonl")),
                r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"hello world"}}"#,
            )
            .expect("write");
        }
        let (tx, rx) = crossbeam_channel::unbounded();
        let cancel = Arc::new(AtomicBool::new(true)); // pre-cancelled
        let cfg = SanitaiConfig::default();

        run_scan_with_config(
            "01CANCEL".to_owned(),
            0,
            Instant::now(),
            &cfg,
            tx,
            cancel,
            IgnoreMatcher::default(),
            Some(vec![dir.path().to_path_buf()]),
        );

        let mut planned = 0usize;
        let mut summary = None;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanProgressEvent::Plan { total_files, .. } => planned = total_files,
                ScanProgressEvent::Done(s) => summary = Some(*s),
                _ => {}
            }
        }
        assert_eq!(planned, 5);
        let s = summary.expect("Done");
        assert!(s.cancelled);
        assert_eq!(s.total_files, 0, "cancelled before first file => 0 scanned");
    }

    #[test]
    fn infer_project_name_handles_claude_projects_path() {
        let p = PathBuf::from("/Users/me/.claude/projects/-Users-me-git-demo/session.jsonl");
        assert_eq!(
            infer_project_name(&[p], None),
            Some("-Users-me-git-demo".to_owned())
        );
    }
}
