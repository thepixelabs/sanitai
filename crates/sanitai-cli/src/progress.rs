//! Live single-line TTY progress reporter for parallel CLI scans.
//!
//! Writes strictly to stderr, only when stderr is an interactive terminal
//! (and `TERM != "dumb"`), and erases the line cleanly via `\r\x1b[2K` on
//! completion so piped stdout and redirected logs stay 100% ANSI-free.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use sanitai_engine::ParallelFileEvent;

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const DRAW_INTERVAL_MS: u64 = 100;

/// Format byte sizes in human-readable units (B, KB, MB, GB).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format an ETA duration compactly (e.g. `4s`, `1m 12s`, `2h 05m`).
pub fn format_eta(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "--".to_owned();
    }
    let total = secs.round() as u64;
    if total < 60 {
        format!("{total}s")
    } else if total < 3_600 {
        format!("{}m {:02}s", total / 60, total % 60)
    } else {
        format!("{}h {:02}m", total / 3_600, (total % 3_600) / 60)
    }
}

/// True when stderr is an interactive terminal suitable for live progress.
pub fn stderr_is_interactive() -> bool {
    std::io::stderr().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb")
}

/// Thread-safe, lock-free-throttled TTY progress reporter for Rayon scans.
pub struct CliProgress {
    enabled: bool,
    started: Instant,
    last_draw_ms: AtomicU64,
    tick: AtomicUsize,
    findings_total: AtomicUsize,
    drew_line: AtomicBool,
}

impl CliProgress {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: enabled && stderr_is_interactive(),
            started: Instant::now(),
            last_draw_ms: AtomicU64::new(0),
            tick: AtomicUsize::new(0),
            findings_total: AtomicUsize::new(0),
            drew_line: AtomicBool::new(false),
        }
    }

    pub fn on_event(&self, ev: &ParallelFileEvent) {
        let total_findings = self
            .findings_total
            .fetch_add(ev.findings_count, Ordering::Relaxed)
            + ev.findings_count;

        if !self.enabled || ev.total_files == 0 {
            return;
        }

        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let is_final = ev.files_done >= ev.total_files;
        let prev = self.last_draw_ms.load(Ordering::Relaxed);
        if !is_final && elapsed_ms.saturating_sub(prev) < DRAW_INTERVAL_MS {
            return;
        }
        if self
            .last_draw_ms
            .compare_exchange(prev, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
            && !is_final
        {
            return;
        }

        let frame = SPINNER[self.tick.fetch_add(1, Ordering::Relaxed) % SPINNER.len()];
        let elapsed_s = (elapsed_ms as f64 / 1000.0).max(0.001);
        let rate_bps = ev.bytes_done as f64 / elapsed_s;
        let rate_str = format!("{}/s", format_bytes(rate_bps as u64));
        let remaining_bytes = ev.total_bytes.saturating_sub(ev.bytes_done);
        let eta_str = if rate_bps > 1.0 && remaining_bytes > 0 {
            format_eta(remaining_bytes as f64 / rate_bps)
        } else {
            "0s".to_owned()
        };

        let mut err = std::io::stderr().lock();
        let _ = write!(
            err,
            "\r{frame} Scanning {}/{} AI files · {}/{} · {} · ETA {} · {} raw hit(s)\x1b[K",
            ev.files_done,
            ev.total_files,
            format_bytes(ev.bytes_done),
            format_bytes(ev.total_bytes),
            rate_str,
            eta_str,
            total_findings,
        );
        let _ = err.flush();
        self.drew_line.store(true, Ordering::Relaxed);
    }

    /// Clear the live progress line so final output renders cleanly.
    pub fn finish(&self) {
        if self.enabled && self.drew_line.swap(false, Ordering::Relaxed) {
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}
