//! Safe JSON report export for the TUI (`e` on Results or `report` in Menu).
//!
//! Deliberately uses a dedicated DTO struct that NEVER serializes
//! `Finding::matched_raw` — exported reports contain only fingerprints,
//! masked previews, safe excerpts, and finding metadata.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;

use crate::scan_runner::ScanSummary;
use crate::suppressions::Suppressions;

#[derive(Serialize)]
struct ExportReport<'a> {
    schema_version: u32,
    tool_version: &'static str,
    scan_id: &'a str,
    started_at_ns: i64,
    project_name: Option<&'a str>,
    files_scanned: usize,
    total_turns: usize,
    duration_ms: u64,
    cancelled: bool,
    summary: ExportSummary,
    findings: Vec<ExportFinding>,
}

#[derive(Serialize)]
struct ExportSummary {
    total: usize,
    high: usize,
    medium: usize,
    low: usize,
    suppressed: usize,
}

#[derive(Serialize)]
struct ExportFinding {
    detector_id: &'static str,
    display_name: &'static str,
    file: String,
    turn_idx: usize,
    line_in_file: Option<u32>,
    byte_start: usize,
    byte_end: usize,
    confidence: String,
    category: String,
    context_class: String,
    role: Option<String>,
    entropy_score: f64,
    fingerprint: String,
    masked_preview: Option<String>,
    excerpt: String,
    suppressed: bool,
}

/// Write a timestamped JSON report (`sanitai-report-<YYYYMMDD-HHMMSS>.json`)
/// into `dir`. Never writes `matched_raw`.
pub fn write_json_report(
    summary: &ScanSummary,
    suppressions: &Suppressions,
    dir: &Path,
) -> Result<PathBuf> {
    let ts = format_file_timestamp();
    let out_path = dir.join(format!("sanitai-report-{ts}.json"));

    let mut suppressed_count = 0usize;
    let findings: Vec<ExportFinding> = summary
        .findings
        .iter()
        .map(|f| {
            let fp = f.fingerprint_hex();
            let is_sup = suppressions.is_suppressed(&fp);
            if is_sup {
                suppressed_count += 1;
            }
            let display_name = {
                let d = sanitai_detectors::display_name_for(f.detector_id);
                if d.is_empty() {
                    f.detector_id
                } else {
                    d
                }
            };
            let masked_preview = if f.matched_raw.is_empty() {
                None
            } else {
                Some(sanitai_core::mask_secret(&f.matched_raw))
            };
            ExportFinding {
                detector_id: f.detector_id,
                display_name,
                file: f.turn_id.0.display().to_string(),
                turn_idx: f.turn_id.1,
                line_in_file: f.line_in_file,
                byte_start: f.byte_range.start,
                byte_end: f.byte_range.end,
                confidence: format!("{:?}", f.confidence).to_lowercase(),
                category: format!("{:?}", f.category).to_lowercase(),
                context_class: format!("{:?}", f.context_class).to_lowercase(),
                role: f.role.as_ref().map(|r| format!("{r:?}").to_lowercase()),
                entropy_score: f.entropy_score,
                fingerprint: fp,
                masked_preview,
                excerpt: f.excerpt.clone(),
                suppressed: is_sup,
            }
        })
        .collect();

    let report = ExportReport {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION"),
        scan_id: &summary.scan_id,
        started_at_ns: summary.started_at_ns,
        project_name: summary.project_name.as_deref(),
        files_scanned: summary.total_files,
        total_turns: summary.total_turns,
        duration_ms: summary.duration_ms,
        cancelled: summary.cancelled,
        summary: ExportSummary {
            total: findings.len(),
            high: summary.findings_high,
            medium: summary.findings_medium,
            low: summary.findings_low,
            suppressed: suppressed_count,
        },
        findings,
    };

    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(&out_path, json)?;
    Ok(out_path)
}

fn format_file_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::finding::{Confidence, ContextClass, Finding, SpanKind, TransformChain};
    use sanitai_core::traits::Category;
    use std::sync::Arc;

    #[test]
    fn json_report_never_contains_matched_raw() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = "sk-ant-api03-SUPER_SECRET_NEVER_LEAK_1234567890";
        let path = PathBuf::from("/tmp/chat.jsonl");
        let fp = sanitai_core::finding::compute_fingerprint(
            secret.as_bytes(),
            "anthropic_api_key",
            &path,
            0,
        );
        let finding = Finding {
            turn_id: (Arc::new(path), 0),
            detector_id: "anthropic_api_key",
            byte_range: 5..5 + secret.len(),
            matched_raw: secret.to_owned(),
            transform: TransformChain::default(),
            confidence: Confidence::High,
            span_kind: SpanKind::Single,
            synthetic: false,
            role: None,
            category: Category::Secret,
            entropy_score: 4.5,
            context_class: ContextClass::RealPaste,
            fingerprint: fp,
            line_in_file: Some(3),
            excerpt: "key: [FP:12345678]".to_owned(),
        };
        let summary = ScanSummary {
            scan_id: "01EXPORT".to_owned(),
            started_at_ns: 0,
            total_files: 1,
            total_turns: 1,
            findings_high: 1,
            findings_medium: 0,
            findings_low: 0,
            duration_ms: 10,
            paths: vec![],
            findings: vec![finding],
            cancelled: false,
            ignored_files: 0,
            project_name: Some("demo".to_owned()),
            provenance: std::collections::HashMap::new(),
            vault_labels: std::collections::HashMap::new(),
        };

        let out = write_json_report(&summary, &Suppressions::default(), dir.path()).expect("write");
        let raw = std::fs::read_to_string(&out).expect("read");
        assert!(
            !raw.contains(secret),
            "exported JSON report MUST NEVER contain matched_raw"
        );
        assert!(!raw.contains("matched_raw"));
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(parsed["scan_id"], "01EXPORT");
        assert_eq!(parsed["summary"]["high"], 1);
        assert_eq!(parsed["findings"][0]["detector_id"], "anthropic_api_key");
    }
}
