//! CLI output formatters: human, JSON, SARIF, detector listing, and welcome banner.

use std::io::IsTerminal;

use anyhow::Result;
use sanitai_core::finding::{Confidence, ContextClass, Finding, Transform};
use sanitai_detectors::{display_name_for, list_builtin_rules, rationale_for, CustomRuleSummary};
use serde::{Deserialize, Serialize};

use crate::sarif;

// ---------------------------------------------------------------------------
// JSON output schema (never includes matched_raw)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct FindingJson {
    pub file: String,
    pub turn: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub detector: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detector_display: String,
    pub confidence: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub transforms: Vec<String>,
    pub synthetic: bool,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub excerpt: String,
    #[serde(default)]
    pub context_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_item: Option<String>,
}

impl FindingJson {
    pub fn from_finding(f: &Finding, vault_item: Option<String>) -> Self {
        Self {
            file: f.turn_id.0.to_string_lossy().into_owned(),
            turn: f.turn_id.1,
            line: f.line_in_file,
            detector: f.detector_id.to_owned(),
            detector_display: display_name_for(f.detector_id).to_owned(),
            confidence: confidence_str(&f.confidence).to_owned(),
            byte_start: f.byte_range.start,
            byte_end: f.byte_range.end,
            transforms: f
                .transform
                .0
                .iter()
                .map(|t| transform_str(t).to_owned())
                .collect(),
            synthetic: f.synthetic,
            fingerprint: f.fingerprint_hex(),
            excerpt: f.excerpt.clone(),
            context_class: context_class_str(&f.context_class).to_owned(),
            vault_item,
        }
    }
}

pub fn confidence_str(c: &Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

pub fn transform_str(t: &Transform) -> &'static str {
    match t {
        Transform::Base64 => "base64",
        Transform::Hex => "hex",
        Transform::UrlEncoded => "url",
        Transform::Gzip => "gzip",
        Transform::HtmlEntity => "html",
    }
}

pub fn context_class_str(cc: &ContextClass) -> &'static str {
    match cc {
        ContextClass::Unclassified => "unclassified",
        ContextClass::RealPaste => "real_paste",
        ContextClass::Educational => "educational",
        ContextClass::DocumentationQuote => "documentation_quote",
        ContextClass::ModelHallucination => "model_hallucination",
        ContextClass::TestValue => "test_value",
    }
}

// ---------------------------------------------------------------------------
// Welcome & interactive banners
// ---------------------------------------------------------------------------

pub fn print_welcome() {
    let version = env!("CARGO_PKG_VERSION");
    if std::io::stdout().is_terminal() {
        println!("{}", sanitai_tui::mascot::render_ansi_welcome(version));
        println!();
    } else {
        println!("SanitAI v{version} — 100% local, offline, sandboxed secret scanner for AI chat histories\n");
    }
    println!("Quick start:");
    println!("  sanitai tui                   Launch interactive TUI");
    println!("  sanitai scan                  Scan all local AI chat histories");
    println!("  sanitai scan --since 7d       Scan recent AI chats only");
    println!("  sanitai scan --source claude  Scan specific AI provider(s)");
    println!("  sanitai scan <path>           Scan AI chats/exports under <path>");
    println!("  sanitai redact <file>         Write format-safe <file>.sanitized");
    println!("  sanitai discover              List detected AI chat providers");
    println!();
    println!("Password-manager vault check (1Password, LastPass, Bitwarden, CSV):");
    println!("  sanitai scan --vault -        Zero-disk piped vault check");
    println!("  sanitai vault index <file|->  Build one-way HMAC index (vault.idx)");
    println!("\nRun `sanitai --help` for all options.");
}

// ---------------------------------------------------------------------------
// Scan output formatters
// ---------------------------------------------------------------------------

pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub total_turns: usize,
    pub hidden_by_confidence: usize,
    pub hidden_by_context: usize,
}

pub fn print_human<F>(findings: &[Finding], stats: &ScanStats, describe_vault: F)
where
    F: Fn(&str) -> Option<String>,
{
    if std::io::stdout().is_terminal() {
        let subtitle = format!(
            "{} file(s), {} turn(s) scanned",
            stats.files_scanned, stats.total_turns
        );
        eprintln!(
            "{}",
            sanitai_tui::mascot::render_ansi_compact(env!("CARGO_PKG_VERSION"), &subtitle)
        );
    }

    if findings.is_empty() {
        println!("sanitai: no findings.");
        print_hidden_footer(stats);
        return;
    }

    let mut groups = sanitai_core::finding::group_by_secret(findings);
    groups.sort_by_key(|g| match g.confidence() {
        Confidence::High => 0u8,
        Confidence::Medium => 1,
        Confidence::Low => 2,
    });
    const MAX_LOCATIONS: usize = 3;

    for g in &groups {
        let f = g.representative;
        let conf = match g.confidence() {
            Confidence::High => "HIGH  ",
            Confidence::Medium => "MEDIUM",
            Confidence::Low => "LOW   ",
        };
        let raw_id = f.detector_id;
        let pretty = display_name_for(raw_id);
        let det = if pretty.is_empty() { raw_id } else { pretty };
        let fp = f.fingerprint_hex();
        let count = g.count();
        let files = g.file_count();
        let where_ = if count == 1 {
            String::new()
        } else {
            format!(
                "  \u{d7}{count} in {files} file{}",
                if files == 1 { "" } else { "s" }
            )
        };
        let masked = sanitai_core::finding::mask_secret(&f.matched_raw);
        println!("[{conf}] {det}  {masked}  [{fp}]{where_}");
        println!("         why: {}", rationale_for(f.detector_id));
        if let Some(label) = describe_vault(&f.matched_raw) {
            println!("       vault: \"{label}\"");
        }
        if !f.excerpt.is_empty() {
            println!("         ctx: {}", f.excerpt);
        }
        for occ in g.occurrences.iter().take(MAX_LOCATIONS) {
            println!("         {}", human_location(occ));
        }
        if count > MAX_LOCATIONS {
            println!("         +{} more", count - MAX_LOCATIONS);
        }
    }

    // Tally on stderr so stdout stays machine-parseable when piped; the
    // `finding(s)` token is part of that contract (see tests/pipe_mode.rs).
    eprintln!(
        "\n{} distinct secret(s), {} finding(s) across {} file(s).",
        groups.len(),
        findings.len(),
        stats.files_scanned
    );
    print_hidden_footer(stats);
}

fn print_hidden_footer(stats: &ScanStats) {
    let total_hidden = stats.hidden_by_confidence + stats.hidden_by_context;
    if total_hidden > 0 {
        let mut hints = Vec::new();
        if stats.hidden_by_context > 0 {
            hints.push(format!(
                "{} test/doc/example (--show-all)",
                stats.hidden_by_context
            ));
        }
        if stats.hidden_by_confidence > 0 {
            hints.push(format!(
                "{} lower-confidence (--confidence low)",
                stats.hidden_by_confidence
            ));
        }
        eprintln!(
            "sanitai: {total_hidden} finding(s) hidden: {}.",
            hints.join(", ")
        );
    }
    if stats.files_skipped > 0 {
        eprintln!(
            "sanitai: {} non-AI or unreadable file(s) skipped.",
            stats.files_skipped
        );
    }
}

fn human_location(f: &Finding) -> String {
    let file = f.turn_id.0.display();
    let location = match f.line_in_file {
        Some(n) => format!("L{n}"),
        None => format!("msg {}", f.turn_id.1),
    };
    let bs = f.byte_range.start;
    let be = f.byte_range.end;
    if f.transform.is_empty() {
        format!("{file}  {location}  bytes={bs}..{be}")
    } else {
        let chain: Vec<&str> = f.transform.0.iter().map(transform_str).collect();
        format!(
            "{file}  {location}  bytes={bs}..{be}  via={}",
            chain.join("+")
        )
    }
}

pub fn print_json<F>(findings: &[Finding], describe_vault: F) -> Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    let out: Vec<FindingJson> = findings
        .iter()
        .map(|f| FindingJson::from_finding(f, describe_vault(&f.matched_raw)))
        .collect();
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

pub fn print_sarif(findings: &[Finding], tool_version: &str) -> Result<()> {
    let log = sarif::findings_to_sarif(findings, tool_version);
    println!("{}", serde_json::to_string_pretty(&log)?);
    Ok(())
}

pub fn print_detectors_list(disabled: &[String], custom_rules: &[CustomRuleSummary]) {
    let builtin = list_builtin_rules();
    println!("Built-in detectors ({}):", builtin.len());
    for r in &builtin {
        let conf = match r.confidence {
            Confidence::High => "HIGH  ",
            Confidence::Medium => "MEDIUM",
            Confidence::Low => "LOW   ",
        };
        let status = if disabled.iter().any(|d| d == r.id) {
            " [disabled]"
        } else {
            ""
        };
        println!("  [{conf}] {:<36} {}{}", r.id, r.display_name, status);
    }
    if !custom_rules.is_empty() {
        println!("\nCustom rules ({}):", custom_rules.len());
        for c in custom_rules {
            let conf = match c.severity {
                Confidence::High => "HIGH  ",
                Confidence::Medium => "MEDIUM",
                Confidence::Low => "LOW   ",
            };
            println!("  [{conf}] {:<36} {} ({})", c.id, c.name, c.path.display());
        }
    }
}
