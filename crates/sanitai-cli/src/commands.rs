//! Subcommand implementations for the `sanitai` CLI.

use std::collections::HashSet;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sanitai_core::{
    config::{load_config, load_config_from, IgnoreMatcher, RedactMode, SanitaiConfig},
    finding::{dedupe_by_fingerprint, Confidence, Finding},
    CoreError,
};
use sanitai_detectors::{validate_rules_in_dirs, RegexDetector};
use sanitai_engine::{
    confidence_passes, config_min_confidence, expand_scan_paths, expand_tilde,
    filter_discovered_by_sources, filter_paths_since, is_default_visible_context,
    parse_duration_since, PipelineOptions, ScanPipeline,
};
use sanitai_parsers::discover_all;
use sanitai_redactor::{redact_bytes, redact_file, Redactor};
use sanitai_sandbox::create_sandbox;

use crate::output::{
    print_detectors_list, print_human, print_json, print_sarif, FindingJson, ScanStats,
};
use crate::progress::{format_bytes, stderr_is_interactive, CliProgress};
use crate::vault_cmd::read_vault_bytes;
use crate::{
    ConfidenceFilter, ConfigAction, ConfigArgs, OutputFormat, RedactArgs, RedactModeArg, ScanArgs,
    TuiArgs, VerifyArgs,
};

// ---------------------------------------------------------------------------
// Config helpers
// ---------------------------------------------------------------------------

pub fn load_cli_config(explicit: Option<&Path>) -> Result<SanitaiConfig, CoreError> {
    match explicit {
        Some(p) => load_config_from(p),
        None => Ok(load_config().unwrap_or_else(|e| {
            tracing::warn!("config load failed ({e}), using defaults");
            SanitaiConfig::default()
        })),
    }
}

fn filter_to_confidence(f: &ConfidenceFilter) -> Confidence {
    match f {
        ConfidenceFilter::High => Confidence::High,
        ConfidenceFilter::Medium => Confidence::Medium,
        ConfidenceFilter::Low => Confidence::Low,
    }
}

fn resolve_redact_mode(
    arg: Option<&RedactModeArg>,
    mask_with_type: bool,
    cfg: &SanitaiConfig,
) -> RedactMode {
    if mask_with_type {
        return RedactMode::MaskWithType;
    }
    match arg {
        Some(RedactModeArg::Mask) => RedactMode::Mask,
        Some(RedactModeArg::MaskWithType) => RedactMode::MaskWithType,
        Some(RedactModeArg::Hash) => RedactMode::Hash,
        Some(RedactModeArg::Partial) => RedactMode::Partial,
        Some(RedactModeArg::VaultRef) => RedactMode::VaultRef,
        None => cfg.redact.mode,
    }
}

fn read_op_items_source(path: &Path) -> Result<String> {
    if path.as_os_str() == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("read 1Password items JSON from stdin")?;
        Ok(buf)
    } else {
        std::fs::read_to_string(path)
            .with_context(|| format!("read 1Password items JSON {}", path.display()))
    }
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

pub fn run_scan(args: ScanArgs, config_path: Option<&Path>) -> i32 {
    let cfg = match load_cli_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sanitai: config error: {e}");
            return 2;
        }
    };

    // Merge extra rules dirs from config + CLI `--rules-dir`.
    let mut extra_rules_dirs: Vec<PathBuf> = cfg
        .policy
        .extra_rules_dirs
        .iter()
        .map(|s| expand_tilde(s))
        .collect();
    extra_rules_dirs.extend(args.rules_dir.iter().cloned());

    if args.list_detectors {
        let existing: Vec<PathBuf> = extra_rules_dirs
            .into_iter()
            .filter(|d| d.exists())
            .collect();
        let custom = if existing.is_empty() {
            Vec::new()
        } else {
            match validate_rules_in_dirs(&existing) {
                Ok(list) => list,
                Err(errs) => {
                    for e in errs {
                        eprintln!("sanitai: custom rule error: {e}");
                    }
                    return 2;
                }
            }
        };
        print_detectors_list(&cfg.policy.disable_detectors, &custom);
        return 0;
    }

    let min_confidence = args
        .confidence
        .as_ref()
        .map(filter_to_confidence)
        .unwrap_or_else(|| config_min_confidence(&cfg));

    // Validate `--since` upfront before reading stdin or scanning.
    let since_duration = match args.since.as_deref() {
        Some(spec) => match parse_duration_since(spec) {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("sanitai: {e}");
                return 2;
            }
        },
        None => None,
    };

    // Guard against multiple flags trying to consume stdin (`-`).
    let op_items_uses_stdin = args
        .op_items
        .as_deref()
        .is_some_and(|p| p.as_os_str() == "-");
    let vault_uses_stdin = args.vault.as_deref().is_some_and(|p| p.as_os_str() == "-");
    let scan_uses_stdin = args.stdin || args.path.iter().any(|p| p.as_os_str() == "-");
    let stdin_consumers =
        u8::from(op_items_uses_stdin) + u8::from(vault_uses_stdin) + u8::from(scan_uses_stdin);
    if stdin_consumers > 1 {
        eprintln!(
            "sanitai: only one of `--vault -`, `--op-items -`, or stdin (`-`) may read from stdin."
        );
        return 2;
    }

    // Read optional `--op-items` and `--vault` (including piped stdin `-`) BEFORE sandboxing.
    let op_items_json = match args.op_items.as_deref() {
        Some(p) => match read_op_items_source(p) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("sanitai: {e}");
                return 2;
            }
        },
        None => None,
    };

    let vault_bytes: Option<Vec<u8>> = match args.vault.as_deref() {
        Some(p) => match read_vault_bytes(p) {
            Ok(mut z) => Some(std::mem::take(&mut *z)),
            Err(e) => {
                eprintln!("sanitai: {e}");
                return 2;
            }
        },
        None => None,
    };

    let mut watchlist_paths: Vec<PathBuf> = cfg
        .policy
        .watchlist_files
        .iter()
        .map(|s| expand_tilde(s))
        .collect();
    watchlist_paths.extend(args.watchlist.iter().cloned());

    // Build explicit vs auto-discovered AI conversation paths (strictly AI-only).
    let mut explicit_paths = args.path.clone();
    if args.stdin && !explicit_paths.iter().any(|p| p.as_os_str() == "-") {
        explicit_paths.push(PathBuf::from("-"));
    }

    let explicit_mode = !explicit_paths.is_empty();
    let raw_paths: Vec<PathBuf> = if !explicit_mode {
        let home = dirs_next::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mut discovered = discover_all(&home);
        if !args.source.is_empty() {
            filter_discovered_by_sources(&mut discovered, &args.source);
        }
        if discovered.is_empty() {
            if args.source.is_empty() {
                eprintln!(
                    "sanitai: no AI conversation histories found via auto-discovery.\n\
                     Try: sanitai scan <path-to-ai-exports>"
                );
            } else {
                eprintln!(
                    "sanitai: no AI conversation histories found for --source {:?}.\n\
                     Run `sanitai discover` to see available providers on this machine.",
                    args.source
                );
            }
        }
        discovered.into_iter().map(|d| d.path).collect()
    } else {
        if !args.source.is_empty() && matches!(args.format, OutputFormat::Human) {
            eprintln!(
                "sanitai: note: --source filters auto-discovered providers; scanning explicit AI path(s)."
            );
        }
        let (stdin_p, file_p): (Vec<_>, Vec<_>) = explicit_paths
            .into_iter()
            .partition(|p| p.as_os_str() == "-");
        let had_dir = file_p.iter().any(|p| p.is_dir());
        let mut out = expand_scan_paths(&file_p);
        if had_dir && out.is_empty() && matches!(args.format, OutputFormat::Human) {
            eprintln!(
                "sanitai: no AI conversation files found under the specified folder(s) \
                 (regular project files are always skipped)."
            );
        }
        out.extend(stdin_p);
        out
    };

    let (stdin_paths, mut file_paths): (Vec<PathBuf>, Vec<PathBuf>) =
        raw_paths.into_iter().partition(|p| p.as_os_str() == "-");

    // Apply `--since` age filter if requested.
    if let Some(max_age) = since_duration {
        let skipped_old = filter_paths_since(&mut file_paths, max_age);
        if skipped_old > 0 && stderr_is_interactive() {
            eprintln!(
                "sanitai: skipped {skipped_old} AI file(s) older than {}.",
                args.since.as_deref().unwrap_or("")
            );
        }
    }

    // Apply ignore patterns (config + `--ignore`).
    let ignore = {
        let mut patterns = cfg.policy.ignore_patterns.clone();
        patterns.extend(args.ignore.iter().cloned());
        IgnoreMatcher::new(&patterns)
    };
    let ignored_files = ignore.retain_allowed(&mut file_paths);
    if ignored_files > 0 && matches!(args.format, OutputFormat::Human) {
        eprintln!("sanitai: {ignored_files} file(s) skipped by ignore patterns.");
    }

    let mut opts = PipelineOptions::from_config(&cfg);
    opts.extra_rules_dirs = extra_rules_dirs;
    opts.watchlist_paths = watchlist_paths;
    opts.op_items_json = op_items_json;
    opts.vault_bytes = vault_bytes;
    opts.use_vault_index = !args.no_vault_index;
    opts.include_synthetic = args.include_synthetic;

    let pipeline = match ScanPipeline::new(opts) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("sanitai: {e}");
            return 2;
        }
    };

    // Immediate interactive status so piped vault / large multi-GB scans never look stuck.
    if stderr_is_interactive() && !file_paths.is_empty() {
        let total_bytes: u64 = file_paths
            .iter()
            .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        let cores = rayon::current_num_threads();
        let mut prefix_parts: Vec<String> = Vec::new();
        if let Some(vs) = pipeline.vault_stats() {
            prefix_parts.push(format!(
                "loaded {} vault secret(s) ({}) in RAM",
                vs.secret_count,
                vs.format.as_str()
            ));
        }
        if let Some(idx) = pipeline.vault_index_status() {
            prefix_parts.push(format!("vault.idx active ({} digest(s))", idx.entry_count));
        }
        if pipeline.watchlist_entry_count() > 0 {
            prefix_parts.push(format!(
                "{} watchlist term(s)",
                pipeline.watchlist_entry_count()
            ));
        }
        let scan_desc = format!(
            "scanning {} AI file(s) ({}) across {} core(s)...",
            file_paths.len(),
            format_bytes(total_bytes),
            cores
        );
        if !prefix_parts.is_empty() {
            eprintln!("sanitai: {}; {scan_desc}", prefix_parts.join(", "));
        } else if total_bytes >= 1_000_000 || file_paths.len() >= 10 {
            eprintln!("sanitai: {scan_desc}");
        }
    }

    // Read stdin payload BEFORE applying the OS sandbox.
    let mut stdin_contents: Vec<String> = Vec::new();
    for _ in &stdin_paths {
        let mut buf = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
            tracing::warn!("stdin read error: {e}");
        } else {
            stdin_contents.push(buf);
        }
    }

    // Apply strict stateless OS scan sandbox (blocks IP network, exec, and all
    // writes to user directories — scan results live strictly in RAM).
    if !args.no_sandbox && cfg.runtime.sandbox {
        let sandbox = create_sandbox();
        if let Err(e) = sandbox.apply_scan(None) {
            tracing::warn!("sandbox apply_scan failed: {e}");
        }
    }

    let mut all_findings: Vec<Finding> = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut total_turns = 0usize;
    let mut hidden_by_confidence = 0usize;

    // Process stdin turns.
    for content in stdin_contents {
        files_scanned += 1;
        total_turns += 1;
        let raw = pipeline.scan_stdin_text(content);
        let mut kept = Vec::new();
        for f in raw {
            if confidence_passes(&f.confidence, &min_confidence) {
                kept.push(f);
            } else {
                hidden_by_confidence += 1;
            }
        }
        dedupe_by_fingerprint(&mut kept);
        all_findings.extend(kept);
    }

    // Process AI conversation files in parallel across all CPU cores with live
    // TTY stderr progress; results stay strictly in RAM (zero disk writes).
    let progress = CliProgress::new(!file_paths.is_empty());
    let outcomes = pipeline.scan_files_parallel(&file_paths, None, |ev| {
        progress.on_event(&ev);
    });
    progress.finish();

    for outcome in outcomes {
        match outcome {
            Ok(res) => {
                if res.skipped {
                    files_skipped += 1;
                    continue;
                }
                files_scanned += 1;
                total_turns += res.turns;
                let mut kept = Vec::new();
                for f in res.findings {
                    if confidence_passes(&f.confidence, &min_confidence) {
                        kept.push(f);
                    } else {
                        hidden_by_confidence += 1;
                    }
                }
                dedupe_by_fingerprint(&mut kept);
                all_findings.extend(kept);
            }
            Err((path, _sz, e)) => {
                tracing::warn!(path = %path.display(), "scan error: {e}");
                files_skipped += 1;
            }
        }
    }

    dedupe_by_fingerprint(&mut all_findings);

    let (display_findings, hidden_by_context) = if args.show_all {
        (all_findings.clone(), 0usize)
    } else {
        let mut shown = Vec::new();
        let mut hidden = 0usize;
        for f in &all_findings {
            if is_default_visible_context(&f.context_class)
                || (args.include_synthetic && f.is_synthetic())
            {
                shown.push(f.clone());
            } else {
                hidden += 1;
            }
        }
        (shown, hidden)
    };

    let has_findings = !display_findings.is_empty();
    let stats = ScanStats {
        files_scanned,
        files_skipped,
        total_turns,
        hidden_by_confidence,
        hidden_by_context,
    };

    match args.format {
        OutputFormat::Human => {
            print_human(&display_findings, &stats, |raw| {
                pipeline.describe_vault_match(raw)
            });
        }
        OutputFormat::Json => {
            if let Err(e) = print_json(&all_findings, |raw| pipeline.describe_vault_match(raw)) {
                eprintln!("sanitai: JSON output error: {e}");
                return 2;
            }
        }
        OutputFormat::Sarif => {
            if let Err(e) = print_sarif(&all_findings, env!("CARGO_PKG_VERSION")) {
                eprintln!("sanitai: SARIF output error: {e}");
                return 2;
            }
        }
    }

    if has_findings && !args.exit_zero {
        1
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// redact
// ---------------------------------------------------------------------------

pub fn run_redact(args: RedactArgs, config_path: Option<&Path>) -> i32 {
    let cfg = match load_cli_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sanitai: config error: {e}");
            return 2;
        }
    };

    match do_redact(args, &cfg) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sanitai redact: {e}");
            2
        }
    }
}

fn do_redact(args: RedactArgs, cfg: &SanitaiConfig) -> Result<()> {
    let min_confidence = args
        .confidence
        .as_ref()
        .map(filter_to_confidence)
        .unwrap_or_else(|| config_min_confidence(cfg));

    let mut extra_rules_dirs: Vec<PathBuf> = cfg
        .policy
        .extra_rules_dirs
        .iter()
        .map(|s| expand_tilde(s))
        .collect();
    extra_rules_dirs.extend(args.rules_dir.iter().cloned());

    let mut watchlist_paths: Vec<PathBuf> = cfg
        .policy
        .watchlist_files
        .iter()
        .map(|s| expand_tilde(s))
        .collect();
    watchlist_paths.extend(args.watchlist.iter().cloned());

    let op_items_json = match args.op_items.as_deref() {
        Some(p) => Some(read_op_items_source(p)?),
        None => None,
    };

    let vault_bytes: Option<Vec<u8>> = match args.vault.as_deref() {
        Some(p) => {
            let mut z = read_vault_bytes(p)?;
            Some(std::mem::take(&mut *z))
        }
        None => None,
    };

    let mut opts = PipelineOptions::from_config(cfg);
    opts.extra_rules_dirs = extra_rules_dirs;
    opts.watchlist_paths = watchlist_paths;
    opts.op_items_json = op_items_json;
    opts.vault_bytes = vault_bytes;
    opts.use_vault_index = !args.no_vault_index;
    opts.include_synthetic = args.include_synthetic;

    let pipeline = ScanPipeline::new(opts).map_err(|e| anyhow::anyhow!("{e}"))?;
    let scan_res = pipeline
        .scan_file(&args.file)
        .with_context(|| format!("scan {}", args.file.display()))?;
    if scan_res.skipped {
        anyhow::bail!(
            "{} is not a recognized AI conversation or export format",
            args.file.display()
        );
    }

    // If `--findings <JSON>` was provided, restrict redaction to the exact
    // fingerprints present in that JSON report (matching this file if multiple
    // files were in the report). Otherwise redact all visible findings meeting
    // confidence/context policy.
    let target_findings: Vec<Finding> = if let Some(ref findings_path) = args.findings {
        let bytes = std::fs::read(findings_path)
            .with_context(|| format!("read findings file {}", findings_path.display()))?;
        let json_findings: Vec<FindingJson> =
            serde_json::from_slice(&bytes).context("parse findings JSON")?;
        let canonical_target = std::fs::canonicalize(&args.file).ok();
        let wanted_fps: HashSet<String> = json_findings
            .iter()
            .filter(|jf| {
                let jf_path = Path::new(&jf.file);
                if jf_path == args.file.as_path() {
                    return true;
                }
                if let (Some(ct), Ok(cj)) = (&canonical_target, std::fs::canonicalize(jf_path)) {
                    return ct == &cj;
                }
                jf_path.file_name() == args.file.file_name()
            })
            .filter(|jf| !jf.fingerprint.is_empty())
            .map(|jf| jf.fingerprint.clone())
            .collect();
        if wanted_fps.is_empty() {
            // Legacy JSON without fingerprints: keep findings matching detector IDs.
            let wanted_detectors: HashSet<&str> = json_findings
                .iter()
                .map(|jf| jf.detector.as_str())
                .collect();
            scan_res
                .findings
                .into_iter()
                .filter(|f| wanted_detectors.contains(f.detector_id))
                .collect()
        } else {
            scan_res
                .findings
                .into_iter()
                .filter(|f| wanted_fps.contains(&f.fingerprint_hex()))
                .collect()
        }
    } else {
        scan_res
            .findings
            .into_iter()
            .filter(|f| confidence_passes(&f.confidence, &min_confidence))
            .filter(|f| args.show_all || is_default_visible_context(&f.context_class))
            .collect()
    };

    let mode = resolve_redact_mode(args.mode.as_ref(), args.mask_with_type, cfg);
    let custom_mask = args.mask.or_else(|| cfg.redact.custom_mask.clone());
    let mut redactor = Redactor::with_custom_mask(mode, custom_mask);

    if args.stdout {
        let raw =
            std::fs::read(&args.file).with_context(|| format!("read {}", args.file.display()))?;
        let (out_bytes, report) = redact_bytes(&args.file, &raw, &target_findings, &mut redactor)?;
        use std::io::Write;
        std::io::stdout().write_all(&out_bytes)?;
        eprintln!(
            "sanitai redact: {} replacement(s) ({:?}).",
            report.replacements, report.format
        );
        return Ok(());
    }

    let out_path = if args.in_place {
        args.file.clone()
    } else if let Some(out) = args.output {
        out
    } else {
        let mut s = args.file.as_os_str().to_owned();
        s.push(".sanitized");
        PathBuf::from(s)
    };

    let report = redact_file(&args.file, &out_path, &target_findings, &mut redactor)?;
    println!(
        "sanitai redact: wrote {} ({} replacement(s), {:?}).",
        out_path.display(),
        report.replacements,
        report.format
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

pub fn run_config(args: ConfigArgs, config_path: Option<&Path>) -> i32 {
    let cfg = match load_cli_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sanitai config: INVALID config — {e}");
            return 2;
        }
    };

    match args.action {
        ConfigAction::Show => match toml::to_string_pretty(&cfg) {
            Ok(s) => {
                print!("{s}");
                0
            }
            Err(e) => {
                eprintln!("sanitai config: serialize error: {e}");
                2
            }
        },
        ConfigAction::Validate { rules_dir } => {
            println!("[OK] config schema_version = {}", cfg.schema_version);
            let mut dirs: Vec<PathBuf> = cfg
                .policy
                .extra_rules_dirs
                .iter()
                .map(|s| expand_tilde(s))
                .filter(|d| d.exists())
                .collect();
            for explicit in rules_dir {
                if !explicit.exists() {
                    eprintln!(
                        "[FAIL] rules directory does not exist: {}",
                        explicit.display()
                    );
                    return 2;
                }
                dirs.push(explicit);
            }
            let builtin_count = sanitai_detectors::list_builtin_rules().len();
            println!("[OK] built-in detectors: {builtin_count}");

            if !dirs.is_empty() {
                match validate_rules_in_dirs(&dirs) {
                    Ok(rules) => {
                        println!("[OK] custom rules loaded: {}", rules.len());
                        for r in &rules {
                            println!("     - {} ({})", r.id, r.path.display());
                        }
                    }
                    Err(errors) => {
                        for err in errors {
                            eprintln!("[FAIL] {err}");
                        }
                        return 2;
                    }
                }
            }
            // Validate ignore patterns too.
            for pat in &cfg.policy.ignore_patterns {
                if let Err(e) = sanitai_core::config::compile_ignore_pattern(pat) {
                    eprintln!("[FAIL] ignore pattern: {e}");
                    return 2;
                }
            }
            println!("\nsanitai config: valid.");
            0
        }
    }
}

// ---------------------------------------------------------------------------
// tui
// ---------------------------------------------------------------------------

pub fn run_tui(args: TuiArgs) -> i32 {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        eprintln!(
            "sanitai: the TUI requires an interactive terminal. Use `sanitai scan` for non-interactive use."
        );
        return 2;
    }
    let res = if args.path.is_empty() {
        sanitai_tui::run()
    } else {
        sanitai_tui::run_with_paths(args.path)
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sanitai tui: {e}");
            2
        }
    }
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

pub fn run_verify(args: VerifyArgs) -> i32 {
    let mut ok = true;

    if !args.no_sandbox {
        let sandbox = create_sandbox();
        match sandbox.apply_scan(None) {
            Ok(()) => println!("[OK] sandbox: scan profile applied (network & exec blocked)"),
            Err(e) => {
                eprintln!("[WARN] sandbox: {e} (non-fatal on some platforms)");
            }
        }
    }

    let synthetic_key = "AKIASANITAIFAKE12345";
    let pipe = match ScanPipeline::new(PipelineOptions {
        include_synthetic: true,
        use_vault_index: false,
        ..Default::default()
    }) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[FAIL] pipeline init: {e}");
            return 1;
        }
    };
    let findings = pipe.scan_stdin_text(synthetic_key.to_owned());

    if findings.is_empty() {
        eprintln!("[FAIL] detectors: synthetic key not detected");
        ok = false;
    } else {
        println!(
            "[OK] detectors: {} built-in rules active, synthetic secret detected ({} finding(s))",
            RegexDetector::new().active_rule_count(),
            findings.len()
        );
    }

    if ok {
        println!("\nsanitai: all checks passed");
        0
    } else {
        1
    }
}
