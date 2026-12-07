//! `sanitai discover` — grouped provider summary (default) and `--files` detailed view.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use sanitai_core::turn::SourceKind;
use sanitai_engine::filter_discovered_by_sources;
use sanitai_parsers::discover_all;

use crate::commands::load_cli_config;
use crate::progress::format_bytes;
use crate::DiscoverArgs;

struct ProviderGroup {
    kind: SourceKind,
    label: &'static str,
    filter_key: &'static str,
    files: Vec<(PathBuf, u64, bool)>,
    total_bytes: u64,
    ignored_count: usize,
}

fn provider_meta(kind: &SourceKind) -> (&'static str, &'static str) {
    match kind {
        SourceKind::ClaudeCode => ("Claude Code", "claude"),
        SourceKind::ClaudeDesktop => ("Claude Desktop", "claude"),
        SourceKind::ClaudeWeb => ("Claude Web", "claude"),
        SourceKind::ChatGpt => ("ChatGPT", "chatgpt"),
        SourceKind::CodexCli => ("Codex CLI", "codex"),
        SourceKind::GeminiCli => ("Gemini CLI", "gemini"),
        SourceKind::Antigravity => ("Antigravity", "antigravity"),
        SourceKind::GitHubCopilot => ("GitHub Copilot", "copilot"),
        SourceKind::Cursor => ("Cursor", "cursor"),
        SourceKind::OpenCode => ("OpenCode", "opencode"),
        SourceKind::Cline => ("Cline / Roo", "cline"),
        SourceKind::Aider => ("Aider", "aider"),
        SourceKind::McpConfig => ("MCP Configs", "mcp"),
        SourceKind::Generic => ("Other AI", "generic"),
        SourceKind::Stdin => ("Stdin", "stdin"),
    }
}

fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        let rem = s.len() - idx;
        if idx > 0 && rem % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn display_path(path: &Path, home: &Path, absolute: bool) -> String {
    if absolute {
        return path.display().to_string();
    }
    match path.strip_prefix(home) {
        Ok(rel) if rel.as_os_str().is_empty() => "~/".to_owned(),
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => path.display().to_string(),
    }
}

/// Find a concise location string for a group of files belonging to one AI provider.
fn summarize_location(files: &[(PathBuf, u64, bool)], home: &Path, absolute: bool) -> String {
    let Some((first, _, _)) = files.first() else {
        return String::new();
    };
    if files.len() == 1 {
        return display_path(first, home, absolute);
    }

    // Compute longest common directory prefix across all parent directories.
    let mut prefix: Vec<Component<'_>> = first
        .parent()
        .map(|p| p.components().collect())
        .unwrap_or_default();
    for (p, _, _) in &files[1..] {
        let comps: Vec<Component<'_>> = p
            .parent()
            .map(|d| d.components().collect())
            .unwrap_or_default();
        let shared = prefix
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix.truncate(shared);
    }

    let common: PathBuf = prefix.into_iter().collect();
    // If files are spread directly under `$HOME` or `~/Library` (e.g. Claude Desktop
    // spanning `Application Support/Claude` + `Logs/Claude`), show the first path
    // plus count instead of an overly broad directory like `~/` or `~/Library/`.
    let home_library = home.join("Library");
    let home_app_support = home_library.join("Application Support");
    let is_too_broad = common.as_os_str().is_empty()
        || common == home
        || common == home_library
        || common == home_app_support
        || common == Path::new("/");
    if is_too_broad {
        format!(
            "{} (+{} more)",
            display_path(first, home, absolute),
            files.len() - 1
        )
    } else {
        let shown = display_path(&common, home, absolute);
        if shown.ends_with('/') {
            shown
        } else {
            format!("{shown}/")
        }
    }
}

pub fn run_discover(args: DiscoverArgs, config_path: Option<&Path>) -> i32 {
    let home = dirs_next::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let mut sources = discover_all(&home);
    if !args.source.is_empty() {
        filter_discovered_by_sources(&mut sources, &args.source);
    }
    if sources.is_empty() {
        println!("sanitai: no AI conversation sources found.");
        println!(
            "Try `sanitai scan <path>` to scan a specific AI export file, directory, or .zip archive."
        );
        return 0;
    }

    let ignore = load_cli_config(config_path)
        .map(|c| c.policy.ignore_matcher())
        .unwrap_or_default();

    // Group discovered files by AI provider.
    let mut by_provider: BTreeMap<String, ProviderGroup> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    let mut total_ignored: usize = 0;

    for src in sources {
        let sz = std::fs::metadata(&src.path).map(|m| m.len()).unwrap_or(0);
        let is_ignored = ignore.is_ignored(&src.path);
        total_bytes = total_bytes.saturating_add(sz);
        if is_ignored {
            total_ignored += 1;
        }
        let (label, filter_key) = provider_meta(&src.kind);
        let entry = by_provider
            .entry(format!("{:?}", src.kind))
            .or_insert_with(|| ProviderGroup {
                kind: src.kind,
                label,
                filter_key,
                files: Vec::new(),
                total_bytes: 0,
                ignored_count: 0,
            });
        entry.total_bytes = entry.total_bytes.saturating_add(sz);
        if is_ignored {
            entry.ignored_count += 1;
        }
        entry.files.push((src.path, sz, is_ignored));
    }

    let mut groups: Vec<ProviderGroup> = by_provider.into_values().collect();
    groups.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.files.len().cmp(&a.files.len()))
            .then_with(|| a.label.cmp(b.label))
    });

    let total_files: usize = groups.iter().map(|g| g.files.len()).sum();
    let provider_word = if groups.len() == 1 {
        "provider"
    } else {
        "providers"
    };
    if total_ignored > 0 {
        println!(
            "Found {} AI conversation files ({}) across {} {provider_word} ({} ignored):",
            format_count(total_files),
            format_bytes(total_bytes),
            groups.len(),
            format_count(total_ignored),
        );
    } else {
        println!(
            "Found {} AI conversation files ({}) across {} {provider_word}:",
            format_count(total_files),
            format_bytes(total_bytes),
            groups.len(),
        );
    }
    println!();

    if args.files {
        for g in &groups {
            println!(
                "  {} ({} file(s), {}, --source {}):",
                g.label,
                format_count(g.files.len()),
                format_bytes(g.total_bytes),
                g.filter_key,
            );
            for (path, sz, is_ignored) in &g.files {
                let mark = if *is_ignored { "  (ignored)" } else { "" };
                println!(
                    "    {:>9}  {}{}",
                    format_bytes(*sz),
                    display_path(path, &home, args.absolute),
                    mark,
                );
            }
            println!();
        }
    } else {
        println!(
            "  {:<16} {:>7}  {:>9}  {:<12} Location",
            "Provider", "Files", "Size", "--source"
        );
        println!("  {}", "─".repeat(72));
        for g in &groups {
            let _ = &g.kind;
            let loc = summarize_location(&g.files, &home, args.absolute);
            let ign = if g.ignored_count > 0 {
                format!(" ({} ignored)", g.ignored_count)
            } else {
                String::new()
            };
            println!(
                "  {:<16} {:>7}  {:>9}  {:<12} {}{}",
                g.label,
                format_count(g.files.len()),
                format_bytes(g.total_bytes),
                g.filter_key,
                loc,
                ign,
            );
        }
        println!();
        println!("Next steps:");
        println!("  sanitai scan --since 7d       Scan recent AI chats only");
        println!("  sanitai scan --source <name>  Scan a single provider (e.g. claude, opencode)");
        println!("  sanitai tui                   Launch interactive TUI");
        println!("  sanitai discover --files      List every individual file path");
    }

    0
}
