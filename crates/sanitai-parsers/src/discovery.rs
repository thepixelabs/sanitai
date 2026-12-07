//! Auto-discovery of known LLM conversation stores and MCP configs across
//! macOS, Linux, and Windows.
//!
//! Supported sources:
//! - Claude Code: `~/.claude/projects/**/*.jsonl` and `~/.claude/history.jsonl`
//! - Claude Desktop & MCP: `claude_desktop_config.json`, `Logs/Claude/mcp*.log`,
//!   `~/.claude.json`, `~/.cursor/mcp.json`, `~/.mcp.json`
//! - Cursor: `workspaceStorage/**/state.vscdb` and `globalStorage/state.vscdb`
//! - VS Code Copilot (`Code`, `Code - Insiders`, `VSCodium`):
//!   `workspaceStorage/*/chatSessions/*.{json,jsonl}`,
//!   `globalStorage/emptyWindowChatSessions/*.{json,jsonl}`,
//!   and `logs/**/*Copilot*Chat*.log`
//! - Gemini CLI & Antigravity & Google Takeout:
//!   `~/.gemini/tmp/*/chats/session-*.json`, `~/.gemini/tmp/*/logs.json`,
//!   `~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript*.jsonl`,
//!   `Takeout/My Activity/Gemini Apps/MyActivity.json`, `Takeout/Gemini/MyActivity.json`
//! - Codex CLI: `~/.codex/sessions/**/*.jsonl` and `~/.codex/history.jsonl`
//! - OpenCode: `~/.local/share/opencode/{opencode.db,storage/**/*.json,tool-output/*}`
//! - Cline / Roo Code / Kilo Code: `globalStorage/<ext>/tasks/*/{api_conversation_history,ui_messages}.json`
//! - `SANITAI_EXTRA_PATHS`: platform-native `PATH`-separated glob patterns
//!   (`:` on Unix, `;` on Windows via `std::env::split_paths`)

#![deny(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use sanitai_core::turn::SourceKind;
use walkdir::WalkDir;

/// Logical file shape, independent of the owning tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileFormat {
    Jsonl,
    Json,
    Toml,
    Sqlite,
    TextLike,
    Archive,
}

#[derive(Debug, Clone)]
pub struct DiscoveredSource {
    pub kind: SourceKind,
    pub path: PathBuf,
    pub format: FileFormat,
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Discover all known LLM conversation sources under `home`.
///
/// `home` is the user's home directory (usually `dirs_next::home_dir()`). It is
/// taken as a parameter so tests can point at synthetic directory trees.
pub fn discover_all(home: &Path) -> Vec<DiscoveredSource> {
    let mut out: Vec<DiscoveredSource> = Vec::new();

    discover_claude_code(home, &mut out);
    discover_claude_desktop_and_mcp(home, &mut out);
    discover_cursor(home, &mut out);
    discover_copilot(home, &mut out);
    discover_gemini_and_antigravity(home, &mut out);
    discover_codex(home, &mut out);
    discover_opencode(home, &mut out);
    discover_cline(home, &mut out);
    discover_extra_paths(&mut out);

    // Deduplicate by canonical path.
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

// ---------------------------------------------------------------------------
// Platform config/data root helpers
// ---------------------------------------------------------------------------

/// Return the per-user application config roots for VS Code / Cursor / Claude
/// Desktop (`~/Library/Application Support` on macOS, `$XDG_CONFIG_HOME` /
/// `~/.config` on Linux, `%APPDATA%` + `~/AppData/Roaming` on Windows).
fn app_config_roots(home: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![home.join("Library").join("Application Support")]
    }
    #[cfg(target_os = "linux")]
    {
        vec![xdg_config_home(home)]
    }
    #[cfg(target_os = "windows")]
    {
        let mut roots = vec![home.join("AppData").join("Roaming")];
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let p = PathBuf::from(appdata);
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
        roots
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = home;
        Vec::new()
    }
}

fn claude_log_roots(home: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![home.join("Library").join("Logs").join("Claude")]
    }
    #[cfg(target_os = "linux")]
    {
        let mut roots = vec![
            xdg_config_home(home).join("Claude").join("logs"),
            xdg_config_home(home).join("claude").join("logs"),
            home.join(".local")
                .join("share")
                .join("Claude")
                .join("logs"),
        ];
        if let Ok(state) = std::env::var("XDG_STATE_HOME") {
            if !state.is_empty() {
                roots.push(PathBuf::from(state).join("Claude").join("logs"));
            }
        }
        roots
    }
    #[cfg(target_os = "windows")]
    {
        app_config_roots(home)
            .into_iter()
            .map(|r| r.join("Claude").join("logs"))
            .collect()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = home;
        Vec::new()
    }
}

fn opencode_data_roots(home: &Path) -> Vec<PathBuf> {
    #[allow(unused_mut)]
    let mut roots = vec![home.join(".local").join("share").join("opencode")];
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
            if !xdg_data.is_empty() {
                let p = PathBuf::from(xdg_data).join("opencode");
                if !roots.contains(&p) {
                    roots.push(p);
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        roots.push(home.join("AppData").join("Local").join("opencode"));
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let p = PathBuf::from(local).join("opencode");
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
    }
    roots
}

// ---------------------------------------------------------------------------
// Per-tool probes
// ---------------------------------------------------------------------------

fn discover_claude_code(home: &Path, out: &mut Vec<DiscoveredSource>) {
    let projects = home.join(".claude").join("projects");
    walk_files(&projects, 6, &["jsonl"], |path| {
        push_canonical(out, SourceKind::ClaudeCode, FileFormat::Jsonl, path);
    });

    let history = home.join(".claude").join("history.jsonl");
    if history.is_file() {
        push_canonical(out, SourceKind::ClaudeCode, FileFormat::Jsonl, &history);
    }
}

fn discover_claude_desktop_and_mcp(home: &Path, out: &mut Vec<DiscoveredSource>) {
    // Only probe known config files — avoid grabbing unrelated Electron internal caches.
    for root in app_config_roots(home) {
        for folder in ["Claude", "claude"] {
            let cfg = root.join(folder).join("claude_desktop_config.json");
            if cfg.is_file() {
                push_canonical(out, SourceKind::ClaudeDesktop, FileFormat::Json, &cfg);
            }
        }
    }

    // Claude Desktop MCP server logs (`Logs/Claude/mcp*.log`).
    for log_dir in claude_log_roots(home) {
        if !log_dir.exists() {
            continue;
        }
        for entry in WalkDir::new(&log_dir)
            .max_depth(2)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("mcp") && name.ends_with(".log") {
                push_canonical(
                    out,
                    SourceKind::ClaudeDesktop,
                    FileFormat::TextLike,
                    entry.path(),
                );
            }
        }
    }

    // Standalone MCP configs (`~/.claude.json`, `~/.cursor/mcp.json`, `~/.mcp.json`).
    for mcp_path in [
        home.join(".claude.json"),
        home.join(".cursor").join("mcp.json"),
        home.join(".mcp.json"),
    ] {
        if mcp_path.is_file() {
            push_canonical(out, SourceKind::McpConfig, FileFormat::Json, &mcp_path);
        }
    }
}

fn discover_cursor(home: &Path, out: &mut Vec<DiscoveredSource>) {
    for root in app_config_roots(home) {
        let user_dir = root.join("Cursor").join("User");

        let ws = user_dir.join("workspaceStorage");
        walk_files(&ws, 6, &["vscdb"], |path| {
            if path.file_name().and_then(|n| n.to_str()) == Some("state.vscdb") {
                push_canonical(out, SourceKind::Cursor, FileFormat::Sqlite, path);
            }
        });

        let global_db = user_dir.join("globalStorage").join("state.vscdb");
        if global_db.is_file() {
            push_canonical(out, SourceKind::Cursor, FileFormat::Sqlite, &global_db);
        }
    }
}

fn discover_copilot(home: &Path, out: &mut Vec<DiscoveredSource>) {
    const EDITORS: &[&str] = &["Code", "Code - Insiders", "VSCodium"];

    for root in app_config_roots(home) {
        for editor in EDITORS {
            let editor_root = root.join(editor);
            if !editor_root.exists() {
                continue;
            }

            // 1. Modern VS Code Copilot `workspaceStorage/*/chatSessions/*.{json,jsonl}`.
            let ws_storage = editor_root.join("User").join("workspaceStorage");
            if ws_storage.exists() {
                for entry in WalkDir::new(&ws_storage)
                    .max_depth(4)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let path = entry.path();
                    let in_chat_sessions = path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        == Some("chatSessions");
                    if in_chat_sessions {
                        push_copilot_session(path, out);
                    }
                }
            }

            // 2. Modern VS Code Copilot `globalStorage/emptyWindowChatSessions/*.{json,jsonl}`.
            let empty_win = editor_root
                .join("User")
                .join("globalStorage")
                .join("emptyWindowChatSessions");
            if empty_win.exists() {
                for entry in WalkDir::new(&empty_win)
                    .max_depth(2)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if entry.file_type().is_file() {
                        push_copilot_session(entry.path(), out);
                    }
                }
            }

            // 3. Legacy `*Copilot*Chat*.log`.
            let logs = editor_root.join("logs");
            if logs.exists() {
                for entry in WalkDir::new(&logs)
                    .max_depth(6)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy();
                    if name.contains("Copilot") && name.contains("Chat") && name.ends_with(".log") {
                        push_canonical(
                            out,
                            SourceKind::GitHubCopilot,
                            FileFormat::TextLike,
                            entry.path(),
                        );
                    }
                }
            }
        }
    }
}

fn push_copilot_session(path: &Path, out: &mut Vec<DiscoveredSource>) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("json") => push_canonical(out, SourceKind::GitHubCopilot, FileFormat::Json, path),
        Some("jsonl") => push_canonical(out, SourceKind::GitHubCopilot, FileFormat::Jsonl, path),
        _ => {}
    }
}

fn discover_gemini_and_antigravity(home: &Path, out: &mut Vec<DiscoveredSource>) {
    // 1. Gemini CLI: `~/.gemini/tmp/*/chats/session-*.json` and `~/.gemini/tmp/*/logs.json`.
    let gemini_tmp = home.join(".gemini").join("tmp");
    if gemini_tmp.exists() {
        for entry in WalkDir::new(&gemini_tmp)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy();
            let in_chats = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("chats");
            if (in_chats && name.starts_with("session-") && name.ends_with(".json"))
                || name == "logs.json"
            {
                push_canonical(out, SourceKind::GeminiCli, FileFormat::Json, path);
            }
        }
    }

    // 2. Antigravity: `~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript*.jsonl`
    //    and `~/.gemini/antigravity/**/*.jsonl`.
    let agy_brain = home.join(".gemini").join("antigravity-cli").join("brain");
    if agy_brain.exists() {
        for entry in WalkDir::new(&agy_brain)
            .max_depth(5)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            if name == "transcript.jsonl" || name == "transcript_full.jsonl" {
                push_canonical(
                    out,
                    SourceKind::Antigravity,
                    FileFormat::Jsonl,
                    entry.path(),
                );
            }
        }
    }

    let agy_alt = home.join(".gemini").join("antigravity");
    walk_files(&agy_alt, 6, &["jsonl"], |path| {
        push_canonical(out, SourceKind::Antigravity, FileFormat::Jsonl, path);
    });

    // 3. Google Takeout (`My Activity/Gemini Apps/MyActivity.json` and `Gemini/MyActivity.json`).
    let takeout_roots = [
        home.join("Downloads")
            .join("Takeout")
            .join("My Activity")
            .join("Gemini Apps"),
        home.join("Takeout").join("My Activity").join("Gemini Apps"),
        home.join("Downloads").join("Takeout").join("Gemini"),
        home.join("Takeout").join("Gemini"),
    ];
    for root in &takeout_roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() && entry.file_name() == "MyActivity.json" {
                push_canonical(out, SourceKind::GeminiCli, FileFormat::Json, entry.path());
            }
        }
    }
}

fn discover_codex(home: &Path, out: &mut Vec<DiscoveredSource>) {
    let sessions = home.join(".codex").join("sessions");
    walk_files(&sessions, 6, &["jsonl"], |path| {
        push_canonical(out, SourceKind::CodexCli, FileFormat::Jsonl, path);
    });

    let history = home.join(".codex").join("history.jsonl");
    if history.is_file() {
        push_canonical(out, SourceKind::CodexCli, FileFormat::Jsonl, &history);
    }
}

fn discover_opencode(home: &Path, out: &mut Vec<DiscoveredSource>) {
    for root in opencode_data_roots(home) {
        if !root.exists() {
            continue;
        }
        let db = root.join("opencode.db");
        if db.is_file() {
            push_canonical(out, SourceKind::OpenCode, FileFormat::Sqlite, &db);
        }

        let storage = root.join("storage");
        walk_files(&storage, 6, &["json"], |path| {
            push_canonical(out, SourceKind::OpenCode, FileFormat::Json, path);
        });

        let tool_out = root.join("tool-output");
        if tool_out.exists() {
            for entry in WalkDir::new(&tool_out)
                .max_depth(2)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file() {
                    push_canonical(
                        out,
                        SourceKind::OpenCode,
                        FileFormat::TextLike,
                        entry.path(),
                    );
                }
            }
        }
    }
}

fn discover_cline(home: &Path, out: &mut Vec<DiscoveredSource>) {
    const EDITORS: &[&str] = &["Code", "Code - Insiders", "VSCodium", "Cursor"];
    const EXTENSIONS: &[&str] = &[
        "saoudrizwan.claude-dev",
        "rooveterinaryinc.roo-cline",
        "kilocode.kilo-code",
    ];

    for root in app_config_roots(home) {
        for editor in EDITORS {
            let gs = root.join(editor).join("User").join("globalStorage");
            if !gs.exists() {
                continue;
            }
            for ext in EXTENSIONS {
                let tasks = gs.join(ext).join("tasks");
                if !tasks.exists() {
                    continue;
                }
                for entry in WalkDir::new(&tasks)
                    .max_depth(3)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy();
                    if name == "api_conversation_history.json" || name == "ui_messages.json" {
                        push_canonical(out, SourceKind::Cline, FileFormat::Json, entry.path());
                    }
                }
            }
        }
    }
}

fn discover_extra_paths(out: &mut Vec<DiscoveredSource>) {
    let Some(raw) = std::env::var_os("SANITAI_EXTRA_PATHS") else {
        return;
    };
    for entry_path in std::env::split_paths(&raw) {
        if entry_path.as_os_str().is_empty() {
            continue;
        }
        let Some(pattern) = entry_path.to_str() else {
            continue;
        };
        let mut matched_any = false;
        if let Ok(paths) = glob::glob(pattern) {
            for matched in paths.flatten() {
                matched_any = true;
                let format = classify(&matched);
                push_canonical(out, SourceKind::Generic, format, &matched);
            }
        } else {
            tracing::debug!(pattern, "SANITAI_EXTRA_PATHS: invalid glob, skipping");
        }
        if !matched_any && entry_path.is_file() {
            let format = classify(&entry_path);
            push_canonical(out, SourceKind::Generic, format, &entry_path);
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn walk_files(root: &Path, max_depth: usize, exts: &[&str], mut visit: impl FnMut(&Path)) {
    if !root.exists() {
        return;
    }
    let walker = WalkDir::new(root)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !matches!(e.file_name().to_str(), Some(".git") | Some("node_modules")));

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if exts.iter().any(|want| want.eq_ignore_ascii_case(ext)) {
            visit(path);
        }
    }
}

fn push_canonical(
    out: &mut Vec<DiscoveredSource>,
    kind: SourceKind,
    format: FileFormat,
    path: &Path,
) {
    let Ok(canonical) = path.canonicalize() else {
        return;
    };
    let Ok(meta) = std::fs::metadata(&canonical) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    out.push(DiscoveredSource {
        kind,
        path: canonical,
        format,
    });
}

fn classify(path: &Path) -> FileFormat {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("jsonl") => FileFormat::Jsonl,
        Some("json") => FileFormat::Json,
        Some("toml") => FileFormat::Toml,
        Some("vscdb") | Some("db") | Some("sqlite") | Some("sqlite3") => FileFormat::Sqlite,
        Some("zip") | Some("tar") | Some("gz") | Some("tgz") => FileFormat::Archive,
        _ => FileFormat::TextLike,
    }
}

#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
fn xdg_config_home(home: &Path) -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    home.join(".config")
}
