//! Human-readable AI provider, project, and conversation provenance for TUI findings.
//!
//! Works in two tiers:
//! 1. [`infer_provenance_from_path`] — zero-I/O path decoding for every supported
//!    AI tool (works even when the source file was moved or deleted).
//! 2. [`enrich_provenance_for_findings`] — fast, bounded (first 64 KB) metadata
//!    extraction ONLY for files that actually produced findings (`cwd`, git branch,
//!    timestamp, session summary / first user prompt, or VS Code `workspace.json`),
//!    with every matched secret scrubbed out of free-text snippets.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use sanitai_core::finding::Finding;

const MAX_ENRICH_BYTES: u64 = 64 * 1024;
const MAX_SNIPPET_CHARS: usize = 72;

/// Human-readable context describing where a finding came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingProvenance {
    /// Human AI provider label (e.g. `"Claude Code"`, `"Antigravity"`, `"OpenCode"`).
    pub provider: &'static str,
    /// Short project/workspace name (e.g. `"sanitai"`, `"global history"`, `"~/.claude.json"`).
    pub project: String,
    /// Optional full project directory shortened with `~/`.
    pub project_dir: Option<String>,
    /// Human-readable conversation/session label (summary, first prompt, or short ID).
    pub conversation: String,
    /// Optional formatted timestamp (`YYYY-MM-DD HH:MM`).
    pub session_date: Option<String>,
    /// Optional git branch recorded in the transcript (e.g. Claude Code `gitBranch`).
    pub git_branch: Option<String>,
}

/// Shorten a path under `$HOME` to `~/...` for readable terminal display.
pub fn shorten_home_path(path: &Path) -> String {
    if let Some(home) = dirs_next::home_dir() {
        if let Ok(rel) = path.strip_prefix(&home) {
            if rel.as_os_str().is_empty() {
                return "~/".to_owned();
            }
            return format!("~/{}", rel.display());
        }
    }
    path.display().to_string()
}

/// Decode a Claude Code project folder name like
/// `-Users-alice-Documents-git-sanitai` into `"sanitai"`.
pub fn decode_claude_project_dir(encoded: &str) -> String {
    let mut rest = encoded.trim_matches('-');
    if rest.is_empty() {
        return "home".to_owned();
    }

    // Strip the current user's encoded home directory prefix when present.
    let mut stripped_home = false;
    if let Some(home) = dirs_next::home_dir() {
        let home_enc: String = home
            .to_string_lossy()
            .chars()
            .map(|c| {
                if c == '/' || c == '\\' || c == '.' {
                    '-'
                } else {
                    c
                }
            })
            .collect();
        let home_trimmed = home_enc.trim_matches('-');
        if !home_trimmed.is_empty() {
            if rest.eq_ignore_ascii_case(home_trimmed) {
                return "~ (home)".to_owned();
            }
            if let Some(after) = rest
                .strip_prefix(home_trimmed)
                .and_then(|s| s.strip_prefix('-'))
            {
                rest = after;
                stripped_home = true;
            }
        }
    }
    if !stripped_home {
        // Generic fallback for `/Users/<name>/...` or `/home/<name>/...`.
        for root in ["Users-", "home-"] {
            if let Some(after_root) = rest.strip_prefix(root) {
                if let Some((_, after_user)) = after_root.split_once('-') {
                    rest = after_user;
                }
                break;
            }
        }
    }

    // Strip common workspace container prefixes so the actual repo name shines.
    for container in [
        "Documents-git-",
        "Documents-Git-",
        "Documents-Projects-",
        "Documents-projects-",
        "Documents-Code-",
        "Documents-code-",
        "Documents-",
        "Desktop-",
        "git-",
        "Git-",
        "Projects-",
        "projects-",
        "Code-",
        "code-",
        "repos-",
        "Repos-",
        "workspace-",
        "workspaces-",
        "src-",
        "dev-",
    ] {
        if let Some(after) = rest.strip_prefix(container) {
            if !after.is_empty() {
                rest = after;
                break;
            }
        }
    }

    if rest.is_empty() {
        "~ (home)".to_owned()
    } else {
        rest.to_owned()
    }
}

fn short_id(raw: &str) -> String {
    let stem = raw
        .strip_suffix(".jsonl")
        .or_else(|| raw.strip_suffix(".json"))
        .unwrap_or(raw);
    if stem.len() > 12 && stem.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        stem.chars().take(8).collect()
    } else {
        stem.to_owned()
    }
}

/// Zero-I/O provenance decoded purely from an AI conversation file's path.
pub fn infer_provenance_from_path(path: &Path) -> FindingProvenance {
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");

    // 1. Claude Code sessions & history
    if let Some(idx) = s.find("/.claude/projects/") {
        let after = &s[idx + "/.claude/projects/".len()..];
        let mut parts = after.split('/');
        let encoded_proj = parts.next().unwrap_or("");
        let project = decode_claude_project_dir(encoded_proj);
        let next_seg = parts.next().unwrap_or(file_name);
        let conversation = if after.contains("/subagents/") {
            format!("{} (subagent {})", short_id(next_seg), short_id(file_name))
        } else {
            short_id(file_name)
        };
        return FindingProvenance {
            provider: "Claude Code",
            project,
            conversation,
            ..Default::default()
        };
    }
    if s.ends_with("/.claude/history.jsonl") {
        return FindingProvenance {
            provider: "Claude Code",
            project: "global history".to_owned(),
            conversation: "history.jsonl".to_owned(),
            ..Default::default()
        };
    }

    // 2. Antigravity
    if let Some(idx) = s
        .find("/antigravity-cli/brain/")
        .or_else(|| s.find("/antigravity/brain/"))
    {
        let marker = if s[idx..].starts_with("/antigravity-cli/brain/") {
            "/antigravity-cli/brain/"
        } else {
            "/antigravity/brain/"
        };
        let after = &s[idx + marker.len()..];
        let conv_id = after.split('/').next().unwrap_or(file_name);
        let short = short_id(conv_id);
        return FindingProvenance {
            provider: "Antigravity",
            project: format!("chat {short}"),
            conversation: short,
            ..Default::default()
        };
    }

    // 3. OpenCode
    if lower.contains("/opencode/") {
        let project = if file_name == "opencode.db" {
            "opencode.db".to_owned()
        } else if lower.contains("/tool-output/") {
            "tool-output".to_owned()
        } else {
            "storage".to_owned()
        };
        return FindingProvenance {
            provider: "OpenCode",
            project,
            conversation: short_id(file_name),
            ..Default::default()
        };
    }

    // 4. Cursor IDE
    if lower.contains("/cursor/") && (file_name == "state.vscdb" || lower.contains("/cursor/user/"))
    {
        let project = if lower.contains("/globalstorage/") {
            "global workspace".to_owned()
        } else if let Some(ws) = extract_workspace_storage_project(path) {
            ws
        } else {
            format!("workspace {}", short_id(parent_name))
        };
        return FindingProvenance {
            provider: "Cursor",
            project,
            conversation: "Composer / Chat".to_owned(),
            ..Default::default()
        };
    }

    // 5. Cline / Roo / Kilo Code
    if lower.contains("saoudrizwan.claude-dev")
        || lower.contains("rooveterinaryinc.roo-cline")
        || lower.contains("kilocode.kilo-code")
        || file_name == "api_conversation_history.json"
        || file_name == "ui_messages.json"
    {
        return FindingProvenance {
            provider: "Cline / Roo",
            project: "tasks".to_owned(),
            conversation: format!("task {}", short_id(parent_name)),
            ..Default::default()
        };
    }

    // 6. VS Code Copilot Chat
    if lower.contains("chatsessions")
        || lower.contains("copilot-chat")
        || lower.contains("github.copilot")
    {
        let project = if lower.contains("emptywindowchatsessions") {
            "empty window".to_owned()
        } else if let Some(ws) = extract_workspace_storage_project(path) {
            ws
        } else if lower.contains("copilot-chat") {
            "extension logs".to_owned()
        } else {
            format!("workspace {}", short_id(parent_name))
        };
        return FindingProvenance {
            provider: "Copilot",
            project,
            conversation: short_id(file_name),
            ..Default::default()
        };
    }

    // 7. Codex CLI
    if lower.contains("/.codex/") {
        let project = if file_name == "history.jsonl" {
            "global history".to_owned()
        } else {
            "sessions".to_owned()
        };
        return FindingProvenance {
            provider: "Codex CLI",
            project,
            conversation: short_id(file_name),
            ..Default::default()
        };
    }

    // 8. Gemini CLI / Google Takeout
    if lower.contains("/.gemini/tmp/") {
        let after = s.split("/.gemini/tmp/").nth(1).unwrap_or("");
        let proj_seg = after.split('/').next().unwrap_or("tmp");
        return FindingProvenance {
            provider: "Gemini CLI",
            project: short_id(proj_seg),
            conversation: short_id(file_name),
            ..Default::default()
        };
    }
    if file_name == "MyActivity.json" || lower.contains("/takeout/") {
        return FindingProvenance {
            provider: "Gemini Takeout",
            project: parent_name.to_owned(),
            conversation: file_name.to_owned(),
            ..Default::default()
        };
    }

    // 9. Claude Desktop & MCP Configs
    if file_name == "claude_desktop_config.json" || lower.contains("/logs/claude/") {
        return FindingProvenance {
            provider: "Claude Desk",
            project: if file_name.ends_with(".log") {
                "MCP logs".to_owned()
            } else {
                "Desktop config".to_owned()
            },
            conversation: file_name.to_owned(),
            ..Default::default()
        };
    }
    if matches!(file_name, "mcp.json" | ".mcp.json" | ".claude.json") {
        let project = if file_name == ".claude.json" {
            "~/.claude.json".to_owned()
        } else if !parent_name.is_empty() {
            format!("{parent_name}/{file_name}")
        } else {
            file_name.to_owned()
        };
        return FindingProvenance {
            provider: "MCP Config",
            project,
            conversation: file_name.to_owned(),
            ..Default::default()
        };
    }

    // 10. Aider
    if file_name.starts_with(".aider.") {
        return FindingProvenance {
            provider: "Aider",
            project: if parent_name.is_empty() {
                "repo".to_owned()
            } else {
                parent_name.to_owned()
            },
            conversation: file_name.to_owned(),
            ..Default::default()
        };
    }

    // 11. ChatGPT / Claude Web / ZIP exports
    if file_name.ends_with(".zip") {
        let provider = if lower.contains("chatgpt") || lower.contains("openai") {
            "ChatGPT"
        } else if lower.contains("claude") {
            "Claude Web"
        } else if lower.contains("takeout") || lower.contains("gemini") {
            "Gemini Takeout"
        } else {
            "Chat Export"
        };
        return FindingProvenance {
            provider,
            project: file_name.to_owned(),
            conversation: file_name.to_owned(),
            ..Default::default()
        };
    }
    if file_name == "conversations.json" {
        let provider = if lower.contains("claude") {
            "Claude Web"
        } else if lower.contains("chatgpt") || lower.contains("openai") {
            "ChatGPT"
        } else {
            "Chat Export"
        };
        return FindingProvenance {
            provider,
            project: if parent_name.is_empty() {
                "export".to_owned()
            } else {
                parent_name.to_owned()
            },
            conversation: file_name.to_owned(),
            ..Default::default()
        };
    }

    // Fallback for explicit AI conversation files in custom folders
    FindingProvenance {
        provider: "AI Chat",
        project: if parent_name.is_empty() {
            file_name.to_owned()
        } else {
            parent_name.to_owned()
        },
        conversation: short_id(file_name),
        ..Default::default()
    }
}

/// Read sibling `workspace.json` under `workspaceStorage/<hash>/` to recover the
/// real project folder name for Cursor and VS Code Copilot Chat.
fn extract_workspace_storage_project(path: &Path) -> Option<String> {
    let mut cur = path.parent()?;
    for _ in 0..4 {
        let ws_json = cur.join("workspace.json");
        if ws_json.is_file() {
            let raw = std::fs::read_to_string(&ws_json).ok()?;
            let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
            let uri = val
                .get("folder")
                .or_else(|| val.get("workspace"))
                .and_then(|v| v.as_str())?;
            let stripped = uri.strip_prefix("file://").unwrap_or(uri);
            let decoded = percent_decode_path(stripped);
            let name = Path::new(&decoded)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())?;
            return Some(name.to_owned());
        }
        cur = cur.parent()?;
    }
    None
}

fn percent_decode_path(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Scrub every matched secret (len >= 4) from a human snippet and collapse
/// whitespace so conversation previews never leak credentials or break layout.
pub fn scrub_snippet(raw: &str, secrets: &[&str]) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    for secret in secrets {
        if secret.len() >= 4 && cleaned.contains(secret) {
            cleaned = cleaned.replace(secret, "[REDACTED]");
        }
    }
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (count, ch) in collapsed.chars().enumerate() {
        if count >= MAX_SNIPPET_CHARS {
            out.push('\u{2026}');
            break;
        }
        out.push(ch);
    }
    out
}

fn format_iso_date(raw: &str) -> Option<String> {
    // Expect ISO-8601 like "2026-12-05T14:22:10.123Z" -> "2026-12-05 14:22"
    if raw.len() >= 16
        && raw.as_bytes().get(4) == Some(&b'-')
        && raw.as_bytes().get(10) == Some(&b'T')
    {
        return Some(format!("{} {}", &raw[..10], &raw[11..16]));
    }
    None
}

fn extract_text_from_json_content(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                    let trimmed = t.trim();
                    if !trimmed.is_empty()
                        && !trimmed.starts_with("<system")
                        && !trimmed.starts_with("<command")
                    {
                        return Some(trimmed.to_owned());
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Enrich provenance for every unique file path that actually has findings.
/// Only inspects the first 64 KB of each file (or Antigravity `task.md`),
/// scrubbing any matched secrets out of extracted conversation titles/prompts.
pub fn enrich_provenance_for_findings(findings: &[Finding]) -> HashMap<PathBuf, FindingProvenance> {
    let mut secrets_by_file: HashMap<PathBuf, Vec<&str>> = HashMap::new();
    for f in findings {
        let entry = secrets_by_file
            .entry(f.turn_id.0.as_ref().clone())
            .or_default();
        if !f.matched_raw.is_empty() {
            entry.push(f.matched_raw.as_str());
        }
    }

    let mut out = HashMap::with_capacity(secrets_by_file.len());
    for (path, secrets) in secrets_by_file {
        let mut prov = infer_provenance_from_path(&path);
        enrich_single_file(&path, &secrets, &mut prov);
        out.insert(path, prov);
    }
    out
}

fn enrich_single_file(path: &Path, secrets: &[&str], prov: &mut FindingProvenance) {
    // Antigravity: check sibling `task.md` heading for a clean conversation title.
    if prov.provider == "Antigravity" {
        if let Some(title) = read_antigravity_task_title(path, secrets) {
            prov.conversation = format!("\"{title}\" ({})", prov.conversation);
        }
    }

    // For JSONL transcripts (Claude Code, Antigravity, Codex), inspect the first 64 KB.
    let is_jsonl = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));
    if !is_jsonl || !path.is_file() {
        return;
    }

    let Ok(file) = File::open(path) else {
        return;
    };
    let reader = BufReader::new(file.take(MAX_ENRICH_BYTES));
    let mut first_prompt: Option<String> = None;
    let mut summary_title: Option<String> = None;

    for line in reader.lines().take(60) {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };

        // Exact project path from `cwd` (Claude Code / Codex)
        if prov.project_dir.is_none() {
            if let Some(cwd) = val
                .get("cwd")
                .or_else(|| val.get("payload").and_then(|p| p.get("cwd")))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let cwd_path = Path::new(cwd);
                prov.project_dir = Some(shorten_home_path(cwd_path));
                if let Some(name) = cwd_path.file_name().and_then(|n| n.to_str()) {
                    if !name.is_empty() {
                        prov.project = name.to_owned();
                    }
                }
            }
        }

        if prov.git_branch.is_none() {
            if let Some(branch) = val
                .get("gitBranch")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && *s != "HEAD")
            {
                prov.git_branch = Some(branch.to_owned());
            }
        }

        if prov.session_date.is_none() {
            if let Some(ts) = val.get("timestamp").and_then(|v| v.as_str()) {
                prov.session_date = format_iso_date(ts);
            }
        }

        // Claude Code summary record
        if summary_title.is_none() && val.get("type").and_then(|v| v.as_str()) == Some("summary") {
            if let Some(sum) = val.get("summary").and_then(|v| v.as_str()) {
                let s = scrub_snippet(sum, secrets);
                if !s.is_empty() {
                    summary_title = Some(s);
                }
            }
        }

        // First human user prompt (Claude Code, Codex, Antigravity)
        if first_prompt.is_none() {
            let is_user = val.get("type").and_then(|v| v.as_str()) == Some("user")
                || val.get("role").and_then(|v| v.as_str()) == Some("user")
                || val
                    .get("message")
                    .and_then(|m| m.get("role"))
                    .and_then(|v| v.as_str())
                    == Some("user");
            if is_user {
                let raw_text = val
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(extract_text_from_json_content)
                    .or_else(|| val.get("content").and_then(extract_text_from_json_content))
                    .or_else(|| val.get("text").and_then(|v| v.as_str()).map(str::to_owned));
                if let Some(txt) = raw_text {
                    let s = scrub_snippet(&txt, secrets);
                    if s.len() >= 4 {
                        first_prompt = Some(s);
                    }
                }
            }
        }

        if prov.project_dir.is_some()
            && prov.session_date.is_some()
            && (summary_title.is_some() || first_prompt.is_some())
        {
            break;
        }
    }

    if let Some(title) = summary_title.or(first_prompt) {
        if !prov.conversation.starts_with('"') {
            prov.conversation = format!("\"{title}\" ({})", prov.conversation);
        }
    }
}

fn read_antigravity_task_title(transcript_path: &Path, secrets: &[&str]) -> Option<String> {
    let mut cur = transcript_path.parent()?;
    for _ in 0..4 {
        let task_md = cur.join("task.md");
        if task_md.is_file() {
            let raw = std::fs::read_to_string(&task_md).ok()?;
            for line in raw.lines().take(5) {
                let heading = line.trim().trim_start_matches('#').trim();
                if !heading.is_empty() {
                    let s = scrub_snippet(heading, secrets);
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
        cur = cur.parent()?;
    }
    None
}

/// Look up enriched provenance from `cache` or fall back to instant path decoding.
pub fn resolve_provenance(
    path: &Path,
    cache: &HashMap<PathBuf, FindingProvenance>,
) -> FindingProvenance {
    if let Some(p) = cache.get(path) {
        p.clone()
    } else {
        infer_provenance_from_path(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_claude_code_project_and_subagent_paths() {
        let p = Path::new("/Users/alice/.claude/projects/-Users-alice-Documents-git-sanitai/7e8a9c4b-1234-5678-90ab-cdef12345678.jsonl");
        let prov = infer_provenance_from_path(p);
        assert_eq!(prov.provider, "Claude Code");
        assert!(
            prov.project.ends_with("sanitai"),
            "expected decoded project name, got: {}",
            prov.project
        );
        assert_eq!(prov.conversation, "7e8a9c4b");

        let sub = Path::new("/Users/alice/.claude/projects/-Users-alice-Documents-git-sanitai/7e8a9c4b-1234-5678-90ab-cdef12345678/subagents/agent-aa11bb22.jsonl");
        let prov_sub = infer_provenance_from_path(sub);
        assert_eq!(prov_sub.provider, "Claude Code");
        assert!(prov_sub.conversation.contains("subagent"));
    }

    #[test]
    fn decodes_antigravity_opencode_mcp_and_copilot_paths() {
        let agy = Path::new("/Users/alice/.gemini/antigravity-cli/brain/00000000-1111-2222-3333-444444444444/.system_generated/logs/transcript.jsonl");
        let p_agy = infer_provenance_from_path(agy);
        assert_eq!(p_agy.provider, "Antigravity");
        assert_eq!(p_agy.conversation, "00000000");

        let oc = Path::new("/Users/alice/.local/share/opencode/opencode.db");
        let p_oc = infer_provenance_from_path(oc);
        assert_eq!(p_oc.provider, "OpenCode");
        assert_eq!(p_oc.project, "opencode.db");

        let mcp = Path::new("/Users/alice/.claude.json");
        let p_mcp = infer_provenance_from_path(mcp);
        assert_eq!(p_mcp.provider, "MCP Config");
    }

    #[test]
    fn scrub_snippet_never_leaks_secret_and_handles_utf8() {
        let s = scrub_snippet(
            "please help fix AKIAJ5Q3Z7MX4PB2LQ9K in prod\nnow",
            &["AKIAJ5Q3Z7MX4PB2LQ9K"],
        );
        assert!(!s.contains("AKIAJ5Q3Z7MX4PB2LQ9K"));
        assert!(s.contains("[REDACTED]"));
    }

    #[test]
    fn enrich_extracts_claude_cwd_branch_date_and_scrubbed_prompt() {
        let dir = tempfile::tempdir().expect("tmp");
        let file = dir
            .path()
            .join("7e8a9c4b-1234-5678-90ab-cdef12345678.jsonl");
        std::fs::write(
            &file,
            r#"{"type":"user","cwd":"/Users/alice/git/billing-api","gitBranch":"main","timestamp":"2026-12-05T14:22:10.000Z","message":{"role":"user","content":"debug token AKIAJ5Q3Z7MX4PB2LQ9K on staging"}}"#,
        )
        .expect("write");

        let mut prov = infer_provenance_from_path(&file);
        enrich_single_file(&file, &["AKIAJ5Q3Z7MX4PB2LQ9K"], &mut prov);
        assert_eq!(prov.project, "billing-api");
        assert_eq!(prov.git_branch.as_deref(), Some("main"));
        assert_eq!(prov.session_date.as_deref(), Some("2026-12-05 14:22"));
        assert!(prov
            .conversation
            .contains("debug token [REDACTED] on staging"));
        assert!(!prov.conversation.contains("AKIAJ5Q3Z7MX4PB2LQ9K"));
    }
}
