//! Integration test for cross-source discovery. We plant fake files under
//! a synthetic home directory and verify `discover_all` finds them.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use sanitai_core::turn::SourceKind;
use sanitai_parsers::{discover_all, FileFormat};

fn mktemp(label: &str) -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!("sanitai-disco-{label}-{n}-{c}"));
    fs::create_dir_all(&p).expect("mkdir");
    p
}

#[test]
fn discovers_claude_code_history_and_projects() {
    let home = mktemp("claude");
    let proj = home.join(".claude").join("projects").join("foo");
    fs::create_dir_all(&proj).expect("mkdir");
    fs::write(proj.join("session.jsonl"), b"{}\n").expect("write");
    fs::write(home.join(".claude").join("history.jsonl"), b"{}\n").expect("write hist");

    let results = discover_all(&home);
    let claude_count = results
        .iter()
        .filter(|s| s.kind == SourceKind::ClaudeCode && s.format == FileFormat::Jsonl)
        .count();
    assert_eq!(claude_count, 2, "got {results:?}");

    fs::remove_dir_all(&home).ok();
}

#[test]
fn discovers_modern_tools_codex_opencode_gemini_antigravity_mcp() {
    let home = mktemp("modern");

    let codex_sess = home.join(".codex/sessions/2026/09");
    fs::create_dir_all(&codex_sess).expect("mkdir");
    fs::write(codex_sess.join("rollout.jsonl"), b"{}\n").expect("write");
    fs::write(home.join(".codex/history.jsonl"), b"{}\n").expect("write");

    let oc = home.join(".local/share/opencode");
    fs::create_dir_all(oc.join("storage/part")).expect("mkdir");
    fs::create_dir_all(oc.join("tool-output")).expect("mkdir");
    fs::write(oc.join("opencode.db"), b"placeholder").expect("write");
    fs::write(oc.join("storage/part/p1.json"), b"{}").expect("write");
    fs::write(oc.join("tool-output/out1"), b"hello").expect("write");

    let g_chats = home.join(".gemini/tmp/hash1/chats");
    fs::create_dir_all(&g_chats).expect("mkdir");
    fs::write(g_chats.join("session-1.json"), b"{}").expect("write");
    fs::write(home.join(".gemini/tmp/hash1/logs.json"), b"[]").expect("write");

    let agy = home.join(".gemini/antigravity-cli/brain/id1/.system_generated/logs");
    fs::create_dir_all(&agy).expect("mkdir");
    fs::write(agy.join("transcript.jsonl"), b"{}\n").expect("write");

    let takeout = home.join("Downloads/Takeout/My Activity/Gemini Apps");
    fs::create_dir_all(&takeout).expect("mkdir");
    fs::write(takeout.join("MyActivity.json"), b"[]").expect("write");

    fs::write(home.join(".claude.json"), b"{}").expect("write");
    fs::create_dir_all(home.join(".cursor")).expect("mkdir");
    fs::write(home.join(".cursor/mcp.json"), b"{}").expect("write");

    let results = discover_all(&home);
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::CodexCli)
            .count(),
        2
    );
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::OpenCode)
            .count(),
        3
    );
    assert!(results.iter().any(|s| s.kind == SourceKind::Antigravity));
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::GeminiCli)
            .count(),
        3
    );
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::McpConfig)
            .count(),
        2
    );

    fs::remove_dir_all(&home).ok();
}

#[test]
fn missing_home_is_silent_and_empty_home_is_fast() {
    let missing = std::env::temp_dir().join("sanitai-disco-does-not-exist-99999");
    let _ = discover_all(&missing);

    let home = mktemp("empty");
    let start = Instant::now();
    let _ = discover_all(&home);
    assert!(start.elapsed().as_millis() < 500);
    fs::remove_dir_all(&home).ok();
}

#[test]
fn extra_paths_env_is_honoured() {
    let home = mktemp("extra");
    let extra = home.join("extra.jsonl");
    fs::write(&extra, b"{}\n").expect("write");

    let prev = std::env::var_os("SANITAI_EXTRA_PATHS");
    std::env::set_var("SANITAI_EXTRA_PATHS", extra.as_os_str());
    let results = discover_all(&home);
    let hit = results
        .iter()
        .any(|s| s.path == extra.canonicalize().expect("canon"));
    match prev {
        Some(v) => std::env::set_var("SANITAI_EXTRA_PATHS", v),
        None => std::env::remove_var("SANITAI_EXTRA_PATHS"),
    }

    assert!(hit, "extra path not discovered: {results:?}");
    fs::remove_dir_all(&home).ok();
}

#[cfg(target_os = "macos")]
#[test]
fn discovers_copilot_and_gemini_on_macos() {
    let home = mktemp("mac");

    let copilot_dir = home.join("Library/Application Support/Code/logs/20260413T120000");
    fs::create_dir_all(&copilot_dir).expect("mkdir copilot");
    let copilot_log = copilot_dir.join("GitHub Copilot Chat.log");
    fs::write(&copilot_log, b"placeholder\n").expect("write copilot");

    let gemini_dir = home.join("Downloads/Takeout/Gemini");
    fs::create_dir_all(&gemini_dir).expect("mkdir gemini");
    let gemini_json = gemini_dir.join("MyActivity.json");
    fs::write(&gemini_json, b"[]\n").expect("write gemini");

    let found = discover_all(&home);
    assert!(
        found.iter().any(|s| s.kind == SourceKind::GitHubCopilot),
        "expected Copilot in {found:?}"
    );
    assert!(
        found.iter().any(|s| s.kind == SourceKind::GeminiCli),
        "expected Gemini in {found:?}"
    );

    fs::remove_dir_all(&home).ok();
}

#[cfg(target_os = "macos")]
#[test]
fn discovers_cursor_global_copilot_sessions_cline_and_ignores_claude_caches() {
    let home = mktemp("mac-modern");
    let app_sup = home.join("Library/Application Support");

    fs::create_dir_all(app_sup.join("Claude")).expect("mkdir");
    fs::write(app_sup.join("Claude/claude_desktop_config.json"), b"{}").expect("write");
    fs::write(app_sup.join("Claude/window-state.json"), b"{}").expect("write");
    let logs = home.join("Library/Logs/Claude");
    fs::create_dir_all(&logs).expect("mkdir");
    fs::write(logs.join("mcp-server-gh.log"), b"log\n").expect("write");

    fs::create_dir_all(app_sup.join("Cursor/User/workspaceStorage/w1")).expect("mkdir");
    fs::create_dir_all(app_sup.join("Cursor/User/globalStorage")).expect("mkdir");
    fs::write(
        app_sup.join("Cursor/User/workspaceStorage/w1/state.vscdb"),
        b"x",
    )
    .expect("w");
    fs::write(app_sup.join("Cursor/User/globalStorage/state.vscdb"), b"x").expect("w");

    let cs = app_sup.join("Code - Insiders/User/workspaceStorage/w1/chatSessions");
    fs::create_dir_all(&cs).expect("mkdir");
    fs::write(cs.join("s1.json"), b"{}").expect("w");
    let ewc = app_sup.join("Code/User/globalStorage/emptyWindowChatSessions");
    fs::create_dir_all(&ewc).expect("mkdir");
    fs::write(ewc.join("s2.jsonl"), b"{}\n").expect("w");

    let cline = app_sup.join("Code/User/globalStorage/saoudrizwan.claude-dev/tasks/t1");
    fs::create_dir_all(&cline).expect("mkdir");
    fs::write(cline.join("api_conversation_history.json"), b"[]").expect("w");
    let roo = app_sup.join("Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks/t2");
    fs::create_dir_all(&roo).expect("mkdir");
    fs::write(roo.join("ui_messages.json"), b"[]").expect("w");

    let results = discover_all(&home);
    assert!(!results
        .iter()
        .any(|s| s.path.ends_with("window-state.json")));
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::ClaudeDesktop)
            .count(),
        2
    );
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::Cursor)
            .count(),
        2
    );
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::GitHubCopilot)
            .count(),
        2
    );
    assert_eq!(
        results
            .iter()
            .filter(|s| s.kind == SourceKind::Cline)
            .count(),
        2
    );

    fs::remove_dir_all(&home).ok();
}

#[cfg(target_os = "linux")]
#[test]
fn discovers_copilot_and_gemini_on_linux() {
    let home = mktemp("linux");

    let xdg = home.join(".config");
    fs::create_dir_all(&xdg).expect("mkdir xdg");
    std::env::set_var("XDG_CONFIG_HOME", &xdg);

    let copilot_dir = xdg.join("Code/logs/20260413T120000");
    fs::create_dir_all(&copilot_dir).expect("mkdir copilot");
    fs::write(
        copilot_dir.join("GitHub Copilot Chat.log"),
        b"placeholder\n",
    )
    .expect("write");

    let gemini_dir = home.join("Downloads/Takeout/Gemini");
    fs::create_dir_all(&gemini_dir).expect("mkdir gemini");
    fs::write(gemini_dir.join("MyActivity.json"), b"[]\n").expect("write");

    let found = discover_all(&home);
    assert!(found.iter().any(|s| s.kind == SourceKind::GitHubCopilot));
    assert!(found.iter().any(|s| s.kind == SourceKind::GeminiCli));

    std::env::remove_var("XDG_CONFIG_HOME");
    fs::remove_dir_all(&home).ok();
}
