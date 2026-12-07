//! Comprehensive tests for Codex CLI, OpenCode, Cline, Aider, ZIP Archive
//! exports (including zip-bomb caps), and `parse_file`.

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use futures::StreamExt;
use rusqlite::{params, Connection};
use sanitai_core::{
    traits::{ConversationParser, Sniff, SourceHint},
    turn::{Role, SourceKind},
};
use sanitai_parsers::{
    parse_file, AiderParser, ClineParser, CodexParser, OpenCodeParser, ZipExportParser,
};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, opts).expect("start_file");
            writer.write_all(data).expect("write");
        }
        writer.finish().expect("finish");
    }
    cursor.into_inner()
}

// ===========================================================================
// CodexParser
// ===========================================================================

#[test]
fn codex_parses_rollout_and_history_jsonl() {
    let rollout = concat!(
        r#"{"timestamp":"2026-09-15T12:00:00Z","type":"session_meta","payload":{"id":"codex-1"}}"#,
        "\n",
        r#"{"timestamp":"2026-09-15T12:00:01Z","type":"turn_context","payload":{"model":"o3"}}"#,
        "\n",
        r#"{"timestamp":"2026-09-15T12:00:02Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"inspect creds"}]}}"#,
        "\n",
        r#"{"timestamp":"2026-09-15T12:00:03Z","type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"cmd\":\"env\"}"}}"#,
        "\n",
        r#"{"timestamp":"2026-09-15T12:00:04Z","type":"response_item","payload":{"type":"function_call_output","output":"OPENAI_API_KEY=sk-proj-abc"}}"#,
        "\n",
        r#"{"timestamp":"2026-09-15T12:00:05Z","type":"event_msg","payload":{"type":"agent_message","message":"found secret"}}"#,
        "\n",
        r#"{"role":"user","content":"top level message"}"#,
        "\n"
    );
    let parser = CodexParser::with_path(PathBuf::from("/home/u/.codex/sessions/rollout.jsonl"));
    let turns: Vec<_> = futures::executor::block_on(
        parser
            .parse(Box::new(Cursor::new(rollout.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(turns.len(), 5);
    assert_eq!(turns[0].source, SourceKind::CodexCli);
    assert_eq!(turns[0].meta.conversation_id.as_deref(), Some("codex-1"));
    assert_eq!(turns[0].meta.model.as_deref(), Some("o3"));
    assert_eq!(turns[0].meta.line_in_file, Some(3));
    assert_eq!(turns[2].role, Role::Tool);
    assert!(turns[2].content.contains("sk-proj-abc"));

    let hist = r#"{"session_id":"h-1","ts":1730000000,"text":"rotate secret key"}"#;
    let h_turns: Vec<_> = futures::executor::block_on(
        parser
            .parse(Box::new(Cursor::new(hist.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(h_turns.len(), 1);
    assert_eq!(h_turns[0].meta.conversation_id.as_deref(), Some("h-1"));
    assert_eq!(h_turns[0].meta.timestamp, Some(1_730_000_000));
}

// ===========================================================================
// OpenCodeParser
// ===========================================================================

#[test]
fn opencode_parses_sqlite_legacy_storage_and_tool_output() {
    let dir = TempDir::new().expect("tmp");
    let db_path = dir.path().join("opencode.db");
    let conn = Connection::open(&db_path).expect("open");
    conn.execute(
        "CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT)",
        [],
    )
    .expect("create message");
    conn.execute(
        "CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, data TEXT)",
        [],
    )
    .expect("create part");
    conn.execute(
        "INSERT INTO message (id, session_id, data) VALUES (?1, ?2, ?3)",
        params![
            "m1",
            "sess-oc-1",
            r#"{"role":"user","time":{"created":1730000000123}}"#
        ],
    )
    .expect("m1");
    conn.execute(
        "INSERT INTO message (id, session_id, data) VALUES (?1, ?2, ?3)",
        params![
            "m2",
            "sess-oc-1",
            r#"{"role":"assistant","modelID":"claude-sonnet-4"}"#
        ],
    )
    .expect("m2");
    conn.execute(
        "INSERT INTO part (id, message_id, session_id, data) VALUES (?1, ?2, ?3, ?4)",
        params![
            "p1",
            "m1",
            "sess-oc-1",
            r#"{"type":"text","text":"print env"}"#
        ],
    )
    .expect("p1");
    conn.execute(
        "INSERT INTO part (id, message_id, session_id, data) VALUES (?1, ?2, ?3, ?4)",
        params![
            "p2",
            "m2",
            "sess-oc-1",
            r#"{"type":"tool","tool":"bash","state":{"input":{"cmd":"env"},"output":"SECRET_OC=xyz"}}"#
        ],
    )
    .expect("p2");

    let parsed = parse_file(&db_path).expect("ok").expect("matched");
    assert_eq!(parsed.parser_id, "opencode");
    assert_eq!(parsed.turns.len(), 2);
    assert_eq!(parsed.turns[0].source, SourceKind::OpenCode);
    assert_eq!(parsed.turns[0].role, Role::User);
    assert_eq!(parsed.turns[0].meta.timestamp, Some(1_730_000_000));
    assert_eq!(parsed.turns[1].role, Role::Tool);
    assert!(parsed.turns[1].content.contains("SECRET_OC=xyz"));

    // Legacy storage JSON
    let storage_json = r#"{"sessionID":"s-leg","type":"tool","tool":"read","state":{"input":{"path":".env"},"output":"DB_PASS=secret"}}"#;
    let p_leg = OpenCodeParser::with_path(PathBuf::from(
        "/home/u/.local/share/opencode/storage/part/p1.json",
    ));
    let leg_turns: Vec<_> = futures::executor::block_on(
        p_leg
            .parse(Box::new(Cursor::new(storage_json.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(leg_turns.len(), 1);
    assert!(leg_turns[0].content.contains("DB_PASS=secret"));

    // Tool output file
    let p_out = OpenCodeParser::with_path(PathBuf::from(
        "/home/u/.local/share/opencode/tool-output/out_1",
    ));
    let out_turns: Vec<_> = futures::executor::block_on(
        p_out
            .parse(Box::new(Cursor::new(
                b"line one\nSECRET_LINE=999\n".to_vec(),
            )))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(out_turns.len(), 2);
    assert_eq!(out_turns[1].meta.line_in_file, Some(2));

    let mut head = Vec::from(SQLITE_MAGIC);
    head.extend_from_slice(&[0u8; 16]);
    let sniff = OpenCodeParser::new();
    assert_eq!(
        sniff.can_parse(&SourceHint {
            path: Path::new("/x/state.vscdb"),
            head: &head
        }),
        Sniff::No
    );
}

// ===========================================================================
// ClineParser & AiderParser
// ===========================================================================

#[test]
fn cline_and_aider_parse_all_formats() {
    let api_json = r#"[
        {"role":"user","content":[{"type":"text","text":"deploy with key AKIA_CLINE"}]},
        {"role":"assistant","content":[{"type":"tool_use","name":"execute_command","input":{"cmd":"env"}}]},
        {"role":"user","content":[{"type":"tool_result","content":"SECRET_OUT=1"}]}
    ]"#;
    let p_cline = ClineParser::with_path(PathBuf::from(
        "/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/173000/api_conversation_history.json",
    ));
    let turns: Vec<_> = futures::executor::block_on(
        p_cline
            .parse(Box::new(Cursor::new(api_json.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(turns.len(), 3);
    assert_eq!(turns[0].source, SourceKind::Cline);
    assert_eq!(turns[2].role, Role::Tool);

    let ui_json = r#"[{"ts":1730000000123,"type":"say","say":"user_feedback","text":"tok_ui"},{"ts":1730000005000,"type":"ask","ask":"command","text":"export KEY=abc"}]"#;
    let p_ui = ClineParser::with_path(PathBuf::from("/Code/tasks/173000/ui_messages.json"));
    let ui_turns: Vec<_> = futures::executor::block_on(
        p_ui.parse(Box::new(Cursor::new(ui_json.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(ui_turns.len(), 2);
    assert_eq!(ui_turns[0].role, Role::User);
    assert_eq!(ui_turns[1].role, Role::Tool);

    let chat_md = "# aider chat started at 2026-09-15 12:34:56\n\n#### fix auth sk_aider\n\nUpdating.\n> Applied edit\n";
    let p_chat = AiderParser::with_path(PathBuf::from("/repo/.aider.chat.history.md"));
    let a_turns: Vec<_> = futures::executor::block_on(
        p_chat
            .parse(Box::new(Cursor::new(chat_md.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(a_turns.len(), 3);
    assert_eq!(a_turns[0].source, SourceKind::Aider);
    assert_eq!(a_turns[0].meta.line_in_file, Some(3));
    assert_eq!(a_turns[0].meta.timestamp, Some(1_789_475_696));

    let inp_hist = "# 2026-09-15 12:34:56.123456\n+line one\n+SECRET=xyz\n\n# 2026-09-15 12:35:00.000000\n+second\n";
    let p_inp = AiderParser::with_path(PathBuf::from("/repo/.aider.input.history"));
    let i_turns: Vec<_> = futures::executor::block_on(
        p_inp
            .parse(Box::new(Cursor::new(inp_hist.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(i_turns.len(), 2);
    assert_eq!(i_turns[0].meta.line_in_file, Some(2));

    let llm_hist = "USER\nmy prompt SECRET_LLM\nASSISTANT\nmy answer\n";
    let p_llm = AiderParser::with_path(PathBuf::from("/repo/.aider.llm.history"));
    let l_turns: Vec<_> = futures::executor::block_on(
        p_llm
            .parse(Box::new(Cursor::new(llm_hist.as_bytes().to_vec())))
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|r| r.expect("ok"))
    .collect();
    assert_eq!(l_turns.len(), 2);
    assert!(l_turns[0].content.contains("SECRET_LLM"));
}

// ===========================================================================
// ZipExportParser
// ===========================================================================

#[test]
fn zip_export_dispatches_entries_and_enforces_zip_bomb_caps() {
    let chatgpt = br#"[{
        "id": "cg-1",
        "title": "ChatGPT Zip",
        "mapping": {
            "r": {"parent":null,"children":["u"]},
            "u": {"parent":"r","children":[],"message":{"author":{"role":"user"},"content":{"content_type":"text","parts":["CG_SECRET"]}}}
        }
    }]"#;
    let claude_web =
        br#"[{"uuid":"cw-1","chat_messages":[{"sender":"human","text":"CW_SECRET"}]}]"#;
    let notes = b"NOTE_SECRET=123\n";
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    let dir = TempDir::new().expect("tmp");
    let zip_path = dir.path().join("export.zip");
    std::fs::write(
        &zip_path,
        make_zip(&[
            ("chatgpt/conversations.json", chatgpt),
            ("claude/conversations.json", claude_web),
            ("notes.txt", notes),
            ("avatar.png", png),
        ]),
    )
    .expect("write zip");

    let parsed = parse_file(&zip_path).expect("ok").expect("matched");
    assert_eq!(parsed.parser_id, "archive.zip");
    assert_eq!(parsed.parse_errors, 0);
    // Only recognized AI conversations inside the ZIP (ChatGPT title + turn,
    // Claude Web turn) — unrelated `notes.txt` and `avatar.png` are skipped.
    assert_eq!(parsed.turns.len(), 3);
    assert!(parsed
        .turns
        .iter()
        .any(|t| t.source == SourceKind::ChatGpt && t.content == "CG_SECRET"));
    assert!(parsed
        .turns
        .iter()
        .any(|t| t.source == SourceKind::ClaudeWeb && t.content == "CW_SECRET"));
    assert!(!parsed
        .turns
        .iter()
        .any(|t| t.content.contains("NOTE_SECRET")));

    // Zip-bomb: >500 entries cap
    let many: Vec<(String, Vec<u8>)> = (0..501)
        .map(|i| (format!("f{i}.txt"), b"ok\n".to_vec()))
        .collect();
    let refs: Vec<(&str, &[u8])> = many
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let p_many = ZipExportParser::with_path(PathBuf::from("/tmp/many.zip"));
    let res_many = futures::executor::block_on(
        p_many
            .parse(Box::new(Cursor::new(make_zip(&refs))))
            .collect::<Vec<_>>(),
    );
    assert!(res_many.iter().any(|r| r.is_err()));

    // Zip-bomb: per-entry & total uncompressed byte cap
    let big = vec![b'A'; 4096];
    let ok_conv = br#"[{"uuid":"ok-1","chat_messages":[{"sender":"human","text":"safe"}]}]"#;
    let p_cap = ZipExportParser::with_limits(PathBuf::from("/tmp/bomb.zip"), 10, 1024, 2048);
    let res_cap = futures::executor::block_on(
        p_cap
            .parse(Box::new(Cursor::new(make_zip(&[
                ("big.json", &big),
                ("ok.json", ok_conv),
            ]))))
            .collect::<Vec<_>>(),
    );
    assert!(res_cap.iter().any(|r| r.is_err()));
    assert!(res_cap
        .iter()
        .filter_map(|r| r.as_ref().ok())
        .any(|t| t.content == "safe"));
}
