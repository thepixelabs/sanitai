//! Comprehensive tests for Claude Code, Claude Web, MCP Config, ChatGPT,
//! Cursor, Copilot, and Gemini / Antigravity parsers.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use futures::StreamExt;
use rusqlite::{params, Connection};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn},
};
use sanitai_parsers::{
    ChatGptParser, ClaudeJsonlParser, ClaudeWebParser, CopilotParser, CursorParser, GeminiParser,
    McpConfigParser,
};
use tempfile::TempDir;

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

fn collect_parser<P: ConversationParser>(parser: &P, input: &str) -> Vec<Result<Turn, CoreError>> {
    let cursor: Box<dyn ReadSeek> = Box::new(Cursor::new(input.as_bytes().to_vec()));
    futures::executor::block_on(parser.parse(cursor).collect::<Vec<_>>())
}

// ===========================================================================
// ClaudeJsonlParser
// ===========================================================================

#[test]
fn claude_parses_plain_user_string_and_byte_offsets() {
    let input = concat!(
        r#"{"type":"user","message":{"role":"user","content":"a"}}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":"b"}}"#,
        "\n"
    );
    let parser = ClaudeJsonlParser::with_path(PathBuf::from("/tmp/claude.jsonl"));
    let turns: Vec<_> = collect_parser(&parser, input)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(turns.len(), 2);
    assert_eq!(turns[0].role, Role::User);
    assert_eq!(turns[0].content, "a");
    assert_eq!(turns[0].source, SourceKind::ClaudeCode);
    assert_eq!(turns[0].byte_range.start, 0);
    assert_eq!(turns[1].byte_range.start, turns[0].byte_range.end);
}

#[test]
fn claude_parses_all_content_blocks_and_iso8601_timestamp() {
    let line = r#"{"type":"assistant","timestamp":"2026-09-15T12:34:56.789Z","message":{"role":"assistant","content":[{"type":"thinking","thinking":"internal reasoning AKIA_THINK"},{"type":"text","text":"part one"},{"type":"tool_use","id":"t1","name":"Read","input":{"path":"/etc/passwd"}},{"type":"server_tool_use","name":"web_search","input":{"query":"foo"}},{"type":"mcp_tool_use","server_name":"github","name":"get_issue","input":{"token":"tok_1"}},{"type":"mcp_tool_result","content":"mcp_secret_val"},{"type":"document","title":"notes.txt","source":{"type":"text","data":"doc body secret"}},{"type":"image","source":{"data":"base64..."}},{"type":"text","text":"part two"}]}}"#;
    let parser = ClaudeJsonlParser::with_path(PathBuf::from("/tmp/claude.jsonl"));
    let turn = collect_parser(&parser, line)
        .into_iter()
        .next()
        .expect("one")
        .expect("ok");
    assert_eq!(turn.role, Role::Assistant);
    assert_eq!(turn.meta.timestamp, Some(1_789_475_696));
    assert!(turn.content.contains("internal reasoning AKIA_THINK"));
    assert!(turn.content.contains("part one"));
    assert!(turn.content.contains("[tool_use Read]"));
    assert!(turn.content.contains("[server_tool_use web_search]"));
    assert!(turn.content.contains("[mcp_tool_use github/get_issue]"));
    assert!(turn.content.contains("mcp_secret_val"));
    assert!(turn.content.contains("doc body secret"));
    assert!(turn.content.contains("part two"));
    assert!(!turn.content.contains("base64"));
}

#[test]
fn claude_user_record_with_only_tool_results_gets_role_tool() {
    let parser = ClaudeJsonlParser::with_path(PathBuf::from("/tmp/claude.jsonl"));

    let flat = r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"AWS_SECRET=xyz"}]}}"#;
    let t1 = collect_parser(&parser, flat)
        .into_iter()
        .next()
        .expect("one")
        .expect("ok");
    assert_eq!(t1.role, Role::Tool);
    assert_eq!(t1.content, "AWS_SECRET=xyz");

    let nested = r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"NESTED_SECRET=123"}]}]}}"#;
    let t2 = collect_parser(&parser, nested)
        .into_iter()
        .next()
        .expect("one")
        .expect("ok");
    assert_eq!(t2.role, Role::Tool);
    assert_eq!(t2.content, "NESTED_SECRET=123");

    let mixed = r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"out"},{"type":"text","text":"look at this"}]}}"#;
    let t3 = collect_parser(&parser, mixed)
        .into_iter()
        .next()
        .expect("one")
        .expect("ok");
    assert_eq!(t3.role, Role::User);
    assert!(t3.content.contains("out") && t3.content.contains("look at this"));
}

#[test]
fn claude_parses_history_jsonl_and_extra_record_types() {
    let parser = ClaudeJsonlParser::with_path(PathBuf::from("/tmp/history.jsonl"));
    let hist = r#"{"display":"check my env [Pasted text #1]","pastedContents":{"1":{"id":1,"type":"text","content":"SECRET_KEY=ghp_12345"}},"project":"/repo/app","timestamp":1730000000123}"#;
    let h_turn = collect_parser(&parser, hist)
        .into_iter()
        .next()
        .expect("one")
        .expect("ok");
    assert_eq!(h_turn.role, Role::User);
    assert_eq!(h_turn.meta.conversation_id.as_deref(), Some("/repo/app"));
    assert_eq!(h_turn.meta.timestamp, Some(1_730_000_000));
    assert!(h_turn.content.contains("SECRET_KEY=ghp_12345"));

    let session = concat!(
        r#"{"type":"summary","summary":"intro"}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"ok"}]},"toolUseResult":{"stdout":"out_token","stderr":"err_token","file":{"content":"file_token"},"structuredPatch":[{"lines":["+PATCH_SECRET=1"]}]}}"#,
        "\n\n",
        r#"{"type":"queue-operation","operation":"enqueue","content":"queued user prompt"}"#,
        "\n",
        r#"{"type":"system","content":"sys msg","stdout":"sys out","stderr":"sys err"}"#,
        "\n",
        r#"{"type":"progress","data":{"type":"bash_progress","fullOutput":"progress_secret"}}"#,
        "\n",
        "not json at all\n",
        r#"{"type":"user","message":{"role":"user","content":"after error"}}"#,
        "\n"
    );
    let results = collect_parser(&parser, session);
    assert_eq!(results.len(), 6);
    assert!(results[4].is_err());

    let t0 = results[0].as_ref().expect("ok");
    assert_eq!(t0.role, Role::Tool);
    assert_eq!(t0.meta.line_in_file, Some(2));
    assert!(
        t0.content.contains("out_token")
            && t0.content.contains("err_token")
            && t0.content.contains("file_token")
            && t0.content.contains("+PATCH_SECRET=1")
    );

    let t1 = results[1].as_ref().expect("ok");
    assert_eq!(t1.role, Role::User);
    assert_eq!(t1.meta.line_in_file, Some(4));

    let t2 = results[2].as_ref().expect("ok");
    assert_eq!(t2.role, Role::System);
    assert!(t2.content.contains("sys out") && t2.content.contains("sys err"));

    let t3 = results[3].as_ref().expect("ok");
    assert_eq!(t3.role, Role::Tool);
    assert!(t3.content.contains("progress_secret"));

    let t5 = results[5].as_ref().expect("ok");
    assert_eq!(t5.content, "after error");
    assert_eq!(t5.meta.line_in_file, Some(8));
}

#[test]
fn claude_can_parse_sniffs_tightly() {
    let parser = ClaudeJsonlParser::new();
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("x.jsonl"),
            head: br#"{"type":"user","uuid":"u1","sessionId":"s1","message":{}}"#,
        }),
        Sniff::Yes
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("history.jsonl"),
            head: br#"{"display":"hi","pastedContents":{},"timestamp":1730000000000}"#,
        }),
        Sniff::Yes
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("x.jsonl"),
            head: br#"{"type":"user","message":{}}"#,
        }),
        Sniff::Maybe
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("rollout.jsonl"),
            head: br#"{"type":"response_item","payload":{"role":"user"}}"#,
        }),
        Sniff::No
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("data.jsonl"),
            head: br#"{"event":"click","id":42}"#,
        }),
        Sniff::No
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("x.json"),
            head: br#"{"type":"user","sessionId":"s1","message":{}}"#,
        }),
        Sniff::No
    );
}

// ===========================================================================
// ClaudeWebParser & McpConfigParser
// ===========================================================================

#[test]
fn claude_web_parses_conversations_json_and_sniffs() {
    let parser = ClaudeWebParser::with_path(PathBuf::from("/tmp/conversations.json"));
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("conversations.json"),
            head: br#"[{"uuid":"1","chat_messages":[]}]"#,
        }),
        Sniff::Yes
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("conversations.json"),
            head: br#"[{"id":"1","mapping":{}}]"#,
        }),
        Sniff::No
    );

    let doc = r#"[{
        "uuid": "conv-web-1",
        "name": "API setup",
        "chat_messages": [
            {
                "sender": "human",
                "text": "my key is sk_test_123",
                "created_at": "2026-09-15T12:34:56Z",
                "content": [{"type":"text","text":"my key is sk_test_123"}],
                "attachments": [{"extracted_content":"ENV_SECRET=abc"}]
            },
            {
                "sender": "assistant",
                "text": "Got it",
                "content": [{"type":"thinking","thinking":"internal thought"},{"type":"text","text":"Got it"}]
            }
        ]
    }]"#;
    let turns: Vec<_> = collect_parser(&parser, doc)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(turns.len(), 2);
    assert_eq!(turns[0].source, SourceKind::ClaudeWeb);
    assert_eq!(turns[0].role, Role::User);
    assert_eq!(turns[0].meta.conversation_id.as_deref(), Some("conv-web-1"));
    assert_eq!(turns[0].meta.timestamp, Some(1_789_475_696));
    assert!(
        turns[0].content.contains("sk_test_123") && turns[0].content.contains("ENV_SECRET=abc")
    );
    assert_eq!(turns[1].role, Role::Assistant);
    assert!(turns[1].content.contains("internal thought") && turns[1].content.contains("Got it"));
}

#[test]
fn mcp_config_parses_desktop_config_claude_json_and_mcp_logs() {
    let cfg = "{\n  \"mcpServers\": {\n    \"github\": {\n      \"env\": {\n        \"GITHUB_TOKEN\": \"ghp_secret_token\"\n      }\n    }\n  }\n}\n";
    let p_desktop = McpConfigParser::with_path(PathBuf::from(
        "/Users/me/Library/Application Support/Claude/claude_desktop_config.json",
    ));
    let turns: Vec<_> = collect_parser(&p_desktop, cfg)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    let tok = turns
        .iter()
        .find(|t| t.content.contains("ghp_secret_token"))
        .expect("token turn");
    assert_eq!(tok.source, SourceKind::ClaudeDesktop);
    assert_eq!(tok.meta.line_in_file, Some(5));

    let dot_claude = "{\n  \"ignored\": \"noise\",\n  \"mcpServers\": {\n    \"top\": {\"env\": {\"K\": \"secret_top\"}}\n  },\n  \"projects\": {\n    \"/repo\": {\n      \"mcpServers\": {\n        \"p\": {\"env\": {\"K\": \"secret_proj\"}}\n      }\n    }\n  }\n}\n";
    let p_claude = McpConfigParser::with_path(PathBuf::from("/Users/me/.claude.json"));
    let c_turns: Vec<_> = collect_parser(&p_claude, dot_claude)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert!(!c_turns.iter().any(|t| t.content.contains("ignored")));
    assert_eq!(
        c_turns
            .iter()
            .find(|t| t.content.contains("secret_top"))
            .expect("top")
            .meta
            .line_in_file,
        Some(4)
    );
    assert_eq!(
        c_turns
            .iter()
            .find(|t| t.content.contains("secret_proj"))
            .expect("proj")
            .meta
            .line_in_file,
        Some(9)
    );

    let minified =
        r#"{"ignored":"noise","mcpServers":{"s":{"env":{"TOK":"min_secret"}}},"tail":1}"#;
    let min_turns: Vec<_> = collect_parser(&p_claude, minified)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(min_turns.len(), 1);
    assert_eq!(min_turns[0].meta.line_in_file, Some(1));
    assert!(
        min_turns[0].content.contains("min_secret") && !min_turns[0].content.contains("ignored")
    );

    let p_log = McpConfigParser::with_path(PathBuf::from(
        "/Users/me/Library/Logs/Claude/mcp-server-github.log",
    ));
    let log =
        "2026-09-15T12:34:56.789Z [github] starting\n\n2026-09-15T12:34:57.000Z AUTH=Bearer_sec\n";
    let l_turns: Vec<_> = collect_parser(&p_log, log)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(l_turns.len(), 2);
    assert_eq!(l_turns[0].source, SourceKind::ClaudeDesktop);
    assert_eq!(l_turns[0].meta.timestamp, Some(1_789_475_696));
    assert_eq!(l_turns[1].meta.line_in_file, Some(3));
}

// ===========================================================================
// ChatGptParser
// ===========================================================================

#[test]
fn chatgpt_handles_null_parts_children_all_content_types_title_and_multi_roots() {
    let parser = ChatGptParser::with_path(PathBuf::from("/tmp/conversations.json"));
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("conversations.json"),
            head: br#"[{"id":"c","title":"t","mapping":{}}]"#,
        }),
        Sniff::Yes
    );
    assert_eq!(
        parser.can_parse(&SourceHint {
            path: Path::new("log.txt"),
            head: b"plain text",
        }),
        Sniff::No
    );

    let doc = r#"[
        {
            "id": "c-null",
            "title": "Secret Title",
            "mapping": {
                "root_b": {"parent":null,"children":null,"message":{"author":{"role":"user"},"content":{"content_type":"text","parts":["from B"]}}},
                "root_a": {"parent":null,"children":["a","b"],"message":null},
                "a": {"parent":"root_a","children":null,"message":{"author":{"role":"assistant"},"content":{"content_type":"text","parts":null}}},
                "b": {"parent":"root_a","children":["a"],"message":{"author":{"role":"user"},"content":{"content_type":"text","parts":["",null,"survived null"]}}}
            }
        },
        {
            "id": "c-variants",
            "title": "",
            "mapping": {
                "r": {"parent":null,"children":["n1","n2","n3","n4","n5","n6","n7"]},
                "n1": {"parent":"r","children":[],"message":{"author":{"role":"assistant"},"content":{"content_type":"code","text":"print('KEY_CODE')"}}},
                "n2": {"parent":"r","children":[],"message":{"author":{"role":"tool"},"content":{"content_type":"execution_output","text":"EXEC_SECRET=1"}}},
                "n3": {"parent":"r","children":[],"message":{"author":{"role":"assistant"},"content":{"content_type":"thoughts","thoughts":[{"summary":"Thinking","content":"THOUGHT_SECRET"}]}}},
                "n4": {"parent":"r","children":[],"message":{"author":{"role":"assistant"},"content":{"content_type":"reasoning_recap","content":"Recap text"}}},
                "n5": {"parent":"r","children":[],"message":{"author":{"role":"system"},"content":{"content_type":"user_editable_context","user_profile":"Dev","user_instructions":"INST_KEY"}}},
                "n6": {"parent":"r","children":[],"message":{"author":{"role":"tool"},"content":{"content_type":"tether_browsing_display","result":"BROWSE_RESULT"}}},
                "n7": {"parent":"r","children":[],"message":{"author":{"role":"tool"},"content":{"content_type":"tether_quote","text":"QUOTE_TEXT"}}}
            }
        }
    ]"#;
    let turns: Vec<_> = collect_parser(&parser, doc)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(turns.len(), 10);
    assert_eq!(turns[0].role, Role::System);
    assert_eq!(turns[0].content, "Secret Title");
    assert_eq!(turns[1].content, "from B");
    assert_eq!(turns[2].content, "survived null");
    assert!(turns[3].content.contains("KEY_CODE"));
    assert!(turns[4].content.contains("EXEC_SECRET=1"));
    assert!(turns[5].content.contains("THOUGHT_SECRET"));
    assert!(turns[6].content.contains("Recap text"));
    assert!(turns[7].content.contains("Dev") && turns[7].content.contains("INST_KEY"));
    assert!(turns[8].content.contains("BROWSE_RESULT"));
    assert!(turns[9].content.contains("QUOTE_TEXT"));
}

// ===========================================================================
// CursorParser
// ===========================================================================

#[test]
fn cursor_parses_modern_disk_kv_and_legacy_item_table_without_double_emit() {
    let dir = TempDir::new().expect("tmp");
    let p = dir.path().join("state.vscdb");
    let conn = Connection::open(&p).expect("open");
    conn.execute(
        "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
        [],
    )
    .expect("create ItemTable");
    conn.execute(
        "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)",
        [],
    )
    .expect("create cursorDiskKV");

    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params!["aiService.prompts", r#"[{"text":"prompt secret key"}]"#],
    )
    .expect("prompts");
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params![
            "aiService.generations",
            r#"[{"textDescription":"gen response","unixMs":1730000000123}]"#
        ],
    )
    .expect("generations");
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params![
            "aiService.conversations",
            r#"{"tabs":[{"messages":[{"role":"user","message":{"role":"user","content":"nested user"}}]}]}"#
        ],
    )
    .expect("legacy");
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params![
            "bubbleId:comp1:b1",
            r#"{"type":1,"rawText":"user bubble secret","createdAt":"2026-09-15T12:34:56Z"}"#
        ],
    )
    .expect("b1");
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params![
            "bubbleId:comp1:b2",
            r#"{"type":2,"text":"assistant answer","thinking":{"text":"chain of thought secret"},"toolFormerData":{"name":"run_terminal","params":"{\"cmd\":\"env\"}","result":"TOKEN=abc123"}}"#
        ],
    )
    .expect("b2");
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params![
            "composerData:comp2",
            r#"{"conversation":[{"type":1,"richText":"{\"root\":{\"children\":[{\"text\":\"lexical prompt\"}]}}"}]}"#
        ],
    )
    .expect("composer");

    let parser = CursorParser::with_path(p);
    let dummy: Box<dyn ReadSeek> = Box::new(Cursor::new(Vec::<u8>::new()));
    let turns: Vec<_> = futures::executor::block_on(parser.parse(dummy).collect::<Vec<_>>())
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(turns.len(), 6);
    assert!(turns.iter().any(|t| t.content == "nested user"));
    assert!(turns
        .iter()
        .any(|t| t.content == "prompt secret key" && t.role == Role::User));
    assert!(turns.iter().any(|t| t.content == "gen response"
        && t.role == Role::Assistant
        && t.meta.timestamp == Some(1_730_000_000)));
    assert!(turns.iter().any(
        |t| t.content.contains("chain of thought secret") && t.content.contains("TOKEN=abc123")
    ));
    assert!(turns.iter().any(|t| t.content == "lexical prompt"));

    // Sniff rejects non-vscdb SQLite files.
    let mut head = Vec::from(SQLITE_MAGIC);
    head.extend_from_slice(&[0u8; 32]);
    let sniff = CursorParser::new();
    assert_eq!(
        sniff.can_parse(&SourceHint {
            path: Path::new("/x/state.vscdb"),
            head: &head
        }),
        Sniff::Yes
    );
    assert_eq!(
        sniff.can_parse(&SourceHint {
            path: Path::new("/x/state.vscdb"),
            head: b"not sqlite"
        }),
        Sniff::No
    );
    assert_eq!(
        sniff.can_parse(&SourceHint {
            path: Path::new("/x/opencode.db"),
            head: &head
        }),
        Sniff::No
    );
}

#[test]
fn cursor_handles_global_storage_only_and_corrupt_file() {
    let dir = TempDir::new().expect("tmp");
    let p = dir.path().join("state.vscdb");
    let conn = Connection::open(&p).expect("open");
    conn.execute(
        "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT)",
        [],
    )
    .expect("create");
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params!["bubbleId:c1:b1", r#"{"type":1,"text":"global prompt"}"#],
    )
    .expect("insert");
    let parser = CursorParser::with_path(p);
    let dummy: Box<dyn ReadSeek> = Box::new(Cursor::new(Vec::<u8>::new()));
    let turns: Vec<_> = futures::executor::block_on(parser.parse(dummy).collect::<Vec<_>>())
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].content, "global prompt");

    let bad = dir.path().join("bad.vscdb");
    std::fs::write(&bad, b"not a sqlite file").expect("write");
    let p2 = CursorParser::with_path(bad);
    let dummy2: Box<dyn ReadSeek> = Box::new(Cursor::new(Vec::<u8>::new()));
    let errs = futures::executor::block_on(p2.parse(dummy2).collect::<Vec<_>>());
    assert_eq!(errs.len(), 1);
    assert!(errs[0].is_err());
}

// ===========================================================================
// CopilotParser
// ===========================================================================

#[test]
fn copilot_parses_chat_sessions_json_jsonl_and_legacy_logs() {
    let log_input = "\
2026-01-01 12:00:00 [info] {reqId: abc} payload={\"role\":\"user\",\"content\":\"hey copilot\"}
2026-01-01 12:00:01 [info] {\"meta\":\"ignored\"} {\"role\":\"assistant\",\"content\":\"hey back\"}
";
    let p_log = CopilotParser::with_path(PathBuf::from("/tmp/GitHub Copilot Chat.log"));
    let log_turns: Vec<_> = collect_parser(&p_log, log_input)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(log_turns.len(), 2);
    assert_eq!(log_turns[0].content, "hey copilot");
    assert_eq!(log_turns[0].meta.line_in_file, Some(1));
    assert_eq!(log_turns[1].content, "hey back");
    assert_eq!(log_turns[1].meta.line_in_file, Some(2));

    let json_doc = r#"{
        "version": 3,
        "sessionId": "sess-42",
        "creationDate": 1730000000000,
        "requests": [{
            "timestamp": 1730000001000,
            "modelId": "copilot/gpt-4o",
            "message": {"text": "check my token"},
            "variableData": {"variables": [{"name": "env", "value": "STRIPE_KEY=sk_live_abc"}]},
            "response": [{"value": "Do not commit that key!"}]
        }]
    }"#;
    let p_json = CopilotParser::with_path(PathBuf::from("/tmp/chatSessions/s1.json"));
    let j_turns: Vec<_> = collect_parser(&p_json, json_doc)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(j_turns.len(), 2);
    assert!(j_turns[0].content.contains("STRIPE_KEY=sk_live_abc"));
    assert_eq!(j_turns[1].content, "Do not commit that key!");

    let jsonl_doc = concat!(
        r#"{"kind":0,"v":{"sessionId":"s-jsonl","requests":[]}}"#,
        "\n",
        r#"{"kind":2,"k":["requests"],"v":[{"message":{"text":"hello jsonl"},"response":[]}]}"#,
        "\n",
        r#"{"kind":2,"k":["requests",0,"response"],"v":[{"value":"streamed reply"}]}"#,
        "\n"
    );
    let p_jsonl = CopilotParser::with_path(PathBuf::from("/tmp/chatSessions/s1.jsonl"));
    let jl_turns: Vec<_> = collect_parser(&p_jsonl, jsonl_doc)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(jl_turns.len(), 2);
    assert_eq!(jl_turns[0].meta.line_in_file, Some(2));
    assert_eq!(jl_turns[1].meta.line_in_file, Some(3));
}

// ===========================================================================
// GeminiParser (CLI + Antigravity + Real Takeout)
// ===========================================================================

#[test]
fn gemini_parses_cli_antigravity_and_real_takeout_html() {
    let takeout = r#"[{
        "header": "Gemini Apps",
        "title": "Prompted Rotate my token ghp_secret123",
        "time": "2026-09-15T12:34:56.000Z",
        "safeHtmlItem": [{"html": "<p>Revoke <code>ghp_secret123</code> &amp; recreate.</p><br><p>Done.</p>"}]
    }]"#;
    let p_to = GeminiParser::with_path(PathBuf::from(
        "/tmp/Takeout/My Activity/Gemini Apps/MyActivity.json",
    ));
    let to_turns: Vec<_> = collect_parser(&p_to, takeout)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(to_turns.len(), 2);
    assert_eq!(to_turns[0].content, "Rotate my token ghp_secret123");
    assert_eq!(
        to_turns[1].content,
        "Revoke ghp_secret123 & recreate.\nDone."
    );

    let cli_session = r#"{
        "sessionId": "g-sess-1",
        "projectHash": "abc123",
        "messages": [
            {"type":"user","content":"run env","timestamp":"2026-09-15T12:00:00Z"},
            {"type":"gemini","content":"Checking","thoughts":[{"description":"inspect env"}],"toolCalls":[{"name":"run_shell","args":{"cmd":"env"},"result":[{"functionResponse":{"response":{"output":"API_KEY=sec_999"}}}]}]},
            {"type":"info","content":"compacted"}
        ]
    }"#;
    let p_cli =
        GeminiParser::with_path(PathBuf::from("/home/u/.gemini/tmp/p/chats/session-1.json"));
    let cli_turns: Vec<_> = collect_parser(&p_cli, cli_session)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(cli_turns.len(), 4);
    assert_eq!(cli_turns[2].role, Role::Tool);
    assert!(cli_turns[2].content.contains("API_KEY=sec_999"));

    let logs_json = r#"[{"sessionId":"g-log-1","type":"user","message":"my secret prompt"}]"#;
    let p_logs = GeminiParser::with_path(PathBuf::from("/home/u/.gemini/tmp/p/logs.json"));
    let log_turns: Vec<_> = collect_parser(&p_logs, logs_json)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(log_turns.len(), 1);
    assert_eq!(log_turns[0].content, "my secret prompt");

    let agy = concat!(
        r#"{"role":"user","parts":[{"text":"deploy prod"}]}"#,
        "\n",
        r#"{"role":"model","parts":[{"text":"running"},{"functionCall":{"name":"run_command","args":{"cmd":"echo SECRET=1"}}}]}"#,
        "\n",
        r#"{"type":"tool_result","name":"run_command","output":"SECRET=1"}"#,
        "\n"
    );
    let p_agy = GeminiParser::with_path(PathBuf::from(
        "/home/u/.gemini/antigravity-cli/brain/id/.system_generated/logs/transcript.jsonl",
    ));
    let agy_turns: Vec<_> = collect_parser(&p_agy, agy)
        .into_iter()
        .map(|r| r.expect("ok"))
        .collect();
    assert_eq!(agy_turns.len(), 4);
    assert_eq!(agy_turns[0].source, SourceKind::Antigravity);
    assert_eq!(agy_turns[3].role, Role::Tool);
    assert_eq!(agy_turns[3].meta.line_in_file, Some(3));
}
