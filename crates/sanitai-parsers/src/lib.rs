//! `sanitai-parsers`: conversation & export parsers across modern AI coding
//! tools, web exports, and ZIP archives, plus cross-platform source
//! auto-discovery and unified file dispatch.
//!
//! SanitAI strictly scans AI conversation histories and exports — never
//! arbitrary non-conversation source or project files.

#![deny(clippy::unwrap_used)]

mod aider;
mod antigravity;
pub mod archive;
pub mod chatgpt;
pub mod claude;
mod claude_blocks;
pub mod claude_web;
pub mod cline_aider;
pub mod codex;
pub mod copilot;
mod copilot_log;
pub mod cursor;
pub mod discovery;
pub mod gemini;
mod mcp_config;
pub mod opencode;
pub mod opencode_legacy;
mod util;

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use futures::StreamExt;
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::Turn,
};

pub use archive::ZipExportParser;
pub use chatgpt::ChatGptParser;
pub use claude::ClaudeJsonlParser;
pub use claude_web::{ClaudeWebParser, McpConfigParser};
pub use cline_aider::{AiderParser, ClineParser};
pub use codex::CodexParser;
pub use copilot::CopilotParser;
pub use cursor::CursorParser;
pub use discovery::{discover_all, DiscoveredSource, FileFormat};
pub use gemini::GeminiParser;
pub use opencode::OpenCodeParser;

/// Result of parsing a single AI conversation file via [`parse_file`].
#[derive(Debug)]
pub struct ParsedFile {
    pub parser_id: &'static str,
    pub turns: Vec<Turn>,
    pub parse_errors: usize,
}

/// Summary of streaming a file's turns in bounded batches via
/// [`stream_file_turns`].
#[derive(Debug)]
pub struct StreamedFileSummary {
    pub parser_id: &'static str,
    pub total_turns: usize,
    pub parse_errors: usize,
}

fn sniff_score(sniff: Sniff) -> u8 {
    match sniff {
        Sniff::Yes => 2,
        Sniff::Maybe => 1,
        Sniff::No => 0,
    }
}

/// Fast-path filename/extension pre-filter run BEFORE opening a file on disk.
///
/// Returns `true` only if `path` could possibly be a supported AI conversation
/// file, export archive, or AI tool MCP config/log. Avoids paying `open()` +
/// `read()` syscalls on thousands of source/media/lock files when scanning a
/// directory.
pub fn is_candidate_ai_file(path: &Path) -> bool {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if fname.is_empty() {
        return false;
    }

    // Exact/named AI history files.
    if fname == "opencode.db"
        || fname == ".aider.chat.history.md"
        || fname == ".aider.input.history"
        || fname == ".aider.llm.history"
    {
        return true;
    }

    // OpenCode raw tool-output artifacts (no extension).
    let path_str = path.to_string_lossy();
    if path_str.contains("/opencode/tool-output/") || path_str.contains("\\opencode\\tool-output\\")
    {
        return true;
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());

    match ext.as_deref() {
        Some("jsonl" | "json" | "vscdb" | "zip") => true,
        Some("log") => {
            let lower = fname.to_ascii_lowercase();
            (lower.contains("copilot") && lower.contains("chat")) || lower.starts_with("mcp")
        }
        _ => false,
    }
}

fn choose_parser(path: &Path, hint: &SourceHint<'_>) -> Option<Box<dyn ConversationParser>> {
    let path_buf = path.to_path_buf();
    let specialized: Vec<Box<dyn ConversationParser>> = vec![
        Box::new(ZipExportParser::with_path(path_buf.clone())),
        Box::new(OpenCodeParser::with_path(path_buf.clone())),
        Box::new(CursorParser::with_path(path_buf.clone())),
        Box::new(GeminiParser::with_path(path_buf.clone())),
        Box::new(CodexParser::with_path(path_buf.clone())),
        Box::new(ClaudeWebParser::with_path(path_buf.clone())),
        Box::new(ChatGptParser::with_path(path_buf.clone())),
        Box::new(CopilotParser::with_path(path_buf.clone())),
        Box::new(ClineParser::with_path(path_buf.clone())),
        Box::new(AiderParser::with_path(path_buf.clone())),
        Box::new(McpConfigParser::with_path(path_buf.clone())),
        Box::new(ClaudeJsonlParser::with_path(path_buf)),
    ];

    // Pick the FIRST parser with the highest non-zero score (strict `>` so
    // earlier higher-priority parsers win ties).
    let mut best: Option<(usize, u8)> = None;
    for (idx, parser) in specialized.iter().enumerate() {
        let score = sniff_score(parser.can_parse(hint));
        if score > 0 && best.is_none_or(|(_, bs)| score > bs) {
            best = Some((idx, score));
            if score == 2 {
                break;
            }
        }
    }

    best.and_then(|(idx, _)| specialized.into_iter().nth(idx))
}

/// Sniff all registered AI conversation parsers in deterministic priority order
/// and parse `path`.
///
/// Returns `Ok(None)` for any file that is not a recognized AI conversation,
/// export archive, or AI tool MCP config/log. Regular non-AI files (`.rs`,
/// `.ts`, `.txt`, `.env`, binaries, etc.) are never parsed.
pub fn parse_file(path: &Path) -> Result<Option<ParsedFile>, CoreError> {
    if !is_candidate_ai_file(path) {
        return Ok(None);
    }

    let mut file = File::open(path).map_err(CoreError::Io)?;
    let mut head_buf = [0u8; 4096];
    let head_len = file.read(&mut head_buf).map_err(CoreError::Io)?;
    file.seek(SeekFrom::Start(0)).map_err(CoreError::Io)?;

    let hint = SourceHint {
        path,
        head: &head_buf[..head_len],
    };

    let Some(chosen) = choose_parser(path, &hint) else {
        return Ok(None);
    };

    let parser_id = chosen.id();
    let source: Box<dyn ReadSeek> = Box::new(BufReader::with_capacity(128 * 1024, file));
    let items = futures::executor::block_on(chosen.parse(source).collect::<Vec<_>>());

    let mut turns = Vec::new();
    let mut parse_errors: usize = 0;
    let mut first_io_err: Option<std::io::Error> = None;

    for item in items {
        match item {
            Ok(turn) => turns.push(turn),
            Err(CoreError::Io(io_err)) => {
                if first_io_err.is_none() {
                    first_io_err = Some(io_err);
                }
                parse_errors += 1;
            }
            Err(_) => {
                parse_errors += 1;
            }
        }
    }

    if turns.is_empty() {
        if let Some(io_err) = first_io_err {
            return Err(CoreError::Io(io_err));
        }
    }

    Ok(Some(ParsedFile {
        parser_id,
        turns,
        parse_errors,
    }))
}

/// Stream turns from `path` in bounded batches of at most `batch_size` turns,
/// invoking `on_batch` for each non-empty batch.
///
/// Keeps memory usage bounded even on 300 MB+ Claude Code JSONL files when
/// scanning many files in parallel.
pub fn stream_file_turns<F>(
    path: &Path,
    batch_size: usize,
    mut on_batch: F,
) -> Result<Option<StreamedFileSummary>, CoreError>
where
    F: FnMut(&[Turn]),
{
    if !is_candidate_ai_file(path) {
        return Ok(None);
    }

    let mut file = File::open(path).map_err(CoreError::Io)?;
    let mut head_buf = [0u8; 4096];
    let head_len = file.read(&mut head_buf).map_err(CoreError::Io)?;
    file.seek(SeekFrom::Start(0)).map_err(CoreError::Io)?;

    let hint = SourceHint {
        path,
        head: &head_buf[..head_len],
    };

    let Some(chosen) = choose_parser(path, &hint) else {
        return Ok(None);
    };

    let parser_id = chosen.id();
    let cap = batch_size.max(1);
    let source: Box<dyn ReadSeek> = Box::new(BufReader::with_capacity(128 * 1024, file));

    let mut total_turns = 0usize;
    let mut parse_errors = 0usize;
    let mut first_io_err: Option<std::io::Error> = None;
    let mut batch: Vec<Turn> = Vec::with_capacity(cap);

    futures::executor::block_on(async {
        let mut stream = chosen.parse(source);
        while let Some(item) = stream.next().await {
            match item {
                Ok(turn) => {
                    total_turns += 1;
                    batch.push(turn);
                    if batch.len() >= cap {
                        on_batch(&batch);
                        batch.clear();
                    }
                }
                Err(CoreError::Io(io_err)) => {
                    if first_io_err.is_none() {
                        first_io_err = Some(io_err);
                    }
                    parse_errors += 1;
                }
                Err(_) => {
                    parse_errors += 1;
                }
            }
        }
    });

    if !batch.is_empty() {
        on_batch(&batch);
    }

    if total_turns == 0 {
        if let Some(io_err) = first_io_err {
            return Err(CoreError::Io(io_err));
        }
    }

    Ok(Some(StreamedFileSummary {
        parser_id,
        total_turns,
        parse_errors,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::turn::SourceKind;
    use tempfile::TempDir;

    #[test]
    fn parse_file_only_parses_ai_conversations_and_skips_regular_files() {
        let dir = TempDir::new().expect("tmp");

        // 1. Claude Code JSONL
        let claude_path = dir.path().join("session.jsonl");
        std::fs::write(
            &claude_path,
            r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"hi claude"}}"#,
        )
        .expect("write");
        let parsed = parse_file(&claude_path).expect("ok").expect("matched");
        assert_eq!(parsed.parser_id, "claude.jsonl");
        assert_eq!(parsed.turns.len(), 1);
        assert_eq!(parsed.turns[0].source, SourceKind::ClaudeCode);

        // 2. Codex JSONL (must not be hijacked by Claude)
        let codex_path = dir.path().join("rollout.jsonl");
        std::fs::write(
            &codex_path,
            r#"{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi codex"}]}}"#,
        )
        .expect("write");
        let parsed_codex = parse_file(&codex_path).expect("ok").expect("matched");
        assert_eq!(parsed_codex.parser_id, "codex.jsonl");
        assert_eq!(parsed_codex.turns[0].source, SourceKind::CodexCli);

        // 3. Regular `.env`, `.rs`, `.txt` files MUST always be skipped!
        for (name, body) in [
            (".env", "SECRET_KEY=abc123\n"),
            ("main.rs", "fn main() { println!(\"hi\"); }\n"),
            ("notes.txt", "plain text note\n"),
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, body).expect("write");
            assert!(
                parse_file(&p).expect("ok").is_none(),
                "{name} must be skipped — SanitAI scans AI conversations only"
            );
        }

        // 4. Binary & random SQLite files skipped
        let bin_path = dir.path().join("img.png");
        std::fs::write(&bin_path, b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR").expect("write");
        assert!(parse_file(&bin_path).expect("ok").is_none());

        let db_path = dir.path().join("history.db");
        let mut fake_sqlite = b"SQLite format 3\0".to_vec();
        fake_sqlite.extend_from_slice(&[0u8; 64]);
        std::fs::write(&db_path, &fake_sqlite).expect("write");
        assert!(parse_file(&db_path).expect("ok").is_none());

        // 5. Claude Web conversations.json & ChatGPT conversations.json
        let cw_path = dir.path().join("claude_web.json");
        std::fs::write(
            &cw_path,
            r#"[{"uuid":"w1","chat_messages":[{"sender":"human","text":"hello web"}]}]"#,
        )
        .expect("write");
        let parsed_cw = parse_file(&cw_path).expect("ok").expect("matched");
        assert_eq!(parsed_cw.parser_id, "claude.web");
        assert_eq!(parsed_cw.turns[0].source, SourceKind::ClaudeWeb);

        let cg_path = dir.path().join("chatgpt.json");
        std::fs::write(
            &cg_path,
            r#"[{"id":"g1","title":"CG","mapping":{"r":{"parent":null,"children":["u"]},"u":{"parent":"r","children":[],"message":{"author":{"role":"user"},"content":{"content_type":"text","parts":["hello gpt"]}}}}}]"#,
        )
        .expect("write");
        let parsed_cg = parse_file(&cg_path).expect("ok").expect("matched");
        assert_eq!(parsed_cg.parser_id, "chatgpt.json");
        assert_eq!(parsed_cg.turns[0].source, SourceKind::ChatGpt);

        // 6. Aider history
        let aider_path = dir.path().join(".aider.chat.history.md");
        std::fs::write(&aider_path, "#### prompt from aider\n\nreply from aider\n").expect("write");
        let parsed_aider = parse_file(&aider_path).expect("ok").expect("matched");
        assert_eq!(parsed_aider.parser_id, "aider.history");
        assert_eq!(parsed_aider.turns[0].source, SourceKind::Aider);
    }
}
