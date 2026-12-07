//! Claude Code JSONL conversation and history parser.
//!
//! Handles both:
//! - Session transcripts (`~/.claude/projects/**/*.jsonl`): `user`, `assistant`,
//!   `system`, `progress`, `queue-operation`, `summary`, `tool`, `tool_result`
//!   records, including `thinking`, `tool_use`, `server_tool_use`, `mcp_tool_use`,
//!   `tool_result`, `mcp_tool_result`, `document` blocks, and top-level
//!   `toolUseResult` payloads.
//! - Prompt history (`~/.claude/history.jsonl`): `{"display", "pastedContents",
//!   "project", "timestamp"}` records.

#![deny(clippy::unwrap_used)]

use std::io::{BufRead, BufReader};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};
use serde::Deserialize;

use crate::claude_blocks::{
    extract_pasted_contents, extract_progress_data, extract_tool_use_result,
    is_only_tool_result_blocks, render_content, RawContent,
};
use crate::util::{contains_json_key, extract_timestamp, push_line};

#[derive(Debug, Deserialize)]
struct RawLine {
    #[serde(rename = "type")]
    kind: Option<String>,
    message: Option<RawMessage>,
    content: Option<RawContent>,
    #[allow(dead_code)]
    summary: Option<String>,
    #[serde(rename = "uuid")]
    _uuid: Option<String>,
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
    timestamp: Option<serde_json::Value>,
    model: Option<String>,
    display: Option<String>,
    #[serde(rename = "pastedContents")]
    pasted_contents: Option<serde_json::Value>,
    project: Option<String>,
    #[serde(rename = "toolUseResult")]
    tool_use_result: Option<serde_json::Value>,
    stdout: Option<String>,
    stderr: Option<String>,
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawMessage {
    role: Option<String>,
    content: Option<RawContent>,
    model: Option<String>,
}

pub struct ClaudeJsonlParser {
    path: Arc<PathBuf>,
}

impl Default for ClaudeJsonlParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl ClaudeJsonlParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for ClaudeJsonlParser {
    fn id(&self) -> &'static str {
        "claude.jsonl"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let is_jsonl = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("jsonl"))
            .unwrap_or(false);
        if !is_jsonl {
            return Sniff::No;
        }

        let head = String::from_utf8_lossy(hint.head);
        let mut lines = head.lines().map(str::trim).filter(|l| !l.is_empty());
        let Some(first) = lines.next() else {
            return Sniff::No;
        };

        let result = sniff_claude_line(first);
        if result != Sniff::No {
            return result;
        }

        if is_leading_claude_meta(first) {
            for next_line in lines.take(4) {
                let r = sniff_claude_line(next_line);
                if r != Sniff::No {
                    return r;
                }
            }
        }

        Sniff::No
    }

    fn parse<'a>(
        &'a self,
        source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        stream::iter(ClaudeLineIter::new(source, path)).boxed()
    }
}

fn is_leading_claude_meta(line: &str) -> bool {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line) {
        return matches!(
            map.get("type").and_then(|v| v.as_str()),
            Some("summary" | "file-history-snapshot")
        );
    }
    line.contains(r#""type":"summary""#)
        || line.contains(r#""type": "summary""#)
        || line.contains(r#""type":"file-history-snapshot""#)
        || line.contains(r#""type": "file-history-snapshot""#)
}

fn sniff_claude_line(line: &str) -> Sniff {
    if !line.starts_with('{') {
        return Sniff::No;
    }
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line) {
        if map.contains_key("sessionId")
            || map.contains_key("parentUuid")
            || (map.contains_key("uuid") && map.contains_key("type"))
            || (map.contains_key("display") && map.contains_key("pastedContents"))
        {
            return Sniff::Yes;
        }
        let kind = map.get("type").and_then(|v| v.as_str());
        if matches!(kind, Some("user" | "assistant" | "system" | "progress"))
            && map.contains_key("message")
        {
            return Sniff::Maybe;
        }
        return Sniff::No;
    }

    if contains_json_key(line, "sessionId")
        || contains_json_key(line, "parentUuid")
        || (contains_json_key(line, "uuid") && contains_json_key(line, "type"))
        || (contains_json_key(line, "display") && contains_json_key(line, "pastedContents"))
    {
        return Sniff::Yes;
    }
    let has_claude_type = [
        r#""type":"user""#,
        r#""type": "user""#,
        r#""type":"assistant""#,
        r#""type": "assistant""#,
        r#""type":"system""#,
        r#""type": "system""#,
        r#""type":"progress""#,
        r#""type": "progress""#,
    ]
    .iter()
    .any(|pat| line.contains(pat));
    if has_claude_type && contains_json_key(line, "message") {
        Sniff::Maybe
    } else {
        Sniff::No
    }
}

struct ClaudeLineIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: String,
    done: bool,
}

impl<'a> ClaudeLineIter<'a> {
    fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
        Self {
            reader: BufReader::with_capacity(128 * 1024, source),
            path,
            byte_offset: 0,
            turn_index: 0,
            file_line: 0,
            buf: String::new(),
            done: false,
        }
    }
}

impl<'a> Iterator for ClaudeLineIter<'a> {
    type Item = Result<Turn, CoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            self.buf.clear();
            let read = match self.reader.read_line(&mut self.buf) {
                Ok(0) => {
                    self.done = true;
                    return None;
                }
                Ok(n) => n,
                Err(e) => {
                    self.done = true;
                    return Some(Err(CoreError::Io(e)));
                }
            };

            let line_start = self.byte_offset;
            let line_end = line_start + read as u64;
            self.byte_offset = line_end;
            self.file_line = self.file_line.saturating_add(1);
            let current_line = self.file_line;

            let trimmed = self.buf.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }
            // Fast-skip multi-megabyte snapshot metadata lines without paying
            // serde_json parse cost (Claude Code emits huge file snapshots).
            let mut head_end = trimmed.len().min(256);
            while head_end > 0 && !trimmed.is_char_boundary(head_end) {
                head_end -= 1;
            }
            let head = &trimmed[..head_end];
            if head.contains(r#""type":"file-history-snapshot""#)
                || head.contains(r#""type": "file-history-snapshot""#)
                || head.contains(r#""type":"last-prompt""#)
                || head.contains(r#""type": "last-prompt""#)
            {
                continue;
            }

            match parse_line(trimmed) {
                Ok(Some((role, content, mut meta))) => {
                    let id = (Arc::clone(&self.path), self.turn_index);
                    self.turn_index += 1;
                    meta.line_in_file = Some(current_line);
                    return Some(Ok(Turn {
                        id,
                        role,
                        content,
                        byte_range: Range {
                            start: line_start,
                            end: line_end,
                        },
                        source: SourceKind::ClaudeCode,
                        meta,
                    }));
                }
                Ok(None) => continue,
                Err(err) => {
                    tracing::warn!(
                        parser = "claude.jsonl",
                        offset = line_start,
                        error = %err,
                        "skipping malformed claude jsonl line"
                    );
                    return Some(Err(CoreError::Parse {
                        parser: "claude.jsonl",
                        offset: line_start,
                        source: Box::new(err),
                    }));
                }
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct LineError(String);

fn parse_line(line: &str) -> Result<Option<(Role, String, TurnMeta)>, LineError> {
    let raw: RawLine = serde_json::from_str(line).map_err(|e| LineError(e.to_string()))?;
    let mut meta = TurnMeta {
        conversation_id: raw.session_id.clone().or_else(|| raw.project.clone()),
        timestamp: extract_timestamp(raw.timestamp.as_ref()),
        model: raw.model.clone(),
        line_in_file: None,
    };

    if raw.kind.is_none() && (raw.display.is_some() || raw.pasted_contents.is_some()) {
        let mut content = String::new();
        if let Some(display) = raw.display.as_deref() {
            push_line(&mut content, display);
        }
        if let Some(pasted) = raw.pasted_contents.as_ref() {
            extract_pasted_contents(pasted, &mut content);
        }
        return Ok((!content.is_empty()).then_some((Role::User, content, meta)));
    }

    let kind = raw.kind.as_deref().unwrap_or("");
    match kind {
        "user" => parse_user_or_assistant("user", raw, &mut meta),
        "assistant" => parse_user_or_assistant("assistant", raw, &mut meta),
        "tool" | "tool_result" => Ok(Some((Role::Tool, parse_tool_record(&raw), meta))),
        "queue-operation" => {
            let content = raw
                .content
                .as_ref()
                .map(render_content)
                .or_else(|| {
                    raw.message
                        .as_ref()
                        .and_then(|m| m.content.as_ref())
                        .map(render_content)
                })
                .unwrap_or_default();
            Ok((!content.is_empty()).then_some((Role::User, content, meta)))
        }
        "system" => {
            let mut content = String::new();
            if let Some(c) = raw.content.as_ref() {
                push_line(&mut content, &render_content(c));
            }
            if let Some(c) = raw.message.as_ref().and_then(|m| m.content.as_ref()) {
                push_line(&mut content, &render_content(c));
            }
            if let Some(out) = raw.stdout.as_deref() {
                push_line(&mut content, out);
            }
            if let Some(err) = raw.stderr.as_deref() {
                push_line(&mut content, err);
            }
            Ok((!content.is_empty()).then_some((Role::System, content, meta)))
        }
        "progress" => {
            let mut content = String::new();
            if let Some(data) = raw.data.as_ref() {
                extract_progress_data(data, &mut content);
            }
            if let Some(c) = raw.content.as_ref() {
                push_line(&mut content, &render_content(c));
            }
            Ok((!content.is_empty()).then_some((Role::Tool, content, meta)))
        }
        "summary" => Ok(None),
        "" => Err(LineError("record missing `type`".to_string())),
        other => {
            tracing::debug!(
                parser = "claude.jsonl",
                kind = other,
                "skipping unknown record"
            );
            Ok(None)
        }
    }
}

fn parse_user_or_assistant(
    kind: &str,
    raw: RawLine,
    meta: &mut TurnMeta,
) -> Result<Option<(Role, String, TurnMeta)>, LineError> {
    if raw.message.is_none() && raw.content.is_none() && raw.tool_use_result.is_none() {
        return Err(LineError(format!("{kind} record missing `message`")));
    }

    let (mut role, mut content) = if let Some(message) = raw.message {
        if meta.model.is_none() {
            meta.model = message.model.clone();
        }
        let base_role = match message.role.as_deref().unwrap_or(kind) {
            "user" => Role::User,
            "assistant" => Role::Assistant,
            "system" => Role::System,
            "tool" => Role::Tool,
            other => return Err(LineError(format!("unknown role '{other}'"))),
        };
        let effective_role = if base_role == Role::User
            && message
                .content
                .as_ref()
                .is_some_and(is_only_tool_result_blocks)
        {
            Role::Tool
        } else {
            base_role
        };
        let text = message
            .content
            .as_ref()
            .map(render_content)
            .unwrap_or_default();
        (effective_role, text)
    } else {
        let r = if kind == "assistant" {
            Role::Assistant
        } else if raw.tool_use_result.is_some() && raw.content.is_none() {
            Role::Tool
        } else {
            Role::User
        };
        let text = raw.content.as_ref().map(render_content).unwrap_or_default();
        (r, text)
    };

    if let Some(tur) = raw.tool_use_result.as_ref() {
        let mut tur_text = String::new();
        extract_tool_use_result(tur, &mut tur_text);
        if !tur_text.is_empty() && !content.contains(&tur_text) {
            if content.is_empty() && role == Role::User {
                role = Role::Tool;
            }
            push_line(&mut content, &tur_text);
        }
    }

    Ok(Some((role, content, meta.clone())))
}

fn parse_tool_record(raw: &RawLine) -> String {
    let mut content = raw.content.as_ref().map(render_content).unwrap_or_default();
    if content.is_empty() {
        if let Some(c) = raw.message.as_ref().and_then(|m| m.content.as_ref()) {
            content = render_content(c);
        }
    }
    if let Some(tur) = raw.tool_use_result.as_ref() {
        let mut tur_text = String::new();
        extract_tool_use_result(tur, &mut tur_text);
        if !tur_text.is_empty() && !content.contains(&tur_text) {
            push_line(&mut content, &tur_text);
        }
    }
    content
}
