//! OpenAI Codex CLI conversation and history parser.
//!
//! Parses:
//! - Rollout session transcripts (`~/.codex/sessions/**/*.jsonl`):
//!   `response_item` (`message`, `function_call`, `function_call_output`,
//!   `custom_tool_call`, `custom_tool_call_output`, `local_shell_call`,
//!   `reasoning`), `event_msg` (`user_message`, `agent_message`,
//!   `agent_reasoning`, `exec_command_end`), `session_meta`, `turn_context`,
//!   top-level `message`, and `{role, content}` lines.
//! - Prompt history (`~/.codex/history.jsonl`): `{"session_id", "ts", "text"}`.
//!
//! Preserves exact 1-based `line_in_file` and byte ranges, emitting
//! `SourceKind::CodexCli`.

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

use crate::util::{contains_json_key, extract_timestamp, first_non_empty_line, push_line};

pub struct CodexParser {
    path: Arc<PathBuf>,
}

impl Default for CodexParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl CodexParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for CodexParser {
    fn id(&self) -> &'static str {
        "codex.jsonl"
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

        let Some(first) = first_non_empty_line(hint.head) else {
            return Sniff::No;
        };
        if !first.starts_with('{') {
            return Sniff::No;
        }

        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(&first)
        {
            if let Some(kind) = map.get("type").and_then(|v| v.as_str()) {
                if matches!(
                    kind,
                    "session_meta" | "response_item" | "event_msg" | "turn_context"
                ) && map.contains_key("payload")
                {
                    return Sniff::Yes;
                }
            }
            // `~/.codex/history.jsonl`
            if map.contains_key("session_id") && map.contains_key("ts") && map.contains_key("text")
            {
                return Sniff::Yes;
            }
        } else if contains_json_key(&first, "payload")
            && (first.contains("session_meta")
                || first.contains("response_item")
                || first.contains("event_msg")
                || first.contains("turn_context"))
        {
            return Sniff::Yes;
        }

        let path_lower = hint.path.to_string_lossy().to_ascii_lowercase();
        if path_lower.contains(".codex") {
            return Sniff::Yes;
        }

        Sniff::No
    }

    fn parse<'a>(
        &'a self,
        source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        stream::iter(CodexLineIter::new(source, path)).boxed()
    }
}

struct CodexLineIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    session_id: Option<String>,
    model: Option<String>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: String,
    done: bool,
}

impl<'a> CodexLineIter<'a> {
    fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
        Self {
            reader: BufReader::new(source),
            path,
            session_id: None,
            model: None,
            byte_offset: 0,
            turn_index: 0,
            file_line: 0,
            buf: String::new(),
            done: false,
        }
    }
}

impl<'a> Iterator for CodexLineIter<'a> {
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

            let val: serde_json::Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    return Some(Err(CoreError::Parse {
                        parser: "codex.jsonl",
                        offset: line_start,
                        source: Box::new(e),
                    }));
                }
            };

            let Some(decoded) = self.decode_line(&val) else {
                continue;
            };
            if decoded.content.is_empty() {
                continue;
            }

            let id = (Arc::clone(&self.path), self.turn_index);
            self.turn_index += 1;
            return Some(Ok(Turn {
                id,
                role: decoded.role,
                content: decoded.content,
                byte_range: Range {
                    start: line_start,
                    end: line_end,
                },
                source: SourceKind::CodexCli,
                meta: TurnMeta {
                    conversation_id: decoded.conv_id.or_else(|| self.session_id.clone()),
                    timestamp: decoded.ts,
                    model: decoded.model.or_else(|| self.model.clone()),
                    line_in_file: Some(current_line),
                },
            }));
        }
    }
}

struct DecodedCodexTurn {
    role: Role,
    content: String,
    conv_id: Option<String>,
    ts: Option<i64>,
    model: Option<String>,
}

impl CodexLineIter<'_> {
    fn decode_line(&mut self, val: &serde_json::Value) -> Option<DecodedCodexTurn> {
        let obj = val.as_object()?;
        let ts = extract_timestamp(obj.get("timestamp").or_else(|| obj.get("ts")));

        // `~/.codex/history.jsonl`: `{"session_id": "...", "ts": 123, "text": "..."}`
        if obj.get("type").is_none() && obj.get("text").is_some() {
            let sid = obj
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let text = obj.get("text").and_then(|v| v.as_str())?.to_owned();
            return Some(DecodedCodexTurn {
                role: Role::User,
                content: text,
                conv_id: sid,
                ts,
                model: None,
            });
        }

        let kind = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            "session_meta" => {
                if let Some(id) = obj
                    .get("payload")
                    .and_then(|p| p.get("id"))
                    .and_then(|v| v.as_str())
                {
                    self.session_id = Some(id.to_owned());
                }
                None
            }
            "turn_context" => {
                if let Some(m) = obj
                    .get("payload")
                    .and_then(|p| p.get("model"))
                    .and_then(|v| v.as_str())
                {
                    self.model = Some(m.to_owned());
                }
                None
            }
            "response_item" => {
                let payload = obj.get("payload")?;
                decode_payload(payload, ts)
            }
            "event_msg" => {
                let payload = obj.get("payload")?;
                decode_event_payload(payload, ts)
            }
            "message" => {
                if let Some(payload) = obj.get("payload") {
                    decode_payload(payload, ts)
                } else {
                    decode_payload(val, ts)
                }
            }
            _ => {
                // Top-level `{role, content}` fallback.
                if obj.contains_key("role") {
                    decode_payload(val, ts)
                } else {
                    None
                }
            }
        }
    }
}

fn decode_payload(payload: &serde_json::Value, ts: Option<i64>) -> Option<DecodedCodexTurn> {
    let obj = payload.as_object()?;
    let ptype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");

    match ptype {
        "function_call" | "custom_tool_call" | "local_shell_call" => {
            let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or(ptype);
            let mut out = String::new();
            for key in ["arguments", "input", "action"] {
                if let Some(v) = obj.get(key) {
                    let s = value_to_string(v);
                    if !s.is_empty() {
                        push_line(&mut out, &format!("[tool_call {name}] {s}"));
                    }
                }
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role: Role::Assistant,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
        "function_call_output" | "custom_tool_call_output" => {
            let mut out = String::new();
            if let Some(o) = obj.get("output") {
                extract_codex_content(o, &mut out);
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role: Role::Tool,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
        "reasoning" => {
            let mut out = String::new();
            if let Some(summary) = obj.get("summary") {
                extract_codex_content(summary, &mut out);
            }
            if let Some(content) = obj.get("content") {
                extract_codex_content(content, &mut out);
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role: Role::Assistant,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
        _ => {
            let role_str = obj.get("role").and_then(|v| v.as_str())?;
            let role = match role_str {
                "user" => Role::User,
                "assistant" => Role::Assistant,
                "system" | "developer" => Role::System,
                "tool" => Role::Tool,
                _ => return None,
            };
            let mut out = String::new();
            if let Some(c) = obj.get("content") {
                extract_codex_content(c, &mut out);
            }
            if let Some(a) = obj.get("arguments") {
                let s = value_to_string(a);
                if !s.is_empty() {
                    push_line(&mut out, &s);
                }
            }
            if let Some(o) = obj.get("output") {
                extract_codex_content(o, &mut out);
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
    }
}

fn decode_event_payload(payload: &serde_json::Value, ts: Option<i64>) -> Option<DecodedCodexTurn> {
    let obj = payload.as_object()?;
    let etype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    match etype {
        "user_message" => {
            let mut out = String::new();
            if let Some(m) = obj.get("message") {
                extract_codex_content(m, &mut out);
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role: Role::User,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
        "agent_message" | "agent_reasoning" => {
            let mut out = String::new();
            if let Some(m) = obj.get("message").or_else(|| obj.get("text")) {
                extract_codex_content(m, &mut out);
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role: Role::Assistant,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
        "exec_command_end" => {
            let mut out = String::new();
            if let Some(agg) = obj.get("aggregated_output").and_then(|v| v.as_str()) {
                push_line(&mut out, agg);
            } else {
                for key in ["stdout", "stderr", "output"] {
                    if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                        push_line(&mut out, s);
                    }
                }
            }
            if out.is_empty() {
                return None;
            }
            Some(DecodedCodexTurn {
                role: Role::Tool,
                content: out,
                conv_id: None,
                ts,
                model: None,
            })
        }
        _ => {
            if obj.contains_key("role")
                || obj.contains_key("output")
                || obj.contains_key("arguments")
            {
                decode_payload(payload, ts)
            } else {
                None
            }
        }
    }
}

fn extract_codex_content(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_codex_content(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for key in ["text", "output", "message"] {
                if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                    push_line(out, s);
                }
            }
            if let Some(c) = map.get("content") {
                extract_codex_content(c, out);
            }
        }
        _ => {}
    }
}

fn value_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
