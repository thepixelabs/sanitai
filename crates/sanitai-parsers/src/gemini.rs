//! Google Gemini & Antigravity conversation parser.
//!
//! Supports ALL THREE Gemini ecosystems:
//! 1. **Gemini CLI** (`~/.gemini/tmp/*/chats/session-*.json` and `logs.json`),
//!    emitting `SourceKind::GeminiCli`.
//! 2. **Antigravity** (`~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript*.jsonl`
//!    and `~/.gemini/antigravity/.../*.jsonl`), emitting `SourceKind::Antigravity`
//!    via [`crate::antigravity::AntigravityJsonlIter`].
//! 3. **Google Takeout** (`Takeout/My Activity/Gemini Apps/MyActivity.json` and
//!    `Takeout/Gemini/MyActivity.json`), supporting both real Takeout HTML-wrapped
//!    `safeHtmlItem` entries and canonical `{title, messages}` exports.

#![deny(clippy::unwrap_used)]

use std::io::{Read, SeekFrom};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::antigravity::AntigravityJsonlIter;
use crate::util::{extract_timestamp, push_line, strip_html_tags};

pub struct GeminiParser {
    path: Arc<PathBuf>,
}

impl Default for GeminiParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl GeminiParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for GeminiParser {
    fn id(&self) -> &'static str {
        "gemini.takeout"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let path_lower = hint.path.to_string_lossy().to_ascii_lowercase();
        let name = hint.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let head = String::from_utf8_lossy(hint.head);
        let trimmed = head.trim_start();

        if ext == "jsonl" && path_lower.contains("antigravity") {
            return if trimmed.starts_with('{') {
                Sniff::Yes
            } else {
                Sniff::No
            };
        }

        if ext == "json" && (trimmed.starts_with('{') || trimmed.starts_with('[')) {
            if path_lower.contains(".gemini")
                && ((name.starts_with("session-") && name.ends_with(".json"))
                    || name == "logs.json")
            {
                return Sniff::Yes;
            }
            if head.contains("\"sessionId\"")
                && head.contains("\"messages\"")
                && (head.contains("\"projectHash\"")
                    || head.contains("\"type\":\"gemini\"")
                    || head.contains("\"type\": \"gemini\""))
            {
                return Sniff::Yes;
            }
            if head.contains("\"Gemini Apps\"") && head.contains("\"safeHtmlItem\"") {
                return Sniff::Yes;
            }
            if path_lower.contains("gemini") && name == "MyActivity.json" {
                return if head.contains("\"safeHtmlItem\"") || head.contains("\"Gemini Apps\"") {
                    Sniff::Yes
                } else {
                    Sniff::Maybe
                };
            }
        }

        Sniff::No
    }

    fn parse<'a>(
        &'a self,
        mut source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "jsonl" {
            return stream::iter(AntigravityJsonlIter::new(source, path)).boxed();
        }

        if ext.is_empty() {
            let mut probe = [0u8; 64];
            if let Ok(n) = source.read(&mut probe) {
                let _ = source.seek(SeekFrom::Start(0));
                let s = String::from_utf8_lossy(&probe[..n]);
                if path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("antigravity")
                    && s.trim_start().starts_with('{')
                {
                    return stream::iter(AntigravityJsonlIter::new(source, path)).boxed();
                }
            }
        }

        let mut buf = Vec::new();
        if let Err(e) = source.read_to_end(&mut buf) {
            return stream::iter(vec![Err(CoreError::Io(e))]).boxed();
        }

        stream::iter(parse_gemini_json(&buf, path)).boxed()
    }
}

fn parse_gemini_json(buf: &[u8], path: Arc<PathBuf>) -> Vec<Result<Turn, CoreError>> {
    let val: serde_json::Value = match serde_json::from_slice(buf) {
        Ok(v) => v,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "gemini.takeout",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let mut ctx = JsonEmitCtx {
        path,
        turn_index: 0,
        running_offset: 0,
        out: Vec::new(),
    };

    match val {
        serde_json::Value::Object(map) => parse_gemini_cli_session(&map, &mut ctx),
        serde_json::Value::Array(items) => {
            for item in &items {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                if obj.contains_key("safeHtmlItem") || obj.contains_key("header") {
                    parse_real_takeout_entry(obj, &mut ctx);
                } else if obj.contains_key("messages") {
                    parse_gemini_cli_session(obj, &mut ctx);
                } else if obj.contains_key("message") {
                    parse_gemini_cli_log_entry(obj, &mut ctx);
                }
            }
        }
        _ => {
            return vec![Err(CoreError::Parse {
                parser: "gemini.takeout",
                offset: 0,
                source: Box::<dyn std::error::Error + Send + Sync>::from(
                    "expected JSON array or object".to_string(),
                ),
            })];
        }
    }

    ctx.out
}

struct JsonEmitCtx {
    path: Arc<PathBuf>,
    turn_index: usize,
    running_offset: u64,
    out: Vec<Result<Turn, CoreError>>,
}

impl JsonEmitCtx {
    fn emit(
        &mut self,
        role: Role,
        content: String,
        conv_id: Option<String>,
        timestamp: Option<i64>,
        model: Option<String>,
    ) {
        if content.is_empty() {
            return;
        }
        let len = content.len() as u64;
        let start = self.running_offset;
        self.running_offset = self.running_offset.saturating_add(len);
        self.out.push(Ok(Turn {
            id: (Arc::clone(&self.path), self.turn_index),
            role,
            content,
            byte_range: Range {
                start,
                end: start + len,
            },
            source: SourceKind::GeminiCli,
            meta: TurnMeta {
                conversation_id: conv_id,
                timestamp,
                model,
                line_in_file: None,
            },
        }));
        self.turn_index += 1;
    }
}

fn parse_gemini_cli_session(
    obj: &serde_json::Map<String, serde_json::Value>,
    ctx: &mut JsonEmitCtx,
) {
    let conv_id = obj
        .get("sessionId")
        .or_else(|| obj.get("title"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let Some(messages) = obj.get("messages").and_then(|v| v.as_array()) else {
        return;
    };

    for msg in messages {
        let Some(m) = msg.as_object() else {
            continue;
        };
        let role_str = m
            .get("type")
            .or_else(|| m.get("role"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let role = match role_str {
            "user" => Role::User,
            "gemini" | "model" | "assistant" => Role::Assistant,
            "info" | "error" | "system" => Role::System,
            "tool" | "function" => Role::Tool,
            _ => continue,
        };
        let ts = extract_timestamp(m.get("timestamp"));
        let model = m
            .get("model")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);

        let mut main_text = String::new();
        if let Some(c) = m.get("content") {
            extract_gemini_content(c, &mut main_text);
        }
        if let Some(thoughts) = m.get("thoughts").and_then(|v| v.as_array()) {
            for t in thoughts {
                extract_gemini_thought(t, &mut main_text);
            }
        }

        let mut tool_results = String::new();
        if let Some(calls) = m.get("toolCalls").and_then(|v| v.as_array()) {
            for call in calls {
                extract_gemini_tool_call(call, &mut main_text, &mut tool_results);
            }
        }

        ctx.emit(role, main_text, conv_id.clone(), ts, model.clone());
        if !tool_results.is_empty() {
            ctx.emit(Role::Tool, tool_results, conv_id.clone(), ts, model);
        }
    }
}

fn parse_gemini_cli_log_entry(
    obj: &serde_json::Map<String, serde_json::Value>,
    ctx: &mut JsonEmitCtx,
) {
    let conv_id = obj
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let ts = extract_timestamp(obj.get("timestamp"));
    let role = match obj.get("type").and_then(|v| v.as_str()).unwrap_or("user") {
        "user" => Role::User,
        "gemini" | "model" | "assistant" => Role::Assistant,
        "info" | "error" | "system" => Role::System,
        "tool" => Role::Tool,
        _ => Role::User,
    };
    let mut text = String::new();
    if let Some(m) = obj.get("message") {
        extract_gemini_content(m, &mut text);
    }
    ctx.emit(role, text, conv_id, ts, None);
}

fn parse_real_takeout_entry(
    obj: &serde_json::Map<String, serde_json::Value>,
    ctx: &mut JsonEmitCtx,
) {
    let conv_id = obj
        .get("header")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let ts = extract_timestamp(obj.get("time"));

    if let Some(title) = obj.get("title").and_then(|v| v.as_str()) {
        let prompt = title.strip_prefix("Prompted ").unwrap_or(title).trim();
        if !prompt.is_empty() {
            ctx.emit(Role::User, prompt.to_owned(), conv_id.clone(), ts, None);
        }
    }

    if let Some(items) = obj.get("safeHtmlItem").and_then(|v| v.as_array()) {
        let mut reply = String::new();
        for item in items {
            if let Some(html) = item.get("html").and_then(|v| v.as_str()) {
                push_line(&mut reply, &strip_html_tags(html));
            }
        }
        if !reply.is_empty() {
            ctx.emit(Role::Assistant, reply, conv_id.clone(), ts, None);
        }
    }

    if let Some(subs) = obj.get("subtitles").and_then(|v| v.as_array()) {
        let mut sub_text = String::new();
        for s in subs {
            if let Some(name) = s.get("name").and_then(|v| v.as_str()) {
                push_line(&mut sub_text, name);
            }
        }
        if !sub_text.is_empty() {
            ctx.emit(Role::System, sub_text, conv_id, ts, None);
        }
    }
}

fn extract_gemini_content(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_gemini_content(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, t);
            }
            if let Some(c) = map.get("content") {
                extract_gemini_content(c, out);
            }
        }
        _ => {}
    }
}

fn extract_gemini_thought(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Object(map) => {
            for key in ["subject", "description", "text", "content"] {
                if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                    push_line(out, s);
                }
            }
        }
        _ => {}
    }
}

fn extract_gemini_tool_call(v: &serde_json::Value, call_out: &mut String, result_out: &mut String) {
    let Some(map) = v.as_object() else {
        return;
    };
    let name = map.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if let Some(args) = map.get("args").or_else(|| map.get("arguments")) {
        if !args.is_null() {
            push_line(call_out, &format!("[tool_call {name}] {args}"));
        }
    }
    if let Some(rd) = map.get("resultDisplay").and_then(|v| v.as_str()) {
        push_line(result_out, rd);
    }
    if let Some(res) = map.get("result") {
        extract_tool_response_value(res, result_out);
    }
}

pub(crate) fn extract_tool_response_value(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => {
            if !out.contains(s.as_str()) {
                push_line(out, s);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                extract_tool_response_value(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(fr) = map.get("functionResponse") {
                extract_tool_response_value(fr, out);
                return;
            }
            if let Some(resp) = map.get("response") {
                extract_tool_response_value(resp, out);
                return;
            }
            for key in [
                "output", "result", "content", "text", "stdout", "stderr", "error",
            ] {
                if let Some(inner) = map.get(key) {
                    extract_tool_response_value(inner, out);
                }
            }
        }
        _ => {}
    }
}
