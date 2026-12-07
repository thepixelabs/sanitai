//! Antigravity JSONL transcript iterator, used by [`crate::gemini::GeminiParser`].

#![deny(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::Arc;

use sanitai_core::{
    error::CoreError,
    traits::ReadSeek,
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::gemini::extract_tool_response_value;
use crate::util::{extract_timestamp, push_line};

pub(crate) struct AntigravityJsonlIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: String,
    pending: VecDeque<Result<Turn, CoreError>>,
    done: bool,
}

impl<'a> AntigravityJsonlIter<'a> {
    pub(crate) fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
        Self {
            reader: BufReader::new(source),
            path,
            byte_offset: 0,
            turn_index: 0,
            file_line: 0,
            buf: String::new(),
            pending: VecDeque::new(),
            done: false,
        }
    }
}

impl<'a> Iterator for AntigravityJsonlIter<'a> {
    type Item = Result<Turn, CoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.pending.pop_front() {
            return Some(item);
        }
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
                        parser: "gemini.takeout",
                        offset: line_start,
                        source: Box::new(e),
                    }));
                }
            };

            for item in extract_antigravity_line(&val) {
                if item.content.is_empty() {
                    continue;
                }
                let id = (Arc::clone(&self.path), self.turn_index);
                self.turn_index += 1;
                self.pending.push_back(Ok(Turn {
                    id,
                    role: item.role,
                    content: item.content,
                    byte_range: line_start..line_end,
                    source: SourceKind::Antigravity,
                    meta: TurnMeta {
                        conversation_id: item.conv_id,
                        timestamp: item.ts,
                        model: item.model,
                        line_in_file: Some(current_line),
                    },
                }));
            }

            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
        }
    }
}

struct AntigravityTurn {
    role: Role,
    content: String,
    conv_id: Option<String>,
    ts: Option<i64>,
    model: Option<String>,
}

fn extract_antigravity_line(val: &serde_json::Value) -> Vec<AntigravityTurn> {
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };
    let conv_id = obj
        .get("conversation_id")
        .or_else(|| obj.get("sessionId"))
        .or_else(|| obj.get("session_id"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let ts = extract_timestamp(
        obj.get("timestamp")
            .or_else(|| obj.get("created_at"))
            .or_else(|| obj.get("time")),
    );
    let model = obj
        .get("model")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    if let Some(inner) = obj.get("message").or_else(|| obj.get("payload")) {
        if inner.is_object()
            && !obj.contains_key("parts")
            && !obj.contains_key("text")
            && !obj.contains_key("content")
            && !obj.contains_key("output")
        {
            let mut inner_turns = extract_antigravity_line(inner);
            for t in &mut inner_turns {
                if t.conv_id.is_none() {
                    t.conv_id = conv_id.clone();
                }
                if t.ts.is_none() {
                    t.ts = ts;
                }
                if t.model.is_none() {
                    t.model = model.clone();
                }
            }
            if !inner_turns.is_empty() {
                return inner_turns;
            }
        }
    }

    let role_str = obj
        .get("role")
        .or_else(|| obj.get("type"))
        .or_else(|| obj.get("kind"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let base_role = match role_str {
        "user" | "human" | "user_prompt" | "prompt" => Role::User,
        "assistant" | "model" | "gemini" | "thought" | "thinking" => Role::Assistant,
        "system" => Role::System,
        "tool" | "tool_call" | "tool_use" | "tool_result" | "tool_response" | "function_call"
        | "function_response" => Role::Tool,
        _ => Role::Assistant,
    };

    let mut main_text = String::new();
    let mut tool_text = String::new();

    for key in ["text", "prompt", "thinking"] {
        if let Some(t) = obj.get(key).and_then(|v| v.as_str()) {
            push_line(&mut main_text, t);
        }
    }
    if let Some(c) = obj.get("content") {
        extract_antigravity_parts(c, &mut main_text, &mut tool_text);
    }
    if let Some(p) = obj.get("parts") {
        extract_antigravity_parts(p, &mut main_text, &mut tool_text);
    }

    let tool_name = obj
        .get("name")
        .or_else(|| obj.get("tool"))
        .or_else(|| obj.get("tool_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if let Some(args) = obj
        .get("args")
        .or_else(|| obj.get("arguments"))
        .or_else(|| obj.get("input"))
    {
        if !args.is_null() {
            push_line(&mut tool_text, &format!("[tool_call {tool_name}] {args}"));
        }
    }
    for key in ["output", "result", "response", "stdout", "stderr"] {
        if let Some(v) = obj.get(key) {
            extract_tool_response_value(v, &mut tool_text);
        }
    }

    let mut turns = Vec::new();
    if !main_text.is_empty() {
        turns.push(AntigravityTurn {
            role: base_role,
            content: main_text,
            conv_id: conv_id.clone(),
            ts,
            model: model.clone(),
        });
    }
    if !tool_text.is_empty() {
        turns.push(AntigravityTurn {
            role: Role::Tool,
            content: tool_text,
            conv_id,
            ts,
            model,
        });
    }
    turns
}

fn extract_antigravity_parts(v: &serde_json::Value, main_out: &mut String, tool_out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(main_out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_antigravity_parts(item, main_out, tool_out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(main_out, t);
            }
            if let Some(t) = map.get("thinking").and_then(|v| v.as_str()) {
                push_line(main_out, t);
            }
            if let Some(fc) = map.get("functionCall").or_else(|| map.get("function_call")) {
                let name = fc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(a) = fc.get("args").or_else(|| fc.get("arguments")) {
                    push_line(tool_out, &format!("[tool_call {name}] {a}"));
                }
            }
            if let Some(fr) = map
                .get("functionResponse")
                .or_else(|| map.get("function_response"))
            {
                extract_tool_response_value(fr, tool_out);
            }
            if matches!(
                map.get("type").and_then(|v| v.as_str()),
                Some("tool_use" | "tool_call")
            ) {
                let name = map.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(inp) = map.get("input").or_else(|| map.get("args")) {
                    push_line(tool_out, &format!("[tool_call {name}] {inp}"));
                }
            }
            if matches!(
                map.get("type").and_then(|v| v.as_str()),
                Some("tool_result" | "tool_response")
            ) {
                if let Some(c) = map.get("content").or_else(|| map.get("output")) {
                    extract_tool_response_value(c, tool_out);
                }
            }
        }
        _ => {}
    }
}
