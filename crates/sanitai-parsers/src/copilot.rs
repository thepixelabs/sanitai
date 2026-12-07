//! GitHub Copilot Chat parser.
//!
//! Supports BOTH:
//! 1. Modern VS Code Copilot Chat session files (`chatSessions/*.json`,
//!    `chatSessions/*.jsonl`, `emptyWindowChatSessions/*.{json,jsonl}`).
//! 2. Legacy VS Code Copilot Chat logs (`*Copilot*Chat*.log`) via
//!    [`crate::copilot_log::CopilotLogIter`].

#![deny(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::copilot_log::{extract_message, stringify, CopilotLogIter};
use crate::util::{extract_timestamp, push_line};

pub struct CopilotParser {
    path: Arc<PathBuf>,
}

impl Default for CopilotParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl CopilotParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for CopilotParser {
    fn id(&self) -> &'static str {
        "copilot.log"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let name = hint.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let path_str = hint.path.to_string_lossy();
        let in_chat_sessions =
            path_str.contains("chatSessions") || path_str.contains("emptyWindowChatSessions");
        let head = String::from_utf8_lossy(hint.head);
        let trimmed_head = head.trim_start();

        if in_chat_sessions && (ext == "json" || ext == "jsonl") {
            return if trimmed_head.starts_with('{') {
                Sniff::Yes
            } else {
                Sniff::No
            };
        }

        if ext == "json"
            && trimmed_head.starts_with('{')
            && head.contains("\"requests\"")
            && (head.contains("\"responderUsername\"")
                || head.contains("\"requesterUsername\"")
                || (head.contains("\"sessionId\"") && head.contains("\"creationDate\"")))
        {
            return Sniff::Yes;
        }

        if name.contains("Copilot") && name.contains("Chat") && name.ends_with(".log") {
            return Sniff::Maybe;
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

        if ext == "json" {
            let mut buf = Vec::new();
            if let Err(e) = source.read_to_end(&mut buf) {
                return stream::iter(vec![Err(CoreError::Io(e))]).boxed();
            }
            return stream::iter(parse_chat_session_json(&buf, path)).boxed();
        }

        if ext == "jsonl" {
            return stream::iter(CopilotJsonlIter::new(source, path)).boxed();
        }

        if ext.is_empty() {
            let mut probe = [0u8; 256];
            if let Ok(n) = source.read(&mut probe) {
                let _ = source.seek(SeekFrom::Start(0));
                let s = String::from_utf8_lossy(&probe[..n]);
                if s.trim_start().starts_with('{') && s.contains("\"requests\"") {
                    let mut buf = Vec::new();
                    if let Err(e) = source.read_to_end(&mut buf) {
                        return stream::iter(vec![Err(CoreError::Io(e))]).boxed();
                    }
                    return stream::iter(parse_chat_session_json(&buf, path)).boxed();
                }
            }
        }

        stream::iter(CopilotLogIter::new(source, path)).boxed()
    }
}

struct SessionTurn {
    role: Role,
    content: String,
    ts: Option<i64>,
    model: Option<String>,
}

fn parse_chat_session_json(buf: &[u8], path: Arc<PathBuf>) -> Vec<Result<Turn, CoreError>> {
    let val: serde_json::Value = match serde_json::from_slice(buf) {
        Ok(v) => v,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "copilot.log",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let session_id = val
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let mut out = Vec::new();
    let mut turn_index: usize = 0;
    let mut running_offset: u64 = 0;

    if let Some(requests) = val.get("requests").and_then(|v| v.as_array()) {
        for req in requests {
            for item in extract_request_turns(req) {
                let len = item.content.len() as u64;
                let start = running_offset;
                running_offset = running_offset.saturating_add(len);
                out.push(Ok(Turn {
                    id: (Arc::clone(&path), turn_index),
                    role: item.role,
                    content: item.content,
                    byte_range: start..(start + len),
                    source: SourceKind::GitHubCopilot,
                    meta: TurnMeta {
                        conversation_id: session_id.clone(),
                        timestamp: item.ts,
                        model: item.model,
                        line_in_file: None,
                    },
                }));
                turn_index += 1;
            }
        }
    }

    out
}

fn extract_request_turns(req: &serde_json::Value) -> Vec<SessionTurn> {
    let mut turns = Vec::new();
    let ts = extract_timestamp(req.get("timestamp"));
    let model = req
        .get("modelId")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    let mut user_text = String::new();
    if let Some(msg) = req.get("message") {
        extract_copilot_user_message(msg, &mut user_text);
    }
    if let Some(var_data) = req.get("variableData") {
        extract_variable_data(var_data, &mut user_text);
    }
    if !user_text.is_empty() {
        turns.push(SessionTurn {
            role: Role::User,
            content: user_text,
            ts,
            model: model.clone(),
        });
    }

    let mut assistant_text = String::new();
    if let Some(resp) = req.get("response") {
        extract_copilot_response(resp, &mut assistant_text);
    }
    if let Some(rounds) = req
        .get("result")
        .and_then(|r| r.get("metadata"))
        .and_then(|m| m.get("toolCallRounds"))
        .and_then(|r| r.as_array())
    {
        for round in rounds {
            if let Some(r_text) = round.get("response").and_then(|v| v.as_str()) {
                if !assistant_text.contains(r_text) {
                    push_line(&mut assistant_text, r_text);
                }
            }
            if let Some(calls) = round.get("toolCalls").and_then(|v| v.as_array()) {
                for call in calls {
                    let name = call.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let args = call.get("arguments").map(stringify).unwrap_or_default();
                    if !args.is_empty() {
                        push_line(&mut assistant_text, &format!("[tool_call {name}] {args}"));
                    }
                }
            }
        }
    }
    if !assistant_text.is_empty() {
        turns.push(SessionTurn {
            role: Role::Assistant,
            content: assistant_text,
            ts,
            model,
        });
    }

    turns
}

fn extract_copilot_user_message(msg: &serde_json::Value, out: &mut String) {
    if let Some(s) = msg.as_str() {
        push_line(out, s);
        return;
    }
    let Some(map) = msg.as_object() else {
        return;
    };
    if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
        push_line(out, t);
    }
    if let Some(parts) = map.get("parts").and_then(|v| v.as_array()) {
        for part in parts {
            let piece = part
                .as_str()
                .or_else(|| part.get("text").and_then(|v| v.as_str()))
                .or_else(|| part.get("value").and_then(|v| v.as_str()));
            if let Some(s) = piece {
                if !s.is_empty() && !out.contains(s) {
                    push_line(out, s);
                }
            }
        }
    }
}

fn extract_variable_data(var_data: &serde_json::Value, out: &mut String) {
    let vars = var_data
        .get("variables")
        .and_then(|v| v.as_array())
        .or_else(|| var_data.as_array());
    let Some(vars) = vars else {
        return;
    };
    for var in vars {
        if let Some(val) = var.get("value") {
            match val {
                serde_json::Value::String(s) if !s.is_empty() && !out.contains(s.as_str()) => {
                    push_line(out, s);
                }
                serde_json::Value::Object(map) => {
                    for key in ["value", "text", "content", "fsPath", "path"] {
                        if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                            if !s.is_empty() && !out.contains(s) {
                                push_line(out, s);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn extract_copilot_response(resp: &serde_json::Value, out: &mut String) {
    match resp {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_copilot_response(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(v) = map.get("value") {
                match v {
                    serde_json::Value::String(s) => push_line(out, s),
                    serde_json::Value::Object(inner) => {
                        if let Some(s) = inner.get("value").and_then(|x| x.as_str()) {
                            push_line(out, s);
                        }
                    }
                    _ => {}
                }
            }
            for key in ["invocationMessage", "pastTenseMessage"] {
                if let Some(v) = map.get(key) {
                    if let Some(s) = v
                        .as_str()
                        .or_else(|| v.get("value").and_then(|x| x.as_str()))
                    {
                        push_line(out, s);
                    }
                }
            }
            if let Some(tsd) = map.get("toolSpecificData") {
                if let Some(cmd) = tsd
                    .get("commandLine")
                    .and_then(|c| c.get("original").or(Some(c)))
                    .and_then(|v| v.as_str())
                {
                    push_line(out, cmd);
                } else if !tsd.is_null() {
                    let s = tsd.to_string();
                    if s != "{}" {
                        push_line(out, &s);
                    }
                }
            }
            if let Some(rd) = map.get("resultDetails") {
                if let Some(input) = rd.get("input").and_then(|v| v.as_str()) {
                    push_line(out, input);
                }
                if let Some(outputs) = rd.get("output").and_then(|v| v.as_array()) {
                    for o in outputs {
                        if let Some(s) = o.get("value").and_then(|v| v.as_str()) {
                            push_line(out, s);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

struct CopilotJsonlIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    session_id: Option<String>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: String,
    pending: VecDeque<Result<Turn, CoreError>>,
    done: bool,
}

impl<'a> CopilotJsonlIter<'a> {
    fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
        Self {
            reader: BufReader::new(source),
            path,
            session_id: None,
            byte_offset: 0,
            turn_index: 0,
            file_line: 0,
            buf: String::new(),
            pending: VecDeque::new(),
            done: false,
        }
    }
}

impl<'a> Iterator for CopilotJsonlIter<'a> {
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
                        parser: "copilot.log",
                        offset: line_start,
                        source: Box::new(e),
                    }));
                }
            };

            for item in self.decode_jsonl_event(&val) {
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
                    source: SourceKind::GitHubCopilot,
                    meta: TurnMeta {
                        conversation_id: self.session_id.clone(),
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

impl CopilotJsonlIter<'_> {
    fn decode_jsonl_event(&mut self, val: &serde_json::Value) -> Vec<SessionTurn> {
        let Some(obj) = val.as_object() else {
            return Vec::new();
        };
        if let Some(sid) = obj.get("sessionId").and_then(|v| v.as_str()) {
            self.session_id = Some(sid.to_owned());
        }

        if let Some(v) = obj.get("v") {
            if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
                self.session_id = Some(sid.to_owned());
            }
            if let Some(reqs) = v.get("requests").and_then(|x| x.as_array()) {
                return reqs.iter().flat_map(extract_request_turns).collect();
            }
            let key_path: Vec<&str> = obj
                .get("k")
                .and_then(|k| k.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();

            if key_path.last().copied() == Some("requests") {
                return if let Some(reqs) = v.as_array() {
                    reqs.iter().flat_map(extract_request_turns).collect()
                } else if v.is_object() {
                    extract_request_turns(v)
                } else {
                    Vec::new()
                };
            }
            if key_path.contains(&"response") {
                let mut text = String::new();
                extract_copilot_response(v, &mut text);
                if !text.is_empty() {
                    return vec![SessionTurn {
                        role: Role::Assistant,
                        content: text,
                        ts: None,
                        model: None,
                    }];
                }
            }
            if key_path.contains(&"message") {
                let mut text = String::new();
                extract_copilot_user_message(v, &mut text);
                if !text.is_empty() {
                    return vec![SessionTurn {
                        role: Role::User,
                        content: text,
                        ts: None,
                        model: None,
                    }];
                }
            }
            if v.get("message").is_some() || v.get("response").is_some() {
                return extract_request_turns(v);
            }
            if let Some((role, content)) = extract_message(v) {
                return vec![SessionTurn {
                    role,
                    content,
                    ts: None,
                    model: None,
                }];
            }
            return Vec::new();
        }

        if let Some(reqs) = obj.get("requests").and_then(|x| x.as_array()) {
            return reqs.iter().flat_map(extract_request_turns).collect();
        }
        if obj.contains_key("message")
            && (obj.contains_key("response")
                || obj.get("message").and_then(|m| m.get("text")).is_some())
        {
            return extract_request_turns(val);
        }
        if let Some((role, content)) = extract_message(val) {
            return vec![SessionTurn {
                role,
                content,
                ts: extract_timestamp(obj.get("timestamp")),
                model: None,
            }];
        }
        Vec::new()
    }
}
