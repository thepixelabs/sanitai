//! Legacy JSON storage and raw tool-output helpers for
//! [`crate::opencode::OpenCodeParser`].

#![deny(clippy::unwrap_used)]

use std::io::{BufRead, BufReader};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use sanitai_core::{
    error::CoreError,
    traits::ReadSeek,
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::util::{extract_timestamp, push_line};

pub(crate) fn parse_role(s: Option<&str>) -> Option<Role> {
    match s? {
        "user" => Some(Role::User),
        "assistant" => Some(Role::Assistant),
        "system" => Some(Role::System),
        "tool" => Some(Role::Tool),
        _ => None,
    }
}

pub(crate) fn extract_part_or_msg_text(json: &serde_json::Value, out: &mut String) {
    let Some(map) = json.as_object() else {
        return;
    };
    if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
        push_line(out, t);
    }
    if let Some(c) = map.get("content").and_then(|v| v.as_str()) {
        push_line(out, c);
    }
    if let Some(state) = map.get("state").and_then(|v| v.as_object()) {
        let tool_name = map.get("tool").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(inp) = state.get("input") {
            let s = match inp {
                serde_json::Value::Null => String::new(),
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if !s.is_empty() && s != "{}" {
                if tool_name.is_empty() {
                    push_line(out, &s);
                } else {
                    push_line(out, &format!("[tool {tool_name}] {s}"));
                }
            }
        }
        for key in ["output", "error", "title"] {
            if let Some(s) = state.get(key).and_then(|v| v.as_str()) {
                if !s.is_empty() && !out.contains(s) {
                    push_line(out, s);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_turn(
    turns: &mut Vec<Turn>,
    path: &Arc<PathBuf>,
    turn_index: &mut usize,
    running_offset: &mut u64,
    role: Role,
    content: String,
    conversation_id: Option<String>,
    timestamp: Option<i64>,
    model: Option<String>,
) {
    let len = content.len() as u64;
    let start = *running_offset;
    *running_offset = running_offset.saturating_add(len);
    turns.push(Turn {
        id: (Arc::clone(path), *turn_index),
        role,
        content,
        byte_range: Range {
            start,
            end: start + len,
        },
        source: SourceKind::OpenCode,
        meta: TurnMeta {
            conversation_id,
            timestamp,
            model,
            line_in_file: None,
        },
    });
    *turn_index += 1;
}

pub(crate) fn parse_legacy_json(buf: &[u8], path: Arc<PathBuf>) -> Vec<Result<Turn, CoreError>> {
    let val: serde_json::Value = match serde_json::from_slice(buf) {
        Ok(v) => v,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "opencode",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let mut turns = Vec::new();
    let mut turn_index: usize = 0;
    let mut running_offset: u64 = 0;

    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => Vec::new(),
    };

    for item in items {
        let mut text = String::new();
        extract_part_or_msg_text(item, &mut text);
        if text.is_empty() {
            continue;
        }
        let ptype = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let role = if ptype == "tool" {
            Role::Tool
        } else {
            parse_role(item.get("role").and_then(|v| v.as_str())).unwrap_or(Role::Assistant)
        };
        let conv_id = item
            .get("sessionID")
            .or_else(|| item.get("session_id"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let ts = extract_timestamp(
            item.get("time")
                .and_then(|t| t.get("created").or_else(|| t.get("start")))
                .or_else(|| item.get("timestamp")),
        );
        let model = item
            .get("modelID")
            .or_else(|| item.get("model"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        emit_turn(
            &mut turns,
            &path,
            &mut turn_index,
            &mut running_offset,
            role,
            text,
            conv_id,
            ts,
            model,
        );
    }

    turns.into_iter().map(Ok).collect()
}

pub(crate) struct ToolOutputLineIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: Vec<u8>,
    done: bool,
}

impl<'a> ToolOutputLineIter<'a> {
    pub(crate) fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
        Self {
            reader: BufReader::new(source),
            path,
            byte_offset: 0,
            turn_index: 0,
            file_line: 0,
            buf: Vec::new(),
            done: false,
        }
    }
}

impl<'a> Iterator for ToolOutputLineIter<'a> {
    type Item = Result<Turn, CoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            self.buf.clear();
            let read = match self.reader.read_until(b'\n', &mut self.buf) {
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

            if line_start < 4096 && self.buf.contains(&0) {
                self.done = true;
                return None;
            }

            let line_str = String::from_utf8_lossy(&self.buf);
            let trimmed = line_str.trim_end_matches(['\r', '\n']);
            if trimmed.trim().is_empty() {
                continue;
            }

            let id = (Arc::clone(&self.path), self.turn_index);
            self.turn_index += 1;
            return Some(Ok(Turn {
                id,
                role: Role::Tool,
                content: trimmed.to_owned(),
                byte_range: line_start..line_end,
                source: SourceKind::OpenCode,
                meta: TurnMeta {
                    conversation_id: self
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned),
                    timestamp: None,
                    model: None,
                    line_in_file: Some(current_line),
                },
            }));
        }
    }
}
