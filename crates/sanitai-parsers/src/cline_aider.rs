//! Cline / Roo Code / Kilo Code conversation parser, plus re-export of
//! [`AiderParser`].

#![deny(clippy::unwrap_used)]

use std::io::Read;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::util::{extract_timestamp, push_line};

pub use crate::aider::AiderParser;

pub struct ClineParser {
    path: Arc<PathBuf>,
}

impl Default for ClineParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl ClineParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for ClineParser {
    fn id(&self) -> &'static str {
        "cline.json"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let name = hint.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !matches!(name, "api_conversation_history.json" | "ui_messages.json") {
            return Sniff::No;
        }
        let head = String::from_utf8_lossy(hint.head);
        if head.trim_start().starts_with('[') {
            Sniff::Yes
        } else {
            Sniff::No
        }
    }

    fn parse<'a>(
        &'a self,
        mut source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        let mut buf = Vec::new();
        if let Err(e) = source.read_to_end(&mut buf) {
            return stream::iter(vec![Err(CoreError::Io(e))]).boxed();
        }
        stream::iter(parse_cline_json(&buf, path)).boxed()
    }
}

fn parse_cline_json(buf: &[u8], path: Arc<PathBuf>) -> Vec<Result<Turn, CoreError>> {
    let val: serde_json::Value = match serde_json::from_slice(buf) {
        Ok(v) => v,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "cline.json",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let Some(items) = val.as_array() else {
        return vec![Err(CoreError::Parse {
            parser: "cline.json",
            offset: 0,
            source: Box::<dyn std::error::Error + Send + Sync>::from(
                "expected JSON array".to_string(),
            ),
        })];
    };

    let task_id = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned);
    let is_ui_messages = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "ui_messages.json")
        .unwrap_or(false);

    let mut out = Vec::new();
    let mut turn_index: usize = 0;
    let mut running_offset: u64 = 0;

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let parsed = if is_ui_messages || (obj.contains_key("type") && !obj.contains_key("role")) {
            parse_cline_ui_message(obj)
        } else {
            parse_cline_api_message(obj)
        };

        let Some((role, content, ts)) = parsed else {
            continue;
        };
        if content.is_empty() {
            continue;
        }

        let len = content.len() as u64;
        let start = running_offset;
        running_offset = running_offset.saturating_add(len);
        out.push(Ok(Turn {
            id: (Arc::clone(&path), turn_index),
            role,
            content,
            byte_range: Range {
                start,
                end: start + len,
            },
            source: SourceKind::Cline,
            meta: TurnMeta {
                conversation_id: task_id.clone(),
                timestamp: ts,
                model: None,
                line_in_file: None,
            },
        }));
        turn_index += 1;
    }

    out
}

fn parse_cline_api_message(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<(Role, String, Option<i64>)> {
    let role_str = obj.get("role").and_then(|v| v.as_str())?;
    let mut role = match role_str {
        "user" => Role::User,
        "assistant" => Role::Assistant,
        "system" => Role::System,
        "tool" => Role::Tool,
        _ => return None,
    };
    let ts = extract_timestamp(obj.get("ts").or_else(|| obj.get("timestamp")));
    let content_val = obj.get("content")?;

    let mut content = String::new();
    match content_val {
        serde_json::Value::String(s) => push_line(&mut content, s),
        serde_json::Value::Array(blocks) => {
            if role == Role::User
                && !blocks.is_empty()
                && blocks
                    .iter()
                    .all(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
            {
                role = Role::Tool;
            }
            for block in blocks {
                extract_cline_block(block, &mut content);
            }
        }
        _ => {}
    }

    if content.is_empty() {
        return None;
    }
    Some((role, content, ts))
}

fn extract_cline_block(block: &serde_json::Value, out: &mut String) {
    if let Some(s) = block.as_str() {
        push_line(out, s);
        return;
    }
    let Some(map) = block.as_object() else {
        return;
    };
    let kind = map.get("type").and_then(|v| v.as_str()).unwrap_or("text");
    match kind {
        "text" => {
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, t);
            }
        }
        "thinking" => {
            if let Some(t) = map
                .get("thinking")
                .or_else(|| map.get("text"))
                .and_then(|v| v.as_str())
            {
                push_line(out, t);
            }
        }
        "tool_use" => {
            let name = map.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(inp) = map.get("input") {
                push_line(out, &format!("[tool_use {name}] {inp}"));
            }
        }
        "tool_result" => {
            if let Some(c) = map.get("content") {
                match c {
                    serde_json::Value::String(s) => push_line(out, s),
                    serde_json::Value::Array(arr) => {
                        for item in arr {
                            extract_cline_block(item, out);
                        }
                    }
                    other => push_line(out, &other.to_string()),
                }
            }
        }
        "image" => {}
        _ => {
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, t);
            }
        }
    }
}

fn parse_cline_ui_message(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<(Role, String, Option<i64>)> {
    let kind = obj.get("type").and_then(|v| v.as_str())?;
    let role = match kind {
        "say" => match obj.get("say").and_then(|v| v.as_str()).unwrap_or("") {
            "user_feedback" | "user_feedback_diff" => Role::User,
            "command_output" | "tool" | "mcp_server_request_started" | "api_req_started" => {
                Role::Tool
            }
            _ => Role::Assistant,
        },
        "ask" => match obj.get("ask").and_then(|v| v.as_str()).unwrap_or("") {
            "command" | "command_output" | "tool" | "use_mcp_server" => Role::Tool,
            _ => Role::Assistant,
        },
        _ => return None,
    };

    let mut out = String::new();
    if let Some(r) = obj.get("reasoning").and_then(|v| v.as_str()) {
        push_line(&mut out, r);
    }
    if let Some(t) = obj.get("text").and_then(|v| v.as_str()) {
        push_line(&mut out, t);
    }
    if out.is_empty() {
        return None;
    }
    let ts = extract_timestamp(obj.get("ts").or_else(|| obj.get("timestamp")));
    Some((role, out, ts))
}
