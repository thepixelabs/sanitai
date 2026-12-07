//! Claude.ai web export (`conversations.json`) parser, plus re-export of
//! [`McpConfigParser`].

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
use serde::Deserialize;

use crate::util::{deserialize_null_default, extract_timestamp, push_line};

pub use crate::mcp_config::McpConfigParser;

#[derive(Debug, Deserialize)]
struct WebConversation {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    chat_messages: Vec<WebMessage>,
}

#[derive(Debug, Deserialize)]
struct WebMessage {
    #[serde(default)]
    sender: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    created_at: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    content: Vec<WebBlock>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    attachments: Vec<WebAttachment>,
}

#[derive(Debug, Deserialize)]
struct WebBlock {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    thinking: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    input: Option<serde_json::Value>,
    #[serde(default)]
    content: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct WebAttachment {
    #[serde(default)]
    extracted_content: Option<String>,
}

pub struct ClaudeWebParser {
    path: Arc<PathBuf>,
}

impl Default for ClaudeWebParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl ClaudeWebParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for ClaudeWebParser {
    fn id(&self) -> &'static str {
        "claude.web"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let is_json = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        if !is_json {
            return Sniff::No;
        }
        let head = String::from_utf8_lossy(hint.head);
        if head.contains("\"chat_messages\"") {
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
        stream::iter(parse_claude_web(&buf, path)).boxed()
    }
}

fn parse_claude_web(buf: &[u8], path: Arc<PathBuf>) -> Vec<Result<Turn, CoreError>> {
    let val: serde_json::Value = match serde_json::from_slice(buf) {
        Ok(v) => v,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "claude.web",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let mut out = Vec::new();
    let mut convs: Vec<WebConversation> = Vec::new();
    match val {
        serde_json::Value::Array(items) => {
            for item in items {
                match serde_json::from_value::<WebConversation>(item) {
                    Ok(c) => convs.push(c),
                    Err(e) => out.push(Err(CoreError::Parse {
                        parser: "claude.web",
                        offset: 0,
                        source: Box::new(e),
                    })),
                }
            }
        }
        serde_json::Value::Object(_) => match serde_json::from_value::<WebConversation>(val) {
            Ok(c) => convs.push(c),
            Err(e) => {
                return vec![Err(CoreError::Parse {
                    parser: "claude.web",
                    offset: 0,
                    source: Box::new(e),
                })];
            }
        },
        _ => {
            return vec![Err(CoreError::Parse {
                parser: "claude.web",
                offset: 0,
                source: Box::<dyn std::error::Error + Send + Sync>::from(
                    "expected JSON array or object".to_string(),
                ),
            })];
        }
    }

    let mut turn_index: usize = 0;
    let mut running_offset: u64 = 0;

    for conv in convs {
        let conv_id = conv.uuid.or(conv.name);
        for msg in conv.chat_messages {
            let role = match msg.sender.as_deref().unwrap_or("") {
                "human" | "user" => Role::User,
                "assistant" => Role::Assistant,
                "system" => Role::System,
                "tool" => Role::Tool,
                _ => continue,
            };

            let content = render_web_message(&msg);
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
                source: SourceKind::ClaudeWeb,
                meta: TurnMeta {
                    conversation_id: conv_id.clone(),
                    timestamp: extract_timestamp(msg.created_at.as_ref()),
                    model: None,
                    line_in_file: None,
                },
            }));
            turn_index += 1;
        }
    }

    out
}

fn render_web_message(msg: &WebMessage) -> String {
    let mut content = String::new();
    for block in &msg.content {
        match block.kind.as_deref().unwrap_or("text") {
            "text" => {
                if let Some(t) = block.text.as_deref() {
                    push_line(&mut content, t);
                }
            }
            "thinking" => {
                if let Some(t) = block.thinking.as_deref().or(block.text.as_deref()) {
                    push_line(&mut content, t);
                }
            }
            "tool_use" => {
                let name = block.name.as_deref().unwrap_or("");
                if let Some(inp) = &block.input {
                    push_line(&mut content, &format!("[tool_use {name}] {inp}"));
                }
            }
            "tool_result" => {
                if let Some(c) = &block.content {
                    extract_web_value(c, &mut content);
                }
            }
            _ => {
                if let Some(t) = block.text.as_deref() {
                    push_line(&mut content, t);
                }
            }
        }
    }

    if let Some(text) = msg.text.as_deref() {
        if !text.is_empty() && !content.contains(text) {
            push_line(&mut content, text);
        }
    }

    for att in &msg.attachments {
        if let Some(ec) = att.extracted_content.as_deref() {
            if !ec.is_empty() && !content.contains(ec) {
                push_line(&mut content, ec);
            }
        }
    }
    content
}

fn extract_web_value(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_web_value(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, t);
            }
            if let Some(c) = map.get("content") {
                extract_web_value(c, out);
            }
        }
        _ => {}
    }
}
