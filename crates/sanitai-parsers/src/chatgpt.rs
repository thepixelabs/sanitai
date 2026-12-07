//! ChatGPT `conversations.json` export parser.
//!
//! The export is an array of conversation objects. Each conversation stores
//! its messages in a DAG under the `mapping` field, keyed by UUID. Root nodes
//! have `parent: null`; every other node points at its parent. Child ordering
//! is given by the `children` arrays.
//!
//! We walk ALL root nodes in deterministic sorted key order (breadth-first per
//! root) with a `HashSet` cycle guard, emit non-empty conversation titles,
//! tolerate JSON `null` in `parts`/`children`/`thoughts`/`mapping`, and
//! extract text from all ChatGPT `content_type` variants.

#![deny(clippy::unwrap_used)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};
use serde::Deserialize;

use crate::util::{deserialize_null_default, push_line};

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RawConversation {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "conversation_id")]
    conversation_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    create_time: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    mapping: HashMap<String, RawNode>,
}

#[derive(Debug, Deserialize)]
struct RawNode {
    #[serde(default)]
    #[allow(dead_code)]
    id: Option<String>,
    #[serde(default)]
    message: Option<RawMessage>,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    children: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawMessage {
    #[serde(default)]
    author: Option<RawAuthor>,
    #[serde(default)]
    content: Option<RawContent>,
    #[serde(default)]
    create_time: Option<f64>,
    #[serde(default)]
    metadata: Option<RawMetadata>,
}

#[derive(Debug, Deserialize)]
struct RawAuthor {
    #[serde(default)]
    role: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawContent {
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    parts: Vec<serde_json::Value>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    thoughts: Vec<RawThought>,
    #[serde(default)]
    user_profile: Option<String>,
    #[serde(default)]
    user_instructions: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawThought {
    Text(String),
    Obj {
        #[serde(default)]
        summary: Option<String>,
        #[serde(default)]
        content: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct RawMetadata {
    #[serde(default)]
    model_slug: Option<String>,
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

pub struct ChatGptParser {
    path: Arc<PathBuf>,
}

impl Default for ChatGptParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl ChatGptParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for ChatGptParser {
    fn id(&self) -> &'static str {
        "chatgpt.json"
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
        let has_mapping = head.contains("\"mapping\"");
        let has_context = head.contains("\"conversation_id\"") || head.contains("\"title\"");
        if has_mapping && has_context {
            Sniff::Yes
        } else if has_mapping {
            Sniff::Maybe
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

        let results = parse_document(&buf, path);
        stream::iter(results).boxed()
    }
}

// ---------------------------------------------------------------------------
// Document walker
// ---------------------------------------------------------------------------

fn parse_document(buf: &[u8], path: Arc<PathBuf>) -> Vec<Result<Turn, CoreError>> {
    let value: serde_json::Value = match serde_json::from_slice(buf) {
        Ok(v) => v,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "chatgpt.json",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let mut out: Vec<Result<Turn, CoreError>> = Vec::new();
    let mut convs: Vec<RawConversation> = Vec::new();

    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                match serde_json::from_value::<RawConversation>(item) {
                    Ok(c) => convs.push(c),
                    Err(e) => {
                        tracing::warn!(
                            parser = "chatgpt.json",
                            error = %e,
                            "skipping malformed conversation entry"
                        );
                        out.push(Err(CoreError::Parse {
                            parser: "chatgpt.json",
                            offset: 0,
                            source: Box::new(e),
                        }));
                    }
                }
            }
        }
        serde_json::Value::Object(_) => match serde_json::from_value::<RawConversation>(value) {
            Ok(c) => convs.push(c),
            Err(e) => {
                return vec![Err(CoreError::Parse {
                    parser: "chatgpt.json",
                    offset: 0,
                    source: Box::new(e),
                })];
            }
        },
        _ => {
            return vec![Err(CoreError::Parse {
                parser: "chatgpt.json",
                offset: 0,
                source: Box::<dyn std::error::Error + Send + Sync>::from(
                    "expected JSON array or object at document root".to_string(),
                ),
            })];
        }
    }

    let mut turn_index: usize = 0;
    let mut running_offset: u64 = 0;

    for conv in convs {
        let conv_id = conv.conversation_id.or(conv.id);

        // Emit conversation title if non-empty (titles frequently leak secret
        // snippets auto-generated from the first user prompt).
        if let Some(title) = conv
            .title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let len = title.len() as u64;
            let start = running_offset;
            running_offset = running_offset.saturating_add(len);
            out.push(Ok(Turn {
                id: (Arc::clone(&path), turn_index),
                role: Role::System,
                content: title.to_owned(),
                byte_range: start..(start + len),
                source: SourceKind::ChatGpt,
                meta: TurnMeta {
                    conversation_id: conv_id.clone(),
                    timestamp: conv.create_time.map(|t| t as i64),
                    model: None,
                    line_in_file: None,
                },
            }));
            turn_index += 1;
        }

        // Collect ALL root nodes (`parent.is_none()`) in deterministic sorted key order.
        let mut root_ids: Vec<String> = conv
            .mapping
            .iter()
            .filter(|(_, n)| n.parent.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        root_ids.sort();

        // Also include any orphaned subtrees whose parent key does not exist in `mapping`.
        let mut orphan_ids: Vec<String> = conv
            .mapping
            .iter()
            .filter(|(_, n)| {
                n.parent
                    .as_deref()
                    .is_some_and(|p| !conv.mapping.contains_key(p))
            })
            .map(|(k, _)| k.clone())
            .collect();
        orphan_ids.sort();
        root_ids.extend(orphan_ids);

        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        for root_id in root_ids {
            queue.push_back(root_id);
        }

        while let Some(node_id) = queue.pop_front() {
            if !visited.insert(node_id.clone()) {
                continue;
            }
            let Some(node) = conv.mapping.get(&node_id) else {
                continue;
            };

            for child in &node.children {
                if !visited.contains(child) {
                    queue.push_back(child.clone());
                }
            }

            let Some(message) = &node.message else {
                continue;
            };

            let role = match message
                .author
                .as_ref()
                .and_then(|a| a.role.as_deref())
                .unwrap_or("")
            {
                "user" => Role::User,
                "assistant" => Role::Assistant,
                "system" => Role::System,
                "tool" | "function" => Role::Tool,
                _ => continue,
            };

            let content = render_content(message.content.as_ref());
            if content.is_empty() {
                continue;
            }

            let len = content.len() as u64;
            let start = running_offset;
            running_offset = running_offset.saturating_add(len);

            let meta = TurnMeta {
                conversation_id: conv_id.clone(),
                timestamp: message.create_time.map(|t| t as i64),
                model: message.metadata.as_ref().and_then(|m| m.model_slug.clone()),
                line_in_file: None,
            };

            out.push(Ok(Turn {
                id: (Arc::clone(&path), turn_index),
                role,
                content,
                byte_range: start..(start + len),
                source: SourceKind::ChatGpt,
                meta,
            }));
            turn_index += 1;
        }
    }

    out
}

fn render_content(content: Option<&RawContent>) -> String {
    let Some(content) = content else {
        return String::new();
    };
    let ctype = content.content_type.as_deref().unwrap_or("text");
    let mut out = String::new();

    match ctype {
        "text" | "multimodal_text" => {
            append_parts(&content.parts, &mut out);
            if out.is_empty() {
                if let Some(t) = content.text.as_deref() {
                    push_line(&mut out, t);
                }
            }
        }
        "code" | "execution_output" => {
            if let Some(t) = content.text.as_deref() {
                push_line(&mut out, t);
            }
            append_parts(&content.parts, &mut out);
        }
        "thoughts" => {
            for thought in &content.thoughts {
                match thought {
                    RawThought::Text(s) => push_line(&mut out, s),
                    RawThought::Obj { summary, content } => {
                        if let Some(s) = summary.as_deref() {
                            push_line(&mut out, s);
                        }
                        if let Some(c) = content.as_deref() {
                            push_line(&mut out, c);
                        }
                    }
                }
            }
            if out.is_empty() {
                append_parts(&content.parts, &mut out);
            }
        }
        "reasoning_recap" => {
            if let Some(c) = content.content.as_deref() {
                push_line(&mut out, c);
            }
            if let Some(t) = content.text.as_deref() {
                push_line(&mut out, t);
            }
        }
        "user_editable_context" => {
            if let Some(profile) = content.user_profile.as_deref() {
                push_line(&mut out, profile);
            }
            if let Some(instr) = content.user_instructions.as_deref() {
                push_line(&mut out, instr);
            }
        }
        "tether_browsing_display" | "tether_quote" => {
            for s in [
                content.title.as_deref(),
                content.url.as_deref(),
                content.summary.as_deref(),
                content.result.as_deref(),
                content.text.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                push_line(&mut out, s);
            }
            append_parts(&content.parts, &mut out);
        }
        _ => {
            append_parts(&content.parts, &mut out);
            if let Some(t) = content.text.as_deref() {
                push_line(&mut out, t);
            }
            if let Some(c) = content.content.as_deref() {
                push_line(&mut out, c);
            }
            if let Some(r) = content.result.as_deref() {
                push_line(&mut out, r);
            }
        }
    }

    out
}

fn append_parts(parts: &[serde_json::Value], out: &mut String) {
    for part in parts {
        match part {
            serde_json::Value::Null => {}
            serde_json::Value::String(s) if s.is_empty() => {}
            serde_json::Value::String(s) => push_line(out, s),
            serde_json::Value::Object(map) => {
                if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                    push_line(out, t);
                } else {
                    let s = serde_json::Value::Object(map.clone()).to_string();
                    if !s.is_empty() && s != "null" {
                        push_line(out, &s);
                    }
                }
            }
            other => {
                let s = other.to_string();
                if !s.is_empty() && s != "null" {
                    push_line(out, &s);
                }
            }
        }
    }
}
