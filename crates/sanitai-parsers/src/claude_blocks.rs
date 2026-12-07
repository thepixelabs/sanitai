//! Content-block and payload extractors for [`crate::claude::ClaudeJsonlParser`].

#![deny(clippy::unwrap_used)]

use serde::Deserialize;

use crate::util::push_line;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawContent {
    Text(String),
    Blocks(Vec<RawBlock>),
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawBlock {
    #[serde(rename = "type")]
    pub(crate) kind: Option<String>,
    pub(crate) text: Option<String>,
    pub(crate) thinking: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) server_name: Option<String>,
    pub(crate) input: Option<serde_json::Value>,
    pub(crate) content: Option<RawContent>,
    pub(crate) title: Option<String>,
    pub(crate) source: Option<RawDocumentSource>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawDocumentSource {
    #[serde(rename = "type")]
    pub(crate) kind: Option<String>,
    pub(crate) data: Option<String>,
    pub(crate) content: Option<RawContent>,
}

pub(crate) fn is_only_tool_result_blocks(content: &RawContent) -> bool {
    match content {
        RawContent::Text(_) => false,
        RawContent::Blocks(blocks) => {
            !blocks.is_empty()
                && blocks
                    .iter()
                    .all(|b| matches!(b.kind.as_deref(), Some("tool_result" | "mcp_tool_result")))
        }
    }
}

pub(crate) fn render_content(content: &RawContent) -> String {
    match content {
        RawContent::Text(s) => s.clone(),
        RawContent::Blocks(blocks) => {
            let mut out = String::new();
            for block in blocks {
                let kind = block.kind.as_deref().unwrap_or("");
                match kind {
                    "text" => {
                        if let Some(t) = &block.text {
                            push_line(&mut out, t);
                        }
                    }
                    "thinking" => {
                        if let Some(t) = block.thinking.as_deref().or(block.text.as_deref()) {
                            push_line(&mut out, t);
                        }
                    }
                    "tool_use" | "server_tool_use" | "mcp_tool_use" => {
                        let name = block.name.as_deref().unwrap_or("");
                        let mut line = if let Some(server) = block.server_name.as_deref() {
                            format!("[{kind} {server}/{name}] ")
                        } else {
                            format!("[{kind} {name}] ")
                        };
                        if let Some(input) = &block.input {
                            line.push_str(&input.to_string());
                        }
                        push_line(&mut out, &line);
                    }
                    "tool_result" | "mcp_tool_result" => {
                        if let Some(inner) = &block.content {
                            push_line(&mut out, &render_content(inner));
                        } else if let Some(t) = &block.text {
                            push_line(&mut out, t);
                        }
                    }
                    "document" => push_line(&mut out, &render_document(block)),
                    "image" => {}
                    _ => {}
                }
            }
            out
        }
    }
}

fn render_document(block: &RawBlock) -> String {
    let mut out = String::new();
    if let Some(title) = block.title.as_deref() {
        push_line(&mut out, title);
    }
    if let Some(src) = &block.source {
        match src.kind.as_deref() {
            Some("text") => {
                if let Some(data) = src.data.as_deref() {
                    push_line(&mut out, data);
                }
            }
            Some("content") => {
                if let Some(inner) = src.content.as_ref() {
                    push_line(&mut out, &render_content(inner));
                }
            }
            Some("base64") => {}
            _ => {
                if let Some(data) = src.data.as_deref() {
                    push_line(&mut out, data);
                }
                if let Some(inner) = src.content.as_ref() {
                    push_line(&mut out, &render_content(inner));
                }
            }
        }
    }
    if let Some(t) = block.text.as_deref() {
        push_line(&mut out, t);
    }
    if let Some(inner) = block.content.as_ref() {
        push_line(&mut out, &render_content(inner));
    }
    out
}

pub(crate) fn extract_pasted_contents(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_pasted_contents(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(c) = map.get("content").and_then(|v| v.as_str()) {
                push_line(out, c);
                return;
            }
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, t);
                return;
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(val) = map.get(k) {
                    extract_pasted_contents(val, out);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn extract_tool_use_result(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_tool_use_result(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(s) = map.get("stdout").and_then(|v| v.as_str()) {
                push_line(out, s);
            }
            if let Some(s) = map.get("stderr").and_then(|v| v.as_str()) {
                push_line(out, s);
            }
            if let Some(c) = map.get("content") {
                extract_value_text(c, out);
            }
            if let Some(fc) = map
                .get("file")
                .and_then(|f| f.get("content"))
                .and_then(|v| v.as_str())
            {
                push_line(out, fc);
            }
            if let Some(patch) = map.get("structuredPatch") {
                extract_structured_patch(patch, out);
            }
        }
        _ => {}
    }
}

fn extract_structured_patch(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(hunks) => {
            for hunk in hunks {
                if let Some(lines) = hunk.get("lines").and_then(|l| l.as_array()) {
                    for line in lines {
                        if let Some(s) = line.as_str() {
                            push_line(out, s);
                        }
                    }
                } else if let Some(s) = hunk.as_str() {
                    push_line(out, s);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn extract_progress_data(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Object(map) => {
            if let Some(full) = map.get("fullOutput").and_then(|v| v.as_str()) {
                push_line(out, full);
            } else if let Some(o) = map.get("output").and_then(|v| v.as_str()) {
                push_line(out, o);
            }
            for key in ["stdout", "stderr", "text", "command"] {
                if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                    if !out.contains(s) {
                        push_line(out, s);
                    }
                }
            }
            if let Some(c) = map.get("content") {
                extract_value_text(c, out);
            }
            if let Some(msg) = map.get("message") {
                extract_progress_message(msg, out);
            }
        }
        _ => {}
    }
}

fn extract_progress_message(v: &serde_json::Value, out: &mut String) {
    if let Some(s) = v.as_str() {
        push_line(out, s);
        return;
    }
    if let Some(map) = v.as_object() {
        if let Some(c) = map.get("content") {
            if let Ok(raw) = serde_json::from_value::<RawContent>(c.clone()) {
                push_line(out, &render_content(&raw));
            } else {
                extract_value_text(c, out);
            }
        }
        if let Some(inner) = map.get("message") {
            extract_progress_message(inner, out);
        }
    }
}

fn extract_value_text(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => push_line(out, s),
        serde_json::Value::Array(items) => {
            for item in items {
                extract_value_text(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(t) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, t);
            }
            if let Some(c) = map.get("content") {
                extract_value_text(c, out);
            }
        }
        _ => {}
    }
}
