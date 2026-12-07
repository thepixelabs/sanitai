//! Cursor IDE conversation parser.
//!
//! Cursor stores AI chat and Composer history in SQLite databases under:
//!   macOS:   ~/Library/Application Support/Cursor/User/{workspaceStorage/**,globalStorage}/state.vscdb
//!   Linux:   ~/.config/Cursor/User/{workspaceStorage/**,globalStorage}/state.vscdb
//!   Windows: %APPDATA%\Cursor\User\{workspaceStorage/**,globalStorage}\state.vscdb
//!
//! Supports both:
//! - Modern Cursor (0.43+ / 2024–2026) `cursorDiskKV` rows (`composerData:*`,
//!   `bubbleId:*`) with numeric bubble `"type": 1` (user) / `2` (assistant),
//!   `text`/`rawText`/`richText`, `thinking.text`, and `toolFormerData`
//!   (`params`/`result`).
//! - `ItemTable` rows (`aiService.*`, `composer.*`, `%aichat%`), including
//!   `aiService.prompts`, `aiService.generations`, and legacy `{role, content}`
//!   structures.
//!
//! Opens databases read-only with a 3-second busy timeout so scanning succeeds
//! cleanly while Cursor is running.

#![deny(clippy::unwrap_used)]

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{self, BoxStream, StreamExt};
use rusqlite::{Connection, OpenFlags};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::util::{extract_timestamp, push_line};

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

pub struct CursorParser {
    path: Arc<PathBuf>,
}

impl Default for CursorParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl CursorParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for CursorParser {
    fn id(&self) -> &'static str {
        "cursor.sqlite"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let is_vscdb = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("vscdb"))
            .unwrap_or(false);
        let is_sqlite = hint.head.starts_with(SQLITE_MAGIC);
        if is_vscdb && is_sqlite {
            Sniff::Yes
        } else {
            Sniff::No
        }
    }

    fn parse<'a>(
        &'a self,
        _source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        let results = match extract_turns(&path) {
            Ok(turns) => turns.into_iter().map(Ok).collect(),
            Err(e) => vec![Err(e)],
        };
        stream::iter(results).boxed()
    }
}

fn extract_turns(path: &Arc<PathBuf>) -> Result<Vec<Turn>, CoreError> {
    let mut header = [0u8; 16];
    let read = std::fs::File::open(path.as_ref())
        .and_then(|mut f| f.read(&mut header))
        .map_err(CoreError::Io)?;
    if read < SQLITE_MAGIC.len() || &header[..SQLITE_MAGIC.len()] != SQLITE_MAGIC {
        return Err(CoreError::Parse {
            parser: "cursor.sqlite",
            offset: 0,
            source: Box::<dyn std::error::Error + Send + Sync>::from(
                "not a SQLite database (bad magic)".to_string(),
            ),
        });
    }

    let conn = Connection::open_with_flags(
        path.as_ref(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| CoreError::Parse {
        parser: "cursor.sqlite",
        offset: 0,
        source: Box::new(e),
    })?;

    conn.busy_timeout(Duration::from_millis(3000))
        .map_err(|e| CoreError::Parse {
            parser: "cursor.sqlite",
            offset: 0,
            source: Box::new(e),
        })?;

    let mut ctx = EmitCtx {
        path: Arc::clone(path),
        turn_index: 0,
        running_offset: 0,
        turns: Vec::new(),
    };

    if table_exists(&conn, "ItemTable") {
        let rows = query_kv(
            &conn,
            "SELECT key, value FROM ItemTable \
             WHERE key LIKE 'aiService.%' OR key LIKE 'composer.%' OR key LIKE '%aichat%' \
             ORDER BY key",
        )?;
        for (key, value) in rows {
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&value) else {
                tracing::debug!(parser = "cursor.sqlite", %key, "skipping non-JSON ItemTable value");
                continue;
            };
            process_item_table_entry(&key, &json, &mut ctx);
        }
    }

    if table_exists(&conn, "cursorDiskKV") {
        let rows = query_kv(
            &conn,
            "SELECT key, value FROM cursorDiskKV \
             WHERE key LIKE 'composerData:%' OR key LIKE 'bubbleId:%' \
             ORDER BY key",
        )?;
        for (key, value) in rows {
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&value) else {
                tracing::debug!(parser = "cursor.sqlite", %key, "skipping non-JSON cursorDiskKV value");
                continue;
            };
            walk_value(&json, &key, &mut ctx);
        }
    }

    Ok(ctx.turns)
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        [table],
        |_| Ok(()),
    )
    .is_ok()
}

fn query_kv(conn: &Connection, sql: &str) -> Result<Vec<(String, String)>, CoreError> {
    let mut stmt = conn.prepare(sql).map_err(|e| CoreError::Parse {
        parser: "cursor.sqlite",
        offset: 0,
        source: Box::new(e),
    })?;
    let mapped = stmt
        .query_map([], |row| {
            let key: String = row.get(0)?;
            let value: String = match row.get::<_, String>(1) {
                Ok(s) => s,
                Err(_) => {
                    let bytes: Vec<u8> = row.get(1)?;
                    String::from_utf8_lossy(&bytes).into_owned()
                }
            };
            Ok((key, value))
        })
        .map_err(|e| CoreError::Parse {
            parser: "cursor.sqlite",
            offset: 0,
            source: Box::new(e),
        })?;
    Ok(mapped.flatten().collect())
}

struct EmitCtx {
    path: Arc<PathBuf>,
    turn_index: usize,
    running_offset: u64,
    turns: Vec<Turn>,
}

impl EmitCtx {
    fn emit(
        &mut self,
        role: Role,
        content: String,
        conversation_id: &str,
        timestamp: Option<i64>,
        model: Option<String>,
    ) {
        if content.is_empty() {
            return;
        }
        let len = content.len() as u64;
        let start = self.running_offset;
        self.running_offset = self.running_offset.saturating_add(len);
        self.turns.push(Turn {
            id: (Arc::clone(&self.path), self.turn_index),
            role,
            content,
            byte_range: start..(start + len),
            source: SourceKind::Cursor,
            meta: TurnMeta {
                conversation_id: Some(conversation_id.to_owned()),
                timestamp,
                model,
                line_in_file: None,
            },
        });
        self.turn_index += 1;
    }
}

fn process_item_table_entry(key: &str, json: &serde_json::Value, ctx: &mut EmitCtx) {
    if key == "aiService.prompts" {
        if let Some(items) = json.as_array() {
            for item in items {
                if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                    let ts =
                        extract_timestamp(item.get("unixMs").or_else(|| item.get("timestamp")));
                    ctx.emit(Role::User, text.to_owned(), key, ts, None);
                }
            }
            return;
        }
    }

    if key == "aiService.generations" {
        if let Some(items) = json.as_array() {
            for item in items {
                if let Some(text) = item.get("textDescription").and_then(|v| v.as_str()) {
                    let ts =
                        extract_timestamp(item.get("unixMs").or_else(|| item.get("timestamp")));
                    ctx.emit(Role::Assistant, text.to_owned(), key, ts, None);
                }
            }
            return;
        }
    }

    walk_value(json, key, ctx);
}

/// Recursively walk a JSON value extracting modern Cursor bubbles and legacy
/// chat messages without double-emitting nested fields of an already-emitted
/// message object.
fn walk_value(v: &serde_json::Value, conversation_key: &str, ctx: &mut EmitCtx) {
    match v {
        serde_json::Value::Array(items) => {
            for item in items {
                walk_value(item, conversation_key, ctx);
            }
        }
        serde_json::Value::Object(map) => {
            // 1. Modern Cursor bubble: numeric `"type": 1` (user) or `2` (assistant).
            if let Some((role, content, ts, model)) = extract_bubble(map) {
                ctx.emit(role, content, conversation_key, ts, model);
                // Do NOT recurse into this bubble's nested fields (prevents double-emit).
                return;
            }
            // 2. Legacy message object: string `"role"` + `content|text|message`.
            if let Some((role, content, ts, model)) = extract_legacy_message(map) {
                ctx.emit(role, content, conversation_key, ts, model);
                // Do NOT recurse into this message's nested fields (prevents double-emit).
                return;
            }
            // 3. Container object: recurse deterministically in sorted key order.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(child) = map.get(k) {
                    walk_value(child, conversation_key, ctx);
                }
            }
        }
        _ => {}
    }
}

fn extract_bubble(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<(Role, String, Option<i64>, Option<String>)> {
    let type_num = map.get("type").and_then(|v| v.as_u64())?;
    let role = match type_num {
        1 => Role::User,
        2 => Role::Assistant,
        _ => return None,
    };

    let mut out = String::new();
    let text_field = map.get("text").and_then(|v| v.as_str()).unwrap_or("");
    let raw_text_field = map.get("rawText").and_then(|v| v.as_str()).unwrap_or("");
    let rich_text_field = map.get("richText").and_then(|v| v.as_str()).unwrap_or("");

    if !text_field.is_empty() {
        push_line(&mut out, text_field);
    }
    if !raw_text_field.is_empty() && raw_text_field != text_field && !out.contains(raw_text_field) {
        push_line(&mut out, raw_text_field);
    }
    if !rich_text_field.is_empty() && out.is_empty() {
        let extracted = extract_rich_text(rich_text_field);
        push_line(&mut out, &extracted);
    }

    if let Some(thinking) = map.get("thinking") {
        match thinking {
            serde_json::Value::String(s) => push_line(&mut out, s),
            serde_json::Value::Object(tmap) => {
                if let Some(s) = tmap.get("text").and_then(|v| v.as_str()) {
                    push_line(&mut out, s);
                }
            }
            _ => {}
        }
    }

    if let Some(tfd) = map.get("toolFormerData") {
        extract_tool_former_data(tfd, &mut out);
    }

    if out.is_empty() {
        return None;
    }

    let ts = extract_timestamp(
        map.get("createdAt")
            .or_else(|| map.get("timestamp"))
            .or_else(|| map.get("unixMs")),
    );
    let model = map
        .get("modelInfo")
        .and_then(|m| m.get("modelName"))
        .and_then(|v| v.as_str())
        .or_else(|| map.get("model").and_then(|v| v.as_str()))
        .map(ToOwned::to_owned);

    Some((role, out, ts, model))
}

fn extract_rich_text(raw: &str) -> String {
    // Cursor's Lexical editor stores richText as a JSON tree with `"text"` leaf nodes.
    if raw.trim_start().starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            let mut out = String::new();
            collect_lexical_text(&val, &mut out);
            if !out.is_empty() {
                return out;
            }
        }
    }
    raw.to_owned()
}

fn collect_lexical_text(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Object(map) => {
            if let Some(s) = map.get("text").and_then(|v| v.as_str()) {
                push_line(out, s);
            }
            if let Some(children) = map.get("children") {
                collect_lexical_text(children, out);
            }
            if let Some(root) = map.get("root") {
                collect_lexical_text(root, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_lexical_text(item, out);
            }
        }
        _ => {}
    }
}

fn extract_tool_former_data(v: &serde_json::Value, out: &mut String) {
    let Some(map) = v.as_object() else {
        if let Some(s) = v.as_str() {
            push_line(out, s);
        }
        return;
    };
    let name = map.get("name").and_then(|v| v.as_str()).unwrap_or("");
    for key in ["params", "rawArgs", "result"] {
        if let Some(field) = map.get(key) {
            let rendered = match field {
                serde_json::Value::Null => String::new(),
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if !rendered.is_empty() {
                if !name.is_empty() && key != "result" {
                    push_line(out, &format!("[tool {name} {key}] {rendered}"));
                } else {
                    push_line(out, &rendered);
                }
            }
        }
    }
}

fn extract_legacy_message(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<(Role, String, Option<i64>, Option<String>)> {
    let role_str = map.get("role").and_then(|v| v.as_str())?;
    let role = match role_str {
        "user" => Role::User,
        "assistant" => Role::Assistant,
        "system" => Role::System,
        "tool" | "function" => Role::Tool,
        _ => return None,
    };
    let content = map
        .get("content")
        .or_else(|| map.get("text"))
        .or_else(|| map.get("message"))
        .map(stringify_content)
        .unwrap_or_default();
    if content.is_empty() {
        return None;
    }
    let ts = extract_timestamp(map.get("timestamp").or_else(|| map.get("createdAt")));
    let model = map
        .get("model")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    Some((role, content, ts, model))
}

fn stringify_content(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(items) => items
            .iter()
            .map(stringify_content)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        serde_json::Value::Object(map) => {
            if let Some(s) = map.get("content").and_then(|v| v.as_str()) {
                return s.to_owned();
            }
            if let Some(s) = map.get("text").and_then(|v| v.as_str()) {
                return s.to_owned();
            }
            if let Some(s) = map.get("value").and_then(|v| v.as_str()) {
                return s.to_owned();
            }
            v.to_string()
        }
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}
