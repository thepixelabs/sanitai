//! OpenCode conversation and tool-output parser.
//!
//! Supports:
//! 1. Modern SQLite store (`~/.local/share/opencode/opencode.db`), read-only
//!    with a 3-second busy timeout, querying `message` (`id`, `session_id`,
//!    `data`) and `part` (`message_id`, `session_id`, `data`) tables.
//! 2. Legacy JSON files under `~/.local/share/opencode/storage/**/*.json`.
//! 3. Raw tool output files under `~/.local/share/opencode/tool-output/*`.

#![deny(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{self, BoxStream, StreamExt};
use rusqlite::{Connection, OpenFlags};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, Turn},
};

use crate::opencode_legacy::{
    emit_turn, extract_part_or_msg_text, parse_legacy_json, parse_role, ToolOutputLineIter,
};
use crate::util::{extract_timestamp, is_likely_utf8_text};

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

pub struct OpenCodeParser {
    path: Arc<PathBuf>,
}

impl Default for OpenCodeParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl OpenCodeParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for OpenCodeParser {
    fn id(&self) -> &'static str {
        "opencode"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let name = hint.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let path_lower = hint.path.to_string_lossy().to_ascii_lowercase();

        if name.eq_ignore_ascii_case("opencode.db") && hint.head.starts_with(SQLITE_MAGIC) {
            return Sniff::Yes;
        }

        let is_json = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        if is_json && path_lower.contains("opencode") && path_lower.contains("storage") {
            let head = String::from_utf8_lossy(hint.head);
            let trimmed = head.trim_start();
            return if trimmed.starts_with('{') || trimmed.starts_with('[') {
                Sniff::Yes
            } else {
                Sniff::No
            };
        }

        if path_lower.contains("opencode")
            && path_lower.contains("tool-output")
            && is_likely_utf8_text(hint.head)
        {
            return Sniff::Yes;
        }

        Sniff::No
    }

    fn parse<'a>(
        &'a self,
        mut source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        let name_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let path_lower = path.to_string_lossy().to_ascii_lowercase();

        if name_lower == "opencode.db"
            || name_lower.ends_with(".db")
            || name_lower.ends_with(".sqlite")
        {
            let results = match extract_sqlite_turns(&path) {
                Ok(turns) => turns.into_iter().map(Ok).collect(),
                Err(e) => vec![Err(e)],
            };
            return stream::iter(results).boxed();
        }

        if path_lower.contains("tool-output") {
            return stream::iter(ToolOutputLineIter::new(source, path)).boxed();
        }

        let mut buf = Vec::new();
        if let Err(e) = source.read_to_end(&mut buf) {
            return stream::iter(vec![Err(CoreError::Io(e))]).boxed();
        }
        stream::iter(parse_legacy_json(&buf, path)).boxed()
    }
}

struct MsgMeta {
    role: Role,
    session_id: Option<String>,
    model: Option<String>,
    timestamp: Option<i64>,
}

fn extract_sqlite_turns(path: &Arc<PathBuf>) -> Result<Vec<Turn>, CoreError> {
    let mut header = [0u8; 16];
    let read = std::fs::File::open(path.as_ref())
        .and_then(|mut f| f.read(&mut header))
        .map_err(CoreError::Io)?;
    if read < SQLITE_MAGIC.len() || &header[..SQLITE_MAGIC.len()] != SQLITE_MAGIC {
        return Err(CoreError::Parse {
            parser: "opencode",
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
        parser: "opencode",
        offset: 0,
        source: Box::new(e),
    })?;

    conn.busy_timeout(Duration::from_millis(3000))
        .map_err(|e| CoreError::Parse {
            parser: "opencode",
            offset: 0,
            source: Box::new(e),
        })?;

    let mut turns = Vec::new();
    let mut turn_index: usize = 0;
    let mut running_offset: u64 = 0;
    let mut msg_index: HashMap<String, MsgMeta> = HashMap::new();

    if table_exists(&conn, "message") {
        read_message_rows(
            &conn,
            path,
            &mut turns,
            &mut turn_index,
            &mut running_offset,
            &mut msg_index,
        )?;
    }

    if table_exists(&conn, "part") {
        read_part_rows(
            &conn,
            path,
            &mut turns,
            &mut turn_index,
            &mut running_offset,
            &msg_index,
        )?;
    }

    Ok(turns)
}

fn read_message_rows(
    conn: &Connection,
    path: &Arc<PathBuf>,
    turns: &mut Vec<Turn>,
    turn_index: &mut usize,
    running_offset: &mut u64,
    msg_index: &mut HashMap<String, MsgMeta>,
) -> Result<(), CoreError> {
    let mut stmt = conn
        .prepare("SELECT id, session_id, data FROM message ORDER BY rowid")
        .map_err(|e| CoreError::Parse {
            parser: "opencode",
            offset: 0,
            source: Box::new(e),
        })?;
    let rows = stmt
        .query_map([], |row| {
            let id: String = row.get(0)?;
            let session_id: Option<String> = row.get(1).ok();
            let data: String = read_text_col(row, 2)?;
            Ok((id, session_id, data))
        })
        .map_err(|e| CoreError::Parse {
            parser: "opencode",
            offset: 0,
            source: Box::new(e),
        })?;

    for (id, session_id, data) in rows.flatten() {
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&data) else {
            continue;
        };
        let role = parse_role(json.get("role").and_then(|v| v.as_str())).unwrap_or(Role::User);
        let model = json
            .get("modelID")
            .or_else(|| json.get("model"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        let ts = extract_timestamp(
            json.get("time")
                .and_then(|t| t.get("created"))
                .or_else(|| json.get("timestamp")),
        );
        let conv_id = session_id.or_else(|| {
            json.get("sessionID")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned)
        });

        let mut text = String::new();
        extract_part_or_msg_text(&json, &mut text);
        if !text.is_empty() {
            emit_turn(
                turns,
                path,
                turn_index,
                running_offset,
                role.clone(),
                text,
                conv_id.clone(),
                ts,
                model.clone(),
            );
        }

        msg_index.insert(
            id,
            MsgMeta {
                role,
                session_id: conv_id,
                model,
                timestamp: ts,
            },
        );
    }
    Ok(())
}

fn read_part_rows(
    conn: &Connection,
    path: &Arc<PathBuf>,
    turns: &mut Vec<Turn>,
    turn_index: &mut usize,
    running_offset: &mut u64,
    msg_index: &HashMap<String, MsgMeta>,
) -> Result<(), CoreError> {
    let mut stmt = conn
        .prepare("SELECT message_id, session_id, data FROM part ORDER BY rowid")
        .map_err(|e| CoreError::Parse {
            parser: "opencode",
            offset: 0,
            source: Box::new(e),
        })?;
    let rows = stmt
        .query_map([], |row| {
            let message_id: Option<String> = row.get(0).ok();
            let session_id: Option<String> = row.get(1).ok();
            let data: String = read_text_col(row, 2)?;
            Ok((message_id, session_id, data))
        })
        .map_err(|e| CoreError::Parse {
            parser: "opencode",
            offset: 0,
            source: Box::new(e),
        })?;

    for (message_id, session_id, data) in rows.flatten() {
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&data) else {
            continue;
        };
        let parent = message_id.as_deref().and_then(|mid| msg_index.get(mid));
        let ptype = json.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let role = if ptype == "tool" || ptype == "tool-invocation" {
            Role::Tool
        } else if ptype == "reasoning" {
            Role::Assistant
        } else {
            parse_role(json.get("role").and_then(|v| v.as_str()))
                .or_else(|| parent.map(|p| p.role.clone()))
                .unwrap_or(Role::Assistant)
        };
        let conv_id = session_id
            .or_else(|| parent.and_then(|p| p.session_id.clone()))
            .or_else(|| {
                json.get("sessionID")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned)
            });
        let ts = extract_timestamp(
            json.get("time")
                .and_then(|t| t.get("start").or_else(|| t.get("created")))
                .or_else(|| json.get("timestamp")),
        )
        .or_else(|| parent.and_then(|p| p.timestamp));
        let model = parent.and_then(|p| p.model.clone());

        let mut text = String::new();
        extract_part_or_msg_text(&json, &mut text);
        if !text.is_empty() {
            emit_turn(
                turns,
                path,
                turn_index,
                running_offset,
                role,
                text,
                conv_id,
                ts,
                model,
            );
        }
    }
    Ok(())
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        [table],
        |_| Ok(()),
    )
    .is_ok()
}

fn read_text_col(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<String> {
    match row.get::<_, String>(idx) {
        Ok(s) => Ok(s),
        Err(_) => {
            let bytes: Vec<u8> = row.get(idx)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
    }
}
