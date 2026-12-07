//! MCP server configuration and Claude Desktop MCP log parser.
//!
//! Re-exported from [`crate::claude_web::McpConfigParser`] and crate root.

#![deny(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::util::{is_likely_utf8_text, parse_iso8601_to_unix};

pub struct McpConfigParser {
    path: Arc<PathBuf>,
}

impl Default for McpConfigParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl McpConfigParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for McpConfigParser {
    fn id(&self) -> &'static str {
        "mcp.config"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let name = hint.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let name_lower = name.to_ascii_lowercase();
        let path_lower = hint.path.to_string_lossy().to_ascii_lowercase();
        let head = String::from_utf8_lossy(hint.head);
        let trimmed = head.trim_start();

        // 1. Claude Desktop MCP logs (`Logs/Claude/mcp*.log`).
        if name_lower.starts_with("mcp") && name_lower.ends_with(".log") {
            if !is_likely_utf8_text(hint.head) {
                return Sniff::No;
            }
            return if path_lower.contains("claude") {
                Sniff::Yes
            } else {
                Sniff::Maybe
            };
        }

        // 2. Named MCP / Claude Desktop config JSON files.
        let is_named_mcp_json = matches!(
            name_lower.as_str(),
            "claude_desktop_config.json" | ".mcp.json" | "mcp.json" | ".claude.json"
        );
        if is_named_mcp_json {
            return if trimmed.starts_with('{') {
                Sniff::Yes
            } else {
                Sniff::No
            };
        }

        // 3. Any other `.json` file whose head declares `"mcpServers"`.
        let is_json = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        if is_json && trimmed.starts_with('{') && head.contains("\"mcpServers\"") {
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

        if name_lower.ends_with(".log") {
            return stream::iter(McpLogIter::new(source, path)).boxed();
        }

        let mut buf = Vec::new();
        if let Err(e) = source.read_to_end(&mut buf) {
            return stream::iter(vec![Err(CoreError::Io(e))]).boxed();
        }

        stream::iter(parse_mcp_config_json(&buf, path, &name_lower)).boxed()
    }
}

fn parse_mcp_config_json(
    buf: &[u8],
    path: Arc<PathBuf>,
    name_lower: &str,
) -> Vec<Result<Turn, CoreError>> {
    if let Err(e) = serde_json::from_slice::<serde_json::Value>(buf) {
        return vec![Err(CoreError::Parse {
            parser: "mcp.config",
            offset: 0,
            source: Box::new(e),
        })];
    }

    let text = String::from_utf8_lossy(buf);
    let source_kind = if name_lower == "claude_desktop_config.json" {
        SourceKind::ClaudeDesktop
    } else {
        SourceKind::McpConfig
    };

    // For `~/.claude.json`, isolate `"mcpServers"` blocks (top-level and
    // `projects.*.mcpServers`) so unrelated CLI UI state is ignored while
    // keeping exact 1-based line numbers and byte ranges.
    let spans: Option<Vec<Range<usize>>> = if name_lower == ".claude.json" {
        Some(find_mcp_server_spans(text.as_bytes()))
    } else {
        None
    };

    let mut out = Vec::new();
    let mut turn_index: usize = 0;
    let mut byte_offset: usize = 0;
    let mut line_num: u32 = 0;

    for raw_line in text.split_inclusive('\n') {
        line_num = line_num.saturating_add(1);
        let line_start = byte_offset;
        let line_end = byte_offset + raw_line.len();
        byte_offset = line_end;

        let trimmed_line = raw_line.trim_end_matches(['\r', '\n']);
        let content_end = line_start + trimmed_line.len();

        if let Some(ref server_spans) = spans {
            for span in server_spans {
                let s = line_start.max(span.start);
                let e = content_end.min(span.end);
                if s >= e {
                    continue;
                }
                let slice = &text[s..e];
                if is_structural_only(slice) {
                    continue;
                }
                out.push(Ok(Turn {
                    id: (Arc::clone(&path), turn_index),
                    role: Role::System,
                    content: slice.to_owned(),
                    byte_range: (s as u64)..(e as u64),
                    source: source_kind.clone(),
                    meta: TurnMeta {
                        conversation_id: Some("mcpServers".to_owned()),
                        timestamp: None,
                        model: None,
                        line_in_file: Some(line_num),
                    },
                }));
                turn_index += 1;
            }
        } else {
            if is_structural_only(trimmed_line) {
                continue;
            }
            out.push(Ok(Turn {
                id: (Arc::clone(&path), turn_index),
                role: Role::System,
                content: trimmed_line.to_owned(),
                byte_range: (line_start as u64)..(line_end as u64),
                source: source_kind.clone(),
                meta: TurnMeta {
                    conversation_id: Some(name_lower.to_owned()),
                    timestamp: None,
                    model: None,
                    line_in_file: Some(line_num),
                },
            }));
            turn_index += 1;
        }
    }

    out
}

fn is_structural_only(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.is_empty()
        || trimmed
            .bytes()
            .all(|b| matches!(b, b'{' | b'}' | b'[' | b']' | b',' | b' ' | b'\t'))
}

/// Locate byte spans of every non-empty `"mcpServers": { ... }` object value
/// in raw JSON bytes, respecting string literals and backslash escapes.
fn find_mcp_server_spans(bytes: &[u8]) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let str_start = i;
        let Some(str_end) = scan_json_string_end(bytes, i) else {
            break;
        };
        let key_bytes = &bytes[(str_start + 1)..str_end];
        i = str_end + 1;

        if key_bytes != b"mcpServers" {
            continue;
        }

        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b':' {
            continue;
        }
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'{' {
            continue;
        }

        let obj_start = i;
        if let Some(obj_end) = scan_json_object_end(bytes, obj_start) {
            let inner = &bytes[(obj_start + 1)..(obj_end - 1)];
            if inner.iter().any(|b| !b.is_ascii_whitespace()) {
                spans.push(str_start..obj_end);
            }
            i = obj_end;
        } else {
            break;
        }
    }

    spans
}

fn scan_json_string_end(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn scan_json_object_end(bytes: &[u8], open_brace: usize) -> Option<usize> {
    let mut depth: usize = 0;
    let mut i = open_brace;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let end = scan_json_string_end(bytes, i)?;
                i = end + 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

struct McpLogIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: Vec<u8>,
    done: bool,
}

impl<'a> McpLogIter<'a> {
    fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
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

impl<'a> Iterator for McpLogIter<'a> {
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

            let line_str = String::from_utf8_lossy(&self.buf);
            let trimmed = line_str.trim_end_matches(['\r', '\n']);
            if trimmed.trim().is_empty() {
                continue;
            }

            let ts = trimmed
                .split_whitespace()
                .next()
                .and_then(parse_iso8601_to_unix);
            let id = (Arc::clone(&self.path), self.turn_index);
            self.turn_index += 1;

            return Some(Ok(Turn {
                id,
                role: Role::Tool,
                content: trimmed.to_owned(),
                byte_range: line_start..line_end,
                source: SourceKind::ClaudeDesktop,
                meta: TurnMeta {
                    conversation_id: self
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned),
                    timestamp: ts,
                    model: None,
                    line_in_file: Some(current_line),
                },
            }));
        }
    }
}
