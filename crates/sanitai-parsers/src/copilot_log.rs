//! Legacy GitHub Copilot Chat log line iterator (`*Copilot*Chat*.log`), used
//! by [`crate::copilot::CopilotParser`].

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

pub(crate) struct CopilotLogIter<'a> {
    reader: BufReader<Box<dyn ReadSeek + 'a>>,
    path: Arc<PathBuf>,
    byte_offset: u64,
    turn_index: usize,
    file_line: u32,
    buf: String,
    done: bool,
}

impl<'a> CopilotLogIter<'a> {
    pub(crate) fn new(source: Box<dyn ReadSeek + 'a>, path: Arc<PathBuf>) -> Self {
        Self {
            reader: BufReader::new(source),
            path,
            byte_offset: 0,
            turn_index: 0,
            file_line: 0,
            buf: String::new(),
            done: false,
        }
    }
}

impl<'a> Iterator for CopilotLogIter<'a> {
    type Item = Result<Turn, CoreError>;

    fn next(&mut self) -> Option<Self::Item> {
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

            let Some((role, content)) = find_message_in_log_line(trimmed) else {
                continue;
            };

            let id = (Arc::clone(&self.path), self.turn_index);
            self.turn_index += 1;
            return Some(Ok(Turn {
                id,
                role,
                content,
                byte_range: Range {
                    start: line_start,
                    end: line_end,
                },
                source: SourceKind::GitHubCopilot,
                meta: TurnMeta {
                    line_in_file: Some(current_line),
                    ..TurnMeta::default()
                },
            }));
        }
    }
}

/// Try every `{` offset on the log line until a valid JSON object containing
/// `role` + `content|text|message` is found.
fn find_message_in_log_line(line: &str) -> Option<(Role, String)> {
    for (idx, _) in line.match_indices('{') {
        let candidate = &line[idx..];
        let mut de = serde_json::Deserializer::from_str(candidate).into_iter::<serde_json::Value>();
        if let Some(Ok(value)) = de.next() {
            if let Some((role, content)) = extract_message(&value) {
                if !content.is_empty() {
                    return Some((role, content));
                }
            }
        }
    }
    None
}

pub(crate) fn extract_message(v: &serde_json::Value) -> Option<(Role, String)> {
    if let Some(obj) = v.as_object() {
        if let Some(role_str) = obj.get("role").and_then(|v| v.as_str()) {
            let role = match role_str {
                "user" => Role::User,
                "assistant" => Role::Assistant,
                "system" => Role::System,
                "tool" | "function" => Role::Tool,
                _ => return None,
            };
            let content = obj
                .get("content")
                .or_else(|| obj.get("message"))
                .or_else(|| obj.get("text"))
                .map(stringify)
                .unwrap_or_default();
            if content.is_empty() {
                return None;
            }
            return Some((role, content));
        }
        if let Some(inner) = obj.get("message") {
            return extract_message(inner);
        }
    }
    None
}

pub(crate) fn stringify(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}
