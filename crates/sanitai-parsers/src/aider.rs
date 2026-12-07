//! Aider history parser (`.aider.chat.history.md`, `.aider.input.history`,
//! `.aider.llm.history`), re-exported from [`crate::cline_aider::AiderParser`].

#![deny(clippy::unwrap_used)]

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::{Role, SourceKind, Turn, TurnMeta},
};

use crate::util::{parse_iso8601_to_unix, push_line};

pub struct AiderParser {
    path: Arc<PathBuf>,
}

impl Default for AiderParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
        }
    }
}

impl AiderParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
        }
    }
}

impl ConversationParser for AiderParser {
    fn id(&self) -> &'static str {
        "aider.history"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let name = hint.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".aider.chat.history.md")
            || name.ends_with(".aider.input.history")
            || name.ends_with(".aider.llm.history")
        {
            Sniff::Yes
        } else {
            Sniff::No
        }
    }

    fn parse<'a>(
        &'a self,
        source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let path = Arc::clone(&self.path);
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".aider.input.history") {
            stream::iter(parse_aider_input(source, path)).boxed()
        } else if name.ends_with(".aider.llm.history") {
            stream::iter(parse_aider_llm(source, path)).boxed()
        } else {
            stream::iter(parse_aider_chat_md(source, path)).boxed()
        }
    }
}

struct BlockAcc {
    path: Arc<PathBuf>,
    out: Vec<Result<Turn, CoreError>>,
    turn_index: usize,
    role: Option<Role>,
    text: String,
    start_byte: u64,
    end_byte: u64,
    start_line: u32,
}

impl BlockAcc {
    fn new(path: Arc<PathBuf>) -> Self {
        Self {
            path,
            out: Vec::new(),
            turn_index: 0,
            role: None,
            text: String::new(),
            start_byte: 0,
            end_byte: 0,
            start_line: 0,
        }
    }

    fn flush(&mut self, ts: Option<i64>) {
        if let Some(role) = self.role.take() {
            let trimmed = self.text.trim();
            if !trimmed.is_empty() {
                self.out.push(Ok(Turn {
                    id: (Arc::clone(&self.path), self.turn_index),
                    role,
                    content: trimmed.to_owned(),
                    byte_range: self.start_byte..self.end_byte,
                    source: SourceKind::Aider,
                    meta: TurnMeta {
                        conversation_id: None,
                        timestamp: ts,
                        model: None,
                        line_in_file: Some(self.start_line),
                    },
                }));
                self.turn_index += 1;
            }
        }
        self.text.clear();
    }

    fn push(&mut self, role: Role, piece: &str, start: u64, end: u64, line: u32, ts: Option<i64>) {
        if self.role.as_ref() != Some(&role) {
            self.flush(ts);
            self.role = Some(role);
            self.start_byte = start;
            self.start_line = line;
        }
        push_line(&mut self.text, piece);
        self.end_byte = end;
    }
}

fn parse_aider_chat_md(
    source: Box<dyn ReadSeek + '_>,
    path: Arc<PathBuf>,
) -> Vec<Result<Turn, CoreError>> {
    let mut reader = BufReader::new(source);
    let mut buf = Vec::new();
    let mut acc = BlockAcc::new(path);
    let mut byte_offset: u64 = 0;
    let mut line_num: u32 = 0;
    let mut current_ts: Option<i64> = None;

    loop {
        buf.clear();
        let read = match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                acc.out.push(Err(CoreError::Io(e)));
                break;
            }
        };
        let line_start = byte_offset;
        let line_end = line_start + read as u64;
        byte_offset = line_end;
        line_num = line_num.saturating_add(1);

        let raw = String::from_utf8_lossy(&buf);
        let line = raw.trim_end_matches(['\r', '\n']);

        if let Some(rest) = line.strip_prefix("# aider chat started at ") {
            acc.flush(current_ts);
            current_ts = parse_iso8601_to_unix(rest.trim());
            continue;
        }
        if line.trim().is_empty() {
            if acc.role.is_some() {
                acc.text.push('\n');
                acc.end_byte = line_end;
            }
            continue;
        }
        if line == "####" {
            continue;
        }

        let (role, piece) = if let Some(u) = line.strip_prefix("#### ") {
            (Role::User, u)
        } else if let Some(t) = line.strip_prefix("> ") {
            (Role::Tool, t)
        } else {
            (Role::Assistant, line)
        };
        acc.push(role, piece, line_start, line_end, line_num, current_ts);
    }

    acc.flush(current_ts);
    acc.out
}

fn parse_aider_input(
    source: Box<dyn ReadSeek + '_>,
    path: Arc<PathBuf>,
) -> Vec<Result<Turn, CoreError>> {
    let mut reader = BufReader::new(source);
    let mut buf = Vec::new();
    let mut acc = BlockAcc::new(path);
    let mut byte_offset: u64 = 0;
    let mut line_num: u32 = 0;
    let mut current_ts: Option<i64> = None;

    loop {
        buf.clear();
        let read = match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                acc.out.push(Err(CoreError::Io(e)));
                break;
            }
        };
        let line_start = byte_offset;
        let line_end = line_start + read as u64;
        byte_offset = line_end;
        line_num = line_num.saturating_add(1);

        let raw = String::from_utf8_lossy(&buf);
        let line = raw.trim_end_matches(['\r', '\n']);

        if let Some(comment) = line.strip_prefix("# ") {
            acc.flush(current_ts);
            current_ts = parse_iso8601_to_unix(comment.trim());
        } else if let Some(body) = line.strip_prefix('+') {
            acc.push(Role::User, body, line_start, line_end, line_num, current_ts);
        } else if line.trim().is_empty() {
            acc.flush(current_ts);
        }
    }

    acc.flush(current_ts);
    acc.out
}

fn parse_aider_llm(
    source: Box<dyn ReadSeek + '_>,
    path: Arc<PathBuf>,
) -> Vec<Result<Turn, CoreError>> {
    let mut reader = BufReader::new(source);
    let mut buf = Vec::new();
    let mut acc = BlockAcc::new(path);
    let mut byte_offset: u64 = 0;
    let mut line_num: u32 = 0;
    let mut active_role = Role::User;

    loop {
        buf.clear();
        let read = match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                acc.out.push(Err(CoreError::Io(e)));
                break;
            }
        };
        let line_start = byte_offset;
        let line_end = line_start + read as u64;
        byte_offset = line_end;
        line_num = line_num.saturating_add(1);

        let raw = String::from_utf8_lossy(&buf);
        let line = raw.trim_end_matches(['\r', '\n']);

        let marker_role = if line.starts_with("SYSTEM") {
            Some(Role::System)
        } else if line.starts_with("USER") || line.starts_with("TO ") {
            Some(Role::User)
        } else if line.starts_with("ASSISTANT") || line.starts_with("FROM ") {
            Some(Role::Assistant)
        } else {
            None
        };

        if let Some(r) = marker_role {
            acc.flush(None);
            active_role = r.clone();
            if let Some((_, rest)) = line.split_once(' ') {
                if !rest.trim().is_empty() && !line.starts_with("TO ") && !line.starts_with("FROM ")
                {
                    acc.push(r, rest, line_start, line_end, line_num, None);
                }
            }
            continue;
        }

        if line.trim().is_empty() {
            continue;
        }
        acc.push(
            active_role.clone(),
            line,
            line_start,
            line_end,
            line_num,
            None,
        );
    }

    acc.flush(None);
    acc.out
}
