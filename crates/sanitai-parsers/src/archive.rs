//! ZIP archive export parser (`ChatGPT` / `Claude.ai` / `Takeout` `.zip`).
//!
//! Safely opens `.zip` archives with strict zip-bomb caps:
//! - Maximum 500 entries
//! - Maximum 50 MB uncompressed per entry
//! - Maximum 200 MB total uncompressed bytes across the archive
//!
//! Both header-declared sizes AND actual inflated byte counts (enforced via
//! `Read::take`) are checked so crafted headers cannot bypass the limits.
//! Each non-binary UTF-8 AI conversation entry is dispatched to the best
//! matching inner AI parser (`ChatGptParser`, `ClaudeWebParser`,
//! `ClaudeJsonlParser`, `GeminiParser`, `CodexParser`, `CopilotParser`,
//! `ClineParser`, `AiderParser`, or `McpConfigParser`), preserving archive
//! entry context in `Turn.meta.conversation_id`. Non-AI entries are skipped.

#![deny(clippy::unwrap_used)]

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures::stream::{self, BoxStream, StreamExt};
use sanitai_core::{
    error::CoreError,
    traits::{ConversationParser, ReadSeek, Sniff, SourceHint},
    turn::Turn,
};
use zip::ZipArchive;

use crate::{
    chatgpt::ChatGptParser,
    claude::ClaudeJsonlParser,
    claude_web::{ClaudeWebParser, McpConfigParser},
    cline_aider::{AiderParser, ClineParser},
    codex::CodexParser,
    copilot::CopilotParser,
    gemini::GeminiParser,
    util::is_likely_utf8_text,
};

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

/// Maximum entries unpacked from a single ZIP archive.
pub const MAX_ENTRIES: usize = 500;
/// Maximum uncompressed bytes unpacked from any single entry (50 MB).
pub const MAX_ENTRY_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum total uncompressed bytes unpacked across an entire archive (200 MB).
pub const MAX_TOTAL_BYTES: u64 = 200 * 1024 * 1024;

pub struct ZipExportParser {
    path: Arc<PathBuf>,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
}

impl Default for ZipExportParser {
    fn default() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
            max_entries: MAX_ENTRIES,
            max_entry_bytes: MAX_ENTRY_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
        }
    }
}

impl ZipExportParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
            ..Self::default()
        }
    }

    /// Construct a parser with custom zip-bomb safety caps (useful for testing
    /// or stricter policy limits).
    pub fn with_limits(
        path: PathBuf,
        max_entries: usize,
        max_entry_bytes: u64,
        max_total_bytes: u64,
    ) -> Self {
        Self {
            path: Arc::new(path),
            max_entries,
            max_entry_bytes,
            max_total_bytes,
        }
    }
}

impl ConversationParser for ZipExportParser {
    fn id(&self) -> &'static str {
        "archive.zip"
    }

    fn can_parse(&self, hint: &SourceHint<'_>) -> Sniff {
        let is_zip = hint
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("zip"))
            .unwrap_or(false);
        if is_zip && hint.head.starts_with(ZIP_MAGIC) {
            Sniff::Yes
        } else {
            Sniff::No
        }
    }

    fn parse<'a>(
        &'a self,
        source: Box<dyn ReadSeek + 'a>,
    ) -> BoxStream<'a, Result<Turn, CoreError>> {
        let results = parse_zip(
            source,
            Arc::clone(&self.path),
            self.max_entries,
            self.max_entry_bytes,
            self.max_total_bytes,
        );
        stream::iter(results).boxed()
    }
}

fn parse_zip(
    source: Box<dyn ReadSeek + '_>,
    archive_path: Arc<PathBuf>,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Vec<Result<Turn, CoreError>> {
    let mut archive = match ZipArchive::new(source) {
        Ok(a) => a,
        Err(e) => {
            return vec![Err(CoreError::Parse {
                parser: "archive.zip",
                offset: 0,
                source: Box::new(e),
            })];
        }
    };

    let mut out: Vec<Result<Turn, CoreError>> = Vec::new();
    let mut global_turn_index: usize = 0;
    let mut total_uncompressed: u64 = 0;
    let entry_count = archive.len();

    if entry_count > max_entries {
        out.push(Err(CoreError::Parse {
            parser: "archive.zip",
            offset: 0,
            source: Box::<dyn std::error::Error + Send + Sync>::from(format!(
                "zip archive contains {entry_count} entries, exceeding safety cap of {max_entries}"
            )),
        }));
    }

    let limit = entry_count.min(max_entries);
    for idx in 0..limit {
        let entry = match archive.by_index(idx) {
            Ok(e) => e,
            Err(e) => {
                out.push(Err(CoreError::Parse {
                    parser: "archive.zip",
                    offset: idx as u64,
                    source: Box::new(e),
                }));
                continue;
            }
        };

        if entry.is_dir() {
            continue;
        }

        let entry_name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(e) => {
                out.push(Err(CoreError::Parse {
                    parser: "archive.zip",
                    offset: idx as u64,
                    source: Box::new(e),
                }));
                continue;
            }
        };
        let entry_path = Path::new(&entry_name);
        if is_skipped_binary_ext(entry_path) {
            continue;
        }

        let declared_size = entry.size();
        if declared_size > max_entry_bytes {
            out.push(Err(CoreError::Parse {
                parser: "archive.zip",
                offset: idx as u64,
                source: Box::<dyn std::error::Error + Send + Sync>::from(format!(
                    "zip entry '{entry_name}' declared size {declared_size} exceeds {max_entry_bytes} byte cap"
                )),
            }));
            continue;
        }
        if total_uncompressed.saturating_add(declared_size) > max_total_bytes {
            out.push(Err(CoreError::Parse {
                parser: "archive.zip",
                offset: idx as u64,
                source: Box::<dyn std::error::Error + Send + Sync>::from(format!(
                    "zip archive total uncompressed bytes would exceed {max_total_bytes} byte cap at '{entry_name}'"
                )),
            }));
            break;
        }

        // Enforce actual decompressed limits with `Read::take` so lied headers
        // cannot trigger a zip-bomb OOM.
        let remaining_total = max_total_bytes.saturating_sub(total_uncompressed);
        let read_cap = max_entry_bytes.min(remaining_total);
        let mut buf = Vec::new();
        let mut limited = entry.take(read_cap.saturating_add(1));
        if let Err(e) = limited.read_to_end(&mut buf) {
            out.push(Err(CoreError::Parse {
                parser: "archive.zip",
                offset: idx as u64,
                source: Box::new(e),
            }));
            continue;
        }

        if (buf.len() as u64) > max_entry_bytes {
            out.push(Err(CoreError::Parse {
                parser: "archive.zip",
                offset: idx as u64,
                source: Box::<dyn std::error::Error + Send + Sync>::from(format!(
                    "zip entry '{entry_name}' actual uncompressed size exceeds {max_entry_bytes} byte cap"
                )),
            }));
            continue;
        }
        if total_uncompressed.saturating_add(buf.len() as u64) > max_total_bytes {
            out.push(Err(CoreError::Parse {
                parser: "archive.zip",
                offset: idx as u64,
                source: Box::<dyn std::error::Error + Send + Sync>::from(format!(
                    "zip archive actual total uncompressed bytes exceeds {max_total_bytes} byte cap at '{entry_name}'"
                )),
            }));
            break;
        }
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);

        let head = &buf[..buf.len().min(4096)];
        if !is_likely_utf8_text(head) {
            continue;
        }

        let inner_results = dispatch_zip_entry(entry_path, buf);
        for res in inner_results {
            match res {
                Ok(mut turn) => {
                    turn.id = (Arc::clone(&archive_path), global_turn_index);
                    global_turn_index += 1;
                    turn.meta.conversation_id = match turn.meta.conversation_id {
                        Some(existing) if !existing.is_empty() => {
                            Some(format!("{entry_name}::{existing}"))
                        }
                        _ => Some(entry_name.clone()),
                    };
                    out.push(Ok(turn));
                }
                Err(e) => out.push(Err(e)),
            }
        }
    }

    out
}

fn dispatch_zip_entry(entry_path: &Path, buf: Vec<u8>) -> Vec<Result<Turn, CoreError>> {
    let head_len = buf.len().min(4096);
    let hint = SourceHint {
        path: entry_path,
        head: &buf[..head_len],
    };

    let parsers: Vec<Box<dyn ConversationParser>> = vec![
        Box::new(ClaudeWebParser::with_path(entry_path.to_path_buf())),
        Box::new(ChatGptParser::with_path(entry_path.to_path_buf())),
        Box::new(GeminiParser::with_path(entry_path.to_path_buf())),
        Box::new(CodexParser::with_path(entry_path.to_path_buf())),
        Box::new(ClaudeJsonlParser::with_path(entry_path.to_path_buf())),
        Box::new(CopilotParser::with_path(entry_path.to_path_buf())),
        Box::new(ClineParser::with_path(entry_path.to_path_buf())),
        Box::new(AiderParser::with_path(entry_path.to_path_buf())),
        Box::new(McpConfigParser::with_path(entry_path.to_path_buf())),
    ];

    let mut best: Option<(usize, u8)> = None;
    for (idx, p) in parsers.iter().enumerate() {
        let score = match p.can_parse(&hint) {
            Sniff::Yes => 2,
            Sniff::Maybe => 1,
            Sniff::No => 0,
        };
        if score > 0 && best.is_none_or(|(_, bs)| score > bs) {
            best = Some((idx, score));
            if score == 2 {
                break;
            }
        }
    }

    let cursor: Box<dyn ReadSeek> = Box::new(Cursor::new(buf));
    if let Some((idx, _)) = best {
        futures::executor::block_on(parsers[idx].parse(cursor).collect::<Vec<_>>())
    } else {
        // SanitAI scans AI conversation exports only — skip unrelated files
        // inside a ZIP archive (e.g. README, assets, random .txt files).
        Vec::new()
    }
}

fn is_skipped_binary_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some(
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "ico"
                | "bmp"
                | "pdf"
                | "mp3"
                | "mp4"
                | "wav"
                | "ogg"
                | "mov"
                | "webm"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "zip"
                | "gz"
                | "tar"
                | "exe"
                | "dll"
                | "so"
                | "dylib"
                | "bin"
        )
    )
}
