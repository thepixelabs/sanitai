//! User-defined custom regex rules loaded from `.toml`, `.yaml`, and `.yml`
//! directories (`[rules].extra_rules_dirs` and `--rules-dir`).
//!
//! Schema matches `docs/custom-rules.md`:
//! - Required: `id`, `name`, `severity` (`"low" | "medium" | "high"`), `pattern`
//! - Optional: `min_entropy`, `context_keywords`, `description`, `references`,
//!   `category`
//!
//! Unknown top-level fields and duplicate IDs (colliding either with built-in
//! detectors or with another custom rule) are rejected as errors.

use crate::regex_detector::{list_builtin_rules, register_rule_metadata, shannon_entropy};
use crate::yaml_rule::parse_yaml_rule;
use regex::Regex;
use sanitai_core::{
    chunk::{Chunk, DetectorScratch},
    finding::{
        compute_excerpt, compute_fingerprint, intern_detector_id, Confidence, ContextClass,
        Finding, SpanKind, TransformChain,
    },
    traits::{Category, Detector},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

const CONTEXT_WINDOW_CHARS: usize = 200;

#[derive(Debug, Error)]
pub enum CustomRuleError {
    #[error("rules directory does not exist: {0}")]
    DirNotFound(PathBuf),
    #[error("failed to read rule file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse rule file {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("invalid rule in {path}: {message}")]
    Validation { path: PathBuf, message: String },
    #[error("duplicate rule id '{id}' in {path}")]
    DuplicateId { id: String, path: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustomRuleSummary {
    pub id: &'static str,
    pub name: String,
    pub severity: Confidence,
    pub category: Category,
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCustomRule {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) severity: String,
    pub(crate) pattern: String,
    #[serde(default)]
    pub(crate) min_entropy: Option<f64>,
    #[serde(default)]
    pub(crate) context_keywords: Vec<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) references: Vec<String>,
    #[serde(default)]
    pub(crate) category: Option<Category>,
}

struct CompiledCustomRule {
    id: &'static str,
    name: String,
    severity: Confidence,
    category: Category,
    regex: Regex,
    min_entropy: Option<f64>,
    context_keywords_lower: Vec<String>,
    path: PathBuf,
}

pub struct CustomRulesDetector {
    rules: Vec<CompiledCustomRule>,
}

impl CustomRulesDetector {
    /// Load and compile all `.toml`, `.yaml`, and `.yml` custom rules found
    /// across `dirs` in deterministic path order.
    pub fn load_from_dirs(dirs: &[PathBuf]) -> Result<Self, CustomRuleError> {
        let mut seen_ids: HashSet<String> = list_builtin_rules()
            .into_iter()
            .map(|r| r.id.to_owned())
            .collect();
        let mut rules = Vec::new();

        for path in collect_rule_files(dirs)? {
            let compiled = load_single_file(&path, &mut seen_ids)?;
            rules.push(compiled);
        }

        Ok(Self { rules })
    }

    /// Empty custom-rules detector (no-op).
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn summaries(&self) -> Vec<CustomRuleSummary> {
        self.rules
            .iter()
            .map(|r| CustomRuleSummary {
                id: r.id,
                name: r.name.clone(),
                severity: r.severity.clone(),
                category: r.category,
                path: r.path.clone(),
            })
            .collect()
    }
}

/// Validate every rule file across `dirs`, accumulating all errors instead of
/// stopping at the first failure (designed for `sanitai config validate`).
pub fn validate_rules_in_dirs(dirs: &[PathBuf]) -> Result<Vec<CustomRuleSummary>, Vec<String>> {
    let mut errors = Vec::new();
    let mut files = Vec::new();
    for dir in dirs {
        if !dir.exists() {
            errors.push(format!("rules directory does not exist: {}", dir.display()));
            continue;
        }
        match collect_rule_files(std::slice::from_ref(dir)) {
            Ok(mut found) => files.append(&mut found),
            Err(e) => errors.push(e.to_string()),
        }
    }

    let mut seen_ids: HashSet<String> = list_builtin_rules()
        .into_iter()
        .map(|r| r.id.to_owned())
        .collect();
    let mut summaries = Vec::new();

    for path in files {
        match load_single_file(&path, &mut seen_ids) {
            Ok(rule) => summaries.push(CustomRuleSummary {
                id: rule.id,
                name: rule.name,
                severity: rule.severity,
                category: rule.category,
                path: rule.path,
            }),
            Err(e) => errors.push(e.to_string()),
        }
    }

    if errors.is_empty() {
        Ok(summaries)
    } else {
        Err(errors)
    }
}

fn collect_rule_files(dirs: &[PathBuf]) -> Result<Vec<PathBuf>, CustomRuleError> {
    let mut files = Vec::new();
    for dir in dirs {
        if !dir.exists() {
            return Err(CustomRuleError::DirNotFound(dir.clone()));
        }
        let mut dir_files = Vec::new();
        for entry in WalkDir::new(dir).follow_links(false) {
            let entry = entry.map_err(|e| CustomRuleError::Io {
                path: dir.clone(),
                source: std::io::Error::other(e.to_string()),
            })?;
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            if matches!(ext.as_deref(), Some("toml" | "yaml" | "yml")) {
                dir_files.push(p.to_path_buf());
            }
        }
        dir_files.sort();
        files.extend(dir_files);
    }
    Ok(files)
}

fn load_single_file(
    path: &Path,
    seen_ids: &mut HashSet<String>,
) -> Result<CompiledCustomRule, CustomRuleError> {
    let text = std::fs::read_to_string(path).map_err(|source| CustomRuleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    let raw: RawCustomRule = match ext.as_deref() {
        Some("toml") => toml::from_str(&text).map_err(|e| CustomRuleError::Parse {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?,
        Some("yaml" | "yml") => {
            parse_yaml_rule(&text).map_err(|message| CustomRuleError::Parse {
                path: path.to_path_buf(),
                message,
            })?
        }
        _ => {
            return Err(CustomRuleError::Parse {
                path: path.to_path_buf(),
                message: "unsupported rule file extension".to_owned(),
            });
        }
    };

    compile_rule(raw, path, seen_ids)
}

fn compile_rule(
    raw: RawCustomRule,
    path: &Path,
    seen_ids: &mut HashSet<String>,
) -> Result<CompiledCustomRule, CustomRuleError> {
    let id_trim = raw.id.trim();
    if id_trim.is_empty() {
        return Err(CustomRuleError::Validation {
            path: path.to_path_buf(),
            message: "field `id` must not be empty".to_owned(),
        });
    }
    if !seen_ids.insert(id_trim.to_owned()) {
        return Err(CustomRuleError::DuplicateId {
            id: id_trim.to_owned(),
            path: path.to_path_buf(),
        });
    }
    let name_trim = raw.name.trim();
    if name_trim.is_empty() {
        return Err(CustomRuleError::Validation {
            path: path.to_path_buf(),
            message: "field `name` must not be empty".to_owned(),
        });
    }
    let severity = match raw.severity.trim().to_ascii_lowercase().as_str() {
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        "low" => Confidence::Low,
        other => {
            return Err(CustomRuleError::Validation {
                path: path.to_path_buf(),
                message: format!("invalid severity '{other}' (expected low, medium, or high)"),
            });
        }
    };
    if raw.pattern.is_empty() {
        return Err(CustomRuleError::Validation {
            path: path.to_path_buf(),
            message: "field `pattern` must not be empty".to_owned(),
        });
    }
    let regex = Regex::new(&raw.pattern).map_err(|e| CustomRuleError::Validation {
        path: path.to_path_buf(),
        message: format!("invalid regex in `pattern`: {e}"),
    })?;
    if let Some(ent) = raw.min_entropy {
        if !(0.0..=8.0).contains(&ent) || ent.is_nan() {
            return Err(CustomRuleError::Validation {
                path: path.to_path_buf(),
                message: format!("`min_entropy` must be in 0.0..=8.0, got {ent}"),
            });
        }
    }

    let interned_id = intern_detector_id(id_trim);
    let interned_name = intern_detector_id(name_trim);
    let rationale_str = raw
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("matches custom detection rule");
    let interned_rationale = intern_detector_id(rationale_str);
    register_rule_metadata(interned_id, interned_name, interned_rationale);

    let _ = &raw.references; // validated by schema; retained for docs compatibility
    let context_keywords_lower = raw
        .context_keywords
        .into_iter()
        .map(|k| k.to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    Ok(CompiledCustomRule {
        id: interned_id,
        name: name_trim.to_owned(),
        severity,
        category: raw.category.unwrap_or(Category::Secret),
        regex,
        min_entropy: raw.min_entropy,
        context_keywords_lower,
        path: path.to_path_buf(),
    })
}

// ---------------------------------------------------------------------------
// Detector impl
// ---------------------------------------------------------------------------

fn has_context_keyword(hay: &str, start: usize, end: usize, keywords_lower: &[String]) -> bool {
    if keywords_lower.is_empty() {
        return true;
    }
    let mut win_start = start.saturating_sub(CONTEXT_WINDOW_CHARS);
    while win_start > 0 && !hay.is_char_boundary(win_start) {
        win_start -= 1;
    }
    let mut win_end = (end + CONTEXT_WINDOW_CHARS).min(hay.len());
    while win_end < hay.len() && !hay.is_char_boundary(win_end) {
        win_end += 1;
    }
    let window_lower = hay[win_start..win_end].to_ascii_lowercase();
    keywords_lower.iter().any(|kw| window_lower.contains(kw))
}

impl Detector for CustomRulesDetector {
    fn id(&self) -> &'static str {
        "custom_rules"
    }

    fn categories(&self) -> &'static [Category] {
        &[
            Category::Secret,
            Category::Credential,
            Category::Pii,
            Category::Pci,
            Category::HighEntropy,
        ]
    }

    fn scan<'c>(&self, chunk: &Chunk<'c>, _scratch: &mut DetectorScratch, out: &mut Vec<Finding>) {
        if self.rules.is_empty() {
            return;
        }
        let hay = match std::str::from_utf8(chunk.bytes) {
            Ok(s) => s,
            Err(_) => return,
        };

        for rule in &self.rules {
            let mut count = 0usize;
            for m in rule.regex.find_iter(hay) {
                let start = m.start();
                let end = m.end();
                let raw = &hay[start..end];
                let ent = shannon_entropy(raw);
                if let Some(floor) = rule.min_entropy {
                    if ent < floor {
                        continue;
                    }
                }
                if !has_context_keyword(hay, start, end, &rule.context_keywords_lower) {
                    continue;
                }
                let fingerprint = compute_fingerprint(
                    raw.as_bytes(),
                    rule.id,
                    chunk.turn_id.0.as_ref(),
                    chunk.turn_id.1,
                );
                let excerpt = compute_excerpt(hay, &(start..end), fingerprint);
                out.push(Finding {
                    turn_id: chunk.turn_id.clone(),
                    detector_id: rule.id,
                    byte_range: (chunk.turn_offset + start)..(chunk.turn_offset + end),
                    matched_raw: raw.to_owned(),
                    transform: TransformChain::default(),
                    confidence: rule.severity.clone(),
                    span_kind: SpanKind::Single,
                    synthetic: raw.contains("SANITAI_FAKE"),
                    role: None,
                    category: rule.category,
                    entropy_score: ent,
                    context_class: ContextClass::Unclassified,
                    fingerprint,
                    line_in_file: chunk.line_in_file,
                    excerpt,
                });
                count += 1;
            }
            tracing::trace!(
                detector = rule.id,
                matches = count,
                "custom rule scan complete"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regex_detector::{display_name_for, rationale_for};
    use sanitai_core::chunk::OffsetMap;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_rules_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sanitai_custom_rules_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn mk_chunk<'a>(s: &'a str, turn_offset: usize) -> Chunk<'a> {
        Chunk {
            bytes: s.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset,
            is_message_start: true,
            turn_id: (Arc::new(PathBuf::from("/tmp/c")), 0),
            line_in_file: Some(7),
        }
    }

    #[test]
    fn loads_yaml_and_toml_rules_and_scans_with_entropy_and_context() {
        let dir = tmp_rules_dir("yaml_toml");
        std::fs::write(
            dir.join("acme.yaml"),
            r#"
id: acme_custom_api_key
name: "ACME Platform API Key"
severity: high
description: >
  ACME internal platform keys.
  Rotate at https://developer.acme.internal/keys
pattern: "acmk_(?:live|test)_[0-9a-f]{32}"
min_entropy: 3.5
references:
  - "https://developer.acme.internal/docs/authentication"
"#,
        )
        .expect("write yaml");

        std::fs::write(
            dir.join("vault.yml"),
            r#"
id: custom_vault_transit_val
name: "Vault Transit Value"
severity: medium
pattern: "vault:v\\d+:[A-Za-z0-9+/]+=*"
context_keywords: ["vault", "transit"]
"#,
        )
        .expect("write yml");

        std::fs::write(
            dir.join("internal.toml"),
            r#"
id = "custom_internal_uid"
name = "Internal User ID"
severity = "low"
category = "pii"
pattern = "usr_(?:prod|stg)_[0-9A-Z]{10}"
context_keywords = ["user_id", "uid"]
description = "Internal user identifier"
"#,
        )
        .expect("write toml");

        let det = CustomRulesDetector::load_from_dirs(std::slice::from_ref(&dir)).expect("load");
        assert_eq!(det.len(), 3);
        assert_eq!(
            display_name_for("acme_custom_api_key"),
            "ACME Platform API Key"
        );
        assert!(rationale_for("acme_custom_api_key").contains("ACME internal platform keys."));

        let mut scratch = DetectorScratch::default();
        let mut out = Vec::new();
        // High-entropy ACME key fires; low-entropy all-'a' key does not.
        det.scan(
            &mk_chunk(
                "key: acmk_live_a3f1c9e2b8d047f6a1e3c5b7d9f02e4a and acmk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                50,
            ),
            &mut scratch,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].detector_id, "acme_custom_api_key");
        assert_eq!(out[0].byte_range.start, 55);

        // Context keywords gating works (fires with keyword, skipped without).
        out.clear();
        det.scan(&mk_chunk("vault:v1:YWJjZGVm", 0), &mut scratch, &mut out);
        assert_eq!(out.len(), 1); // "vault" appears inside the match window itself
        out.clear();
        det.scan(&mk_chunk("usr_prod_ABCDEFGHIJ", 0), &mut scratch, &mut out);
        assert!(out.is_empty(), "missing context keyword must skip");
        det.scan(
            &mk_chunk("uid=usr_prod_ABCDEFGHIJ", 0),
            &mut scratch,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].category, Category::Pii);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_duplicate_id_and_unknown_yaml_field() {
        let dir = tmp_rules_dir("dups");
        std::fs::write(
            dir.join("dup.yaml"),
            "id: aws_access_key_id\nname: Dup\nseverity: high\npattern: \"abc\"\n",
        )
        .expect("write dup");
        std::fs::write(
            dir.join("bad_field.yaml"),
            "id: bad_rule_1\nname: Bad\nseverity: high\npattern: \"abc\"\nbogus_key: 123\n",
        )
        .expect("write bad");

        let err = validate_rules_in_dirs(std::slice::from_ref(&dir))
            .expect_err("expected validation errors");
        assert_eq!(err.len(), 2);
        assert!(err.iter().any(|e| e.contains("duplicate rule id")));
        assert!(err.iter().any(|e| e.contains("unknown top-level field")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
