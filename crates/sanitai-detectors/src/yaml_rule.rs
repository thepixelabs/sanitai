//! Minimal zero-dependency YAML parser for flat custom-rule files matching
//! the schema in `docs/custom-rules.md`.
//!
//! Supports comments, document markers (`---` / `...`), single/double-quoted
//! scalars with YAML double-quote escape decoding, folded (`>`) and literal
//! (`|`) block scalars, floats, inline flow lists (`[a, b]`), and dashed block
//! sequences (`- item`). Rejects unknown top-level keys as a hard error.

use crate::custom_rules::RawCustomRule;
use sanitai_core::traits::Category;

pub(crate) fn parse_yaml_rule(input: &str) -> Result<RawCustomRule, String> {
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0usize;

    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut severity: Option<String> = None;
    let mut pattern: Option<String> = None;
    let mut min_entropy: Option<f64> = None;
    let mut context_keywords: Vec<String> = Vec::new();
    let mut description: Option<String> = None;
    let mut references: Vec<String> = Vec::new();
    let mut category: Option<Category> = None;

    while idx < lines.len() {
        let raw_line = lines[idx];
        let trimmed = raw_line.trim();
        idx += 1;

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if raw_line.starts_with([' ', '\t']) {
            return Err(format!(
                "line {idx}: unexpected indentation outside block scalar or list"
            ));
        }

        let Some((key_raw, val_raw)) = raw_line.split_once(':') else {
            return Err(format!("line {idx}: expected `key: value`"));
        };
        let key = key_raw.trim();
        let val_trimmed = val_raw.trim();

        match key {
            "id" | "name" | "severity" | "pattern" | "description" | "category" => {
                let value = if matches!(val_trimmed, ">" | ">-" | ">+" | "|" | "|-" | "|+") {
                    let folded = val_trimmed.starts_with('>');
                    read_block_scalar(&lines, &mut idx, folded)
                } else {
                    parse_scalar(val_trimmed).map_err(|e| format!("line {idx} (`{key}`): {e}"))?
                };
                match key {
                    "id" => id = Some(value),
                    "name" => name = Some(value),
                    "severity" => severity = Some(value),
                    "pattern" => pattern = Some(value),
                    "description" => description = Some(value),
                    "category" => {
                        category =
                            Some(parse_category(&value).ok_or_else(|| {
                                format!("line {idx}: unknown category '{value}'")
                            })?);
                    }
                    _ => {}
                }
            }
            "min_entropy" => {
                let s = parse_scalar(val_trimmed)
                    .map_err(|e| format!("line {idx} (`min_entropy`): {e}"))?;
                let parsed: f64 = s
                    .parse()
                    .map_err(|_| format!("line {idx}: invalid float for `min_entropy`: '{s}'"))?;
                min_entropy = Some(parsed);
            }
            "context_keywords" | "references" => {
                let list = if val_trimmed.is_empty() {
                    read_block_list(&lines, &mut idx)?
                } else if val_trimmed.starts_with('[') {
                    parse_inline_list(val_trimmed)
                        .map_err(|e| format!("line {idx} (`{key}`): {e}"))?
                } else {
                    return Err(format!(
                        "line {idx}: `{key}` must be a YAML list (`[...]` or dashed lines)"
                    ));
                };
                if key == "context_keywords" {
                    context_keywords = list;
                } else {
                    references = list;
                }
            }
            other => {
                return Err(format!("line {idx}: unknown top-level field `{other}`"));
            }
        }
    }

    Ok(RawCustomRule {
        id: id.ok_or_else(|| "missing required field `id`".to_owned())?,
        name: name.ok_or_else(|| "missing required field `name`".to_owned())?,
        severity: severity.ok_or_else(|| "missing required field `severity`".to_owned())?,
        pattern: pattern.ok_or_else(|| "missing required field `pattern`".to_owned())?,
        min_entropy,
        context_keywords,
        description,
        references,
        category,
    })
}

fn parse_category(s: &str) -> Option<Category> {
    match s.trim().to_ascii_lowercase().as_str() {
        "secret" => Some(Category::Secret),
        "credential" => Some(Category::Credential),
        "pii" => Some(Category::Pii),
        "pci" => Some(Category::Pci),
        "high_entropy" => Some(Category::HighEntropy),
        _ => None,
    }
}

fn read_block_scalar(lines: &[&str], idx: &mut usize, folded: bool) -> String {
    let mut block_lines: Vec<String> = Vec::new();
    let mut base_indent: Option<usize> = None;

    while *idx < lines.len() {
        let line = lines[*idx];
        if line.trim().is_empty() {
            block_lines.push(String::new());
            *idx += 1;
            continue;
        }
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        if indent == 0 {
            break;
        }
        let strip = *base_indent.get_or_insert(indent);
        let content = if line.len() >= strip {
            &line[strip.min(indent)..]
        } else {
            line.trim_start()
        };
        block_lines.push(content.to_owned());
        *idx += 1;
    }

    while block_lines.last().is_some_and(|l| l.is_empty()) {
        block_lines.pop();
    }

    if !folded {
        return block_lines.join("\n");
    }

    let mut out = String::new();
    for (i, line) in block_lines.iter().enumerate() {
        if line.is_empty() {
            out.push('\n');
        } else {
            if i > 0 && !out.is_empty() && !out.ends_with('\n') {
                out.push(' ');
            }
            out.push_str(line.trim_end());
        }
    }
    out
}

fn read_block_list(lines: &[&str], idx: &mut usize) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    while *idx < lines.len() {
        let line = lines[*idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *idx += 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('-') {
            if rest.is_empty() || rest.starts_with([' ', '\t']) {
                let item =
                    parse_scalar(rest.trim()).map_err(|e| format!("line {}: {e}", *idx + 1))?;
                items.push(item);
                *idx += 1;
                continue;
            }
        }
        break;
    }
    Ok(items)
}

fn parse_inline_list(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = strip_unquoted_comment(raw).trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| "unterminated inline YAML list".to_owned())?;
    if inner.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for c in inner.chars() {
        if escape {
            cur.push(c);
            escape = false;
            continue;
        }
        match quote {
            Some('"') => {
                if c == '\\' {
                    escape = true;
                } else if c == '"' {
                    quote = None;
                }
                cur.push(c);
            }
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
                cur.push(c);
            }
            Some(_) => cur.push(c),
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                }
                ',' => {
                    items.push(parse_scalar(cur.trim())?);
                    cur.clear();
                }
                _ => cur.push(c),
            },
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in inline YAML list".to_owned());
    }
    if !cur.trim().is_empty() {
        items.push(parse_scalar(cur.trim())?);
    }
    Ok(items)
}

fn strip_unquoted_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(b'\'') => {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            Some(_) => {}
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                    return &s[..i];
                }
            }
        }
        i += 1;
    }
    s
}

fn parse_scalar(raw: &str) -> Result<String, String> {
    let s = strip_unquoted_comment(raw).trim();
    if let Some(rest) = s.strip_prefix('"') {
        let inner = rest
            .strip_suffix('"')
            .ok_or_else(|| "unterminated double-quoted YAML string".to_owned())?;
        return unescape_double_quoted(inner);
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let inner = rest
            .strip_suffix('\'')
            .ok_or_else(|| "unterminated single-quoted YAML string".to_owned())?;
        return Ok(inner.replace("''", "'"));
    }
    Ok(s.to_owned())
}

fn unescape_double_quoted(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err("trailing backslash in double-quoted YAML string".to_owned());
        };
        match esc {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '/' => out.push('/'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() != 4 {
                    return Err("short \\uXXXX escape in YAML string".to_owned());
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid \\u{hex} escape"))?;
                let ch = char::from_u32(code)
                    .ok_or_else(|| format!("invalid Unicode scalar \\u{hex}"))?;
                out.push(ch);
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Ok(out)
}
