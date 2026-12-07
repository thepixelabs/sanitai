//! Value-level heuristics for password, secret, token, and key assignments.
//!
//! Scores ONLY the assigned value (not the key prefix) and filters out code
//! references (`process.env.X`, `${VAR}`, `$VAR`), real function calls
//! (without over-dropping passwords containing `(`), type annotations, URLs,
//! filesystem paths, booleans/nulls, pagination tokens, and English identifiers.

use crate::regex_detector::shannon_entropy;
use sanitai_core::finding::Confidence;

/// Extract `(key, value, was_quoted)` from a `key = value` or `"key": "value"` match.
pub(crate) fn split_assignment(s: &str) -> (&str, &str, bool) {
    let sep = s.find(['=', ':']).unwrap_or(0);
    let key = s[..sep].trim().trim_matches(['"', '\'', '`']);
    let rhs = if sep < s.len() {
        s[sep + 1..].trim()
    } else {
        ""
    };
    for q in ['"', '\'', '`'] {
        if rhs.len() >= 2 && rhs.starts_with(q) && rhs.ends_with(q) {
            return (key, &rhs[1..rhs.len() - 1], true);
        }
    }
    (key, rhs.trim_start_matches(['"', '\'', '`']), false)
}

pub(crate) fn char_class_count(s: &str) -> usize {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for c in s.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if !c.is_whitespace() {
            symbol = true;
        }
    }
    usize::from(lower) + usize::from(upper) + usize::from(digit) + usize::from(symbol)
}

fn looks_like_callee_ident(callee: &str) -> bool {
    if callee.is_empty() {
        return false;
    }
    let has_path_sep = callee.contains('.') || callee.contains("::");
    for seg in callee.split(['.', ':']).filter(|p| !p.is_empty()) {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        let mut saw_digit = false;
        for c in chars {
            if c.is_ascii_digit() {
                saw_digit = true;
            } else if c.is_ascii_alphabetic() || c == '_' {
                if saw_digit && !has_path_sep {
                    return false;
                }
            } else {
                return false;
            }
        }
    }
    true
}

fn looks_like_function_call(v: &str, was_quoted: bool) -> bool {
    if was_quoted {
        return false;
    }
    let Some(paren) = v.find('(') else {
        return false;
    };
    let callee = &v[..paren];
    if !looks_like_callee_ident(callee) {
        return false;
    }
    let after_open = &v[paren + 1..];
    if callee.contains('.') || callee.contains("::") {
        return true;
    }
    let Some(close_rel) = after_open.find(')') else {
        return false;
    };
    let inside = &after_open[..close_rel];
    let trailing = &after_open[close_rel + 1..];
    if !(trailing.is_empty() || trailing.starts_with(['.', ',', ';', ')', ']', '}'])) {
        return false;
    }
    let quoted_arg =
        inside.starts_with(['"', '\'']) || inside.contains('"') || inside.contains('\'');
    if !quoted_arg && inside.contains(['!', '@', '#', '$', '%', '^', '&', '*']) {
        return false;
    }
    true
}

/// True when an assignment's right-hand side is not a literal secret.
pub(crate) fn is_non_literal_value(v: &str, was_quoted: bool) -> bool {
    if v.is_empty() {
        return true;
    }
    if v.starts_with(['<', '[', '{', '('])
        || v.starts_with("...")
        || v.starts_with("***")
        || v.starts_with("${")
        || v.starts_with("$(")
        || (v.starts_with('%') && v.ends_with('%'))
        || (v.starts_with('$')
            && v.len() > 1
            && v[1..]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
    {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
        || v.starts_with('/')
        || v.starts_with("./")
        || v.starts_with("../")
        || v.starts_with("~/")
        || lower == "!secret"
        || lower.starts_with("!secret ")
    {
        return true;
    }
    if looks_like_function_call(v, was_quoted) {
        return true;
    }
    if !was_quoted && (v.contains("[\"") || v.contains("['")) {
        return true;
    }
    const ROOTS: &[&str] = &[
        "process",
        "os",
        "env",
        "ENV",
        "environ",
        "System",
        "Deno",
        "Bun",
        "import",
        "config",
        "configs",
        "cfg",
        "conf",
        "settings",
        "this",
        "self",
        "ctx",
        "context",
        "req",
        "request",
        "res",
        "params",
        "options",
        "opts",
        "args",
        "props",
        "state",
        "data",
        "secrets",
        "secret",
        "vars",
        "var",
        "local",
        "module",
        "credentials",
        "creds",
        "keychain",
        "vault",
        "window",
        "globalThis",
        "global",
        "app",
        "Rails",
        "django",
        "flask",
        "std",
        "crate",
        "super",
    ];
    if !was_quoted {
        if let Some((root, rest)) = v.split_once(['.', ':']) {
            if !rest.is_empty()
                && ROOTS.contains(&root)
                && rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == ':')
            {
                return true;
            }
        }
    }
    const TYPES: &[&str] = &[
        "string",
        "String",
        "str",
        "&str",
        "bool",
        "boolean",
        "number",
        "int",
        "integer",
        "float",
        "Option",
        "Vec",
        "Box",
        "Secret",
        "SecretString",
        "varchar",
        "VARCHAR",
        "nvarchar",
        "text",
        "TEXT",
        "char",
        "CHAR",
        "Text",
        "bytes",
        "Bytes",
        "any",
        "unknown",
        "object",
    ];
    if !was_quoted {
        let type_end = v
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '&'))
            .unwrap_or(v.len());
        if TYPES.contains(&&v[..type_end]) {
            return true;
        }
    }
    const ANYWHERE: &[&str] = &[
        "xxx",
        "placeholder",
        "changeme",
        "change-me",
        "change_me",
        "redacted",
        "<your",
        "...",
    ];
    const PREFIX: &[&str] = &[
        "your_", "your-", "your ", "example", "insert", "replace", "todo", "fixme", "sample",
        "dummy", "fake",
    ];
    if lower == "your"
        || ANYWHERE.iter().any(|p| lower.contains(p))
        || PREFIX.iter().any(|p| lower.starts_with(p))
    {
        return true;
    }
    matches!(
        lower.trim_end_matches([',', ';', ')']),
        "null"
            | "none"
            | "nil"
            | "undefined"
            | "true"
            | "false"
            | "required"
            | "optional"
            | "bearer"
            | "basic"
            | "password"
            | "passwd"
            | "passphrase"
            | "secret"
            | "token"
            | "apikey"
            | "api_key"
            | "default"
            | "auto"
            | "enabled"
            | "disabled"
    )
}

fn is_non_secret_key(key_lower: &str) -> bool {
    const NON_SECRET_KEYS: &[&str] = &[
        "next_page_token",
        "nextpagetoken",
        "page_token",
        "pagetoken",
        "prev_page_token",
        "previous_page_token",
        "continuation_token",
        "pagination_token",
        "resume_token",
        "sync_token",
        "cursor_token",
        "cancellation_token",
        "cancel_token",
        "public_key",
        "publickey",
        "sort_key",
        "primary_key",
        "foreign_key",
        "cache_key",
        "partition_key",
        "idempotency_key",
        "react_key",
        "hotkey",
        "shortcut_key",
    ];
    NON_SECRET_KEYS
        .iter()
        .any(|k| key_lower == *k || key_lower.ends_with(k))
}

fn is_explicit_password_key(key_lower: &str) -> bool {
    key_lower.ends_with("password")
        || key_lower.ends_with("passwd")
        || key_lower.ends_with("passphrase")
        || key_lower.ends_with("pwd")
        || key_lower.ends_with("_pass")
        || key_lower.ends_with("-pass")
        || key_lower == "dbpass"
        || key_lower == "smtppass"
}

fn looks_like_english_identifier(v: &str) -> bool {
    if v.contains(' ') {
        return true;
    }
    if v.contains('_')
        && (v.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            || v.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
    {
        return true;
    }
    if v.contains('-') && v.len() < 28 && v.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
        return true;
    }
    if v.len() < 28 && v.chars().all(|c| c.is_ascii_alphabetic()) {
        let mut segments: Vec<&str> = Vec::new();
        let mut start = 0usize;
        for (i, c) in v.char_indices().skip(1) {
            if c.is_ascii_uppercase() {
                segments.push(&v[start..i]);
                start = i;
            }
        }
        segments.push(&v[start..]);
        if segments.len() >= 2
            && segments.iter().all(|seg| {
                seg.len() >= 2
                    && seg.bytes().any(|b| {
                        matches!(
                            b.to_ascii_lowercase(),
                            b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
                        )
                    })
            })
        {
            return true;
        }
    }
    false
}

fn is_ui_prompt_sentence(lower: &str) -> bool {
    const UI_PREFIXES: &[&str] = &[
        "please ",
        "enter ",
        "must be ",
        "should be ",
        "cannot be ",
        "can't be ",
        "invalid ",
        "incorrect ",
        "wrong ",
        "missing ",
        "failed ",
        "error ",
        "required ",
        "use a ",
        "set ",
        "type ",
        "provide ",
        "confirm ",
        "the password ",
        "a valid ",
    ];
    UI_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub(crate) fn generic_assign_gate(s: &str) -> Option<Confidence> {
    let (key, val, was_quoted) = split_assignment(s);
    if is_non_literal_value(val, was_quoted) {
        return None;
    }
    let key_lower = key.to_ascii_lowercase();
    if is_non_secret_key(&key_lower) {
        return None;
    }

    let len = val.len();
    let ent = shannon_entropy(val);
    let classes = char_class_count(val);

    if is_explicit_password_key(&key_lower) {
        if len < 6 {
            return None;
        }
        if was_quoted && val.contains(' ') {
            let lower = val.to_ascii_lowercase();
            if is_ui_prompt_sentence(&lower) {
                return None;
            }
            if val.split_whitespace().count() >= 3 && len >= 14 {
                return Some(Confidence::Medium);
            }
        }
        if (len >= 8 && classes >= 2 && ent >= 2.7)
            || (len >= 12 && ent >= 3.0)
            || (len >= 6 && classes >= 3 && ent >= 2.5)
        {
            return Some(Confidence::Medium);
        }
        return None;
    }

    if len < 8 || looks_like_english_identifier(val) {
        return None;
    }
    let threshold = if len < 12 { 3.6 } else { 3.3 };
    if ent >= threshold {
        Some(Confidence::Medium)
    } else {
        None
    }
}
