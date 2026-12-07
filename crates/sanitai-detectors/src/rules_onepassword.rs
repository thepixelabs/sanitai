//! Built-in 1Password secret, token, secret-reference (`op://`), and CLI rules.

use crate::password_heuristics::is_non_literal_value;
use crate::regex_detector::{
    is_placeholder_password, plain, plain_any_cap, plain_cap, Matcher, Rule,
};
use sanitai_core::{finding::Confidence, traits::Category};

fn op_env_token_gate(s: &str) -> Option<Confidence> {
    if is_non_literal_value(s, false) || is_placeholder_password(s) {
        None
    } else {
        Some(Confidence::High)
    }
}

fn op_cli_ref_gate(s: &str) -> Option<Confidence> {
    let lower = s.to_ascii_lowercase();
    if lower.contains("op://vault/item/field")
        || lower.contains("op://my-vault/my-item/password")
        || lower.contains("<item>")
        || lower.contains("<vault>")
        || lower.contains("${")
    {
        return None;
    }
    Some(Confidence::Medium)
}

pub(crate) fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "onepassword_service_account_token",
            display_name: "1Password Service Account Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            // Base64 tokens may end in `=`, which is non-word, so omit trailing `\b`.
            matcher: Matcher::Plain(plain(r"\bops_eyJ[A-Za-z0-9+/_-]{80,}={0,2}")),
            validate: None,
            keywords: Some(&["ops_eyJ"]),
            use_stopwords: false,
        },
        Rule {
            id: "onepassword_secret_key",
            display_name: "1Password Secret Key",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\bA3-[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b",
            )),
            validate: None,
            keywords: Some(&["A3-"]),
            use_stopwords: false,
        },
        Rule {
            id: "onepassword_secret_ref",
            display_name: "1Password Secret Reference",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            // Quoted form admits spaces in any segment; unquoted form admits
            // spaces in vault/item segments bounded by `/` and terminates the
            // final segment cleanly at whitespace or trailing punctuation.
            matcher: plain_any_cap(concat!(
                r#""(op://[^"\r\n/]{1,64}/[^"\r\n/]{1,128}(?:/[^"\r\n]{1,128})?)""#,
                r#"|'(op://[^'\r\n/]{1,64}/[^'\r\n/]{1,128}(?:/[^'\r\n]{1,128})?)'"#,
                r#"|(op://[A-Za-z0-9_.\- ]{1,64}/[A-Za-z0-9_.\- ]{1,128}/[A-Za-z0-9_.\-/]{0,126}[A-Za-z0-9_])"#,
                r#"|(op://[A-Za-z0-9_.\-]{1,64}/[A-Za-z0-9_.\-]{0,126}[A-Za-z0-9_])"#
            )),
            validate: None,
            keywords: Some(&["op://"]),
            use_stopwords: false,
        },
        Rule {
            id: "onepassword_env_token",
            display_name: "1Password Environment Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_cap(
                r#"(?i)(?:OP_SERVICE_ACCOUNT_TOKEN|OP_CONNECT_TOKEN|OP_SESSION_[A-Za-z0-9_]+)["']?\s*[=:]\s*["']?([^\s"'`,;}\])]{16,})"#,
                1,
            ),
            validate: Some(op_env_token_gate),
            keywords: Some(&[
                "OP_SERVICE_ACCOUNT_TOKEN",
                "OP_CONNECT_TOKEN",
                "OP_SESSION_",
            ]),
            use_stopwords: false,
        },
        Rule {
            id: "onepassword_cli_item_ref",
            display_name: "1Password CLI Item Reference",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(
                r#"(?i)\bop\s+(?:item\s+(?:get|edit|delete)|document\s+get|read)\s+(?:(?:--vault|-v)\s+(?:"[^"\r\n]{2,80}"|'[^'\r\n]{2,80}'|[^\s"']{2,80})\s+)?(?:"[^"\r\n]{2,100}"|'[^'\r\n]{2,100}'|op://[^\s"'`]+)"#,
            )),
            validate: Some(op_cli_ref_gate),
            keywords: Some(&["op item", "op document", "op read", "op  ", "op\t"]),
            use_stopwords: false,
        },
    ]
}
