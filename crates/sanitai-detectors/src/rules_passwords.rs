//! Password, HTTP authentication, CLI password flag, and connection-URL rules.

use crate::password_heuristics::{char_class_count, generic_assign_gate, is_non_literal_value};
use crate::regex_detector::{
    db_url_gate, is_local_host, is_placeholder_password, is_trivial_password, plain, plain_any_cap,
    plain_cap, shannon_entropy, Matcher, Rule,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use sanitai_core::{finding::Confidence, traits::Category};

fn http_bearer_gate(s: &str) -> Option<Confidence> {
    if is_non_literal_value(s, false) || shannon_entropy(s) < 3.5 {
        None
    } else {
        Some(Confidence::High)
    }
}

fn http_basic_gate(s: &str) -> Option<Confidence> {
    let decoded = STANDARD
        .decode(s.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(s.trim_end_matches('=').as_bytes()))
        .ok()?;
    let text = std::str::from_utf8(&decoded).ok()?;
    let (_user, pass) = text.split_once(':')?;
    if pass.is_empty() || is_placeholder_password(pass) {
        None
    } else {
        Some(Confidence::High)
    }
}

fn cli_password_gate(s: &str) -> Option<Confidence> {
    let val = s.trim();
    if val.len() < 4 || val.starts_with('-') || is_non_literal_value(val, false) {
        return None;
    }
    if let Some((_user, pass)) = val.split_once(':') {
        if pass.is_empty() || is_placeholder_password(pass) {
            return None;
        }
    } else if val.chars().count() > 128 || is_placeholder_password(val) {
        return None;
    }
    Some(Confidence::High)
}

fn natural_language_password_gate(s: &str) -> Option<Confidence> {
    let trimmed = s.trim_end_matches(['.', ',', ';', '!', '?']);
    if trimmed.len() < 6 || is_non_literal_value(trimmed, false) || is_placeholder_password(trimmed)
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    const PROSE_WORDS: &[&str] = &[
        "stored",
        "located",
        "hashed",
        "encrypted",
        "expired",
        "missing",
        "invalid",
        "broken",
        "needed",
        "required",
        "changed",
        "unknown",
        "hidden",
        "different",
        "correct",
        "incorrect",
        "working",
        "failing",
        "getting",
        "always",
        "written",
        "inside",
        "within",
        "already",
        "really",
        "pretty",
        "actually",
        "currently",
        "probably",
        "something",
        "anything",
        "nothing",
        "strong",
        "simple",
        "public",
        "private",
        "exposed",
        "leaked",
        "plaintext",
        "masked",
        "managed",
        "rotated",
        "generated",
        "configured",
        "defined",
        "passed",
        "loaded",
    ];
    if PROSE_WORDS.contains(&lower.as_str()) {
        return None;
    }
    let classes = char_class_count(trimmed);
    if classes >= 2 || trimmed.len() >= 12 {
        Some(Confidence::Medium)
    } else {
        None
    }
}

fn jdbc_url_gate(s: &str) -> Option<Confidence> {
    if s.contains('@') {
        if let Some(after_jdbc) = s.strip_prefix("jdbc:") {
            return db_url_gate(after_jdbc);
        }
    }
    let after_scheme = s.split_once("://")?.1;
    let host_part = after_scheme.split(['/', '?', ';']).next().unwrap_or("");
    let host = match host_part.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => host_part.split(':').next().unwrap_or(host_part),
    };
    let lower = s.to_ascii_lowercase();
    let idx = lower
        .rfind("password=")
        .map(|i| i + "password=".len())
        .or_else(|| lower.rfind("pwd=").map(|i| i + "pwd=".len()))?;
    let pass = s[idx..]
        .split(['&', ';', '\'', '"', ' '])
        .next()
        .unwrap_or("");
    if pass.is_empty() || is_placeholder_password(pass) {
        return None;
    }
    if is_local_host(host) {
        if is_trivial_password(pass, "") {
            Some(Confidence::Low)
        } else {
            Some(Confidence::Medium)
        }
    } else {
        Some(Confidence::High)
    }
}

pub(crate) fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "generic_password_assignment",
            display_name: "Password / Secret Assignment",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(
                r#"(?i)\b[A-Za-z0-9_-]{0,40}?(?:password|passwd|passphrase|pwd|db[_-]?pass|smtp[_-]?pass|secret|token|api[_-]?key|apikey|encryption[_-]?key|master[_-]?key|private[_-]?key|secret[_-]?key)["'`]?\s*[=:]\s*(?:"[^"\r\n]{6,128}"|'[^'\r\n]{6,128}'|`[^`\r\n]{6,128}`|[^\s'"\r\n,;}{]{6,256})"#,
            )),
            validate: Some(generic_assign_gate),
            keywords: Some(&[
                "password",
                "passwd",
                "passphrase",
                "pwd",
                "dbpass",
                "db_pass",
                "db-pass",
                "smtppass",
                "smtp_pass",
                "smtp-pass",
                "secret",
                "token",
                "apikey",
                "api_key",
                "api-key",
                "encryptionkey",
                "encryption_key",
                "encryption-key",
                "masterkey",
                "master_key",
                "master-key",
                "privatekey",
                "private_key",
                "private-key",
            ]),
            use_stopwords: false,
        },
        Rule {
            id: "http_auth_bearer",
            display_name: "HTTP Bearer Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_cap(
                r#"(?i)authorization["']?\s*[:=]\s*["']?bearer\s+([A-Za-z0-9\-._~+/]{16,}=*)"#,
                1,
            ),
            validate: Some(http_bearer_gate),
            keywords: Some(&["authorization"]),
            use_stopwords: false,
        },
        Rule {
            id: "http_auth_basic",
            display_name: "HTTP Basic Auth Credentials",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_cap(
                r#"(?i)authorization["']?\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/]{8,}={0,2})"#,
                1,
            ),
            validate: Some(http_basic_gate),
            keywords: Some(&["authorization"]),
            use_stopwords: false,
        },
        Rule {
            id: "url_basic_auth",
            display_name: "URL with Embedded Credentials",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r#"https?://[^\s:@/'"<>]+:[^\s@/'"<>]+@[^\s/'"<>]+"#)),
            validate: Some(db_url_gate),
            keywords: Some(&["http://", "https://"]),
            use_stopwords: false,
        },
        Rule {
            id: "cli_password_flag",
            display_name: "CLI Password Argument",
            category: Category::Credential,
            base_confidence: Confidence::High,
            // Avoid large `{0,200}` / `{4,128}` bounded repetitions (which expand
            // to 3,000+ NFA states and force PikeVM fallback); `cli_password_gate`
            // enforces the 4..=128 char limit while keeping lazy-DFA speed.
            matcher: plain_any_cap(concat!(
                r#"(?i)\bcurl\b[^\r\n]*?\s(?:-u|--user)(?:=|\s+)(?:"([^"\r\n:]+:[^"\r\n]+)"|'([^'\r\n:]+:[^'\r\n]+)'|([^\s'"\r\n:]+:[^\s'"\r\n]+))"#,
                r#"|\bsshpass\b\s+(?:-[A-Za-z]+\s+)*-p\s*(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n]{4,}))"#,
                r#"|\bopenssl\b[^\r\n]*?\s-pass(?:in|out)?\s+(?:"pass:([^"\r\n]{4,})"|'pass:([^'\r\n]{4,})'|pass:([^\s'"\r\n]{4,}))"#,
                r#"|\bkeytool\b[^\r\n]*?\s-(?:storepass|keypass)\s+(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n]{4,}))"#,
                r#"|\bdocker\s+login\b[^\r\n]*?\s(?:-p|--password)(?:=|\s+)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n-][^\s'"\r\n]{3,}))"#,
                r#"|\bsecurity\s+(?:import|add-generic-password|unlock-keychain)\b[^\r\n]*?\s-[Pwp]\s+(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n-][^\s'"\r\n]{3,}))"#,
                r#"|\bmysql\b[^\r\n]*?\s-p(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n-][^\s'"\r\n]{3,}))"#
            )),
            validate: Some(cli_password_gate),
            keywords: Some(&[
                "curl",
                "sshpass",
                "openssl",
                "keytool",
                "docker login",
                "docker  ",
                "docker\t",
                "security import",
                "security add-generic-password",
                "security unlock-keychain",
                "security  ",
                "security\t",
                "mysql",
            ]),
            use_stopwords: false,
        },
        Rule {
            id: "natural_language_password",
            display_name: "Natural-Language Password",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            matcher: plain_any_cap(
                r#"(?i)\b(?:my|the|root|admin|db|database|wifi|vault|master|sudo|cert|keystore)\s+(?:password|passphrase|pin)\s+is\s+(?:"([^"\r\n]{6,64})"|'([^'\r\n]{6,64})'|`([^`\r\n]{6,64})`|([^\s"'`,;]{6,64}))"#,
            ),
            validate: Some(natural_language_password_gate),
            keywords: Some(&["password is", "passphrase is", "pin is"]),
            use_stopwords: false,
        },
        Rule {
            id: "amqp_url",
            display_name: "AMQP Connection URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r#"amqps?://[^\s:@/'"<>]+:[^\s@/'"<>]+@[^\s/'"<>]+"#)),
            validate: Some(db_url_gate),
            keywords: Some(&["amqp://", "amqps://"]),
            use_stopwords: false,
        },
        Rule {
            id: "jdbc_url",
            display_name: "JDBC Connection URL",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r#"jdbc:[a-z0-9:]+://(?:[^\s:@/'"<>]+:[^\s@/'"<>]+@[^\s'"<>]+|[^\s'"<>]+[?;](?:[^\s'"<>]*[&;])?(?:password|pwd)=[^\s&;'"<>]+)"#,
            )),
            validate: Some(jdbc_url_gate),
            keywords: Some(&["jdbc:"]),
            use_stopwords: false,
        },
    ]
}
