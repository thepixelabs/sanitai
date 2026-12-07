//! Private keys, PEM certificates/CSRs/PKCS bundles, PGP, age, PuTTY,
//! WireGuard, Apple signing identities, and keystore/certificate passphrases.

use crate::password_heuristics::is_non_literal_value;
use crate::regex_detector::{
    entropy_gate_4_0, is_placeholder_password, plain, plain_any_cap, plain_cap, Matcher, Rule,
};
use sanitai_core::{finding::Confidence, traits::Category};

/// Validate that a PEM / ASCII-armored block contains at least 32 characters
/// of base64 body (handling real `\r?\n` and literal JSON-escaped `\\n`), so
/// bare header mentions in docs/regexes/code never false-positive.
fn pem_body_len(block: &str) -> usize {
    // Strip the opening `-----BEGIN ...-----` header.
    let Some(header_end) = block.find("-----").and_then(|start| {
        let rest = &block[start + 5..];
        rest.find("-----").map(|end| start + 5 + end + 5)
    }) else {
        return 0;
    };
    let mut body = &block[header_end..];
    // Strip trailing `-----END ...-----` footer if present.
    if let Some(end_pos) = body.find("-----END ") {
        body = &body[..end_pos];
    }

    // Normalize literal `\r\n` / `\n` escapes to real newlines so we can strip
    // armor headers (`Proc-Type:`, `DEK-Info:`, `Version:`, `Comment:`, etc.)
    // uniformly.
    let normalized = body
        .replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "\n");
    let mut b64_chars = 0usize;
    for line in normalized.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains(':') {
            continue;
        }
        // Only count valid base64 payload characters.
        if trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            b64_chars += trimmed.len();
        }
    }
    b64_chars
}

fn pem_high_gate(s: &str) -> Option<Confidence> {
    if pem_body_len(s) >= 32 {
        Some(Confidence::High)
    } else {
        None
    }
}

fn pem_medium_gate(s: &str) -> Option<Confidence> {
    if pem_body_len(s) >= 32 {
        Some(Confidence::Medium)
    } else {
        None
    }
}

fn pem_low_gate(s: &str) -> Option<Confidence> {
    if pem_body_len(s) >= 32 {
        Some(Confidence::Low)
    } else {
        None
    }
}

fn apple_signing_gate(s: &str) -> Option<Confidence> {
    // Extract the 10-char team ID inside the trailing `(...)` and reject
    // obvious placeholder fills like `(XXXXXXXXXX)` or `(0000000000)`.
    let open = s.rfind('(')?;
    let close = s.rfind(')')?;
    if close <= open + 1 {
        return None;
    }
    let team_id = &s[open + 1..close];
    if team_id.len() != 10 {
        return None;
    }
    let first = team_id.as_bytes()[0];
    if team_id.bytes().all(|b| b == first) || team_id == "TEAMIDHERE" {
        return None;
    }
    Some(Confidence::Medium)
}

fn cert_passphrase_gate(s: &str) -> Option<Confidence> {
    let val = s.trim();
    if val.len() < 4
        || val.chars().count() > 128
        || val.starts_with('-')
        || is_non_literal_value(val, false)
        || is_placeholder_password(val)
    {
        None
    } else {
        Some(Confidence::High)
    }
}

/// Shared line-body pattern for PEM / ASCII-armored blocks supporting real
/// newlines (`\r?\n`) and JSON-escaped newlines (`\\r?\\n`), plus optional
/// RFC 1421 / OpenPGP armor header lines (`Proc-Type:`, `DEK-Info:`,
/// `Version:`, `Comment:`, `Hash:`, `Charset:`).
macro_rules! pem_block_pattern {
    ($begin:literal, $end:literal) => {
        concat!(
            $begin,
            r#"(?:(?:\\r)?\\n|\r?\n)+(?:(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):[^\r\n"\\]{1,120}|[A-Za-z0-9+/=]{4,128})(?:(?:\\r)?\\n|\r?\n)*)+(?:(?:"#,
            $end,
            r#"))?"#
        )
    };
}

pub(crate) fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "private_key_pem",
            display_name: "Private Key (PEM)",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(pem_block_pattern!(
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP |PKCS8 |SSH2 ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
                r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP |PKCS8 |SSH2 ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
            ))),
            validate: Some(pem_high_gate),
            keywords: Some(&["PRIVATE KEY-----", "PRIVATE KEY BLOCK-----"]),
            use_stopwords: false,
        },
        Rule {
            id: "x509_certificate_pem",
            display_name: "X.509 Certificate (PEM)",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(pem_block_pattern!(
                r"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----",
                r"-----END (?:TRUSTED |X509 )?CERTIFICATE-----"
            ))),
            validate: Some(pem_medium_gate),
            keywords: Some(&[
                "BEGIN CERTIFICATE-----",
                "BEGIN TRUSTED CERTIFICATE-----",
                "BEGIN X509 CERTIFICATE-----",
            ]),
            use_stopwords: false,
        },
        Rule {
            id: "certificate_signing_request_pem",
            display_name: "Certificate Signing Request (PEM)",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(pem_block_pattern!(
                r"-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----",
                r"-----END (?:NEW )?CERTIFICATE REQUEST-----"
            ))),
            validate: Some(pem_medium_gate),
            keywords: Some(&["CERTIFICATE REQUEST-----"]),
            use_stopwords: false,
        },
        Rule {
            id: "pkcs_bundle_pem",
            display_name: "PKCS Bundle (PEM)",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(pem_block_pattern!(
                r"-----BEGIN PKCS(?:7|12)-----",
                r"-----END PKCS(?:7|12)-----"
            ))),
            validate: Some(pem_high_gate),
            keywords: Some(&["BEGIN PKCS7-----", "BEGIN PKCS12-----"]),
            use_stopwords: false,
        },
        Rule {
            id: "pgp_message_block",
            display_name: "PGP Message Block",
            category: Category::Secret,
            base_confidence: Confidence::Low,
            matcher: Matcher::Plain(plain(pem_block_pattern!(
                r"-----BEGIN PGP MESSAGE-----",
                r"-----END PGP MESSAGE-----"
            ))),
            validate: Some(pem_low_gate),
            keywords: Some(&["BEGIN PGP MESSAGE-----"]),
            use_stopwords: false,
        },
        Rule {
            id: "age_secret_key",
            display_name: "age Secret Key",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b",
            )),
            validate: None,
            keywords: Some(&["AGE-SECRET-KEY-1"]),
            use_stopwords: false,
        },
        Rule {
            id: "putty_private_key",
            display_name: "PuTTY Private Key",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"PuTTY-User-Key-File-[23]:\s*\S+")),
            validate: None,
            keywords: Some(&["PuTTY-User-Key-File-"]),
            use_stopwords: false,
        },
        Rule {
            id: "wireguard_private_key",
            display_name: "WireGuard Private Key",
            category: Category::Secret,
            base_confidence: Confidence::High,
            matcher: plain_cap(r"(?i)PrivateKey\s*=\s*([A-Za-z0-9+/]{42,43}=)", 1),
            validate: Some(entropy_gate_4_0),
            keywords: Some(&["[Interface]", "WireGuard", "ListenPort"]),
            use_stopwords: false,
        },
        Rule {
            id: "apple_signing_identity",
            display_name: "Apple Signing Identity",
            category: Category::Secret,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(
                r#"(?:Developer ID (?:Application|Installer)|Apple (?:Distribution|Development)|iPhone (?:Distribution|Developer)):\s*[^"'\r\n()]{2,80}\([A-Z0-9]{10}\)"#,
            )),
            validate: Some(apple_signing_gate),
            keywords: Some(&[
                "Developer ID Application:",
                "Developer ID Installer:",
                "Apple Distribution:",
                "Apple Development:",
                "iPhone Distribution:",
                "iPhone Developer:",
            ]),
            use_stopwords: false,
        },
        Rule {
            id: "certificate_file_passphrase",
            display_name: "Certificate / Keystore Passphrase",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_any_cap(concat!(
                r#"(?i)\b(?:CSC_KEY_PASSWORD|APPLE_CERTIFICATE_PASSWORD|MATCH_PASSWORD|P12_PASSWORD|PFX_PASSWORD|KEYSTORE_PASSWORD|CERT_PASSWORD|PKCS12_PASSWORD|JKS_PASSWORD|SIGNING_KEY_PASSWORD|MACOS_CERT_PASSWORD)["']?\s*[=:]\s*(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n,;}{]{4,}))"#,
                r#"|(?:\bpkcs12\b|\.(?:p12|pfx|jks|keystore)\b)[^\r\n]*?\s(?:-pass(?:in|out)?\s+["']?pass:|-P\s+|--password(?:=|\s+)|-storepass\s+|-keypass\s+)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s'"\r\n-][^\s'"\r\n]{3,}))"#
            )),
            validate: Some(cert_passphrase_gate),
            keywords: Some(&[
                "CSC_KEY_PASSWORD",
                "APPLE_CERTIFICATE_PASSWORD",
                "MATCH_PASSWORD",
                "P12_PASSWORD",
                "PFX_PASSWORD",
                "KEYSTORE_PASSWORD",
                "CERT_PASSWORD",
                "PKCS12_PASSWORD",
                "JKS_PASSWORD",
                "SIGNING_KEY_PASSWORD",
                "MACOS_CERT_PASSWORD",
                "pkcs12",
                ".p12",
                ".pfx",
                ".jks",
                ".keystore",
            ]),
            use_stopwords: false,
        },
    ]
}
