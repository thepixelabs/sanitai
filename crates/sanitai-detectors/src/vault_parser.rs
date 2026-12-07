//! Auto-detecting universal password-manager vault parser.
//!
//! Supports 1Password (`.1pux`, `op item get --reveal --format json`,
//! `op item list --format json`), Bitwarden JSON, Proton Pass JSON, CSV exports
//! (LastPass, 1Password, Apple/Safari, Chrome/Brave/Edge, Firefox, Bitwarden,
//! KeePassXC, Dashlane, Keeper), and `.env` / plain secret lists.
//!
//! NEVER logs any raw secret value. Extracted secrets live in `ZeroizeOnDrop`
//! [`VaultEntry`] values.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::io::{Cursor, Read};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_1PUX_BYTES: u64 = 100 * 1024 * 1024;
const MIN_SECRET_LEN: usize = 6;
const MIN_CARD_DIGITS: usize = 12;
const MAX_CARD_DIGITS: usize = 19;
const MIN_ITEM_NAME_LEN: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultFormat {
    OnePasswordJson,
    OnePassword1Pux,
    BitwardenJson,
    ProtonPassJson,
    Csv,
    EnvOrPlain,
}

impl VaultFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnePasswordJson => "1password_json",
            Self::OnePassword1Pux => "1password_1pux",
            Self::BitwardenJson => "bitwarden_json",
            Self::ProtonPassJson => "proton_pass_json",
            Self::Csv => "csv",
            Self::EnvOrPlain => "env_or_plain",
        }
    }
}

impl fmt::Display for VaultFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSecretKind {
    Password,
    CreditCard,
    ApiKey,
    PrivateKey,
    TotpSecret,
    NoteSecret,
    ItemName,
}

impl VaultSecretKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::CreditCard => "credit_card",
            Self::ApiKey => "api_key",
            Self::PrivateKey => "private_key",
            Self::TotpSecret => "totp_secret",
            Self::NoteSecret => "note_secret",
            Self::ItemName => "item_name",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::PrivateKey => 6,
            Self::CreditCard => 5,
            Self::ApiKey => 4,
            Self::Password => 3,
            Self::TotpSecret => 2,
            Self::NoteSecret => 1,
            Self::ItemName => 0,
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    pub value: String,
    #[zeroize(skip)]
    pub item_title: String,
    #[zeroize(skip)]
    pub field_name: String,
    #[zeroize(skip)]
    pub kind: VaultSecretKind,
    #[zeroize(skip)]
    pub source_format: VaultFormat,
}

pub struct ParsedVault {
    pub format: VaultFormat,
    pub item_count: usize,
    pub entries: Vec<VaultEntry>,
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault parse error: {0}")]
    Parse(String),
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),
}

const TRIVIAL_SECRETS: &[&str] = &[
    "password",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty",
    "admin",
    "root",
    "test",
    "welcome",
    "changeme",
    "default",
    "localhost",
    "true",
    "false",
    "null",
    "none",
    "secret",
    "example",
    "unknown",
    "undefined",
    "testing",
    "sample",
    "placeholder",
    "redacted",
];

const GENERIC_ITEM_WORDS: &[&str] = &[
    "gmail",
    "github",
    "google",
    "apple",
    "aws",
    "stripe",
    "slack",
    "login",
    "work",
    "personal",
    "private",
    "notes",
    "note",
    "default",
    "admin",
    "root",
    "server",
    "bank",
    "card",
    "email",
    "mail",
    "wifi",
    "home",
    "test",
    "local",
    "config",
    "dev",
    "prod",
    "staging",
    "npm",
    "docker",
    "ssh",
    "vpn",
    "api",
    "key",
    "token",
    "secret",
    "password",
    "database",
    "postgres",
    "mysql",
    "redis",
    "mongo",
    "cloud",
    "shared",
    "account",
    "user",
    "portal",
    "billing",
    "support",
    "service",
    "system",
    "backup",
    "cert",
    "certificate",
    "website",
    "app",
    "client",
    "code",
    "data",
    "files",
    "keys",
    "misc",
    "other",
    "project",
    "scripts",
    "tools",
    "web",
    "employee",
    "family",
    "team",
    "archive",
    "general",
    "vault",
    "main",
    "public",
    "builtin",
    "built-in",
    "outlook",
    "yahoo",
    "amazon",
    "facebook",
    "twitter",
    "linkedin",
    "netflix",
    "spotify",
    "discord",
    "dropbox",
    "notion",
    "figma",
    "linear",
    "vercel",
    "cloudflare",
    "openai",
    "anthropic",
    "claude",
    "chatgpt",
    "paypal",
    "reddit",
    "youtube",
];

const GENERIC_MULTI_TITLES: &[&str] = &[
    "my notes",
    "new item",
    "untitled note",
    "secure note",
    "credit card",
    "bank account",
    "wifi password",
    "new login",
    "my password",
];

/// Auto-detect vault format and extract filtered, deduplicated secret entries.
pub fn parse_vault_bytes(bytes: &[u8]) -> Result<ParsedVault, VaultError> {
    if bytes.starts_with(b"PK\x03\x04") {
        return parse_1pux(bytes);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| VaultError::Parse("vault input is not valid UTF-8 or .1pux ZIP".into()))?;
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return Ok(ParsedVault {
            format: VaultFormat::EnvOrPlain,
            item_count: 0,
            entries: Vec::new(),
        });
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json(trimmed);
    }
    if let Some(parsed) = try_parse_csv(trimmed) {
        return Ok(parsed);
    }
    Ok(parse_env_or_plain(trimmed))
}

pub(crate) fn digits_only(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn jstr<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn jptr<'a>(v: &'a Value, ptr: &str) -> Option<&'a str> {
    v.pointer(ptr).and_then(Value::as_str)
}

struct Collector {
    fmt: VaultFormat,
    entries: Vec<VaultEntry>,
}

impl Collector {
    fn new(fmt: VaultFormat) -> Self {
        Self {
            fmt,
            entries: Vec::new(),
        }
    }

    fn push_opt(&mut self, val: Option<&str>, title: &str, field: &str, kind: VaultSecretKind) {
        if let Some(v) = val {
            self.push(v, title, field, kind);
        }
    }

    fn push(&mut self, value: &str, title: &str, field: &str, mut kind: VaultSecretKind) {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return;
        }
        if kind != VaultSecretKind::ItemName {
            if trimmed.starts_with("-----BEGIN ") {
                kind = VaultSecretKind::PrivateKey;
            } else if trimmed.len() > 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
                kind = VaultSecretKind::TotpSecret;
                if let Some(seed) = extract_otpauth_secret(trimmed) {
                    self.entries.push(VaultEntry {
                        value: seed,
                        item_title: title.trim().to_owned(),
                        field_name: format!("{}_secret", field.trim()),
                        kind: VaultSecretKind::TotpSecret,
                        source_format: self.fmt,
                    });
                }
            }
        }
        self.entries.push(VaultEntry {
            value: trimmed.to_owned(),
            item_title: title.trim().to_owned(),
            field_name: field.trim().to_owned(),
            kind,
            source_format: self.fmt,
        });
    }

    fn finish(self, item_count: usize) -> ParsedVault {
        finalize_vault(self.fmt, item_count, self.entries)
    }
}

fn extract_otpauth_secret(uri: &str) -> Option<String> {
    uri.split_once('?')?.1.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k.eq_ignore_ascii_case("secret") && !v.is_empty()).then(|| v.to_owned())
    })
}

fn is_sensitive_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains("public")
        || lower.contains("cardholder")
        || lower.contains("expir")
        || matches!(
            lower.as_str(),
            "username" | "user" | "email" | "url" | "website" | "type"
        )
    {
        return false;
    }
    const SUBS: &[&str] = &[
        "password",
        "passphrase",
        "secret",
        "token",
        "credential",
        "private",
        "recovery",
        "cvv",
        "cvc",
        "apikey",
        "api_key",
        "api key",
        "ssh_key",
        "ssh key",
        "access_key",
        "access key",
        "license_key",
        "master_key",
        "signing_key",
        "encryption_key",
        "card number",
        "card_number",
        "cardnumber",
        "security code",
        "security_code",
        "totp",
        "otpauth",
        "pincode",
        "pin_code",
    ];
    if SUBS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| matches!(tok, "key" | "pin" | "pwd" | "pass" | "otp" | "card"))
        && !lower.contains("type")
        && !lower.contains("brand")
        && !lower.contains("name")
}

fn infer_secret_kind(label: &str, default: VaultSecretKind) -> VaultSecretKind {
    let l = label.to_ascii_lowercase();
    if l.contains("card") || l.contains("ccnum") {
        VaultSecretKind::CreditCard
    } else if l.contains("ssh")
        || l.contains("private key")
        || l.contains("private_key")
        || l.contains("pem")
        || l.contains("pgp")
    {
        VaultSecretKind::PrivateKey
    } else if l.contains("totp") || l.contains("otp") || l.contains("2fa") {
        VaultSecretKind::TotpSecret
    } else if l.contains("api")
        || l.contains("token")
        || l.contains("access_key")
        || l.contains("access key")
        || l.contains("secret_key")
        || l.contains("secret key")
        || l.contains("signing")
        || l.contains("bearer")
        || l.contains("client_secret")
    {
        VaultSecretKind::ApiKey
    } else if l.contains("password") || l.contains("passphrase") || l.contains("pwd") {
        VaultSecretKind::Password
    } else {
        default
    }
}

fn accept_entry(entry: &VaultEntry) -> bool {
    match entry.kind {
        VaultSecretKind::ItemName => {
            let t = entry.value.trim();
            if t.len() < MIN_ITEM_NAME_LEN {
                return false;
            }
            let lower = t.to_ascii_lowercase();
            if t.contains(' ') {
                !GENERIC_MULTI_TITLES.contains(&lower.as_str())
            } else {
                !GENERIC_ITEM_WORDS.contains(&lower.as_str())
            }
        }
        VaultSecretKind::CreditCard => {
            let d = digits_only(&entry.value);
            (MIN_CARD_DIGITS..=MAX_CARD_DIGITS).contains(&d.len())
                && !d.bytes().all(|b| b == d.as_bytes()[0])
        }
        _ => {
            entry.value.len() >= MIN_SECRET_LEN
                && !TRIVIAL_SECRETS.contains(&entry.value.to_ascii_lowercase().as_str())
        }
    }
}

fn finalize_vault(format: VaultFormat, item_count: usize, raw: Vec<VaultEntry>) -> ParsedVault {
    let mut entries: Vec<VaultEntry> = Vec::with_capacity(raw.len());
    let mut secret_exact: HashMap<[u8; 32], usize> = HashMap::new();
    let mut secret_lower: HashMap<[u8; 32], ()> = HashMap::new();
    let mut name_lower: HashMap<[u8; 32], ()> = HashMap::new();
    let mut item_names = Vec::new();

    for entry in raw.into_iter().filter(accept_entry) {
        if entry.kind == VaultSecretKind::ItemName {
            item_names.push(entry);
            continue;
        }
        let exact_h: [u8; 32] = Sha256::digest(entry.value.as_bytes()).into();
        let lower_val = Zeroizing::new(entry.value.to_ascii_lowercase());
        secret_lower.insert(Sha256::digest(lower_val.as_bytes()).into(), ());
        if let Some(&idx) = secret_exact.get(&exact_h) {
            if entry.kind.priority() > entries[idx].kind.priority() {
                entries[idx] = entry;
            }
        } else {
            secret_exact.insert(exact_h, entries.len());
            entries.push(entry);
        }
    }
    for entry in item_names {
        let h: [u8; 32] = Sha256::digest(entry.value.to_ascii_lowercase().as_bytes()).into();
        if !secret_lower.contains_key(&h) && name_lower.insert(h, ()).is_none() {
            entries.push(entry);
        }
    }
    tracing::debug!(
        format = format.as_str(),
        items = item_count,
        entries = entries.len(),
        "parsed vault"
    );
    ParsedVault {
        format,
        item_count,
        entries,
    }
}

// ---------------------------------------------------------------------------
// 1Password .1pux (ZIP containing export.data)
// ---------------------------------------------------------------------------

fn parse_1pux(bytes: &[u8]) -> Result<ParsedVault, VaultError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| VaultError::Parse(format!("invalid .1pux archive: {e}")))?;
    let mut target_idx = None;
    for i in 0..archive.len() {
        let f = archive
            .by_index(i)
            .map_err(|e| VaultError::Parse(format!("corrupt .1pux: {e}")))?;
        let name = f
            .name()
            .map_err(|e| VaultError::Parse(format!("invalid .1pux entry name: {e}")))?;
        if name == "export.data" || name.ends_with("/export.data") {
            target_idx = Some(i);
            break;
        }
    }
    let idx =
        target_idx.ok_or_else(|| VaultError::Parse(".1pux archive missing export.data".into()))?;
    let file = archive
        .by_index(idx)
        .map_err(|e| VaultError::Parse(format!("read export.data: {e}")))?;
    if file.size() > MAX_1PUX_BYTES {
        return Err(VaultError::Parse(
            ".1pux export.data exceeds 100 MB safety cap".into(),
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_1PUX_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_1PUX_BYTES {
        return Err(VaultError::Parse(
            ".1pux export.data exceeds 100 MB safety cap".into(),
        ));
    }
    let root: Value = serde_json::from_slice(&buf)
        .map_err(|e| VaultError::Parse(format!("invalid export.data JSON: {e}")))?;
    let mut c = Collector::new(VaultFormat::OnePassword1Pux);
    let mut item_count = 0usize;
    for acct in root
        .get("accounts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for vault in acct
            .get("vaults")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for item in vault
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                item_count += 1;
                extract_1pux_item(item, &mut c);
            }
        }
    }
    Ok(c.finish(item_count))
}

fn extract_1pux_item(item: &Value, c: &mut Collector) {
    let title = jptr(item, "/overview/title").unwrap_or("");
    c.push(title, title, "item_name", VaultSecretKind::ItemName);
    let Some(details) = item.get("details") else {
        return;
    };
    c.push_opt(
        jstr(details, "password"),
        title,
        "password",
        VaultSecretKind::Password,
    );
    for lf in details
        .get("loginFields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let desig = jstr(lf, "designation").unwrap_or("");
        let ftype = jstr(lf, "fieldType").unwrap_or("");
        if desig.eq_ignore_ascii_case("password") || ftype.eq_ignore_ascii_case("P") {
            let fname = jstr(lf, "name").unwrap_or("password");
            c.push_opt(jstr(lf, "value"), title, fname, VaultSecretKind::Password);
        }
    }
    for sec in details
        .get("sections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for f in sec
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let label = jstr(f, "title")
                .or_else(|| jstr(f, "id"))
                .unwrap_or("field");
            let Some(val) = f.get("value") else { continue };
            c.push_opt(
                jstr(val, "concealed"),
                title,
                label,
                infer_secret_kind(label, VaultSecretKind::Password),
            );
            c.push_opt(
                jstr(val, "password"),
                title,
                label,
                VaultSecretKind::Password,
            );
            c.push_opt(
                jstr(val, "creditCardNumber"),
                title,
                label,
                VaultSecretKind::CreditCard,
            );
            c.push_opt(
                jstr(val, "sshKey").or_else(|| jptr(val, "/sshKey/privateKey")),
                title,
                label,
                VaultSecretKind::PrivateKey,
            );
            c.push_opt(jstr(val, "totp"), title, label, VaultSecretKind::TotpSecret);
            if let Some(s) = jstr(val, "string") {
                if is_sensitive_label(label) {
                    c.push(
                        s,
                        title,
                        label,
                        infer_secret_kind(label, VaultSecretKind::NoteSecret),
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// JSON (1Password op CLI, Bitwarden, Proton Pass)
// ---------------------------------------------------------------------------

fn parse_json(text: &str) -> Result<ParsedVault, VaultError> {
    let mut docs = Vec::new();
    for item in serde_json::Deserializer::from_str(text).into_iter::<Value>() {
        docs.push(item.map_err(|e| VaultError::Parse(format!("invalid JSON: {e}")))?);
    }
    if docs.is_empty() {
        return Err(VaultError::Parse("empty JSON document".into()));
    }
    if docs.len() == 1 {
        if let Some(obj) = docs[0].as_object() {
            if obj.get("vaults").is_some_and(Value::is_object) {
                return Ok(parse_proton_pass(&docs[0]));
            }
            if let Some(items) = obj.get("items").and_then(Value::as_array) {
                if obj.get("encrypted").and_then(Value::as_bool) == Some(true) {
                    return Err(VaultError::Parse("encrypted Bitwarden export unsupported; export unencrypted JSON or pipe `bw list items`".into()));
                }
                return Ok(parse_bitwarden_items(items));
            }
        }
    }
    let items: Vec<Value> = if docs.len() == 1 && docs[0].is_array() {
        match docs.into_iter().next() {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        }
    } else {
        docs
    };
    let looks_bw = items.iter().any(|v| {
        v.get("login").is_some()
            || v.get("card").is_some()
            || v.get("secureNote").is_some()
            || (v.get("revisionDate").is_some() && v.get("vault").is_none())
    });
    Ok(if looks_bw {
        parse_bitwarden_items(&items)
    } else {
        parse_onepassword_items(&items)
    })
}

fn parse_onepassword_items(items: &[Value]) -> ParsedVault {
    let mut c = Collector::new(VaultFormat::OnePasswordJson);
    let mut count = 0usize;
    for item in items.iter().filter(|v| v.is_object()) {
        count += 1;
        let title = jstr(item, "title").unwrap_or("");
        c.push(title, title, "item_name", VaultSecretKind::ItemName);
        if let Some(fields) = item.get("fields").and_then(Value::as_array) {
            for f in fields {
                let Some(val) = jstr(f, "value") else {
                    continue;
                };
                let ftype = jstr(f, "type").unwrap_or("");
                let purpose = jstr(f, "purpose").unwrap_or("");
                let label = jstr(f, "label")
                    .or_else(|| jstr(f, "id"))
                    .unwrap_or("field");
                let kind = match ftype {
                    "CONCEALED" => Some(infer_secret_kind(label, VaultSecretKind::Password)),
                    "CREDIT_CARD_NUMBER" => Some(VaultSecretKind::CreditCard),
                    "SSHKEY" => Some(VaultSecretKind::PrivateKey),
                    "OTP" => Some(VaultSecretKind::TotpSecret),
                    _ if purpose.eq_ignore_ascii_case("PASSWORD") => {
                        Some(VaultSecretKind::Password)
                    }
                    _ if !purpose.eq_ignore_ascii_case("USERNAME") && is_sensitive_label(label) => {
                        Some(infer_secret_kind(label, VaultSecretKind::NoteSecret))
                    }
                    _ => None,
                };
                if let Some(k) = kind {
                    c.push(val, title, label, k);
                }
            }
        } else if let Some(vname) = jptr(item, "/vault/name") {
            c.push(vname, vname, "vault_name", VaultSecretKind::ItemName);
        }
    }
    c.finish(count)
}

fn parse_bitwarden_items(items: &[Value]) -> ParsedVault {
    let mut c = Collector::new(VaultFormat::BitwardenJson);
    let mut count = 0usize;
    for item in items.iter().filter(|v| v.is_object()) {
        count += 1;
        let title = jstr(item, "name").unwrap_or("");
        c.push(title, title, "item_name", VaultSecretKind::ItemName);
        c.push_opt(
            jptr(item, "/login/password"),
            title,
            "password",
            VaultSecretKind::Password,
        );
        c.push_opt(
            jptr(item, "/login/totp"),
            title,
            "totp",
            VaultSecretKind::TotpSecret,
        );
        c.push_opt(
            jptr(item, "/card/number"),
            title,
            "card_number",
            VaultSecretKind::CreditCard,
        );
        c.push_opt(
            jptr(item, "/card/code"),
            title,
            "card_code",
            VaultSecretKind::NoteSecret,
        );
        c.push_opt(
            jptr(item, "/sshKey/privateKey"),
            title,
            "ssh_key",
            VaultSecretKind::PrivateKey,
        );
        for f in item
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let fname = jstr(f, "name").unwrap_or("field");
            let hidden = f.get("type").and_then(Value::as_i64) == Some(1);
            if hidden || is_sensitive_label(fname) {
                c.push_opt(
                    jstr(f, "value"),
                    title,
                    fname,
                    infer_secret_kind(fname, VaultSecretKind::Password),
                );
            }
        }
    }
    c.finish(count)
}

fn parse_proton_pass(root: &Value) -> ParsedVault {
    let mut c = Collector::new(VaultFormat::ProtonPassJson);
    let mut count = 0usize;
    for vault in root
        .get("vaults")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
    {
        for item in vault
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            count += 1;
            let data = item.get("data").unwrap_or(item);
            let title = jptr(data, "/metadata/name").unwrap_or("");
            c.push(title, title, "item_name", VaultSecretKind::ItemName);
            c.push_opt(
                jptr(data, "/content/password"),
                title,
                "password",
                VaultSecretKind::Password,
            );
            c.push_opt(
                jptr(data, "/content/totpUri"),
                title,
                "totp",
                VaultSecretKind::TotpSecret,
            );
            c.push_opt(
                jptr(data, "/content/number"),
                title,
                "card_number",
                VaultSecretKind::CreditCard,
            );
            c.push_opt(
                jptr(data, "/content/pin"),
                title,
                "card_pin",
                VaultSecretKind::NoteSecret,
            );
            for ef in data
                .get("extraFields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let fname = jstr(ef, "fieldName").unwrap_or("extra");
                let ftype = jstr(ef, "type").unwrap_or("");
                let val = jptr(ef, "/data/content")
                    .or_else(|| jptr(ef, "/data/totpUri"))
                    .or_else(|| jstr(ef, "value"));
                if ftype == "hidden" || ftype == "totp" || is_sensitive_label(fname) {
                    let def = if ftype == "totp" {
                        VaultSecretKind::TotpSecret
                    } else {
                        VaultSecretKind::Password
                    };
                    c.push_opt(val, title, fname, infer_secret_kind(fname, def));
                }
            }
        }
    }
    c.finish(count)
}

// ---------------------------------------------------------------------------
// RFC 4180 CSV & .env / Plain text fallback
// ---------------------------------------------------------------------------

fn parse_csv_records(text: &str) -> Vec<Vec<String>> {
    let (mut records, mut row, mut field, mut in_quotes) =
        (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut row));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut row));
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        records.push(row);
    }
    records
}

fn try_parse_csv(text: &str) -> Option<ParsedVault> {
    let records = parse_csv_records(text);
    let header = records.first()?;
    if header.len() < 2 || header.iter().any(|h| h.contains('=')) {
        return None;
    }
    let cols: Vec<String> = header
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();
    const RECOGNIZED: &[&str] = &[
        "password",
        "login_password",
        "passphrase",
        "pwd",
        "card number",
        "card_number",
        "number",
        "secret",
        "totp",
        "login_totp",
        "otpauth",
        "otpsecret",
        "extra",
    ];
    if !cols.iter().any(|c| RECOGNIZED.contains(&c.as_str())) {
        return None;
    }
    let title_col = cols.iter().position(|c| {
        matches!(
            c.as_str(),
            "title" | "name" | "item" | "service" | "account"
        )
    });
    let url_col = cols.iter().position(|c| {
        matches!(
            c.as_str(),
            "url" | "login_uri" | "website" | "website address"
        )
    });
    let mut c = Collector::new(VaultFormat::Csv);
    let mut count = 0usize;

    for row in records
        .iter()
        .skip(1)
        .filter(|r| r.iter().any(|cell| !cell.trim().is_empty()))
    {
        count += 1;
        let raw_title = title_col
            .and_then(|i| row.get(i))
            .map(String::as_str)
            .unwrap_or("")
            .trim();
        c.push(raw_title, raw_title, "item_name", VaultSecretKind::ItemName);
        let fallback_host = if raw_title.is_empty() {
            url_col
                .and_then(|i| row.get(i))
                .and_then(|u| extract_safe_url_host(u))
                .unwrap_or("")
        } else {
            ""
        };
        let title = if raw_title.is_empty() {
            fallback_host
        } else {
            raw_title
        };
        for (i, col) in cols.iter().enumerate() {
            let Some(val) = row
                .get(i)
                .map(String::as_str)
                .filter(|v| !v.trim().is_empty())
            else {
                continue;
            };
            match col.as_str() {
                "password" | "login_password" | "passphrase" | "pwd" | "password_value" => {
                    c.push(val, title, col, VaultSecretKind::Password);
                }
                "card number" | "card_number" | "cardnumber" | "number" | "credit card number" => {
                    c.push(val, title, col, VaultSecretKind::CreditCard);
                }
                "totp" | "login_totp" | "otpauth" | "otp" | "otpsecret" | "otp_secret"
                | "one-time password" => {
                    c.push(val, title, col, VaultSecretKind::TotpSecret);
                }
                "extra" | "fields" | "custom_fields" | "custom fields" | "notes" | "note" => {
                    parse_structured_notes(val, title, &mut c);
                }
                _ if is_sensitive_label(col) => {
                    c.push(
                        val,
                        title,
                        col,
                        infer_secret_kind(col, VaultSecretKind::NoteSecret),
                    );
                }
                _ => {}
            }
        }
    }
    Some(c.finish(count))
}

fn extract_safe_url_host(url: &str) -> Option<&str> {
    let rest = url
        .trim()
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url.trim());
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = host_port.split(':').next()?.trim();
    (!host.is_empty()).then_some(host)
}

fn parse_structured_notes(notes: &str, title: &str, c: &mut Collector) {
    let mut pem_buf: Option<String> = None;
    for line in notes.lines() {
        let t = line.trim();
        if let Some(ref mut buf) = pem_buf {
            buf.push('\n');
            buf.push_str(t);
            if t.starts_with("-----END ") {
                if let Some(pem) = pem_buf.take() {
                    c.push(&pem, title, "private_key", VaultSecretKind::PrivateKey);
                }
            }
            continue;
        }
        if let Some(idx) = t.find("-----BEGIN ") {
            let rest = &t[idx..];
            if rest.contains("-----END ") {
                c.push(rest, title, "private_key", VaultSecretKind::PrivateKey);
            } else {
                pem_buf = Some(rest.to_owned());
            }
            continue;
        }
        let Some((k, v)) = t.split_once(':') else {
            continue;
        };
        let (key, val) = (k.trim(), v.trim());
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("number") {
            c.push(val, title, "card_number", VaultSecretKind::CreditCard);
        } else if is_sensitive_label(key) {
            c.push(
                val,
                title,
                key,
                infer_secret_kind(key, VaultSecretKind::NoteSecret),
            );
        }
    }
}

fn is_env_key(key: &str) -> bool {
    let b = key.as_bytes();
    b.len() >= 2
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && (b.iter().all(|c| !c.is_ascii_lowercase())
            || key.contains('_')
            || matches!(
                key.to_ascii_lowercase().as_str(),
                "password" | "secret" | "token" | "passphrase" | "apikey" | "key"
            ))
}

fn parse_env_or_plain(text: &str) -> ParsedVault {
    let mut c = Collector::new(VaultFormat::EnvOrPlain);
    let mut count = 0usize;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        count += 1;
        let stripped = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((k, v)) = stripped.split_once('=') {
            let key = k.trim();
            let s = v.trim();
            let val = if s.len() >= 2
                && ((s.starts_with('"') && s.ends_with('"'))
                    || (s.starts_with('\'') && s.ends_with('\'')))
            {
                &s[1..s.len() - 1]
            } else {
                s.find(" #").map(|i| s[..i].trim_end()).unwrap_or(s)
            };
            if is_env_key(key) && !val.is_empty() {
                c.push(
                    val,
                    key,
                    key,
                    infer_secret_kind(key, VaultSecretKind::Password),
                );
                continue;
            }
        }
        c.push(
            line,
            &format!("line {}", idx + 1),
            "secret",
            VaultSecretKind::Password,
        );
    }
    c.finish(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn parses_1pux_zip_export() {
        let export = r#"{"accounts":[{"vaults":[{"items":[{"overview":{"title":"Prod AWS Root"},"details":{"password":"S3cur3-Root-Password!","loginFields":[{"name":"username","designation":"username","value":"admin"},{"name":"pass","designation":"password","fieldType":"P","value":"LoginFieldPass#99"}],"sections":[{"fields":[{"title":"API Key","value":{"concealed":"sk_live_vault_99887766"}},{"title":"Card Number","value":{"creditCardNumber":"4539 1234 5678 9012"}},{"title":"SSH Key","value":{"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\n-----END OPENSSH PRIVATE KEY-----"}}},{"title":"TOTP","value":{"totp":"otpauth://totp/AWS?secret=JBSWY3DPEHPK3PXP&issuer=AWS"}},{"title":"Recovery Token","value":{"string":"recov-9988-7766-5544"}},{"title":"Website","value":{"string":"https://aws.amazon.com"}}]}]}}]}]}]}"#;
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            zw.start_file("export.data", SimpleFileOptions::default())
                .expect("zip start");
            zw.write_all(export.as_bytes()).expect("zip write");
            zw.finish().expect("zip finish");
        }
        let parsed = parse_vault_bytes(&cur.into_inner()).expect("parse 1pux");
        assert_eq!(parsed.format, VaultFormat::OnePassword1Pux);
        assert_eq!(parsed.item_count, 1);
        let vals: Vec<&str> = parsed.entries.iter().map(|e| e.value.as_str()).collect();
        for exp in [
            "S3cur3-Root-Password!",
            "LoginFieldPass#99",
            "sk_live_vault_99887766",
            "4539 1234 5678 9012",
            "JBSWY3DPEHPK3PXP",
            "recov-9988-7766-5544",
            "Prod AWS Root",
        ] {
            assert!(vals.contains(&exp), "missing {exp}");
        }
        assert!(!vals.contains(&"https://aws.amazon.com") && !vals.contains(&"admin"));
    }

    #[test]
    fn parses_op_json_bitwarden_proton_csv_and_env() {
        let op = "{\"title\":\"Prod Postgres Root\",\"fields\":[{\"label\":\"password\",\"type\":\"CONCEALED\",\"purpose\":\"PASSWORD\",\"value\":\"PgRoot#2026!\"}]}\n{\"title\":\"GitHub\",\"fields\":[{\"label\":\"api token\",\"type\":\"STRING\",\"value\":\"ghp_vaultToken9876543210\"}]}";
        let p_op = parse_vault_bytes(op.as_bytes()).expect("op");
        assert_eq!(p_op.format, VaultFormat::OnePasswordJson);
        assert!(p_op.entries.iter().any(|e| e.value == "PgRoot#2026!"));
        assert!(p_op
            .entries
            .iter()
            .any(|e| e.value == "ghp_vaultToken9876543210"));
        assert!(!p_op.entries.iter().any(|e| e.value == "GitHub"));

        let op_list = r#"[{"title":"Apple Distribution Cert 2026","vault":{"name":"AcmeCorp-Prod-Certs"}},{"title":"Gmail","vault":{"name":"Private"}}]"#;
        let p_list = parse_vault_bytes(op_list.as_bytes()).expect("op list");
        assert!(p_list
            .entries
            .iter()
            .any(|e| e.value == "Apple Distribution Cert 2026"));
        assert!(p_list
            .entries
            .iter()
            .any(|e| e.value == "AcmeCorp-Prod-Certs"));
        assert!(!p_list
            .entries
            .iter()
            .any(|e| e.value == "Gmail" || e.value == "Private"));

        let bw = r#"{"encrypted":false,"items":[{"name":"Corp Billing Vault","login":{"password":"BwSecret#Pass99"},"card":{"number":"4532015112830366","code":"999"},"sshKey":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\nkeybody123456\n-----END OPENSSH PRIVATE KEY-----"},"fields":[{"name":"Backup Pin","value":"99887766","type":1}]}]}"#;
        let p_bw = parse_vault_bytes(bw.as_bytes()).expect("bw");
        assert_eq!(p_bw.format, VaultFormat::BitwardenJson);
        assert!(p_bw.entries.iter().any(|e| e.value == "BwSecret#Pass99"));
        assert!(p_bw
            .entries
            .iter()
            .any(|e| e.value == "4532015112830366" && e.kind == VaultSecretKind::CreditCard));
        assert!(p_bw
            .entries
            .iter()
            .any(|e| e.kind == VaultSecretKind::PrivateKey));
        assert!(p_bw.entries.iter().any(|e| e.value == "99887766"));
        assert!(!p_bw.entries.iter().any(|e| e.value == "999"));
        assert!(parse_vault_bytes(br#"{"encrypted":true,"items":[]}"#).is_err());

        let proton = r#"{"vaults":{"v1":{"items":[{"data":{"metadata":{"name":"Proton Prod DB"},"content":{"password":"ProtonDb#Pass2026","totpUri":"otpauth://totp/x?secret=KRSXG5CTMVRXEZLU"},"extraFields":[{"fieldName":"API Secret","type":"hidden","data":{"content":"pt_secret_abc12345"}}]}}]}}}"#;
        let p_pr = parse_vault_bytes(proton.as_bytes()).expect("proton");
        assert_eq!(p_pr.format, VaultFormat::ProtonPassJson);
        assert!(p_pr.entries.iter().any(|e| e.value == "ProtonDb#Pass2026"));
        assert!(p_pr.entries.iter().any(|e| e.value == "KRSXG5CTMVRXEZLU"));
        assert!(p_pr
            .entries
            .iter()
            .any(|e| e.value == "pt_secret_abc12345" && e.kind == VaultSecretKind::ApiKey));

        let bw_arr = r#"[{"name":"BW Array Item","login":{"password":"BwArr#Secret2026"}}]"#;
        let p_bw_arr = parse_vault_bytes(bw_arr.as_bytes()).expect("bw array");
        assert_eq!(p_bw_arr.format, VaultFormat::BitwardenJson);
        assert!(p_bw_arr
            .entries
            .iter()
            .any(|e| e.value == "BwArr#Secret2026"));

        let lp = "url,username,password,totp,extra,name,grouping,fav\nhttps://x.io,a,\"Pass,With\"\"Quote!\",,\"Number:4539123456789012\nPassphrase:my-ssh-passphrase\nPrivate Key:-----BEGIN OPENSSH PRIVATE KEY-----\nkeyline1234567890\n-----END OPENSSH PRIVATE KEY-----\",Corp Visa Card,Fin,0\n";
        let p_csv = parse_vault_bytes(lp.as_bytes()).expect("lp csv");
        assert_eq!(p_csv.format, VaultFormat::Csv);
        assert!(p_csv.entries.iter().any(|e| e.value == "Pass,With\"Quote!"));
        assert!(p_csv
            .entries
            .iter()
            .any(|e| e.value == "4539123456789012" && e.kind == VaultSecretKind::CreditCard));
        assert!(p_csv.entries.iter().any(|e| e.value == "my-ssh-passphrase"));
        assert!(p_csv
            .entries
            .iter()
            .any(|e| e.kind == VaultSecretKind::PrivateKey));

        let ff = "url,username,password,httpRealm,formActionOrigin,guid\nhttps://admin:ignored@portal.acme.io/login,bob,FirefoxPass#88,,,g1\n";
        let p_ff = parse_vault_bytes(ff.as_bytes()).expect("firefox csv");
        assert_eq!(p_ff.format, VaultFormat::Csv);
        assert!(p_ff
            .entries
            .iter()
            .any(|e| e.value == "FirefoxPass#88" && e.item_title == "portal.acme.io"));

        let env = "ROLES=admin,password\n# comment\nexport DB_PASSWORD=\"S3cr3tDb#99\"\nAPI_KEY=tok_live_abc12345 # inline\nTRIVIAL=password\nSHORT=abc\nplainSecretValue99==\n";
        let p_env = parse_vault_bytes(env.as_bytes()).expect("env");
        assert_eq!(p_env.format, VaultFormat::EnvOrPlain);
        assert!(p_env
            .entries
            .iter()
            .any(|e| e.value == "S3cr3tDb#99" && e.kind == VaultSecretKind::Password));
        assert!(p_env
            .entries
            .iter()
            .any(|e| e.value == "tok_live_abc12345" && e.kind == VaultSecretKind::ApiKey));
        assert!(p_env
            .entries
            .iter()
            .any(|e| e.value == "plainSecretValue99=="));
        assert!(!p_env
            .entries
            .iter()
            .any(|e| e.value == "password" || e.value == "abc"));
    }
}
