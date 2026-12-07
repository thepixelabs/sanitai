//! Opt-in one-way HMAC-SHA256 vault index (`vault.idx` + `vault.key`).
//!
//! Enables recurring scans (`sanitai scan`, `sanitai tui`) against password-manager
//! secrets WITHOUT ever keeping plaintext passwords on disk:
//! - `vault.key`: 32 random bytes from `getrandom` (Unix `0o600`).
//! - `vault.idx`: versioned JSON (`schema_version = 1`) containing ONLY 16-byte
//!   truncated HMAC-SHA256 digests and safe labels (minimum secret length 8).
//!
//! NEVER logs any secret, key material, or `matched_raw`.

use crate::regex_detector::register_rule_metadata;
use crate::vault_detector::{push_vault_finding, safe_item_label};
use crate::vault_parser::{
    digits_only, parse_vault_bytes, VaultError, VaultFormat, VaultSecretKind,
};
use hmac::{Hmac, Mac};
use sanitai_core::{
    chunk::{Chunk, DetectorScratch},
    finding::{Confidence, Finding},
    traits::{Category, Detector},
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const DETECTOR_ID_VAULT_INDEX_PASSWORD: &str = "vault_index_password";
pub const DETECTOR_ID_VAULT_INDEX_CARD: &str = "vault_index_card";
pub const DETECTOR_ID_VAULT_INDEX_KEY: &str = "vault_index_key";
pub const VAULT_INDEX_SCHEMA_VERSION: u32 = 1;
pub const MIN_INDEXED_SECRET_LEN: usize = 8;

const MAX_PASSPHRASE_WORDS: usize = 6;
const INDEX_FILENAME: &str = "vault.idx";
const KEY_FILENAME: &str = "vault.key";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedEntry {
    pub digest_hex: String,
    pub kind: String,
    pub label: String,
    pub word_count: u8,
    pub is_card: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultIndexFile {
    schema_version: u32,
    created_at_unix: i64,
    source_format: String,
    item_count: usize,
    entries: Vec<IndexedEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultIndexStats {
    pub format: VaultFormat,
    pub item_count: usize,
    pub indexed_count: usize,
    pub skipped_short_count: usize,
    pub index_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultIndexStatus {
    pub created_at_unix: i64,
    pub source_format: String,
    pub item_count: usize,
    pub entry_count: usize,
    pub index_path: PathBuf,
}

/// Loaded one-way vault index + in-memory HMAC key (zeroized on drop).
/// Intentionally does NOT implement `Debug` or `Display`.
pub struct VaultIndex {
    key: Zeroizing<[u8; 32]>,
    created_at_unix: i64,
    source_format: String,
    item_count: usize,
    entries: Vec<IndexedEntry>,
    index_path: PathBuf,
}

fn register_vault_index_metadata() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        register_rule_metadata(
            DETECTOR_ID_VAULT_INDEX_PASSWORD,
            "Vault Index Password Match",
            "HMAC-SHA256 match against a password stored in the local one-way vault index",
        );
        register_rule_metadata(
            DETECTOR_ID_VAULT_INDEX_CARD,
            "Vault Index Payment Card Match",
            "HMAC-SHA256 match against a payment card number stored in the local vault index",
        );
        register_rule_metadata(
            DETECTOR_ID_VAULT_INDEX_KEY,
            "Vault Index Key / Secret Match",
            "HMAC-SHA256 match against an API key, private key, or secret in the local vault index",
        );
    });
}

fn compute_digest(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(data);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn parse_digest_hex(s: &str) -> Result<[u8; 16], VaultError> {
    let bytes = hex::decode(s)
        .map_err(|_| VaultError::Parse("malformed digest_hex in vault.idx".into()))?;
    if bytes.len() != 16 {
        return Err(VaultError::Parse(
            "vault.idx digest_hex must decode to 16 bytes".into(),
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn tighten_dir_permissions(dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !matches!(
            dir.to_str(),
            Some("/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp")
        ) {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn write_atomic_0600(target: &Path, content: &[u8]) -> Result<(), VaultError> {
    let parent = target
        .parent()
        .ok_or_else(|| VaultError::Parse("invalid vault path".into()))?;
    let mut rnd = [0u8; 6];
    getrandom::getrandom(&mut rnd).map_err(|e| VaultError::Parse(format!("CSPRNG failed: {e}")))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let tmp = parent.join(format!(".{fname}.tmp.{}", hex::encode(rnd)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let res = (|| -> Result<(), VaultError> {
        let mut f = opts.open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, target)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn index_vault_entry(
    entry: &crate::vault_parser::VaultEntry,
    key: &[u8; 32],
    seen: &mut HashSet<[u8; 16]>,
    out: &mut Vec<IndexedEntry>,
) -> bool {
    let label = safe_item_label(entry);
    let kind = entry.kind.as_str().to_owned();
    let mut push = |payload: &[u8], word_count: u8, is_card: bool| {
        let digest = compute_digest(key, payload);
        if seen.insert(digest) {
            out.push(IndexedEntry {
                digest_hex: hex::encode(digest),
                kind: kind.clone(),
                label: label.clone(),
                word_count,
                is_card,
            });
        }
    };

    if entry.kind == VaultSecretKind::CreditCard {
        let digits = Zeroizing::new(digits_only(&entry.value));
        if digits.len() < 12 {
            return false;
        }
        push(digits.as_bytes(), 1, true);
        return true;
    }
    if entry.value.len() < MIN_INDEXED_SECRET_LEN {
        return false;
    }
    if entry.kind == VaultSecretKind::PrivateKey && entry.value.starts_with("-----BEGIN ") {
        if let Some(body) = entry
            .value
            .lines()
            .map(str::trim)
            .find(|l| l.len() >= 32 && !l.starts_with("-----") && !l.contains(':'))
        {
            push(body.as_bytes(), 1, false);
        }
        return true;
    }
    let words: Vec<&str> = entry.value.split_whitespace().collect();
    if words.is_empty() || words.len() > MAX_PASSPHRASE_WORDS {
        return true;
    }
    let norm = Zeroizing::new(words.join(" "));
    if norm.len() < MIN_INDEXED_SECRET_LEN {
        return false;
    }
    push(norm.as_bytes(), words.len() as u8, false);
    true
}

impl VaultIndex {
    pub fn default_dir() -> Result<PathBuf, VaultError> {
        let base = dirs_next::data_local_dir()
            .or_else(|| dirs_next::home_dir().map(|h| h.join(".local").join("share")))
            .ok_or_else(|| VaultError::Parse("cannot resolve local data directory".into()))?;
        Ok(base.join("sanitai"))
    }

    pub fn build_from_vault_bytes(bytes: &[u8], dir: &Path) -> Result<VaultIndexStats, VaultError> {
        let parsed = parse_vault_bytes(bytes)?;
        let (format, item_count) = (parsed.format, parsed.item_count);
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *key)
            .map_err(|e| VaultError::Parse(format!("CSPRNG failed: {e}")))?;

        let (mut seen, mut entries, mut skipped_short_count) = (HashSet::new(), Vec::new(), 0usize);
        for entry in &parsed.entries {
            if entry.kind == VaultSecretKind::ItemName {
                continue;
            }
            if !index_vault_entry(entry, &key, &mut seen, &mut entries) {
                skipped_short_count += 1;
            }
        }
        drop(parsed); // Zeroize all plaintext vault entries before disk I/O.

        fs::create_dir_all(dir)?;
        tighten_dir_permissions(dir)?;
        let created_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let idx_file = VaultIndexFile {
            schema_version: VAULT_INDEX_SCHEMA_VERSION,
            created_at_unix,
            source_format: format.as_str().to_owned(),
            item_count,
            entries,
        };
        let indexed_count = idx_file.entries.len();
        let idx_json = serde_json::to_vec_pretty(&idx_file)
            .map_err(|e| VaultError::Parse(format!("serialize vault.idx: {e}")))?;
        let index_path = dir.join(INDEX_FILENAME);
        write_atomic_0600(&dir.join(KEY_FILENAME), &*key)?;
        write_atomic_0600(&index_path, &idx_json)?;

        tracing::info!(
            format = format.as_str(),
            items = item_count,
            indexed = indexed_count,
            skipped_short = skipped_short_count,
            "built one-way vault index"
        );
        Ok(VaultIndexStats {
            format,
            item_count,
            indexed_count,
            skipped_short_count,
            index_path,
        })
    }

    pub fn build_default_from_vault_bytes(bytes: &[u8]) -> Result<VaultIndexStats, VaultError> {
        Self::build_from_vault_bytes(bytes, &Self::default_dir()?)
    }

    pub fn load_default() -> Result<Option<Self>, VaultError> {
        Self::load_from_dir(&Self::default_dir()?)
    }

    pub fn load_from_dir(dir: &Path) -> Result<Option<Self>, VaultError> {
        let (index_path, key_path) = (dir.join(INDEX_FILENAME), dir.join(KEY_FILENAME));
        match (index_path.exists(), key_path.exists()) {
            (false, false) => return Ok(None),
            (true, false) | (false, true) => {
                return Err(VaultError::Parse(
                    "incomplete vault index (missing vault.idx or vault.key)".into(),
                ));
            }
            (true, true) => {}
        }
        let key_bytes = Zeroizing::new(fs::read(&key_path)?);
        if key_bytes.len() != 32 {
            return Err(VaultError::Parse(
                "corrupt vault.key (expected 32 bytes)".into(),
            ));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&key_bytes);

        let parsed: VaultIndexFile = serde_json::from_slice(&fs::read(&index_path)?)
            .map_err(|e| VaultError::Parse(format!("invalid vault.idx JSON: {e}")))?;
        if parsed.schema_version != VAULT_INDEX_SCHEMA_VERSION {
            return Err(VaultError::Parse(format!(
                "unsupported vault.idx schema_version {}",
                parsed.schema_version
            )));
        }
        for e in &parsed.entries {
            let _ = parse_digest_hex(&e.digest_hex)?;
        }
        tracing::debug!(
            format = parsed.source_format.as_str(),
            entries = parsed.entries.len(),
            "loaded vault index"
        );
        Ok(Some(Self {
            key,
            created_at_unix: parsed.created_at_unix,
            source_format: parsed.source_format,
            item_count: parsed.item_count,
            entries: parsed.entries,
            index_path,
        }))
    }

    pub fn clear_default() -> Result<bool, VaultError> {
        Self::clear_in_dir(&Self::default_dir()?)
    }

    pub fn clear_in_dir(dir: &Path) -> Result<bool, VaultError> {
        let (index_path, key_path) = (dir.join(INDEX_FILENAME), dir.join(KEY_FILENAME));
        let mut removed = false;
        if key_path.exists() {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&key_path) {
                let _ = f.write_all(&[0u8; 32]);
                let _ = f.sync_all();
            }
            fs::remove_file(&key_path)?;
            removed = true;
        }
        if index_path.exists() {
            fs::remove_file(&index_path)?;
            removed = true;
        }
        Ok(removed)
    }

    pub fn status_default() -> Result<Option<VaultIndexStatus>, VaultError> {
        Self::status_in_dir(&Self::default_dir()?)
    }

    pub fn status_in_dir(dir: &Path) -> Result<Option<VaultIndexStatus>, VaultError> {
        let index_path = dir.join(INDEX_FILENAME);
        if !index_path.exists() {
            return Ok(None);
        }
        let parsed: VaultIndexFile = serde_json::from_slice(&fs::read(&index_path)?)
            .map_err(|e| VaultError::Parse(format!("invalid vault.idx JSON: {e}")))?;
        Ok(Some(VaultIndexStatus {
            created_at_unix: parsed.created_at_unix,
            source_format: parsed.source_format,
            item_count: parsed.item_count,
            entry_count: parsed.entries.len(),
            index_path,
        }))
    }

    pub fn status(&self) -> VaultIndexStatus {
        VaultIndexStatus {
            created_at_unix: self.created_at_unix,
            source_format: self.source_format.clone(),
            item_count: self.item_count,
            entry_count: self.entries.len(),
            index_path: self.index_path.clone(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn into_detector(self) -> VaultIndexDetector {
        VaultIndexDetector::new(self)
    }
}

// ---------------------------------------------------------------------------
// VaultIndexDetector (O(n) token + card + sliding-window passphrase scanner)
// ---------------------------------------------------------------------------

pub struct VaultIndexDetector {
    index: VaultIndex,
    by_digest: HashMap<[u8; 16], usize>,
    active_word_counts: Vec<usize>,
    has_cards: bool,
}

impl VaultIndexDetector {
    pub fn new(index: VaultIndex) -> Self {
        register_vault_index_metadata();
        let mut by_digest = HashMap::with_capacity(index.entries.len());
        let mut word_counts = BTreeSet::new();
        let mut has_cards = false;
        for (i, e) in index.entries.iter().enumerate() {
            if let Ok(d) = parse_digest_hex(&e.digest_hex) {
                by_digest.entry(d).or_insert(i);
            }
            has_cards |= e.is_card;
            if (2..=MAX_PASSPHRASE_WORDS).contains(&(e.word_count as usize)) {
                word_counts.insert(e.word_count as usize);
            }
        }
        Self {
            index,
            by_digest,
            active_word_counts: word_counts.into_iter().collect(),
            has_cards,
        }
    }

    pub fn load_default() -> Result<Option<Self>, VaultError> {
        Ok(VaultIndex::load_default()?.map(Self::new))
    }

    pub fn status(&self) -> VaultIndexStatus {
        self.index.status()
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn label_for_secret(&self, secret: &str) -> Option<&str> {
        if let Some(e) = self.lookup(secret.as_bytes()) {
            return Some(&e.label);
        }
        let norm = Zeroizing::new(secret.split_whitespace().collect::<Vec<_>>().join(" "));
        if norm.len() >= MIN_INDEXED_SECRET_LEN {
            if let Some(e) = self.lookup(norm.as_bytes()) {
                return Some(&e.label);
            }
        }
        if self.has_cards {
            let digits = Zeroizing::new(digits_only(secret));
            if digits.len() >= 12 {
                if let Some(e) = self.lookup(digits.as_bytes()) {
                    return Some(&e.label);
                }
            }
        }
        None
    }

    fn lookup(&self, data: &[u8]) -> Option<&IndexedEntry> {
        self.by_digest
            .get(&compute_digest(&self.index.key, data))
            .map(|&i| &self.index.entries[i])
    }

    fn check_slice(&self, bytes: &[u8], s: usize, e: usize, hits: &mut Vec<(usize, usize, usize)>) {
        if e - s >= MIN_INDEXED_SECRET_LEN {
            if let Some(&idx) = self
                .by_digest
                .get(&compute_digest(&self.index.key, &bytes[s..e]))
            {
                hits.push((s, e, idx));
            }
        }
    }

    fn scan_card_runs(&self, bytes: &[u8], hits: &mut Vec<(usize, usize, usize)>) {
        // Parse contiguous space/hyphen-separated digit-group runs, then test group
        // windows totaling 12..=19 digits so adjacent dates/IDs never mask a card.
        let mut groups: Vec<(usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            if !bytes[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            groups.clear();
            let mut j = i;
            while j < bytes.len() {
                let gs = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                groups.push((gs, j));
                if j + 1 < bytes.len()
                    && (bytes[j] == b' ' || bytes[j] == b'-')
                    && bytes[j + 1].is_ascii_digit()
                {
                    j += 1;
                } else {
                    break;
                }
            }
            let mut digits = [0u8; 20];
            for start_g in 0..groups.len() {
                let mut dlen = 0usize;
                for &(gs, ge) in &groups[start_g..] {
                    let glen = ge - gs;
                    if dlen + glen > 19 {
                        break;
                    }
                    digits[dlen..dlen + glen].copy_from_slice(&bytes[gs..ge]);
                    dlen += glen;
                    if (12..=19).contains(&dlen) {
                        if let Some(&idx) = self
                            .by_digest
                            .get(&compute_digest(&self.index.key, &digits[..dlen]))
                        {
                            if self.index.entries[idx].is_card {
                                hits.push((groups[start_g].0, ge, idx));
                            }
                        }
                    }
                }
            }
            i = j.max(i + 1);
        }
    }

    fn scan_quoted_spans(
        &self,
        bytes: &[u8],
        start: usize,
        end: usize,
        hits: &mut Vec<(usize, usize, usize)>,
    ) {
        let mut k = start;
        while k < end {
            let q = bytes[k];
            if matches!(q, b'"' | b'\'' | b'`') {
                let inner_start = k + 1;
                if let Some(rel) = bytes[inner_start..end].iter().position(|&b| b == q) {
                    let inner_end = inner_start + rel;
                    self.check_slice(bytes, inner_start, inner_end, hits);
                    k = inner_end + 1;
                    continue;
                }
            }
            k += 1;
        }
    }

    fn scan_passphrases(
        &self,
        hay: &str,
        ws_words: &[(usize, usize)],
        hits: &mut Vec<(usize, usize, usize)>,
    ) {
        let mut buf = String::new();
        for &k in &self.active_word_counts {
            for win in ws_words.windows(k) {
                let (start, end) = (win[0].0, win[k - 1].1);
                buf.clear();
                for (wi, &(ws, we)) in win.iter().enumerate() {
                    if wi > 0 {
                        buf.push(' ');
                    }
                    buf.push_str(&hay[ws..we]);
                }
                if buf.len() >= MIN_INDEXED_SECRET_LEN {
                    if let Some(&idx) = self
                        .by_digest
                        .get(&compute_digest(&self.index.key, buf.as_bytes()))
                    {
                        hits.push((start, end, idx));
                        continue;
                    }
                }
                let (tl, tr) = trim_wrapper_punct(&hay[start..end], start);
                if tl != start || tr != end {
                    let norm: String = hay[tl..tr].split_whitespace().collect::<Vec<_>>().join(" ");
                    if norm.len() >= MIN_INDEXED_SECRET_LEN {
                        if let Some(&idx) = self
                            .by_digest
                            .get(&compute_digest(&self.index.key, norm.as_bytes()))
                        {
                            hits.push((tl, tr, idx));
                        }
                    }
                }
            }
        }
    }
}

fn entry_rule(e: &IndexedEntry) -> (&'static str, Category) {
    if e.is_card || e.kind == "credit_card" {
        (DETECTOR_ID_VAULT_INDEX_CARD, Category::Pci)
    } else if e.kind == "password" {
        (DETECTOR_ID_VAULT_INDEX_PASSWORD, Category::Credential)
    } else {
        (DETECTOR_ID_VAULT_INDEX_KEY, Category::Secret)
    }
}

fn is_token_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b'='
                | b':'
                | b','
                | b';'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
                | b'@'
                | b'/'
                | b'?'
                | b'&'
        )
}

fn trim_wrapper_punct(s: &str, base: usize) -> (usize, usize) {
    let b = s.as_bytes();
    let (mut l, mut r) = (0usize, b.len());
    while l < r && matches!(b[l], b'"' | b'\'' | b'`' | b'(' | b'[' | b'{' | b'<') {
        l += 1;
    }
    while r > l
        && matches!(
            b[r - 1],
            b'"' | b'\'' | b'`' | b',' | b';' | b'.' | b')' | b']' | b'}' | b'>'
        )
    {
        r -= 1;
    }
    (base + l, base + r)
}

impl Detector for VaultIndexDetector {
    fn id(&self) -> &'static str {
        "vault_index"
    }
    fn categories(&self) -> &'static [Category] {
        &[Category::Credential, Category::Pci, Category::Secret]
    }

    fn scan<'c>(&self, chunk: &Chunk<'c>, _scratch: &mut DetectorScratch, out: &mut Vec<Finding>) {
        if self.by_digest.is_empty() {
            return;
        }
        let Ok(hay) = std::str::from_utf8(chunk.bytes) else {
            return;
        };
        let bytes = hay.as_bytes();
        let (mut hits, mut ws_words, mut i) = (Vec::new(), Vec::new(), 0usize);

        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let ws_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let ws_end = i;
            if ws_end == ws_start {
                continue;
            }
            ws_words.push((ws_start, ws_end));
            if ws_end - ws_start < MIN_INDEXED_SECRET_LEN {
                continue;
            }

            let ws_str = &hay[ws_start..ws_end];
            self.check_slice(bytes, ws_start, ws_end, &mut hits);
            let (tl, tr) = trim_wrapper_punct(ws_str, ws_start);
            if tl != ws_start || tr != ws_end {
                self.check_slice(bytes, tl, tr, &mut hits);
            }
            if let Some(pos) = ws_str.find(['=', ':']) {
                let (rl, rr) =
                    trim_wrapper_punct(&hay[ws_start + pos + 1..ws_end], ws_start + pos + 1);
                self.check_slice(bytes, rl, rr, &mut hits);
            }
            self.scan_quoted_spans(bytes, ws_start, ws_end, &mut hits);
            let mut j = ws_start;
            while j < ws_end {
                while j < ws_end && is_token_delim(bytes[j]) {
                    j += 1;
                }
                let ts = j;
                while j < ws_end && !is_token_delim(bytes[j]) {
                    j += 1;
                }
                if ts != ws_start || j != ws_end {
                    self.check_slice(bytes, ts, j, &mut hits);
                }
            }
        }
        if self.has_cards {
            self.scan_card_runs(bytes, &mut hits);
        }
        if !self.active_word_counts.is_empty() && ws_words.len() >= 2 {
            self.scan_passphrases(hay, &ws_words, &mut hits);
        }

        hits.sort_by_key(|&(s, e, _)| (s, Reverse(e)));
        let mut kept: Vec<(usize, usize, usize)> = Vec::with_capacity(hits.len());
        for hit in hits {
            if !kept.iter().any(|&(ps, pe, _)| ps <= hit.0 && pe >= hit.1) {
                kept.push(hit);
            }
        }
        let matched = kept.len();
        for (start, end, idx) in kept {
            let (detector_id, category) = entry_rule(&self.index.entries[idx]);
            push_vault_finding(
                chunk,
                hay,
                start..end,
                detector_id,
                category,
                Confidence::High,
                out,
            );
        }
        tracing::trace!(detector = "vault_index", matches = matched, "scan complete");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sanitai_core::chunk::OffsetMap;
    use std::sync::Arc;

    fn mk_temp_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 4];
        getrandom::getrandom(&mut rnd).expect("rnd");
        let dir = std::env::temp_dir().join(format!(
            "sanitai-vidx-{tag}-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn mk_chunk<'a>(s: &'a str, turn_offset: usize) -> Chunk<'a> {
        Chunk {
            bytes: s.as_bytes(),
            offset_map: OffsetMap::new_linear(0),
            turn_offset,
            is_message_start: turn_offset == 0,
            turn_id: (Arc::new(PathBuf::from("/tmp/vidx-test")), 0),
            line_in_file: Some(12),
        }
    }

    #[test]
    fn builds_loads_scans_and_clears_without_plaintext_on_disk() {
        let dir = mk_temp_dir("roundtrip");
        let vault = r#"[
            {"title":"Prod AWS Root","fields":[
                {"label":"password","type":"CONCEALED","value":"Tr0ub4dor&3!@foo"},
                {"label":"short_pw","type":"CONCEALED","value":"Ab3$xy"},
                {"label":"passphrase","type":"CONCEALED","value":"correct horse battery staple"},
                {"label":"card","type":"CREDIT_CARD_NUMBER","value":"4539 1234 5678 9012"},
                {"label":"api_key","type":"CONCEALED","value":"sk_live_vault_99887766"},
                {"label":"ssh","type":"SSHKEY","value":"-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n-----END OPENSSH PRIVATE KEY-----"}
            ]},
            {"title":"SelfTitleSecret#99","fields":[
                {"label":"password","type":"CONCEALED","value":"SelfTitleSecret#99"}
            ]}
        ]"#;
        let stats = VaultIndex::build_from_vault_bytes(vault.as_bytes(), &dir).expect("build");
        assert_eq!(
            (stats.format, stats.indexed_count, stats.skipped_short_count),
            (VaultFormat::OnePasswordJson, 6, 1)
        );

        let idx_raw = fs::read_to_string(dir.join(INDEX_FILENAME)).expect("read idx");
        for secret in [
            "Tr0ub4dor",
            "correct horse",
            "4539",
            "sk_live_vault",
            "MIIEpAIBAA",
            "SelfTitleSecret",
        ] {
            assert!(
                !idx_raw.contains(secret),
                "plaintext leaked into vault.idx: {secret}"
            );
        }
        assert!(idx_raw.contains("Prod AWS Root"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dir.join(KEY_FILENAME))
                    .expect("k")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(dir.join(INDEX_FILENAME))
                    .expect("i")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&dir).expect("d").permissions().mode() & 0o777,
                0o700
            );
        }

        let status = VaultIndex::status_in_dir(&dir)
            .expect("status")
            .expect("some");
        assert_eq!(
            (status.entry_count, status.source_format.as_str()),
            (6, "1password_json")
        );

        let det = VaultIndex::load_from_dir(&dir)
            .expect("load")
            .expect("some")
            .into_detector();
        let (mut scratch, mut out) = (DetectorScratch::default(), Vec::new());
        let text = concat!(
            r#"{"user":"a","password":"Tr0ub4dor&3!@foo"} "#,
            "phrase: \"correct horse battery staple\". ",
            "2026-04-01 4539-1234-5678-9012 ",
            "url=https://x/?k=sk_live_vault_99887766&a=1\n",
            "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M"
        );
        det.scan(&mk_chunk(text, 20), &mut scratch, &mut out);
        assert_eq!(out.len(), 5);
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_INDEX_PASSWORD
                && f.matched_raw == "Tr0ub4dor&3!@foo"
                && f.byte_range.start == 20 + text.find("Tr0ub4dor").expect("pos")));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_INDEX_PASSWORD
                && f.matched_raw == "correct horse battery staple"));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_INDEX_CARD
                && f.matched_raw == "4539-1234-5678-9012"));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_INDEX_KEY
                && f.matched_raw == "sk_live_vault_99887766"));
        assert!(out
            .iter()
            .any(|f| f.detector_id == DETECTOR_ID_VAULT_INDEX_KEY
                && f.matched_raw.starts_with("MIIEpAIBAA")));
        assert_eq!(
            det.label_for_secret("Tr0ub4dor&3!@foo"),
            Some("Prod AWS Root · password")
        );

        // Corrupt partial state (missing key) must return Err.
        fs::remove_file(dir.join(KEY_FILENAME)).expect("rm key");
        assert!(VaultIndex::load_from_dir(&dir).is_err());

        assert!(VaultIndex::clear_in_dir(&dir).expect("clear"));
        assert!(!VaultIndex::clear_in_dir(&dir).expect("clear again"));
        assert!(VaultIndex::load_from_dir(&dir).expect("empty").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
