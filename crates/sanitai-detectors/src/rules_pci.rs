//! Payment card (PCI) and IBAN detection rules with Luhn / mod-97 validation.
//!
//! All six payment card networks (Visa, Mastercard, Amex, Discover, JCB, Diners)
//! are scanned in a single O(n) linear byte pass ([`scan_credit_cards`]) rather
//! than six separate backtracking `fancy_regex` passes.

use crate::regex_detector::{iban_gate, luhn_valid, plain, Matcher, Rule};
use sanitai_core::{finding::Confidence, traits::Category};

pub(crate) const CARD_VISA: u8 = 1 << 0;
pub(crate) const CARD_MASTERCARD: u8 = 1 << 1;
pub(crate) const CARD_AMEX: u8 = 1 << 2;
pub(crate) const CARD_DISCOVER: u8 = 1 << 3;
pub(crate) const CARD_JCB: u8 = 1 << 4;
pub(crate) const CARD_DINERS: u8 = 1 << 5;

#[derive(Clone, Copy)]
enum CardShape {
    /// 16 digits unseparated or `4-4-4-4`.
    Digits16,
    /// 15 digits unseparated or `4-6-5`.
    Amex15,
    /// 14 digits unseparated, `4-6-4`, or `4-4-4-2`.
    Diners14,
}

/// Map a built-in credit card rule ID to its bit in `enabled_pci_cards`.
#[inline]
pub(crate) fn card_bit_for_id(id: &str) -> Option<u8> {
    match id {
        "credit_card_visa" => Some(CARD_VISA),
        "credit_card_mastercard" => Some(CARD_MASTERCARD),
        "credit_card_amex" => Some(CARD_AMEX),
        "credit_card_discover" => Some(CARD_DISCOVER),
        "credit_card_jcb" => Some(CARD_JCB),
        "credit_card_diners" => Some(CARD_DINERS),
        _ => None,
    }
}

/// True when `b` cannot immediately precede a payment card (`(?<![./A-Za-z0-9])`).
#[inline]
pub(crate) fn is_card_left_blocked(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'/'
}

/// True when `bytes[end..]` violates `(?![A-Za-z0-9]|\.[0-9])`.
#[inline]
fn is_card_right_blocked(bytes: &[u8], end: usize) -> bool {
    if end >= bytes.len() {
        return false;
    }
    let next = bytes[end];
    next.is_ascii_alphanumeric()
        || (next == b'.' && end + 1 < bytes.len() && bytes[end + 1].is_ascii_digit())
}

/// Classify a 4-digit BIN prefix (`bytes[start..start+4]` MUST be ASCII digits).
/// The six card networks are mutually disjoint on their 4-digit BIN ranges.
#[inline]
fn classify_bin4(bytes: &[u8], start: usize) -> Option<(&'static str, u8, CardShape)> {
    let d0 = u16::from(bytes[start] - b'0');
    let d1 = u16::from(bytes[start + 1] - b'0');
    let d2 = u16::from(bytes[start + 2] - b'0');
    let d3 = u16::from(bytes[start + 3] - b'0');
    let bin4 = d0 * 1000 + d1 * 100 + d2 * 10 + d3;
    match bin4 {
        4000..=4999 => Some(("credit_card_visa", CARD_VISA, CardShape::Digits16)),
        5100..=5599 | 2221..=2720 => Some((
            "credit_card_mastercard",
            CARD_MASTERCARD,
            CardShape::Digits16,
        )),
        3400..=3499 | 3700..=3799 => Some(("credit_card_amex", CARD_AMEX, CardShape::Amex15)),
        6011 | 6440..=6499 | 6500..=6599 => {
            Some(("credit_card_discover", CARD_DISCOVER, CardShape::Digits16))
        }
        3528..=3589 => Some(("credit_card_jcb", CARD_JCB, CardShape::Digits16)),
        3000..=3059 | 3600..=3699 | 3800..=3899 => {
            Some(("credit_card_diners", CARD_DINERS, CardShape::Diners14))
        }
        _ => None,
    }
}

/// Fast pre-check predicate invoked from the unified unanchored byte pre-scan.
/// Caller guarantees `bytes[start..start+4]` are ASCII digits and
/// `start + 14 <= bytes.len()`.
#[inline]
pub(crate) fn is_card_start_candidate(bytes: &[u8], start: usize, enabled_mask: u8) -> bool {
    let Some((_, bit, _)) = classify_bin4(bytes, start) else {
        return false;
    };
    if (enabled_mask & bit) == 0 {
        return false;
    }
    let b4 = bytes[start + 4];
    (b4.is_ascii_digit() || b4 == b' ' || b4 == b'-') && bytes[start + 5].is_ascii_digit()
}

#[inline]
fn read_digits(bytes: &[u8], pos: usize, count: usize, dst: &mut [u8; 16], dst_off: usize) -> bool {
    if pos + count > bytes.len() {
        return false;
    }
    for k in 0..count {
        let b = bytes[pos + k];
        if !b.is_ascii_digit() {
            return false;
        }
        dst[dst_off + k] = b - b'0';
    }
    true
}

/// Try to match an exact unseparated or consistently-separated card starting at
/// `start`, where `bytes[start..start+4]` are already verified ASCII digits.
#[inline]
fn try_match_card(
    bytes: &[u8],
    start: usize,
    shape: CardShape,
) -> Option<(usize, [u8; 16], usize)> {
    let mut digits = [0u8; 16];
    for k in 0..4 {
        digits[k] = bytes[start + k] - b'0';
    }
    let b4 = bytes[start + 4];
    let len = bytes.len();

    match shape {
        CardShape::Digits16 => {
            if b4.is_ascii_digit() {
                if read_digits(bytes, start + 4, 12, &mut digits, 4) {
                    return Some((start + 16, digits, 16));
                }
            } else if b4 == b' ' || b4 == b'-' {
                let sep = b4;
                if start + 19 <= len
                    && bytes[start + 9] == sep
                    && bytes[start + 14] == sep
                    && read_digits(bytes, start + 5, 4, &mut digits, 4)
                    && read_digits(bytes, start + 10, 4, &mut digits, 8)
                    && read_digits(bytes, start + 15, 4, &mut digits, 12)
                {
                    return Some((start + 19, digits, 16));
                }
            }
            None
        }
        CardShape::Amex15 => {
            if b4.is_ascii_digit() {
                if read_digits(bytes, start + 4, 11, &mut digits, 4) {
                    return Some((start + 15, digits, 15));
                }
            } else if b4 == b' ' || b4 == b'-' {
                let sep = b4;
                if start + 17 <= len
                    && bytes[start + 11] == sep
                    && read_digits(bytes, start + 5, 6, &mut digits, 4)
                    && read_digits(bytes, start + 12, 5, &mut digits, 10)
                {
                    return Some((start + 17, digits, 15));
                }
            }
            None
        }
        CardShape::Diners14 => {
            if b4.is_ascii_digit() {
                if read_digits(bytes, start + 4, 10, &mut digits, 4) {
                    return Some((start + 14, digits, 14));
                }
            } else if b4 == b' ' || b4 == b'-' {
                let sep = b4;
                // 4-6-4 format: `3xxx xxxxxx xxxx`
                if start + 16 <= len
                    && bytes[start + 11] == sep
                    && read_digits(bytes, start + 5, 6, &mut digits, 4)
                    && read_digits(bytes, start + 12, 4, &mut digits, 10)
                {
                    return Some((start + 16, digits, 14));
                }
                // 4-4-4-2 format: `3xxx xxxx xxxx xx`
                if start + 17 <= len
                    && bytes[start + 9] == sep
                    && bytes[start + 14] == sep
                    && read_digits(bytes, start + 5, 4, &mut digits, 4)
                    && read_digits(bytes, start + 10, 4, &mut digits, 8)
                    && read_digits(bytes, start + 15, 2, &mut digits, 12)
                {
                    return Some((start + 17, digits, 14));
                }
            }
            None
        }
    }
}

/// Stack-only sanity + Luhn validation on 14..=16 raw digits (`0..=9`).
#[inline]
fn luhn_and_sanity_digits(digits: &[u8]) -> bool {
    if digits.len() < 14 || digits.len() > 16 {
        return false;
    }
    // Reject all-same digits (`0000000000000000`, `4444444444444444`).
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    // Reject strictly ascending or descending sequential runs mod 10.
    let is_asc = digits.windows(2).all(|w| (w[0] + 1) % 10 == w[1]);
    let is_desc = digits.windows(2).all(|w| (w[1] + 1) % 10 == w[0]);
    if is_asc || is_desc {
        return false;
    }
    let mut sum = 0u32;
    let mut alt = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if alt {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        alt = !alt;
    }
    sum.is_multiple_of(10)
}

/// Single-pass linear scanner for all six payment card networks.
///
/// `start_pos` may be advanced by the pre-check to the first candidate BIN in
/// `hay`, while still indexing full `hay` so left-boundary checks and returned
/// byte spans remain exact.
pub(crate) fn scan_credit_cards<'h>(
    hay: &'h str,
    start_pos: usize,
    enabled_mask: u8,
    out: &mut Vec<(&'static str, usize, usize, &'h str)>,
) {
    if enabled_mask == 0 {
        return;
    }
    let bytes = hay.as_bytes();
    let len = bytes.len();
    if len < 14 {
        return;
    }

    let mut i = start_pos;
    while i + 14 <= len {
        let b = bytes[i];
        if !(b'2'..=b'6').contains(&b) {
            i += 1;
            continue;
        }
        if i > 0 && is_card_left_blocked(bytes[i - 1]) {
            i += 1;
            while i < len && is_card_left_blocked(bytes[i]) {
                i += 1;
            }
            continue;
        }
        if !bytes[i + 1].is_ascii_digit()
            || !bytes[i + 2].is_ascii_digit()
            || !bytes[i + 3].is_ascii_digit()
        {
            i += 1;
            continue;
        }

        if let Some((rule_id, bit, shape)) = classify_bin4(bytes, i) {
            if (enabled_mask & bit) != 0 {
                if let Some((end, digits, num_digits)) = try_match_card(bytes, i, shape) {
                    if !is_card_right_blocked(bytes, end)
                        && luhn_and_sanity_digits(&digits[..num_digits])
                    {
                        out.push((rule_id, i, end, &hay[i..end]));
                        i = end;
                        continue;
                    }
                }
            }
        }

        // Advance past the leading `[./A-Za-z0-9]` run: no position inside it
        // can satisfy the left-boundary check `(?<![./A-Za-z0-9])`.
        i += 4;
        while i < len && is_card_left_blocked(bytes[i]) {
            i += 1;
        }
    }
}

/// Validate a matched payment card string:
/// - Consistent separators: either zero separators, all spaces, or all dashes
///   (never mixed `4242-4242 42424242` or partial separators).
/// - Rejects uniform all-same digits (`0000000000000000`) and strictly
///   sequential runs (`1234567890123456` / descending).
/// - Passes Luhn checksum.
#[allow(dead_code)]
pub(crate) fn luhn_gate(s: &str) -> Option<Confidence> {
    let mut has_space = false;
    let mut has_dash = false;
    let mut sep_count = 0usize;
    let mut digits = [0u8; 16];
    let mut num_digits = 0usize;

    for b in s.bytes() {
        match b {
            b'0'..=b'9' => {
                if num_digits >= 16 {
                    return None;
                }
                digits[num_digits] = b - b'0';
                num_digits += 1;
            }
            b' ' => {
                has_space = true;
                sep_count += 1;
            }
            b'-' => {
                has_dash = true;
                sep_count += 1;
            }
            _ => return None,
        }
    }

    if has_space && has_dash {
        return None;
    }
    // If separators are used at all, they must separate every group consistently
    // (3 separators for 16-digit 4-4-4-4, 2 for 15-digit Amex 4-6-5, 2 or 3 for
    // 14-digit Diners 4-6-4 / 4-4-4-2).
    if sep_count > 0 {
        let valid_sep = match num_digits {
            16 => sep_count == 3,
            15 => sep_count == 2,
            14 => sep_count == 2 || sep_count == 3,
            _ => false,
        };
        if !valid_sep {
            return None;
        }
    }

    if !(14..=16).contains(&num_digits) {
        return None;
    }
    let slice = &digits[..num_digits];
    if slice.iter().all(|&d| d == slice[0]) {
        return None;
    }
    let is_asc = slice.windows(2).all(|w| (w[0] + 1) % 10 == w[1]);
    let is_desc = slice.windows(2).all(|w| (w[1] + 1) % 10 == w[0]);
    if is_asc || is_desc {
        return None;
    }

    if luhn_valid(s) {
        Some(Confidence::High)
    } else {
        None
    }
}

pub(crate) fn rules() -> Vec<Rule> {
    vec![
        // ---------------- Credit cards (single-pass linear scanner + Luhn) ----------------
        Rule {
            id: "credit_card_visa",
            display_name: "Credit Card (Visa)",
            category: Category::Pci,
            base_confidence: Confidence::High,
            matcher: Matcher::PciCard,
            validate: Some(luhn_gate),
            keywords: None,
            use_stopwords: false,
        },
        Rule {
            id: "credit_card_mastercard",
            display_name: "Credit Card (Mastercard)",
            category: Category::Pci,
            base_confidence: Confidence::High,
            matcher: Matcher::PciCard,
            validate: Some(luhn_gate),
            keywords: None,
            use_stopwords: false,
        },
        Rule {
            id: "credit_card_amex",
            display_name: "Credit Card (Amex)",
            category: Category::Pci,
            base_confidence: Confidence::High,
            matcher: Matcher::PciCard,
            validate: Some(luhn_gate),
            keywords: None,
            use_stopwords: false,
        },
        Rule {
            id: "credit_card_discover",
            display_name: "Credit Card (Discover)",
            category: Category::Pci,
            base_confidence: Confidence::High,
            matcher: Matcher::PciCard,
            validate: Some(luhn_gate),
            keywords: None,
            use_stopwords: false,
        },
        Rule {
            id: "credit_card_jcb",
            display_name: "Credit Card (JCB)",
            category: Category::Pci,
            base_confidence: Confidence::High,
            matcher: Matcher::PciCard,
            validate: Some(luhn_gate),
            keywords: None,
            use_stopwords: false,
        },
        Rule {
            id: "credit_card_diners",
            display_name: "Credit Card (Diners Club)",
            category: Category::Pci,
            base_confidence: Confidence::High,
            matcher: Matcher::PciCard,
            validate: Some(luhn_gate),
            keywords: None,
            use_stopwords: false,
        },
        // ---------------- IBAN (mod-97 + registry length validated) ----------------
        Rule {
            id: "iban",
            display_name: "IBAN",
            category: Category::Pii,
            base_confidence: Confidence::High,
            // Supports unspaced (`GB82WEST12345698765432`) and standard 4-char
            // space-grouped (`GB82 WEST 1234 5698 7654 32`) formats.
            matcher: Matcher::Plain(plain(
                r"\b[A-Z]{2}[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)\b",
            )),
            validate: Some(iban_gate),
            keywords: None,
            use_stopwords: false,
        },
    ]
}
