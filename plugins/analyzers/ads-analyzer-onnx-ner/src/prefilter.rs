//! Deterministic pre-filter skipping non-prose payloads before ONNX inference.

use crate::config::PreFilterMode;

/// Minimum alphabetic Unicode characters required for prose inference.
const MIN_ALPHABETIC_CHARS: usize = 2;

/// Non-prose character ratio threshold (percent, `>= 85%` skips inference).
const NON_PROSE_THRESHOLD_PCT: usize = 85;

/// Returns `true` when `token` is a URL-like payload.
fn is_url_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("www.")
        || lower.starts_with("mailto:")
}

/// Returns `true` when `token` is a pure hexadecimal payload (e.g. hashes, UUIDs, 64-byte hex).
fn is_hex_token(token: &str) -> bool {
    let trimmed = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    let mut hex_digits = 0usize;
    let mut has_ascii_digit = false;
    for ch in trimmed.chars() {
        if ch == '-' || ch == ':' {
            continue;
        }
        if ch.is_ascii_hexdigit() {
            hex_digits += 1;
            if ch.is_ascii_digit() {
                has_ascii_digit = true;
            }
        } else {
            return false;
        }
    }
    hex_digits >= 32 || (hex_digits >= 16 && has_ascii_digit)
}

/// Returns `true` when `token` is a Base64 / `Base64URL` blob without prose words.
fn is_base64_token(token: &str) -> bool {
    if token.len() < 24 || !token.is_ascii() {
        return false;
    }
    let body = token
        .strip_suffix("==")
        .or_else(|| token.strip_suffix('='))
        .unwrap_or(token);
    let has_padding = body.len() < token.len();

    let mut has_digit = false;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_std_b64_sym = false;
    let mut has_word_sep = false;
    let mut case_transitions = 0usize;
    let mut prev_case: Option<bool> = None;

    for b in body.bytes() {
        match b {
            b'0'..=b'9' => {
                has_digit = true;
                prev_case = None;
            }
            b'A'..=b'Z' => {
                has_upper = true;
                if prev_case == Some(false) {
                    case_transitions += 1;
                }
                prev_case = Some(true);
            }
            b'a'..=b'z' => {
                has_lower = true;
                if prev_case == Some(true) {
                    case_transitions += 1;
                }
                prev_case = Some(false);
            }
            b'+' | b'/' => {
                has_std_b64_sym = true;
                prev_case = None;
            }
            b'_' | b'-' => {
                has_word_sep = true;
                prev_case = None;
            }
            _ => return false,
        }
    }

    let has_alpha = has_upper || has_lower;
    (has_padding && !has_word_sep)
        || (has_std_b64_sym && has_alpha)
        || (has_alpha && has_digit)
        || (!has_word_sep && case_transitions >= 3)
}

/// Returns `true` when a whitespace-delimited token is non-prose payload
/// (pure numbers/symbols, URL, pure hex, or Base64 blob).
fn is_non_prose_token(token: &str) -> bool {
    if !token.chars().any(char::is_alphabetic) {
        return true;
    }
    is_url_token(token) || is_hex_token(token) || is_base64_token(token)
}

/// Returns `true` when `text` should be skipped without invoking ONNX Runtime.
///
/// Under [`PreFilterMode::Auto`], skips chunks that have fewer than 2 alphabetic Unicode
/// characters OR where at least 85% of non-whitespace characters belong to pure hex,
/// Base64, numeric/symbol, or URL tokens. Preserves ALL CAPS and lowercase prose.
#[must_use]
pub fn should_skip_chunk(text: &str, mode: PreFilterMode) -> bool {
    if mode == PreFilterMode::Off {
        return false;
    }

    let alpha_count = text.chars().filter(|ch| ch.is_alphabetic()).count();
    if alpha_count < MIN_ALPHABETIC_CHARS {
        return true;
    }

    let mut total_non_ws = 0usize;
    let mut non_prose_chars = 0usize;

    for token in text.split_whitespace() {
        let len = token.chars().count();
        total_non_ws = total_non_ws.saturating_add(len);
        if is_non_prose_token(token) {
            non_prose_chars = non_prose_chars.saturating_add(len);
        }
    }

    if total_non_ws == 0 {
        return true;
    }

    non_prose_chars.saturating_mul(100) >= total_non_ws.saturating_mul(NON_PROSE_THRESHOLD_PCT)
}

#[cfg(test)]
mod tests {
    use super::should_skip_chunk;
    use crate::config::PreFilterMode;

    #[test]
    fn skips_short_non_alphabetic_and_empty_chunks() {
        assert!(should_skip_chunk("", PreFilterMode::Auto));
        assert!(should_skip_chunk("   \n\t ", PreFilterMode::Auto));
        assert!(should_skip_chunk("1234567890", PreFilterMode::Auto));
        assert!(should_skip_chunk("a", PreFilterMode::Auto));
        assert!(should_skip_chunk("123 456 789-00", PreFilterMode::Auto));
    }

    #[test]
    fn skips_64_byte_hex_base64_and_url_payloads() {
        let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        assert_eq!(hex64.len(), 64);
        assert!(should_skip_chunk(hex64, PreFilterMode::Auto));

        let hex_alpha_only = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        assert!(should_skip_chunk(hex_alpha_only, PreFilterMode::Auto));

        let b64 = "SGVsbG8gd29ybGQhIFRoaXMgaXMgYSBiYXNlNjQgZW5jb2RlZCBzdHJpbmc=";
        assert!(should_skip_chunk(b64, PreFilterMode::Auto));

        let url = "https://api.example.com/v1/documents/987654321?token=abcdef0123456789";
        assert!(should_skip_chunk(url, PreFilterMode::Auto));
    }

    #[test]
    fn keeps_all_caps_and_lowercase_prose() {
        assert!(!should_skip_chunk("ИВАН ПЕТРОВ", PreFilterMode::Auto));
        assert!(!should_skip_chunk("иван петров", PreFilterMode::Auto));
        assert!(!should_skip_chunk("JOHN SMITH", PreFilterMode::Auto));
        assert!(!should_skip_chunk("john smith", PreFilterMode::Auto));
        assert!(!should_skip_chunk(
            "Иван Петров прилетел в г. Москва в ООО Яндекс",
            PreFilterMode::Auto
        ));
        assert!(!should_skip_chunk(
            "Alexander-Schwarzenegger",
            PreFilterMode::Auto
        ));
        assert!(!should_skip_chunk(
            "JEAN-BAPTISTE-DE-LA-SALLE",
            PreFilterMode::Auto
        ));
        assert!(!should_skip_chunk(
            "jean-baptiste-de-la-salle",
            PreFilterMode::Auto
        ));
        assert!(!should_skip_chunk(
            "Electroencephalographies",
            PreFilterMode::Auto
        ));
    }

    #[test]
    fn off_mode_never_skips() {
        let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        assert!(!should_skip_chunk("", PreFilterMode::Off));
        assert!(!should_skip_chunk("12345", PreFilterMode::Off));
        assert!(!should_skip_chunk(hex64, PreFilterMode::Off));
    }
}
