use serde::Serialize;

pub const MEMO_SIZE: usize = 512;

/// Classification of a 512-byte memo field according to ZIP 302.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoType {
    /// `0xF6` followed by 511 zero bytes: "no memo".
    Empty,
    /// First byte `<= 0xF4` and the zero-trimmed content is valid UTF-8.
    Text,
    /// `0xFF`, or a first byte `<= 0xF4` whose content is not valid UTF-8.
    Arbitrary,
    /// Reserved by ZIP 302 (`0xF5`, `0xF7`–`0xFE`, or `0xF6` with non-zero bytes); treat as opaque.
    Future,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoInfo {
    pub memo_type: MemoType,
    /// The text for `memo_type == "text"`, otherwise `null`.
    pub memo_utf8: Option<String>,
    pub memo_hex: String,
}

pub fn parse_memo(bytes: &[u8; MEMO_SIZE]) -> MemoInfo {
    let memo_hex = hex::encode(bytes);
    let (memo_type, memo_utf8) = match bytes[0] {
        0xF6 if bytes[1..].iter().all(|b| *b == 0) => (MemoType::Empty, None),
        0x00..=0xF4 => {
            let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
            match std::str::from_utf8(&bytes[..end]) {
                Ok(text) => (MemoType::Text, Some(text.to_owned())),
                Err(_) => (MemoType::Arbitrary, None),
            }
        }
        0xFF => (MemoType::Arbitrary, None),
        _ => (MemoType::Future, None),
    };
    MemoInfo {
        memo_type,
        memo_utf8,
        memo_hex,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memo(prefix: &[u8]) -> [u8; MEMO_SIZE] {
        let mut m = [0u8; MEMO_SIZE];
        m[..prefix.len()].copy_from_slice(prefix);
        m
    }

    #[test]
    fn empty_memo() {
        let m = parse_memo(&memo(&[0xF6]));
        assert_eq!(m.memo_type, MemoType::Empty);
        assert_eq!(m.memo_utf8, None);
        assert_eq!(m.memo_hex.len(), 1024);
        assert!(m.memo_hex.starts_with("f6"));
    }

    #[test]
    fn text_memo_trims_trailing_zeros() {
        let m = parse_memo(&memo(b"inv:42"));
        assert_eq!(m.memo_type, MemoType::Text);
        assert_eq!(m.memo_utf8.as_deref(), Some("inv:42"));
        assert!(m.memo_hex.starts_with("696e763a3432"));
    }

    #[test]
    fn text_memo_full_length_and_unicode() {
        let s = "Привет, Zcash! ".repeat(20);
        let m = parse_memo(&memo(&s.as_bytes()[..MEMO_SIZE.min(s.len())]));
        assert_eq!(m.memo_type, MemoType::Text);
        let zero = parse_memo(&memo(&[]));
        assert_eq!(zero.memo_type, MemoType::Text);
        assert_eq!(zero.memo_utf8.as_deref(), Some(""));
    }

    #[test]
    fn invalid_utf8_is_arbitrary() {
        let m = parse_memo(&memo(&[0x61, 0xC3, 0x28]));
        assert_eq!(m.memo_type, MemoType::Arbitrary);
        assert_eq!(m.memo_utf8, None);
    }

    #[test]
    fn ff_is_arbitrary_and_reserved_is_future() {
        assert_eq!(
            parse_memo(&memo(&[0xFF, 1, 2])).memo_type,
            MemoType::Arbitrary
        );
        assert_eq!(parse_memo(&memo(&[0xF5])).memo_type, MemoType::Future);
        assert_eq!(parse_memo(&memo(&[0xF6, 1])).memo_type, MemoType::Future);
        assert_eq!(parse_memo(&memo(&[0xFE])).memo_type, MemoType::Future);
    }
}
