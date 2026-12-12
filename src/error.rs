//! Errors render as `{"error": {"code", "message"}}`; messages never echo viewing keys or other caller secrets.

use axum::{
    extract::rejection::JsonRejection,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

use crate::crypto::CryptoError;

/// Stable, machine-readable error codes (part of the public API contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Malformed JSON, missing or unknown fields, wrong JSON types.
    InvalidRequest,
    InvalidNetwork,
    /// The key/address belongs to the other network.
    NetworkMismatch,
    /// The viewing key cannot be parsed or is of the wrong kind.
    InvalidKey,
    /// A spending key (or seed phrase) was supplied; this service never accepts them.
    SpendingKeyRejected,
    /// A hex field is not valid hex or has the wrong length.
    InvalidHex,
    /// A field decodes but is not a valid protocol value (e.g. not a curve point).
    InvalidFieldValue,
    InvalidTransaction,
    InvalidAddress,
    /// An amount is zero or above MAX_MONEY.
    InvalidAmount,
    /// A memo is too long / empty / not allowed for the recipient.
    InvalidMemo,
    InvalidPaymentRequest,
    /// Address derivation failed (e.g. diversifier space exhausted).
    AddressGenerationFailed,
    LimitExceeded,
    PayloadTooLarge,
    UnsupportedMediaType,
    NotFound,
    MethodNotAllowed,
    /// HTTP 503; the work is stopped. Retry with a smaller batch, not the same request.
    Timeout,
    Internal,
}

#[derive(Debug, thiserror::Error)]
#[error("{code:?} ({status}): {message}")]
pub struct AppError {
    pub status: StatusCode,
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: ErrorDetail<'a>,
}

/// The inner `{"code", "message"}` object; also reused inside some 200 responses.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ErrorDetail<'a> {
    pub code: ErrorCode,
    pub message: std::borrow::Cow<'a, str>,
}

impl AppError {
    pub fn new(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::Internal,
            message,
        )
    }

    /// JSON error for statuses produced by middleware (404, 405, 408, 413).
    pub fn from_status(status: StatusCode) -> Self {
        let (code, message) = match status {
            StatusCode::NOT_FOUND => (ErrorCode::NotFound, "route not found"),
            StatusCode::METHOD_NOT_ALLOWED => (
                ErrorCode::MethodNotAllowed,
                "method not allowed for this route",
            ),
            StatusCode::REQUEST_TIMEOUT
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::SERVICE_UNAVAILABLE => (
                ErrorCode::Timeout,
                "request exceeded REQUEST_TIMEOUT_SECS and was stopped; split it into smaller batches",
            ),
            StatusCode::PAYLOAD_TOO_LARGE => (
                ErrorCode::PayloadTooLarge,
                "request body exceeds MAX_BODY_MB",
            ),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => (
                ErrorCode::UnsupportedMediaType,
                "expected Content-Type: application/json",
            ),
            s if s.is_client_error() => (ErrorCode::InvalidRequest, "invalid request"),
            _ => (ErrorCode::Internal, "internal error"),
        };
        Self::new(status, code, message)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(code = ?self.code, message = %self.message, "request failed");
        } else {
            tracing::debug!(code = ?self.code, message = %self.message, "request rejected");
        }
        let body = ErrorBody {
            error: ErrorDetail {
                code: self.code,
                message: self.message.into(),
            },
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<JsonRejection> for AppError {
    fn from(rejection: JsonRejection) -> Self {
        match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => AppError::from_status(StatusCode::PAYLOAD_TOO_LARGE),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                AppError::from_status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
            }
            // serde quotes values verbatim and a key may arrive in the wrong field, so long quoted values are redacted.
            _ => AppError::bad_request(
                ErrorCode::InvalidRequest,
                redact_values(&rejection.body_text()),
            ),
        }
    }
}

/// Longest quoted value kept verbatim in a client-facing deserialization error.
const MAX_QUOTED_LEN: usize = 24;
/// Longest deserialization error message returned to the client.
const MAX_REJECTION_LEN: usize = 300;

/// Redacts long `"…"` and `` `…` `` segments and, as a backstop, any alphanumeric run longer than [`MAX_QUOTED_LEN`]: keys are such runs.
pub(crate) fn redact_values(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(MAX_REJECTION_LEN));
    let mut rest = msg;
    while let Some(start) = rest.find(['"', '`']) {
        let quote = rest[start..].chars().next().unwrap_or('"');
        push_redacting_long_runs(&mut out, &rest[..start]);
        out.push(quote);
        let after = &rest[start + 1..];
        match closing_quote(after, quote) {
            Some(end) => {
                let inner = &after[..end];
                let n = inner.chars().count();
                if n > MAX_QUOTED_LEN {
                    out.push_str(&format!("<{n} chars redacted>"));
                } else {
                    out.push_str(inner);
                }
                out.push(quote);
                rest = &after[end + 1..];
            }
            None => {
                // Unterminated quote: drop the remainder (it may be the value itself).
                out.push_str("<redacted>");
                rest = "";
            }
        }
    }
    push_redacting_long_runs(&mut out, rest);
    if out.chars().count() > MAX_REJECTION_LEN {
        out = out.chars().take(MAX_REJECTION_LEN).collect::<String>() + "…";
    }
    out
}

/// Byte offset of the closing quote, skipping `\`-escaped characters inside `"…"`.
fn closing_quote(s: &str, quote: char) -> Option<usize> {
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == quote {
            return Some(i);
        }
        if c == '\\' && quote == '"' {
            chars.next();
        }
    }
    None
}

/// Appends `text`, replacing every ASCII alphanumeric run longer than [`MAX_QUOTED_LEN`].
fn push_redacting_long_runs(out: &mut String, text: &str) {
    let mut rest = text;
    while !rest.is_empty() {
        let run = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        if run > MAX_QUOTED_LEN {
            // ASCII run: bytes == chars.
            out.push_str(&format!("<{run} chars redacted>"));
        } else {
            out.push_str(&rest[..run]);
        }
        rest = &rest[run..];
        let gap = rest
            .find(|c: char| c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        out.push_str(&rest[..gap]);
        rest = &rest[gap..];
    }
}

impl CryptoError {
    pub fn code(&self) -> ErrorCode {
        match self {
            CryptoError::InvalidNetwork(_) => ErrorCode::InvalidNetwork,
            CryptoError::NetworkMismatch { .. } | CryptoError::AddressNetworkMismatch { .. } => {
                ErrorCode::NetworkMismatch
            }
            CryptoError::InvalidKey(_) => ErrorCode::InvalidKey,
            CryptoError::SpendingKey => ErrorCode::SpendingKeyRejected,
            CryptoError::InvalidHex { .. } => ErrorCode::InvalidHex,
            CryptoError::InvalidFieldValue { .. } => ErrorCode::InvalidFieldValue,
            CryptoError::InvalidTransaction(_) => ErrorCode::InvalidTransaction,
            CryptoError::InvalidAddress { .. } => ErrorCode::InvalidAddress,
            CryptoError::InvalidAmount { .. } => ErrorCode::InvalidAmount,
            CryptoError::InvalidMemo { .. } => ErrorCode::InvalidMemo,
            CryptoError::InvalidPaymentRequest(_) => ErrorCode::InvalidPaymentRequest,
            CryptoError::AddressGeneration(_) => ErrorCode::AddressGenerationFailed,
            CryptoError::InvalidBlockHeight { .. } => ErrorCode::InvalidFieldValue,
            CryptoError::ScanWorkExceeded { .. } => ErrorCode::LimitExceeded,
            CryptoError::Cancelled => ErrorCode::Timeout,
        }
    }
}

impl From<CryptoError> for AppError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Cancelled => AppError::from_status(StatusCode::SERVICE_UNAVAILABLE),
            e => AppError::bad_request(e.code(), e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_serialize_screaming_snake() {
        let v = serde_json::to_value(ErrorCode::SpendingKeyRejected).unwrap();
        assert_eq!(v, "SPENDING_KEY_REJECTED");
        let v = serde_json::to_value(ErrorCode::InvalidHex).unwrap();
        assert_eq!(v, "INVALID_HEX");
    }

    #[test]
    fn rejection_values_are_redacted() {
        let key = "uviewtest1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let msg = format!(
            "keys[0].key_id: invalid type: string \"{key}\", expected u64 at line 1 column 90"
        );
        let out = redact_values(&msg);
        assert!(!out.contains("uviewtest1"), "{out}");
        assert!(out.contains("chars redacted"), "{out}");
        // Short values and field names stay readable.
        assert_eq!(
            redact_values("unknown field `ufvkk`, expected one of `ufvk`"),
            "unknown field `ufvkk`, expected one of `ufvk`"
        );
        assert_eq!(
            redact_values("bad \"unterminated uview1abc"),
            "bad \"<redacted>"
        );
        assert!(redact_values(&"x".repeat(5_000)).chars().count() <= MAX_REJECTION_LEN + 1);
    }

    #[test]
    fn escaped_quote_does_not_end_a_redacted_value() {
        // serde formats string values with `{:?}`: an inner `"` arrives as `\"`.
        let secret = "s".repeat(40);
        let msg = format!(
            r#"field: invalid type: string "ab\"{secret}", expected u32 at line 1 column 9"#
        );
        let out = redact_values(&msg);
        assert!(!out.contains(&secret), "{out}");
        assert!(out.contains("expected u32"), "{out}");
    }

    #[test]
    fn long_bare_token_outside_quotes_is_redacted() {
        // serde writes unknown variants with `Display`, so an unescaped backtick can unbalance the pairs.
        let key = "uviewtest1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let out = redact_values(&format!(
            "amount_match: unknown variant `a`{key}`, expected `exact` or `at_least`"
        ));
        assert!(!out.contains("uviewtest1"), "{out}");
        assert!(out.contains("expected `exact` or `at_least`"), "{out}");
    }
}
