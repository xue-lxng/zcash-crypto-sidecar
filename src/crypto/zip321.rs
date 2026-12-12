use zcash_address::{ConversionError, ZcashAddress};
use zcash_protocol::{memo::MemoBytes, value::Zatoshis};
use zip321::{Payment, TransactionRequest};

use super::{network_type_name, CryptoError, NetworkName};

/// ZIP 321 allows up to 9999; wallets handle far fewer.
pub const MAX_PAYMENTS: usize = 100;
/// Maximum length of a payment `label` / `message`, in bytes (before URI encoding).
pub const MAX_TEXT_LEN: usize = 512;

#[derive(Debug, Clone, Default)]
pub struct PaymentInput {
    pub address: String,
    pub amount_zatoshi: u64,
    pub memo_utf8: Option<String>,
    pub label: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltRequest {
    pub uri: String,
    pub total_zatoshi: u64,
}

/// Validates the payments against `network` and builds a ZIP-321 `zcash:` URI.
pub fn build_payment_uri(
    network: NetworkName,
    payments: &[PaymentInput],
) -> Result<BuiltRequest, CryptoError> {
    if payments.is_empty() {
        return Err(CryptoError::InvalidPaymentRequest(
            "at least one payment is required".into(),
        ));
    }
    if payments.len() > MAX_PAYMENTS {
        return Err(CryptoError::InvalidPaymentRequest(format!(
            "at most {MAX_PAYMENTS} payments are supported"
        )));
    }

    let params = network.params();
    let mut built = Vec::with_capacity(payments.len());
    let mut total = Zatoshis::ZERO;

    for (i, p) in payments.iter().enumerate() {
        let field = format!("payments[{i}]");
        let addr_field = format!("{field}.address");

        let addr = ZcashAddress::try_from_encoded(p.address.trim()).map_err(|e| {
            CryptoError::InvalidAddress {
                field: addr_field.clone(),
                reason: e.to_string(),
            }
        })?;
        // Also rejects address kinds unusable on this network.
        if let Err(e) = zcash_keys::address::Address::try_from_zcash_address(&params, addr.clone())
        {
            return Err(match e {
                ConversionError::IncorrectNetwork { expected, actual } => {
                    CryptoError::AddressNetworkMismatch {
                        field: addr_field,
                        expected: network_type_name(expected),
                        actual: network_type_name(actual),
                    }
                }
                other => CryptoError::InvalidAddress {
                    field: addr_field,
                    reason: other.to_string(),
                },
            });
        }
        if addr.is_sprout() {
            return Err(CryptoError::InvalidAddress {
                field: addr_field,
                reason: "Sprout addresses are not supported".into(),
            });
        }

        let amount_field = format!("{field}.amount_zatoshi");
        if p.amount_zatoshi == 0 {
            return Err(CryptoError::InvalidAmount {
                field: amount_field,
                reason: "amount must be greater than zero".into(),
            });
        }
        let amount =
            Zatoshis::from_u64(p.amount_zatoshi).map_err(|_| CryptoError::InvalidAmount {
                field: amount_field.clone(),
                reason: "amount exceeds MAX_MONEY (21,000,000 ZEC)".into(),
            })?;
        total = (total + amount).ok_or_else(|| CryptoError::InvalidAmount {
            field: amount_field,
            reason: "total of all payments exceeds MAX_MONEY".into(),
        })?;

        let memo_field = format!("{field}.memo_utf8");
        let memo = match &p.memo_utf8 {
            None => None,
            Some(m) if m.is_empty() => {
                return Err(CryptoError::InvalidMemo {
                    field: memo_field,
                    reason: "memo must not be empty; omit the field for no memo".into(),
                })
            }
            Some(m) => {
                if !addr.can_receive_memo() {
                    return Err(CryptoError::InvalidMemo {
                        field: memo_field,
                        reason: "transparent-only recipients cannot receive memos".into(),
                    });
                }
                Some(
                    MemoBytes::from_bytes(m.as_bytes()).map_err(|_| CryptoError::InvalidMemo {
                        field: memo_field,
                        reason: format!("memo is {} bytes; the maximum is 512", m.len()),
                    })?,
                )
            }
        };

        for (name, value) in [("label", &p.label), ("message", &p.message)] {
            if value.as_ref().is_some_and(|v| v.len() > MAX_TEXT_LEN) {
                return Err(CryptoError::InvalidPaymentRequest(format!(
                    "{field}.{name} is longer than {MAX_TEXT_LEN} bytes"
                )));
            }
        }

        let payment = Payment::new(
            addr,
            Some(amount),
            memo,
            p.label.clone(),
            p.message.clone(),
            vec![],
        )
        .map_err(|e| CryptoError::InvalidPaymentRequest(format!("{field}: {e}")))?;
        built.push(payment);
    }

    let request = TransactionRequest::new(built)
        .map_err(|e| CryptoError::InvalidPaymentRequest(e.to_string()))?;
    Ok(BuiltRequest {
        uri: request.to_uri(),
        total_zatoshi: total.into_u64(),
    })
}
