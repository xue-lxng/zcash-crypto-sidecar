//! Requests use `deny_unknown_fields` so typos like `raw_tx` fail with `400 INVALID_REQUEST`.

use serde::{Deserialize, Serialize};

use crate::{
    crypto::{
        keys::{KeyKind, Pools},
        memo::MemoType,
        tx::{AmountMatch, DecryptedNote, MismatchReason, TxSource},
        KeyScope, Pool,
    },
    error::ErrorDetail,
};

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateKeyRequest {
    pub network: String,
    pub ufvk: String,
}

#[derive(Debug, Serialize)]
pub struct ValidateKeyResponse {
    pub valid: bool,
    pub network: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type: Option<KeyKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pools: Option<Pools>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail<'static>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    pub key_id: String,
    pub ufvk: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeriveAddressRequest {
    pub network: String,
    pub ufvk: String,
    pub diversifier_index: u64,
}

#[derive(Debug, Serialize)]
pub struct DeriveAddressResponse {
    pub unified_address: String,
    pub requested_index: u64,
    pub used_index: u64,
    pub receivers: Vec<&'static str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactScanRequest {
    pub network: String,
    pub keys: Vec<KeyEntry>,
    pub transactions: Vec<CompactTxDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactTxDto {
    pub txid: String,
    pub block_height: u32,
    #[serde(default)]
    pub orchard_actions: Vec<CompactOrchardActionDto>,
    /// NU6.3 Ironwood actions (`CompactTx.ironwood_actions`, proto tag 9).
    #[serde(default)]
    pub ironwood_actions: Vec<CompactOrchardActionDto>,
    #[serde(default)]
    pub sapling_outputs: Vec<CompactSaplingOutputDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactOrchardActionDto {
    pub index: u32,
    pub nullifier: String,
    pub cmx: String,
    pub ephemeral_key: String,
    pub ciphertext: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactSaplingOutputDto {
    pub index: u32,
    pub cmu: String,
    pub ephemeral_key: String,
    pub ciphertext: String,
}

#[derive(Debug, Serialize)]
pub struct CompactScanResponse {
    pub matches: Vec<CompactMatchDto>,
}

#[derive(Debug, Serialize)]
pub struct CompactMatchDto {
    pub txid: String,
    pub block_height: u32,
    pub key_id: String,
    pub pool: Pool,
    pub action_index: u32,
    pub value_zatoshi: u64,
    pub scope: KeyScope,
    /// Diversifier index of the receiving address (External scope only).
    pub diversifier_index: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxDecryptRequest {
    pub network: String,
    /// Mined or expected height; selects ZIP-212 rules for Sapling and the branch for pre-v5 transactions.
    pub block_height: Option<u32>,
    pub raw_tx_hex: String,
    pub keys: Vec<KeyEntry>,
}

#[derive(Debug, Serialize)]
pub struct TxDecryptResponse {
    pub txid: String,
    pub notes: Vec<NoteDto>,
}

#[derive(Debug, Serialize)]
pub struct NoteDto {
    pub key_id: String,
    pub pool: Pool,
    pub output_index: u32,
    pub value_zatoshi: u64,
    pub scope: KeyScope,
    pub recipient_address: Option<String>,
    pub diversifier_index: Option<u64>,
    pub memo_type: MemoType,
    pub memo_utf8: Option<String>,
    pub memo_hex: String,
}

impl From<DecryptedNote> for NoteDto {
    fn from(n: DecryptedNote) -> Self {
        Self {
            key_id: n.key_id,
            pool: n.pool,
            output_index: n.output_index,
            value_zatoshi: n.value_zatoshi,
            scope: n.scope,
            recipient_address: n.recipient_address,
            diversifier_index: n.diversifier_index,
            memo_type: n.memo.memo_type,
            memo_utf8: n.memo.memo_utf8,
            memo_hex: n.memo.memo_hex,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyDisclosureRequest {
    pub network: String,
    pub raw_tx_hex: String,
    pub expected_txid: String,
    /// Exactly one of `ufvk` / `uivk` must be supplied.
    pub ufvk: Option<String>,
    pub uivk: Option<String>,
    pub expected_amount_zatoshi: u64,
    pub expected_memo_utf8: Option<String>,
    pub block_height: Option<u32>,
    #[serde(default)]
    pub amount_match: AmountMatch,
    /// `payer` (default, untrusted) or `node` (from the caller's own node); only `node` can be `verified`.
    #[serde(default)]
    pub tx_source: TxSource,
}

#[derive(Debug, Serialize)]
pub struct VerifyDisclosureResponse {
    /// The payment is proven: `cryptographic_match` and `tx_source` is `node`.
    pub verified: bool,
    /// Hashes to `expected_txid` and decrypts to the claim, but does NOT prove the transaction was mined.
    pub cryptographic_match: bool,
    pub tx_source: TxSource,
    pub txid: Option<String>,
    pub expected_txid: String,
    pub key_type: KeyKind,
    pub matched_amount_zatoshi: u64,
    pub reasons: Vec<MismatchReason>,
    pub notes: Vec<NoteDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zip321BuildRequest {
    pub network: String,
    pub payments: Vec<PaymentDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentDto {
    pub address: String,
    pub amount_zatoshi: u64,
    pub memo_utf8: Option<String>,
    pub label: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Zip321BuildResponse {
    pub uri: String,
    pub total_zatoshi: u64,
}
