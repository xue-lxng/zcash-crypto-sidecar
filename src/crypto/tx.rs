use std::io::Cursor;

use orchard::note_encryption::{IronwoodDomain, OrchardDomain};
use sapling::note_encryption::{SaplingDomain, Zip212Enforcement};
use serde::{Deserialize, Serialize};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{components::sapling::zip212_enforcement, Transaction};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zip32::Scope;

use super::{
    address::{address_at, diversifier_index_to_u64},
    batch::{self, CancelToken, KeySet, Owner},
    check_scan_work,
    compact::{pool_order, ScanKey},
    keys::ViewingKey,
    memo::{parse_memo, MemoInfo, MemoType},
    CryptoError, KeyScope, NetworkName, Pool,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedNote {
    pub key_id: String,
    pub pool: Pool,
    /// Index of the Orchard/Ironwood action or Sapling output within its bundle.
    pub output_index: u32,
    pub value_zatoshi: u64,
    pub scope: KeyScope,
    /// External notes: the full UA at the recovered index; change notes: the bare receiver.
    pub recipient_address: Option<String>,
    /// Diversifier index of the receiving address (External scope only).
    pub diversifier_index: Option<u64>,
    pub memo: MemoInfo,
}

/// `block_height` picks the branch for pre-v5 transactions; without it the newest known branch is assumed.
pub fn parse_transaction(
    network: NetworkName,
    raw: &[u8],
    block_height: Option<u32>,
) -> Result<Transaction, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidTransaction(
            "transaction is empty".into(),
        ));
    }
    let params = network.params();
    let height = BlockHeight::from_u32(block_height.unwrap_or(u32::MAX));
    let branch = BranchId::for_height(&params, height);

    let mut cursor = Cursor::new(raw);
    let tx = Transaction::read(&mut cursor, branch)
        .map_err(|e| CryptoError::InvalidTransaction(e.to_string()))?;
    let consumed = usize::try_from(cursor.position()).unwrap_or(usize::MAX);
    if consumed != raw.len() {
        return Err(CryptoError::InvalidTransaction(format!(
            "{} trailing bytes after the transaction",
            raw.len().saturating_sub(consumed)
        )));
    }
    Ok(tx)
}

/// Canonical (byte-reversed, as shown by block explorers and RPC) hex txid.
pub fn txid_hex(tx: &Transaction) -> String {
    tx.txid().to_string()
}

/// Number of trial decryptions [`decrypt_transaction`] performs for `tx` with `keys`.
pub fn trial_decryptions_required(keys: &KeySet<'_>, tx: &Transaction) -> u64 {
    let orchard = tx.orchard_bundle().map_or(0, |b| b.actions().len())
        + tx.ironwood_bundle().map_or(0, |b| b.actions().len());
    let sapling = tx
        .sapling_bundle()
        .map_or(0, |b| b.shielded_outputs().len());
    keys.work(orchard as u64, sapling as u64)
}

type RecipientFn<'a> = &'a dyn Fn(&ViewingKey, Scope) -> (Option<String>, Option<u64>);

/// Without `block_height`, Sapling uses post-grace ZIP-212 rules, correct for every transaction mined since 2021.
pub fn decrypt_transaction(
    network: NetworkName,
    block_height: Option<u32>,
    tx: &Transaction,
    keys: &KeySet<'_>,
    cancel: &CancelToken,
) -> Result<Vec<DecryptedNote>, CryptoError> {
    let zip212 = match block_height {
        Some(h) => zip212_enforcement(&network.params(), BlockHeight::from_u32(h)),
        None => Zip212Enforcement::On,
    };
    let mut notes: Vec<((usize, u8, u32), DecryptedNote)> = Vec::new();
    let mut emit = |pool: Pool,
                    idx: usize,
                    value: u64,
                    memo: &[u8; 512],
                    owners: &[Owner],
                    recipient: RecipientFn<'_>| {
        // All owners of one IVK share its scope; the recipient depends only on the key.
        let mut recipients = batch::PerKey::new();
        let memo = parse_memo(memo);
        for &(ki, scope) in owners {
            let sk = &keys.keys[ki];
            let (recipient_address, diversifier_index) =
                recipients.get(&sk.key, || recipient(&sk.key, scope));
            notes.push((
                (ki, pool_order(pool), idx as u32),
                DecryptedNote {
                    key_id: sk.key_id.clone(),
                    pool,
                    output_index: idx as u32,
                    value_zatoshi: value,
                    scope: scope.into(),
                    recipient_address,
                    diversifier_index,
                    memo: memo.clone(),
                },
            ));
        }
    };

    if !keys.orchard.is_empty() {
        // Orchard (plaintext v2) and Ironwood (v3) share keys; each is decrypted in its own domain.
        if let Some(bundle) = tx.orchard_bundle() {
            let outputs: Vec<_> = bundle
                .actions()
                .iter()
                .map(|a| (OrchardDomain::for_action(a), a.clone()))
                .collect();
            let results = batch::full(&keys.orchard.ivks, &outputs, cancel)?;
            for (idx, r) in results.into_iter().enumerate() {
                if let Some(((note, addr, memo), ivk)) = r {
                    let owners = &keys.orchard.owners[ivk];
                    let value = note.value().inner();
                    emit(Pool::Orchard, idx, value, &memo, owners, &|k, s| {
                        orchard_recipient(k, s, &addr)
                    });
                }
            }
        }
        if let Some(bundle) = tx.ironwood_bundle() {
            let outputs: Vec<_> = bundle
                .actions()
                .iter()
                .map(|a| (IronwoodDomain::for_action(a), a.clone()))
                .collect();
            let results = batch::full(&keys.orchard.ivks, &outputs, cancel)?;
            for (idx, r) in results.into_iter().enumerate() {
                if let Some(((note, addr, memo), ivk)) = r {
                    let owners = &keys.orchard.owners[ivk];
                    let value = note.value().inner();
                    emit(Pool::Ironwood, idx, value, &memo, owners, &|k, s| {
                        orchard_recipient(k, s, &addr)
                    });
                }
            }
        }
    }

    if !keys.sapling.is_empty() {
        if let Some(bundle) = tx.sapling_bundle() {
            let outputs: Vec<_> = bundle
                .shielded_outputs()
                .iter()
                .map(|o| (SaplingDomain::new(zip212), o.clone()))
                .collect();
            let results = batch::full(&keys.sapling.ivks, &outputs, cancel)?;
            for (idx, r) in results.into_iter().enumerate() {
                if let Some(((note, pa, memo), ivk)) = r {
                    let owners = &keys.sapling.owners[ivk];
                    let value = note.value().inner();
                    emit(Pool::Sapling, idx, value, &memo, owners, &|k, s| {
                        sapling_recipient(k, s, &pa)
                    });
                }
            }
        }
    }

    notes.sort_by_key(|(k, _)| *k);
    Ok(notes.into_iter().map(|(_, n)| n).collect())
}

fn orchard_recipient(
    key: &ViewingKey,
    scope: Scope,
    addr: &orchard::Address,
) -> (Option<String>, Option<u64>) {
    let params = key.network().params();
    let bare = || {
        UnifiedAddress::from_receivers(Some(*addr), None, None, None, None)
            .map(|ua| ua.encode(&params))
    };
    if scope == Scope::External {
        if let Some(j) = key
            .uivk()
            .orchard()
            .as_ref()
            .and_then(|ivk| ivk.diversifier_index(addr))
        {
            let full = address_at(key, j).or_else(bare);
            return (full, diversifier_index_to_u64(j));
        }
    }
    (bare(), None)
}

fn sapling_recipient(
    key: &ViewingKey,
    scope: Scope,
    pa: &sapling::PaymentAddress,
) -> (Option<String>, Option<u64>) {
    let params = key.network().params();
    let bare = || Some(zcash_keys::encoding::encode_payment_address_p(&params, pa));
    if scope == Scope::External {
        if let Some(j) = key
            .uivk()
            .sapling()
            .as_ref()
            .and_then(|ivk| ivk.decrypt_diversifier(pa))
        {
            let full = address_at(key, j).or_else(bare);
            return (full, diversifier_index_to_u64(j));
        }
    }
    (bare(), None)
}

/// How the decrypted amount is compared with the expected amount.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmountMatch {
    /// The sum must equal the expected amount exactly.
    #[default]
    Exact,
    /// The sum must be at least the expected amount (overpayment accepted).
    AtLeast,
}

/// Where the raw transaction bytes handed to [`verify_disclosure`] came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxSource {
    /// May be a valid transaction that was never mined (proofs, signatures and inclusion are not checked), so `verified` stays `false`.
    #[default]
    Payer,
    /// Fetched from the caller's own node by `expected_txid`; the txid commits to the ciphertexts, so a match proves payment.
    Node,
}

/// What the payer claims about a transaction.
#[derive(Debug, Clone)]
pub struct DisclosureClaim {
    pub expected_txid: String,
    pub expected_amount_zatoshi: u64,
    pub expected_memo_utf8: Option<String>,
    pub amount_match: AmountMatch,
    pub tx_source: TxSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MismatchReason {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct DisclosureReport {
    /// `cryptographic_match` and the bytes came from the caller's own node.
    pub verified: bool,
    /// The bytes hash to the expected txid and decrypt to the claimed payment.
    pub cryptographic_match: bool,
    /// Canonical txid of the supplied transaction (`None` if it did not parse).
    pub txid: Option<String>,
    /// Sum of External-scope notes that satisfy the memo expectation.
    pub matched_amount_zatoshi: u64,
    pub reasons: Vec<MismatchReason>,
    pub notes: Vec<DecryptedNote>,
}

/// Only External notes count. Returns `Err` only for `ScanWorkExceeded` (checked up front) and `Cancelled`; anything else is a reason in the report.
pub fn verify_disclosure(
    network: NetworkName,
    raw: &[u8],
    block_height: Option<u32>,
    key: ScanKey,
    claim: &DisclosureClaim,
    max_work: u64,
    cancel: &CancelToken,
) -> Result<DisclosureReport, CryptoError> {
    let tx = match parse_transaction(network, raw, block_height) {
        Ok(tx) => tx,
        Err(e) => {
            return Ok(DisclosureReport {
                verified: false,
                cryptographic_match: false,
                txid: None,
                matched_amount_zatoshi: 0,
                reasons: vec![MismatchReason {
                    code: "TX_PARSE_FAILED",
                    message: e.to_string(),
                }],
                notes: vec![],
            })
        }
    };
    let keys = [key];
    let keys = KeySet::new(&keys);
    check_scan_work(trial_decryptions_required(&keys, &tx), max_work)?;

    let txid = txid_hex(&tx);
    let mut reasons = Vec::new();
    if !txid.eq_ignore_ascii_case(claim.expected_txid.trim()) {
        reasons.push(MismatchReason {
            code: "TXID_MISMATCH",
            message: format!(
                "transaction hashes to {txid}, expected {}",
                claim.expected_txid.trim()
            ),
        });
    }

    let notes = decrypt_transaction(network, block_height, &tx, &keys, cancel)?;
    let external: Vec<&DecryptedNote> = notes
        .iter()
        .filter(|n| n.scope == KeyScope::External)
        .collect();
    let memo_ok = |n: &&&DecryptedNote| match &claim.expected_memo_utf8 {
        None => true,
        Some(m) => n.memo.memo_type == MemoType::Text && n.memo.memo_utf8.as_deref() == Some(m),
    };
    let matching: Vec<&&DecryptedNote> = external.iter().filter(memo_ok).collect();
    let matched: u64 = matching
        .iter()
        .fold(0u64, |acc, n| acc.saturating_add(n.value_zatoshi));

    if external.is_empty() {
        reasons.push(MismatchReason {
            code: "NO_NOTES_FOR_KEY",
            message: "no output of this transaction is addressed to the supplied key".into(),
        });
    } else {
        if claim.expected_memo_utf8.is_some() && matching.is_empty() {
            reasons.push(MismatchReason {
                code: "MEMO_MISMATCH",
                message: "no note addressed to the key carries the expected memo".into(),
            });
        }
        let amount_ok = match claim.amount_match {
            AmountMatch::Exact => matched == claim.expected_amount_zatoshi,
            AmountMatch::AtLeast => matched >= claim.expected_amount_zatoshi,
        };
        if !amount_ok && !matching.is_empty() {
            reasons.push(MismatchReason {
                code: "AMOUNT_MISMATCH",
                message: format!(
                    "received {matched} zatoshi, expected {} {}",
                    match claim.amount_match {
                        AmountMatch::Exact => "exactly",
                        AmountMatch::AtLeast => "at least",
                    },
                    claim.expected_amount_zatoshi
                ),
            });
        }
    }

    let cryptographic_match = reasons.is_empty();
    if cryptographic_match && claim.tx_source == TxSource::Payer {
        reasons.push(MismatchReason {
            code: "TX_NOT_FROM_NODE",
            message: "the transaction matches the claim, but its bytes were supplied by the \
                      payer and its inclusion in the chain is not proven; fetch it from your \
                      own node by expected_txid and resubmit with tx_source \"node\""
                .into(),
        });
    }

    Ok(DisclosureReport {
        verified: cryptographic_match && claim.tx_source == TxSource::Node,
        cryptographic_match,
        txid: Some(txid),
        matched_amount_zatoshi: matched,
        reasons,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_garbage() {
        assert!(matches!(
            parse_transaction(NetworkName::Testnet, &[], None),
            Err(CryptoError::InvalidTransaction(_))
        ));
        assert!(matches!(
            parse_transaction(NetworkName::Testnet, &[0xde, 0xad, 0xbe, 0xef], Some(1)),
            Err(CryptoError::InvalidTransaction(_))
        ));
    }
}
