//! Compact outputs carry only 52 ciphertext bytes: enough for recipient, value and rseed, not the memo (use `/v1/tx/decrypt`).

use std::sync::Arc;

use orchard::note_encryption::{CompactAction, IronwoodDomain, OrchardDomain};
use sapling::note_encryption::{CompactOutputDescription, SaplingDomain};
use zcash_note_encryption::EphemeralKeyBytes;
use zcash_primitives::transaction::components::sapling::zip212_enforcement;
use zcash_protocol::consensus::BlockHeight;
use zip32::Scope;

use super::{
    address::diversifier_index_to_u64,
    batch::{self, CancelToken, KeySet, Owner},
    decode_hex_array,
    keys::ViewingKey,
    CryptoError, KeyScope, NetworkName, Pool,
};

pub const COMPACT_CIPHERTEXT_SIZE: usize = 52;

/// A compact Orchard (or Ironwood) action with its position in the transaction.
#[derive(Clone)]
pub struct CompactOrchardAction {
    pub index: u32,
    pub action: CompactAction,
}

#[derive(Clone)]
pub struct CompactSaplingOutput {
    pub index: u32,
    pub output: CompactOutputDescription,
}

#[derive(Clone)]
pub struct CompactTx {
    /// Opaque transaction identifier echoed back in matches.
    pub txid: String,
    pub block_height: u32,
    pub orchard_actions: Vec<CompactOrchardAction>,
    pub ironwood_actions: Vec<CompactOrchardAction>,
    pub sapling_outputs: Vec<CompactSaplingOutput>,
}

#[derive(Clone)]
pub struct ScanKey {
    pub key_id: String,
    pub key: Arc<ViewingKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactMatch {
    pub txid: String,
    pub block_height: u32,
    pub key_id: String,
    pub pool: Pool,
    pub action_index: u32,
    pub value_zatoshi: u64,
    pub scope: KeyScope,
    /// External scope only; equals the invoice address's `used_index`.
    pub diversifier_index: Option<u64>,
}

/// Fields are hex of the raw protobuf bytes, exactly as in `CompactOrchardAction`.
pub fn parse_orchard_action(
    field: &str,
    index: u32,
    nullifier_hex: &str,
    cmx_hex: &str,
    ephemeral_key_hex: &str,
    ciphertext_hex: &str,
) -> Result<CompactOrchardAction, CryptoError> {
    let nf_bytes = decode_hex_array::<32>(&format!("{field}.nullifier"), nullifier_hex)?;
    let cmx_bytes = decode_hex_array::<32>(&format!("{field}.cmx"), cmx_hex)?;
    let epk = decode_hex_array::<32>(&format!("{field}.ephemeral_key"), ephemeral_key_hex)?;
    let ct = decode_hex_array::<COMPACT_CIPHERTEXT_SIZE>(
        &format!("{field}.ciphertext"),
        ciphertext_hex,
    )?;

    let nullifier =
        Option::from(orchard::note::Nullifier::from_bytes(&nf_bytes)).ok_or_else(|| {
            invalid_value(
                field,
                "nullifier",
                "not a canonical Pallas base field element",
            )
        })?;
    let cmx = Option::from(orchard::note::ExtractedNoteCommitment::from_bytes(
        &cmx_bytes,
    ))
    .ok_or_else(|| invalid_value(field, "cmx", "not a canonical Pallas base field element"))?;

    Ok(CompactOrchardAction {
        index,
        action: CompactAction::from_parts(nullifier, cmx, EphemeralKeyBytes(epk), ct),
    })
}

pub fn parse_sapling_output(
    field: &str,
    index: u32,
    cmu_hex: &str,
    ephemeral_key_hex: &str,
    ciphertext_hex: &str,
) -> Result<CompactSaplingOutput, CryptoError> {
    let cmu_bytes = decode_hex_array::<32>(&format!("{field}.cmu"), cmu_hex)?;
    let epk = decode_hex_array::<32>(&format!("{field}.ephemeral_key"), ephemeral_key_hex)?;
    let ct = decode_hex_array::<COMPACT_CIPHERTEXT_SIZE>(
        &format!("{field}.ciphertext"),
        ciphertext_hex,
    )?;
    let cmu = Option::from(sapling::note::ExtractedNoteCommitment::from_bytes(
        &cmu_bytes,
    ))
    .ok_or_else(|| invalid_value(field, "cmu", "not a canonical Jubjub base field element"))?;
    Ok(CompactSaplingOutput {
        index,
        output: CompactOutputDescription {
            ephemeral_key: EphemeralKeyBytes(epk),
            cmu,
            enc_ciphertext: ct,
        },
    })
}

fn invalid_value(field: &str, sub: &str, reason: &str) -> CryptoError {
    CryptoError::InvalidFieldValue {
        field: format!("{field}.{sub}"),
        reason: reason.into(),
    }
}

/// Number of trial decryptions a scan of `txs` with `keys` performs.
pub fn trial_decryptions_required(keys: &KeySet<'_>, txs: &[CompactTx]) -> u64 {
    let (orchard, sapling) = txs.iter().fold((0u64, 0u64), |(o, s), tx| {
        (
            o + (tx.orchard_actions.len() + tx.ironwood_actions.len()) as u64,
            s + tx.sapling_outputs.len() as u64,
        )
    });
    keys.work(orchard, sapling)
}

/// Runs on the crypto pool; a note is reported once per owning `key_id`, ordered by tx, pool, output, then key order.
pub fn scan(
    network: NetworkName,
    keys: &KeySet<'_>,
    txs: &[CompactTx],
    cancel: &CancelToken,
) -> Result<Vec<CompactMatch>, CryptoError> {
    // (tx index, pool, output index, owner key index) → match
    let mut hits: Vec<((usize, u8, u32, usize), CompactMatch)> = Vec::new();
    let mut emit = |ti: usize,
                    pool: Pool,
                    index: u32,
                    value: u64,
                    owners: &[Owner],
                    d: &dyn Fn(&ViewingKey) -> Option<u64>| {
        let tx = &txs[ti];
        let mut diversifier = batch::PerKey::new();
        for &(ki, scope) in owners {
            let key = &keys.keys[ki];
            hits.push((
                (ti, pool_order(pool), index, ki),
                CompactMatch {
                    txid: tx.txid.clone(),
                    block_height: tx.block_height,
                    key_id: key.key_id.clone(),
                    pool,
                    action_index: index,
                    value_zatoshi: value,
                    scope: scope.into(),
                    diversifier_index: if scope == Scope::External {
                        diversifier.get(&key.key, || d(&key.key))
                    } else {
                        None
                    },
                },
            ));
        }
    };

    // Orchard and Ironwood share keys but not plaintext versions (0x02 vs 0x03), so each gets its own domain.
    if !keys.orchard.is_empty() {
        for (pool, select) in [
            (
                Pool::Orchard,
                (|tx: &CompactTx| &tx.orchard_actions)
                    as fn(&CompactTx) -> &Vec<CompactOrchardAction>,
            ),
            (Pool::Ironwood, |tx: &CompactTx| &tx.ironwood_actions),
        ] {
            let items = collect_items(txs, select);
            let results = match pool {
                Pool::Ironwood => {
                    let outputs: Vec<_> = items
                        .iter()
                        .map(|(_, a)| {
                            (
                                IronwoodDomain::for_compact_action(&a.action),
                                a.action.clone(),
                            )
                        })
                        .collect();
                    strip(batch::compact(&keys.orchard.ivks, &outputs, cancel)?)
                }
                _ => {
                    let outputs: Vec<_> = items
                        .iter()
                        .map(|(_, a)| {
                            (
                                OrchardDomain::for_compact_action(&a.action),
                                a.action.clone(),
                            )
                        })
                        .collect();
                    strip(batch::compact(&keys.orchard.ivks, &outputs, cancel)?)
                }
            };
            for ((ti, a), r) in items.iter().zip(results) {
                if let Some(((value, addr), ivk)) = r {
                    emit(
                        *ti,
                        pool,
                        a.index,
                        value,
                        &keys.orchard.owners[ivk],
                        &|k: &ViewingKey| {
                            k.uivk()
                                .orchard()
                                .as_ref()
                                .and_then(|ivk| ivk.diversifier_index(&addr))
                                .and_then(diversifier_index_to_u64)
                        },
                    );
                }
            }
        }
    }

    if !keys.sapling.is_empty() {
        let params = network.params();
        let items = collect_items(txs, |tx| &tx.sapling_outputs);
        let outputs: Vec<_> = items
            .iter()
            .map(|(ti, o)| {
                // ZIP 212 note plaintext rules depend on the block height.
                let height = BlockHeight::from_u32(txs[*ti].block_height);
                let domain = SaplingDomain::new(zip212_enforcement(&params, height));
                (domain, o.output.clone())
            })
            .collect();
        let results = batch::compact(&keys.sapling.ivks, &outputs, cancel)?;
        for ((ti, o), r) in items.iter().zip(results) {
            if let Some(((note, pa), ivk)) = r {
                emit(
                    *ti,
                    Pool::Sapling,
                    o.index,
                    note.value().inner(),
                    &keys.sapling.owners[ivk],
                    &|k: &ViewingKey| {
                        k.uivk()
                            .sapling()
                            .as_ref()
                            .and_then(|ivk| ivk.decrypt_diversifier(&pa))
                            .and_then(diversifier_index_to_u64)
                    },
                );
            }
        }
    }

    hits.sort_by_key(|(k, _)| *k);
    Ok(hits.into_iter().map(|(_, m)| m).collect())
}

/// Reduces Orchard results to `(value, recipient)` so both domains share one code path.
fn strip(
    results: Vec<Option<((orchard::Note, orchard::Address), usize)>>,
) -> Vec<Option<((u64, orchard::Address), usize)>> {
    results
        .into_iter()
        .map(|r| r.map(|((note, addr), i)| ((note.value().inner(), addr), i)))
        .collect()
}

fn collect_items<'a, T>(
    txs: &'a [CompactTx],
    select: impl Fn(&'a CompactTx) -> &'a Vec<T>,
) -> Vec<(usize, &'a T)> {
    txs.iter()
        .enumerate()
        .flat_map(|(ti, tx)| select(tx).iter().map(move |item| (ti, item)))
        .collect()
}

pub(crate) fn pool_order(p: Pool) -> u8 {
    match p {
        Pool::Orchard => 0,
        Pool::Ironwood => 1,
        Pool::Sapling => 2,
    }
}
