//! Crypto never runs on the async runtime: light jobs use the blocking pool, heavy jobs the crypto pool, each behind its own semaphore.

use std::{collections::HashSet, sync::Arc};

use axum::{extract::State, Json};

use super::{dto::*, ApiJson, AppState};
use crate::{
    crypto::{
        address,
        batch::{CancelToken, KeySet},
        check_block_height, check_scan_work,
        compact::{self, CompactTx, ScanKey},
        decode_hex, decode_hex_array,
        keys::{KeyCache, KeyKind},
        tx::{self, DisclosureClaim},
        zip321::{self, PaymentInput},
        CryptoError, NetworkName,
    },
    error::{AppError, ErrorCode, ErrorDetail},
};

const MAX_KEY_ID_LEN: usize = 128;

/// Runs a light job on the blocking pool once a light permit is available.
async fn run_light<T, F>(state: &AppState, f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
{
    let permit = state
        .light_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| AppError::internal("crypto worker pool is closed"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| AppError::internal(format!("crypto task failed: {e}")))?
}

/// The job gets a [`CancelToken`] that fires when this future drops (timeout, client gone) and must check it regularly.
async fn run_heavy<T, F>(state: &AppState, f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&CancelToken) -> Result<T, AppError> + Send + 'static,
{
    let cancel = CancelToken::new();
    let _cancel_on_drop = cancel.cancel_on_drop();
    let permit = state
        .heavy_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| AppError::internal("crypto worker pool is closed"))?;
    let pool = Arc::clone(&state.crypto_pool);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // The request may have been abandoned while it waited for the blocking pool.
        cancel.check()?;
        pool.install(|| f(&cancel))
    })
    .await
    .map_err(|e| AppError::internal(format!("crypto task failed: {e}")))?
}

fn network(s: &str) -> Result<NetworkName, AppError> {
    Ok(NetworkName::parse(s)?)
}

/// Validates key entries (count, ids) before any expensive work.
fn check_key_entries(state: &AppState, keys: &[KeyEntry]) -> Result<(), AppError> {
    if keys.is_empty() {
        return Err(AppError::bad_request(
            ErrorCode::InvalidRequest,
            "keys: at least one key is required",
        ));
    }
    if keys.len() > state.config.max_keys_per_request {
        return Err(AppError::bad_request(
            ErrorCode::LimitExceeded,
            format!(
                "keys: {} keys supplied, MAX_KEYS_PER_REQUEST is {}",
                keys.len(),
                state.config.max_keys_per_request
            ),
        ));
    }
    let mut seen = HashSet::with_capacity(keys.len());
    for (i, k) in keys.iter().enumerate() {
        if k.key_id.is_empty() || k.key_id.len() > MAX_KEY_ID_LEN {
            return Err(AppError::bad_request(
                ErrorCode::InvalidRequest,
                format!("keys[{i}].key_id must be 1..={MAX_KEY_ID_LEN} bytes"),
            ));
        }
        if !seen.insert(k.key_id.as_str()) {
            return Err(AppError::bad_request(
                ErrorCode::InvalidRequest,
                format!("keys[{i}].key_id {:?} is duplicated", k.key_id),
            ));
        }
    }
    Ok(())
}

/// Resolves key entries through the cache (call from a blocking thread).
fn resolve_keys(
    cache: &KeyCache,
    network: NetworkName,
    keys: &[KeyEntry],
    cancel: &CancelToken,
) -> Result<Vec<ScanKey>, AppError> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| {
            cancel.check()?;
            cache
                .get_or_parse(network, &k.ufvk, KeyKind::Ufvk)
                .map(|key| ScanKey {
                    key_id: k.key_id.clone(),
                    key,
                })
                .map_err(|e| {
                    AppError::bad_request(
                        e.code(),
                        format!("keys[{i}] (key_id {:?}): {e}", k.key_id),
                    )
                })
        })
        .collect()
}

pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
    })
}

pub async fn not_found() -> AppError {
    AppError::from_status(axum::http::StatusCode::NOT_FOUND)
}

/// `200` with `valid: false` for unusable keys (spending key, wrong network, garbage); `400` for malformed requests.
pub async fn validate_key(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<ValidateKeyRequest>,
) -> Result<Json<ValidateKeyResponse>, AppError> {
    let net = network(&req.network)?;
    let cache = state.keys.clone();
    let result = run_light(&state, move || {
        Ok(cache.get_or_parse(net, &req.ufvk, KeyKind::Ufvk))
    })
    .await?;

    Ok(Json(match result {
        Ok(key) => ValidateKeyResponse {
            valid: true,
            network: net.as_str(),
            key_type: Some(key.kind()),
            pools: Some(key.pools()),
            error: None,
        },
        Err(e) => ValidateKeyResponse {
            valid: false,
            network: net.as_str(),
            key_type: None,
            pools: None,
            error: Some(ErrorDetail {
                code: e.code(),
                message: e.to_string().into(),
            }),
        },
    }))
}

pub async fn derive_address(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<DeriveAddressRequest>,
) -> Result<Json<DeriveAddressResponse>, AppError> {
    let net = network(&req.network)?;
    let cache = state.keys.clone();
    let derived = run_light(&state, move || {
        let key = cache.get_or_parse(net, &req.ufvk, KeyKind::Ufvk)?;
        Ok(address::derive_address(&key, req.diversifier_index)?)
    })
    .await?;
    Ok(Json(DeriveAddressResponse {
        unified_address: derived.unified_address,
        requested_index: derived.requested_index,
        used_index: derived.used_index,
        receivers: derived.receivers,
    }))
}

fn parse_compact_txs(
    network: NetworkName,
    txs: Vec<CompactTxDto>,
) -> Result<Vec<CompactTx>, CryptoError> {
    txs.into_iter()
        .enumerate()
        .map(|(ti, t)| {
            check_block_height(
                network,
                &format!("transactions[{ti}].block_height"),
                t.block_height,
            )?;
            let orchard = |field: &str, list: Vec<CompactOrchardActionDto>| {
                list.into_iter()
                    .enumerate()
                    .map(|(ai, a)| {
                        compact::parse_orchard_action(
                            &format!("transactions[{ti}].{field}[{ai}]"),
                            a.index,
                            &a.nullifier,
                            &a.cmx,
                            &a.ephemeral_key,
                            &a.ciphertext,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            let sapling_outputs = t
                .sapling_outputs
                .into_iter()
                .enumerate()
                .map(|(oi, o)| {
                    compact::parse_sapling_output(
                        &format!("transactions[{ti}].sapling_outputs[{oi}]"),
                        o.index,
                        &o.cmu,
                        &o.ephemeral_key,
                        &o.ciphertext,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CompactTx {
                txid: t.txid,
                block_height: t.block_height,
                orchard_actions: orchard("orchard_actions", t.orchard_actions)?,
                ironwood_actions: orchard("ironwood_actions", t.ironwood_actions)?,
                sapling_outputs,
            })
        })
        .collect()
}

pub async fn compact_scan(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<CompactScanRequest>,
) -> Result<Json<CompactScanResponse>, AppError> {
    let net = network(&req.network)?;
    check_key_entries(&state, &req.keys)?;
    let cache = state.keys.clone();
    let max_work = state.config.max_scan_work;

    let matches = run_heavy(&state, move |cancel| {
        let txs = parse_compact_txs(net, req.transactions)?;
        let keys = resolve_keys(&cache, net, &req.keys, cancel)?;
        let set = KeySet::new(&keys);
        let work = compact::trial_decryptions_required(&set, &txs);
        check_scan_work(work, max_work)?;
        tracing::info!(
            keys = keys.len(),
            transactions = txs.len(),
            work,
            "compact scan"
        );
        Ok(compact::scan(net, &set, &txs, cancel)?)
    })
    .await?;

    Ok(Json(CompactScanResponse {
        matches: matches
            .into_iter()
            .map(|m| CompactMatchDto {
                txid: m.txid,
                block_height: m.block_height,
                key_id: m.key_id,
                pool: m.pool,
                action_index: m.action_index,
                value_zatoshi: m.value_zatoshi,
                scope: m.scope,
                diversifier_index: m.diversifier_index,
            })
            .collect(),
    }))
}

pub async fn tx_decrypt(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<TxDecryptRequest>,
) -> Result<Json<TxDecryptResponse>, AppError> {
    let net = network(&req.network)?;
    check_key_entries(&state, &req.keys)?;
    if let Some(h) = req.block_height {
        check_block_height(net, "block_height", h)?;
    }
    let raw = decode_hex("raw_tx_hex", &req.raw_tx_hex)?;
    let cache = state.keys.clone();
    let max_work = state.config.max_scan_work;

    let (txid, notes) = run_heavy(&state, move |cancel| {
        let tx = tx::parse_transaction(net, &raw, req.block_height)?;
        let keys = resolve_keys(&cache, net, &req.keys, cancel)?;
        let set = KeySet::new(&keys);
        let work = tx::trial_decryptions_required(&set, &tx);
        check_scan_work(work, max_work)?;
        let notes = tx::decrypt_transaction(net, req.block_height, &tx, &set, cancel)?;
        Ok((tx::txid_hex(&tx), notes))
    })
    .await?;

    Ok(Json(TxDecryptResponse {
        txid,
        notes: notes.into_iter().map(NoteDto::from).collect(),
    }))
}

pub async fn verify_disclosure(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<VerifyDisclosureRequest>,
) -> Result<Json<VerifyDisclosureResponse>, AppError> {
    let net = network(&req.network)?;
    let (encoded_key, kind) = match (req.ufvk, req.uivk) {
        (Some(k), None) => (k, KeyKind::Ufvk),
        (None, Some(k)) => (k, KeyKind::Uivk),
        _ => {
            return Err(AppError::bad_request(
                ErrorCode::InvalidRequest,
                "exactly one of `ufvk` or `uivk` must be supplied",
            ))
        }
    };
    decode_hex_array::<32>("expected_txid", &req.expected_txid)?;
    if let Some(h) = req.block_height {
        check_block_height(net, "block_height", h)?;
    }
    let raw = decode_hex("raw_tx_hex", &req.raw_tx_hex)?;
    let claim = DisclosureClaim {
        expected_txid: req.expected_txid.trim().to_ascii_lowercase(),
        expected_amount_zatoshi: req.expected_amount_zatoshi,
        expected_memo_utf8: req.expected_memo_utf8,
        amount_match: req.amount_match,
        tx_source: req.tx_source,
    };
    let cache = state.keys.clone();
    let block_height = req.block_height;
    let max_work = state.config.max_scan_work;

    let (report, key_type, claim) = run_heavy(&state, move |cancel| {
        let key = cache.get_or_parse(net, &encoded_key, kind)?;
        let scan_key = ScanKey {
            key_id: "disclosure".into(),
            key: Arc::clone(&key),
        };
        let report =
            tx::verify_disclosure(net, &raw, block_height, scan_key, &claim, max_work, cancel)?;
        Ok((report, key.kind(), claim))
    })
    .await?;

    Ok(Json(VerifyDisclosureResponse {
        verified: report.verified,
        cryptographic_match: report.cryptographic_match,
        tx_source: claim.tx_source,
        txid: report.txid,
        expected_txid: claim.expected_txid,
        key_type,
        matched_amount_zatoshi: report.matched_amount_zatoshi,
        reasons: report.reasons,
        notes: report.notes.into_iter().map(NoteDto::from).collect(),
    }))
}

pub async fn zip321_build(
    ApiJson(req): ApiJson<Zip321BuildRequest>,
) -> Result<Json<Zip321BuildResponse>, AppError> {
    let net = network(&req.network)?;
    let payments: Vec<PaymentInput> = req
        .payments
        .into_iter()
        .map(|p| PaymentInput {
            address: p.address,
            amount_zatoshi: p.amount_zatoshi,
            memo_utf8: p.memo_utf8,
            label: p.label,
            message: p.message,
        })
        .collect();
    let built = zip321::build_payment_uri(net, &payments)?;
    Ok(Json(Zip321BuildResponse {
        uri: built.uri,
        total_zatoshi: built.total_zatoshi,
    }))
}
