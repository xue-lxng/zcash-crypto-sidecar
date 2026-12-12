//! ZIP 212 for Sapling: only lead byte 0x01 before Canopy, 0x01 or 0x02 for 32 256 blocks, then only 0x02.

mod common;

use axum::http::StatusCode;
use common::{http::*, *};
use rstest::rstest;
use serde_json::json;
use zcash_crypto_sidecar::crypto::{
    batch::{CancelToken, KeySet},
    compact, tx, Pool,
};
use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

/// ZIP 212: "the grace period is 32256 blocks".
const GRACE_PERIOD: u32 = 32_256;

fn canopy() -> u32 {
    NETWORK
        .activation_height(NetworkUpgrade::Canopy)
        .unwrap()
        .into()
}

/// Sapling output 0: pre-ZIP-212 note (0x01); output 1: ZIP-212 note (0x02).
fn legacy_and_current_notes() -> BuiltTx {
    let (ua, _) = external_ua(MERCHANT_SEED, 0);
    let pa = *ua.sapling().unwrap();
    build_tx(
        &[
            OutputSpec {
                to: Recipient::SaplingPreZip212(pa),
                value: 1,
                memo: memo_bytes("legacy"),
            },
            OutputSpec {
                to: Recipient::Sapling(pa),
                value: 2,
                memo: memo_bytes("current"),
            },
        ],
        31,
    )
}

/// Expected visible Sapling outputs (by value: 1 = 0x01 note, 2 = 0x02 note).
#[rstest]
#[case::before_canopy(canopy() - 1, &[1])]
#[case::canopy_starts_grace(canopy(), &[1, 2])]
#[case::last_grace_block(canopy() + GRACE_PERIOD - 1, &[1, 2])]
#[case::grace_over(canopy() + GRACE_PERIOD, &[2])]
fn sapling_lead_byte_rules_follow_block_height(#[case] height: u32, #[case] visible: &[u64]) {
    let built = legacy_and_current_notes();
    let keys = [scan_key("m", MERCHANT_SEED)];
    let set = KeySet::new(&keys);

    let mut ctx = built.to_compact_tx();
    ctx.block_height = height;
    let found: Vec<u64> = compact::scan(TESTNET, &set, &[ctx], &CancelToken::new())
        .unwrap()
        .iter()
        .map(|m| m.value_zatoshi)
        .collect();
    assert_eq!(found, visible, "compact scan at {height}");

    let tx = tx::parse_transaction(TESTNET, &built.raw, Some(height)).unwrap();
    let notes =
        tx::decrypt_transaction(TESTNET, Some(height), &tx, &set, &CancelToken::new()).unwrap();
    let found: Vec<u64> = notes
        .iter()
        .filter(|n| n.pool == Pool::Sapling)
        .map(|n| n.value_zatoshi)
        .collect();
    assert_eq!(found, visible, "full decryption at {height}");
}

/// Without a height the service assumes post-grace rules (correct since 2021).
#[test]
fn missing_height_applies_post_grace_rules() {
    let built = legacy_and_current_notes();
    let keys = [scan_key("m", MERCHANT_SEED)];
    let tx = tx::parse_transaction(TESTNET, &built.raw, None).unwrap();
    let notes =
        tx::decrypt_transaction(TESTNET, None, &tx, &KeySet::new(&keys), &CancelToken::new())
            .unwrap();
    let found: Vec<u64> = notes.iter().map(|n| n.value_zatoshi).collect();
    assert_eq!(found, [2]);
}

/// HTTP passes each compact transaction's height and the request's `block_height` to the ZIP 212 rules.
#[rstest]
#[case::grace(canopy() + 10, 2)]
#[case::after_grace(canopy() + GRACE_PERIOD, 1)]
#[tokio::test]
async fn http_endpoints_apply_height_dependent_rules(#[case] height: u32, #[case] notes: usize) {
    let built = legacy_and_current_notes();
    let keys = json!([{"key_id": "m", "ufvk": ufvk_str(MERCHANT_SEED)}]);
    let app = app();

    let mut ctx = built.compact_json();
    ctx["block_height"] = json!(height);
    let res = post(
        &app,
        "/v1/compact/scan",
        json!({"network": "testnet", "keys": keys, "transactions": [ctx]}),
    )
    .await;
    assert_eq!(res.assert_ok()["matches"].as_array().unwrap().len(), notes);

    let res = post(
        &app,
        "/v1/tx/decrypt",
        json!({"network": "testnet", "keys": keys, "raw_tx_hex": built.raw_hex(), "block_height": height}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(res.body["notes"].as_array().unwrap().len(), notes);
}
