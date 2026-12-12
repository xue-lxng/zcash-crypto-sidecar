//! Each limit: last accepted and first rejected value, to catch off-by-ones.

mod common;

use axum::http::StatusCode;
use common::{http::*, *};
use rstest::rstest;
use serde_json::{json, Value};
use zcash_crypto_sidecar::config::Config;

/// Merchant payment in Orchard and Sapling plus a foreign Orchard output.
fn mixed_tx() -> BuiltTx {
    let (ua, _) = external_ua(MERCHANT_SEED, 42);
    let (other, _) = external_ua(STRANGER_SEED, 0);
    build_tx(
        &[
            OutputSpec {
                to: Recipient::Orchard(*ua.orchard().unwrap()),
                value: 1_000,
                memo: memo_bytes("inv:1"),
            },
            OutputSpec {
                to: Recipient::Orchard(*other.orchard().unwrap()),
                value: 2_000,
                memo: memo_bytes("x"),
            },
            OutputSpec {
                to: Recipient::Sapling(*ua.sapling().unwrap()),
                value: 3_000,
                memo: memo_bytes("inv:1"),
            },
        ],
        21,
    )
}

fn three_keys() -> Value {
    json!([
        {"key_id": "merchant_1", "ufvk": ufvk_str(MERCHANT_SEED)},
        {"key_id": "platform_fee", "ufvk": ufvk_str(PLATFORM_SEED)},
        {"key_id": "stranger", "ufvk": ufvk_str(STRANGER_SEED)},
    ])
}

/// Work for three UFVKs per the README: each adds an External and an Internal IVK per pool.
fn expected_work(tx: &BuiltTx) -> u64 {
    let (orchard, ironwood, sapling) = tx.output_counts();
    ((orchard + ironwood) * 2 * 3 + sapling * 2 * 3) as u64
}

#[rstest]
#[case::compact_scan_at_limit("/v1/compact/scan", 0, StatusCode::OK)]
#[case::compact_scan_over_limit("/v1/compact/scan", 1, StatusCode::BAD_REQUEST)]
#[case::tx_decrypt_at_limit("/v1/tx/decrypt", 0, StatusCode::OK)]
#[case::tx_decrypt_over_limit("/v1/tx/decrypt", 1, StatusCode::BAD_REQUEST)]
#[tokio::test]
async fn max_scan_work_boundary(
    #[case] path: &str,
    #[case] over_by: u64,
    #[case] status: StatusCode,
) {
    let tx = mixed_tx();
    let work = expected_work(&tx);
    assert_eq!(tx.output_counts(), (2, 0, 1), "fixture changed");
    let app = app_with(Config {
        max_scan_work: work - over_by,
        ..Config::default()
    });
    let body = if path == "/v1/compact/scan" {
        json!({"network": "testnet", "keys": three_keys(), "transactions": [tx.compact_json()]})
    } else {
        json!({"network": "testnet", "keys": three_keys(), "raw_tx_hex": tx.raw_hex()})
    };
    let res = post(&app, path, body).await;
    if status == StatusCode::OK {
        res.assert_ok();
    } else {
        res.assert_error(status, "LIMIT_EXCEEDED");
        assert!(
            res.error_message().contains(&work.to_string()),
            "{}",
            res.body
        );
    }
}

/// `/v1/tx/verify-disclosure` is held to `MAX_SCAN_WORK` like `/v1/tx/decrypt`.
#[rstest]
#[case::at_limit(0, StatusCode::OK)]
#[case::over_limit(1, StatusCode::BAD_REQUEST)]
#[tokio::test]
async fn verify_disclosure_max_scan_work_boundary(
    #[case] over_by: u64,
    #[case] status: StatusCode,
) {
    let tx = mixed_tx();
    let (orchard, ironwood, sapling) = tx.output_counts();
    assert_eq!((orchard, ironwood, sapling), (2, 0, 1), "fixture changed");
    let work = ((orchard + ironwood) * 2 + sapling * 2) as u64;
    let app = app_with(Config {
        max_scan_work: work - over_by,
        ..Config::default()
    });
    let res = post(
        &app,
        "/v1/tx/verify-disclosure",
        json!({
            "network": "testnet",
            "ufvk": ufvk_str(MERCHANT_SEED),
            "raw_tx_hex": tx.raw_hex(),
            "expected_txid": tx.txid,
            "expected_amount_zatoshi": 1_000,
            "amount_match": "at_least",
            "tx_source": "node",
        }),
    )
    .await;
    if status == StatusCode::OK {
        let body = res.assert_ok();
        assert_eq!(body["verified"], true, "{body}");
    } else {
        res.assert_error(status, "LIMIT_EXCEEDED");
        assert!(
            res.error_message().contains(&work.to_string()),
            "{}",
            res.body
        );
    }
}

#[rstest]
#[case::at_limit(3, StatusCode::OK)]
#[case::over_limit(2, StatusCode::BAD_REQUEST)]
#[tokio::test]
async fn max_keys_per_request_boundary(#[case] limit: usize, #[case] status: StatusCode) {
    let app = app_with(Config {
        max_keys_per_request: limit,
        ..Config::default()
    });
    let res = post(
        &app,
        "/v1/compact/scan",
        json!({"network": "testnet", "keys": three_keys(), "transactions": []}),
    )
    .await;
    if status == StatusCode::OK {
        res.assert_ok();
    } else {
        res.assert_error(status, "LIMIT_EXCEEDED");
    }
}

#[rstest]
#[case::empty(0, StatusCode::BAD_REQUEST)]
#[case::one_byte(1, StatusCode::OK)]
#[case::max_len(128, StatusCode::OK)]
#[case::too_long(129, StatusCode::BAD_REQUEST)]
#[tokio::test]
async fn key_id_length_boundary(#[case] len: usize, #[case] status: StatusCode) {
    let res = post(
        &app(),
        "/v1/compact/scan",
        json!({"network": "testnet",
               "keys": [{"key_id": "k".repeat(len), "ufvk": ufvk_str(MERCHANT_SEED)}],
               "transactions": []}),
    )
    .await;
    if status == StatusCode::OK {
        res.assert_ok();
    } else {
        res.assert_error(status, "INVALID_REQUEST");
        assert!(res.error_message().contains("key_id"), "{}", res.body);
    }
}

/// Keys longer than 4096 characters are refused before any decoding work.
#[rstest]
#[case::at_limit(4096, false)]
#[case::over_limit(4097, true)]
#[tokio::test]
async fn viewing_key_length_boundary(#[case] len: usize, #[case] rejected_for_length: bool) {
    let key = format!("uviewtest1{}", "q".repeat(len - 10));
    let res = post(
        &app(),
        "/v1/keys/validate",
        json!({"network": "testnet", "ufvk": key}),
    )
    .await;
    let body = res.assert_ok();
    assert_eq!(body["valid"], false);
    assert_eq!(body["error"]["code"], "INVALID_KEY");
    let message = body["error"]["message"].as_str().unwrap();
    assert_eq!(
        message.contains("longer than 4096"),
        rejected_for_length,
        "{message}"
    );
}

#[rstest]
#[case::at_limit(1024, StatusCode::OK)]
#[case::over_limit(1025, StatusCode::PAYLOAD_TOO_LARGE)]
#[tokio::test]
async fn body_size_boundary(#[case] size: usize, #[case] status: StatusCode) {
    let app = app_with(Config {
        max_body_bytes: 1024,
        ..Config::default()
    });
    // Valid JSON padded with whitespace to exactly `size` bytes.
    let json = r#"{"network":"testnet","ufvk":"x"}"#;
    let body = format!("{json}{}", " ".repeat(size - json.len()));
    assert_eq!(body.len(), size);
    let res = post_raw(&app, "/v1/keys/validate", "application/json", &body).await;
    if status == StatusCode::OK {
        res.assert_ok();
    } else {
        res.assert_error(status, "PAYLOAD_TOO_LARGE");
    }
}

/// Heights below Sapling activation (testnet 280 000) are rejected everywhere; activation itself is accepted.
#[rstest]
#[tokio::test]
async fn block_height_floor_is_sapling_activation(
    #[values("/v1/compact/scan", "/v1/tx/decrypt", "/v1/tx/verify-disclosure")] path: &str,
    #[values(279_999, 280_000)] height: u32,
) {
    let tx = mixed_tx();
    let body = match path {
        "/v1/compact/scan" => {
            let mut ctx = tx.compact_json();
            ctx["block_height"] = json!(height);
            json!({"network": "testnet", "keys": three_keys(), "transactions": [ctx]})
        }
        "/v1/tx/decrypt" => {
            json!({"network": "testnet", "keys": three_keys(), "raw_tx_hex": tx.raw_hex(), "block_height": height})
        }
        _ => {
            json!({"network": "testnet", "ufvk": ufvk_str(MERCHANT_SEED), "raw_tx_hex": tx.raw_hex(),
                    "expected_txid": tx.txid, "expected_amount_zatoshi": 1, "block_height": height})
        }
    };
    let res = post(&app(), path, body).await;
    if height < 280_000 {
        res.assert_error(StatusCode::BAD_REQUEST, "INVALID_FIELD_VALUE");
        assert!(res.error_message().contains("block_height"), "{}", res.body);
    } else {
        res.assert_ok();
    }
}

fn taddr(i: u8) -> String {
    <zcash_address::ZcashAddress as zcash_address::ToAddress>::from_transparent_p2pkh(
        zcash_protocol::consensus::NetworkType::Test,
        [i; 20],
    )
    .encode()
}

#[rstest]
#[case::at_limit(100, StatusCode::OK)]
#[case::over_limit(101, StatusCode::BAD_REQUEST)]
#[tokio::test]
async fn max_payments_boundary(#[case] n: u8, #[case] status: StatusCode) {
    let payments: Vec<Value> = (0..n)
        .map(|i| json!({"address": taddr(i), "amount_zatoshi": 1}))
        .collect();
    let res = post(
        &app(),
        "/v1/zip321/build",
        json!({"network": "testnet", "payments": payments}),
    )
    .await;
    if status == StatusCode::OK {
        assert_eq!(res.assert_ok()["total_zatoshi"], u64::from(n));
    } else {
        res.assert_error(status, "INVALID_PAYMENT_REQUEST");
    }
}

const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

#[rstest]
#[case::max_money(MAX_MONEY, StatusCode::OK)]
#[case::above_max_money(MAX_MONEY + 1, StatusCode::BAD_REQUEST)]
#[tokio::test]
async fn amount_boundary(#[case] amount: u64, #[case] status: StatusCode) {
    let res = post(
        &app(),
        "/v1/zip321/build",
        json!({"network": "testnet", "payments": [{"address": taddr(1), "amount_zatoshi": amount}]}),
    )
    .await;
    if status == StatusCode::OK {
        assert_eq!(res.assert_ok()["total_zatoshi"], amount);
    } else {
        res.assert_error(status, "INVALID_AMOUNT");
    }
}

#[rstest]
#[tokio::test]
async fn label_and_message_length_boundary(
    #[values("label", "message")] field: &str,
    #[values(512, 513)] len: usize,
) {
    let mut payment = json!({"address": taddr(1), "amount_zatoshi": 1});
    payment[field] = json!("x".repeat(len));
    let res = post(
        &app(),
        "/v1/zip321/build",
        json!({"network": "testnet", "payments": [payment]}),
    )
    .await;
    if len <= 512 {
        res.assert_ok();
    } else {
        res.assert_error(StatusCode::BAD_REQUEST, "INVALID_PAYMENT_REQUEST");
        assert!(res.error_message().contains(field));
    }
}
