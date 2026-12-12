mod common;

use std::{
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use axum::{http::StatusCode, routing::get, Router};
use common::{http::*, *};
use serde_json::{json, Value};
use zcash_crypto_sidecar::{
    api::{apply_middleware, router, AppState},
    config::Config,
    crypto::{
        batch::{CancelToken, KeySet},
        compact::{self, ScanKey},
        keys::{KeyCache, KeyKind},
        tx, CryptoError,
    },
};

/// A one-output Orchard payment to `MERCHANT_SEED` at diversifier index 42.
fn merchant_payment() -> BuiltTx {
    let (ua, _) = external_ua(MERCHANT_SEED, 42);
    build_tx(
        &[OutputSpec {
            to: Recipient::Orchard(*ua.orchard().unwrap()),
            value: 1_000,
            memo: memo_bytes("inv:1"),
        }],
        5,
    )
}

/// A compact transaction (JSON) with `n` copies of the payment's first Orchard action.
fn repeated_actions(n: u32) -> Value {
    let mut tx = merchant_payment().compact_json();
    let action = tx["orchard_actions"][0].clone();
    tx["orchard_actions"] = (0..n)
        .map(|i| {
            let mut a = action.clone();
            a["index"] = json!(i);
            a
        })
        .collect();
    tx
}

fn distinct_keys_json(n: u32) -> Vec<Value> {
    (0..n)
        .map(|i| json!({"key_id": format!("k{i}"), "ufvk": ufvk_str(nth_seed(i))}))
        .collect()
}

/// A timed-out scan gets 503 and frees its heavy permit within a chunk; light requests are still served meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_out_scan_is_cancelled_and_does_not_block_light_requests() {
    let state = AppState::new(Config {
        request_timeout: Duration::from_secs(3),
        crypto_concurrency: 1,
        max_scan_work: u64::MAX,
        ..Config::default()
    });
    let app = router(state.clone());

    // 40 keys × 2 scopes × 6000 actions = 480k trials: ~12 s on one thread, far past the 3 s timeout.
    let body = json!({
        "network": "testnet",
        "keys": distinct_keys_json(40),
        "transactions": [repeated_actions(6_000)],
    });
    let heavy = {
        let app = app.clone();
        tokio::spawn(async move { post(&app, "/v1/compact/scan", body).await })
    };
    let permits = || state.heavy_permits.available_permits();
    wait_until(
        "the scan holds the heavy permit",
        Duration::from_secs(10),
        || permits() == 0,
    )
    .await;

    // The light request finishes while the scan holds its permit, so it was not queued behind it.
    post(
        &app,
        "/v1/address/derive",
        json!({"network": "testnet", "ufvk": ufvk_str(MERCHANT_SEED), "diversifier_index": 7}),
    )
    .await
    .assert_ok();
    assert_eq!(permits(), 0, "the scan should still be running");

    heavy
        .await
        .unwrap()
        .assert_error(StatusCode::SERVICE_UNAVAILABLE, "TIMEOUT");
    let timed_out_at = Instant::now();

    // Without cancellation the permit would come back only after the whole ~12 s scan.
    wait_until(
        "the abandoned scan releases its permit",
        Duration::from_secs(5),
        || permits() == 1,
    )
    .await;
    assert!(timed_out_at.elapsed() < Duration::from_secs(5));
}

#[test]
fn cancelled_token_stops_compact_scan() {
    let keys = [scan_key("m", MERCHANT_SEED)];
    let ctx = merchant_payment().to_compact_tx();
    let set = KeySet::new(&keys);

    // Control: with a live token the same scan finds the payment.
    let found = compact::scan(
        TESTNET,
        &set,
        std::slice::from_ref(&ctx),
        &CancelToken::new(),
    );
    assert_eq!(found.unwrap().len(), 1);

    let cancel = CancelToken::new();
    cancel.cancel();
    assert_eq!(
        compact::scan(TESTNET, &set, &[ctx], &cancel),
        Err(CryptoError::Cancelled)
    );
}

#[test]
fn cancelled_token_stops_full_decryption() {
    let built = merchant_payment();
    let keys = [scan_key("m", MERCHANT_SEED)];
    let set = KeySet::new(&keys);
    let tx = tx::parse_transaction(TESTNET, &built.raw, None).unwrap();

    let found = tx::decrypt_transaction(TESTNET, None, &tx, &set, &CancelToken::new());
    assert_eq!(found.unwrap().len(), 1);

    let cancel = CancelToken::new();
    cancel.cancel();
    assert_eq!(
        tx::decrypt_transaction(TESTNET, None, &tx, &set, &cancel),
        Err(CryptoError::Cancelled)
    );
}

/// Results are complete and identically ordered for any pool size, with matches fanned out to two key_ids.
#[test]
fn parallel_scan_is_complete_and_ordered() {
    let shared = viewing_key(MERCHANT_SEED);
    let keys = [
        ScanKey {
            key_id: "shop_a".into(),
            key: shared.clone(),
        },
        scan_key("platform", PLATFORM_SEED),
        ScanKey {
            key_id: "shop_b".into(),
            key: shared,
        },
    ];
    let mut ctx = merchant_payment().to_compact_tx();
    let template = ctx.orchard_actions[0].clone();
    ctx.orchard_actions = (0..10_000u32)
        .map(|index| {
            let mut a = template.clone();
            a.index = index;
            a
        })
        .collect();
    let expected: Vec<(u32, String)> = (0..10_000u32)
        .flat_map(|i| [(i, "shop_a".to_owned()), (i, "shop_b".to_owned())])
        .collect();

    for threads in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        let set = KeySet::new(&keys);
        let ctx = std::slice::from_ref(&ctx);
        let matches = pool
            .install(|| compact::scan(TESTNET, &set, ctx, &CancelToken::new()))
            .unwrap();
        let summary: Vec<(u32, String)> = matches
            .iter()
            .map(|m| (m.action_index, m.key_id.clone()))
            .collect();
        assert_eq!(summary, expected, "{threads} threads");
    }
}

#[test]
fn duplicate_key_entries_are_decrypted_once_but_charged_per_entry() {
    let m = viewing_key(MERCHANT_SEED);
    let one = [ScanKey {
        key_id: "a".into(),
        key: m.clone(),
    }];
    let dup = [
        ScanKey {
            key_id: "a".into(),
            key: m.clone(),
        },
        ScanKey {
            key_id: "b".into(),
            key: m,
        },
    ];
    let built = merchant_payment();
    let tx = tx::parse_transaction(TESTNET, &built.raw, None).unwrap();
    let (orchard, _, _) = built.output_counts();

    // Decrypted with one distinct IVK set (External + Internal)…
    assert_eq!(KeySet::new(&dup).orchard.len(), 2);
    // …but charged per entry, since matches fan out to every key_id.
    assert_eq!(
        tx::trial_decryptions_required(&KeySet::new(&one), &tx),
        (orchard * 2) as u64
    );
    assert_eq!(
        tx::trial_decryptions_required(&KeySet::new(&dup), &tx),
        (orchard * 2 * 2) as u64
    );
}

/// One wallet registered under two key_ids: both endpoints attribute the payment to both.
#[tokio::test]
async fn same_ufvk_under_two_key_ids_is_reported_for_both() {
    let app = app();
    let built = merchant_payment();
    let keys = json!([
        {"key_id": "shop_a", "ufvk": ufvk_str(MERCHANT_SEED)},
        {"key_id": "shop_b", "ufvk": ufvk_str(MERCHANT_SEED)},
    ]);
    let ids = |list: &Value| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|m| m["key_id"].as_str().unwrap().to_owned())
            .collect()
    };

    let res = post(
        &app,
        "/v1/compact/scan",
        json!({"network": "testnet", "keys": keys, "transactions": [built.compact_json()]}),
    )
    .await;
    assert_eq!(ids(&res.assert_ok()["matches"]), ["shop_a", "shop_b"]);

    let res = post(
        &app,
        "/v1/tx/decrypt",
        json!({"network": "testnet", "keys": keys, "raw_tx_hex": built.raw_hex()}),
    )
    .await;
    assert_eq!(ids(&res.assert_ok()["notes"]), ["shop_a", "shop_b"]);
}

/// Real v4 testnet transaction from block 280003 (zcash_primitives test vectors) parses with the newest branch and keeps its txid.
#[rstest::rstest]
#[case::without_height(None)]
#[case::with_mined_height(Some(280_003))]
fn real_testnet_v4_transaction_parses(#[case] height: Option<u32>) {
    let raw = hex::decode(include_str!("data/testnet_v4_tx_280003.hex").trim()).unwrap();
    let tx = tx::parse_transaction(TESTNET, &raw, height).unwrap();
    assert_eq!(
        tx::txid_hex(&tx),
        "64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639"
    );
    assert_eq!(tx.version(), zcash_primitives::transaction::TxVersion::V4);
    let keys = [scan_key("m", MERCHANT_SEED)];
    let set = KeySet::new(&keys);
    let notes = tx::decrypt_transaction(TESTNET, height, &tx, &set, &CancelToken::new());
    assert!(notes.unwrap().is_empty(), "not addressed to the test keys");
}

#[test]
fn cache_reuses_parsed_key_and_does_not_cache_failures() {
    let cache = KeyCache::new(10);
    let ufvk = ufvk_str(MERCHANT_SEED);
    let a = cache.get_or_parse(TESTNET, &ufvk, KeyKind::Ufvk).unwrap();
    let b = cache.get_or_parse(TESTNET, &ufvk, KeyKind::Ufvk).unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(cache.parses(), 1);

    for _ in 0..2 {
        assert!(cache.get_or_parse(TESTNET, "nope", KeyKind::Ufvk).is_err());
    }
    assert_eq!(cache.parses(), 3, "each failed lookup parses again");
    assert_eq!(cache.len(), 1);
}

/// Concurrent first uses of a key share one parse; fresh caches each round catch a racy get-then-insert.
#[test]
fn cold_cache_parses_each_key_once_under_concurrency() {
    let key = ufvk_str(MERCHANT_SEED);
    for round in 0..10 {
        let cache = Arc::new(KeyCache::new(100));
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (cache, key, barrier) = (cache.clone(), key.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    cache.get_or_parse(TESTNET, &key, KeyKind::Ufvk).unwrap()
                })
            })
            .collect();
        let parsed: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(cache.parses(), 1, "round {round}");
        assert!(parsed.iter().all(|k| Arc::ptr_eq(k, &parsed[0])));
    }
}

#[test]
fn cache_folds_uppercase_and_rejects_mixed_case() {
    let cache = KeyCache::new(100);
    let key = ufvk_str(MERCHANT_SEED);
    let lower = cache.get_or_parse(TESTNET, &key, KeyKind::Ufvk).unwrap();
    let upper = cache
        .get_or_parse(TESTNET, &key.to_ascii_uppercase(), KeyKind::Ufvk)
        .unwrap();
    assert!(Arc::ptr_eq(&lower, &upper), "uppercase hits the same entry");
    assert_eq!(cache.parses(), 1);

    let mut mixed = key.clone();
    mixed.replace_range(0..1, "U");
    assert!(matches!(
        cache.get_or_parse(TESTNET, &mixed, KeyKind::Ufvk),
        Err(CryptoError::InvalidKey(_))
    ));
    assert_eq!(cache.len(), 1, "failures are not cached");
}

#[tokio::test]
async fn handler_panic_is_a_json_500_and_service_keeps_serving() {
    let app = apply_middleware(
        Router::new().route("/boom", get(|| async { panic!("boom") })),
        &Config::default(),
    );
    common::http::get(&app, "/boom")
        .await
        .assert_error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL");
    common::http::get(&app, "/nope")
        .await
        .assert_error(StatusCode::NOT_FOUND, "NOT_FOUND");
}

#[tokio::test]
async fn deserialization_error_does_not_echo_key_sent_in_wrong_field() {
    let ufvk = ufvk_str(MERCHANT_SEED);
    let res = post(
        &app(),
        "/v1/address/derive",
        json!({"network": "testnet", "ufvk": "x", "diversifier_index": ufvk}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    let msg = res.error_message();
    assert!(!msg.contains("uviewtest"), "{msg}");
    assert!(
        msg.contains("diversifier_index"),
        "field name stays visible: {msg}"
    );
}

/// serde escapes `"` inside a mistyped string; that escaped quote must not end the redacted segment.
#[tokio::test]
async fn deserialization_error_redaction_survives_escaped_quote() {
    let ufvk = ufvk_str(MERCHANT_SEED);
    let res = post(
        &app(),
        "/v1/address/derive",
        json!({"network": "testnet", "ufvk": "x", "diversifier_index": format!("a\"{ufvk}")}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    let msg = res.error_message();
    assert!(!msg.contains("uviewtest"), "{msg}");
}

/// An unknown `network` is echoed unless it is long enough to be a misplaced key.
#[tokio::test]
async fn invalid_network_error_does_not_echo_key_sent_in_wrong_field() {
    let ufvk = ufvk_str(MERCHANT_SEED);
    let res = post(
        &app(),
        "/v1/keys/validate",
        json!({"network": ufvk.clone(), "ufvk": ufvk}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, "INVALID_NETWORK");
    let msg = res.error_message();
    assert!(!msg.contains("uviewtest"), "{msg}");
}
