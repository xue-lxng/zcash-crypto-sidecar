mod common;

use axum::http::StatusCode;
use common::{http::*, *};
use rstest::rstest;
use serde_json::{json, Value};

/// Merchant invoice (Orchard + Sapling, both "inv:42"), platform fee, merchant change.
fn payment_tx() -> BuiltTx {
    let (ua, _) = external_ua(MERCHANT_SEED, 42);
    let (platform, _) = external_ua(PLATFORM_SEED, 0);
    build_tx(
        &[
            OutputSpec {
                to: Recipient::Orchard(*ua.orchard().unwrap()),
                value: 4_950_000,
                memo: memo_bytes("inv:42"),
            },
            OutputSpec {
                to: Recipient::Orchard(*platform.orchard().unwrap()),
                value: 50_000,
                memo: memo_bytes("inv:42"),
            },
            OutputSpec {
                to: Recipient::Orchard(internal_orchard_addr(MERCHANT_SEED)),
                value: 999,
                memo: memo_bytes(""),
            },
            OutputSpec {
                to: Recipient::Sapling(*ua.sapling().unwrap()),
                value: 10_000,
                memo: memo_bytes("inv:42"),
            },
        ],
        99,
    )
}

/// A v6 transaction paying the merchant in the Ironwood pool.
fn ironwood_tx() -> BuiltTx {
    let (ua, _) = external_ua(MERCHANT_SEED, 42);
    build_tx(
        &[OutputSpec {
            to: Recipient::Ironwood(*ua.orchard().unwrap()),
            value: 70_000,
            memo: memo_bytes("inv:77"),
        }],
        11,
    )
}

fn keys_json() -> Value {
    json!([
        {"key_id": "merchant_1", "ufvk": ufvk_str(MERCHANT_SEED)},
        {"key_id": "platform_fee", "ufvk": ufvk_str(PLATFORM_SEED)},
        {"key_id": "stranger", "ufvk": ufvk_str(STRANGER_SEED)},
    ])
}

fn scan_request(tx: &BuiltTx) -> Value {
    json!({"network": "testnet", "keys": keys_json(), "transactions": [tx.compact_json()]})
}

fn decrypt_request(tx: &BuiltTx) -> Value {
    json!({"network": "testnet", "block_height": tx.block_height, "raw_tx_hex": tx.raw_hex(), "keys": keys_json()})
}

fn disclosure_request(tx: &BuiltTx) -> Value {
    json!({
        "network": "testnet",
        "raw_tx_hex": tx.raw_hex(),
        "expected_txid": tx.txid,
        "ufvk": ufvk_str(MERCHANT_SEED),
        "expected_amount_zatoshi": 4_960_000,
        "expected_memo_utf8": "inv:42",
        "tx_source": "node",
    })
}

fn reason_codes(body: &Value) -> Vec<&str> {
    body["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["code"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn health_reports_service_and_version() {
    let res = get(&app(), "/health").await;
    assert_eq!(
        res.assert_ok(),
        &json!({"status": "ok", "service": "zcash-crypto-sidecar", "version": env!("CARGO_PKG_VERSION")})
    );
}

#[tokio::test]
async fn unknown_route_is_json_404() {
    get(&app(), "/nope")
        .await
        .assert_error(StatusCode::NOT_FOUND, "NOT_FOUND");
}

#[tokio::test]
async fn wrong_method_is_json_405() {
    get(&app(), "/v1/zip321/build")
        .await
        .assert_error(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED");
}

#[rstest]
#[case::invalid_json(
    "/v1/keys/validate",
    "application/json",
    "{not json",
    StatusCode::BAD_REQUEST,
    "INVALID_REQUEST"
)]
#[case::missing_field(
    "/v1/keys/validate",
    "application/json",
    r#"{"network":"testnet"}"#,
    StatusCode::BAD_REQUEST,
    "INVALID_REQUEST"
)]
#[case::unknown_field_typo(
    "/v1/keys/validate",
    "application/json",
    r#"{"network":"testnet","ufvk":"x","ufvkk":1}"#,
    StatusCode::BAD_REQUEST,
    "INVALID_REQUEST"
)]
#[case::negative_index(
    "/v1/address/derive",
    "application/json",
    r#"{"network":"testnet","ufvk":"x","diversifier_index":-1}"#,
    StatusCode::BAD_REQUEST,
    "INVALID_REQUEST"
)]
#[case::fractional_amount(
    "/v1/zip321/build",
    "application/json",
    r#"{"network":"testnet","payments":[{"address":"x","amount_zatoshi":1.5}]}"#,
    StatusCode::BAD_REQUEST,
    "INVALID_REQUEST"
)]
#[case::wrong_content_type(
    "/v1/keys/validate",
    "text/plain",
    "{}",
    StatusCode::UNSUPPORTED_MEDIA_TYPE,
    "UNSUPPORTED_MEDIA_TYPE"
)]
#[tokio::test]
async fn malformed_request_is_rejected(
    #[case] path: &str,
    #[case] content_type: &str,
    #[case] body: &str,
    #[case] status: StatusCode,
    #[case] code: &str,
) {
    post_raw(&app(), path, content_type, body)
        .await
        .assert_error(status, code);
}

#[tokio::test]
async fn validate_accepts_testnet_ufvk_and_reports_pools() {
    let res = post(
        &app(),
        "/v1/keys/validate",
        json!({"network": "testnet", "ufvk": ufvk_str(MERCHANT_SEED)}),
    )
    .await;
    let body = res.assert_ok();
    assert_eq!(body["valid"], true);
    assert_eq!(body["network"], "testnet");
    assert_eq!(body["key_type"], "ufvk");
    assert_eq!(
        body["pools"],
        json!({"orchard": true, "sapling": true, "transparent": false})
    );
    assert!(body.get("error").is_none());
}

#[rstest]
#[case::mainnet_request_for_testnet_key("mainnet", ufvk_str(MERCHANT_SEED), "NETWORK_MISMATCH")]
#[case::garbage("testnet", "garbage".to_owned(), "INVALID_KEY")]
#[case::uivk_where_ufvk_required("testnet", uivk_str(MERCHANT_SEED), "INVALID_KEY")]
#[case::sapling_spending_key(
    "testnet",
    sapling_spending_key_str(MERCHANT_SEED),
    "SPENDING_KEY_REJECTED"
)]
#[tokio::test]
async fn validate_reports_unusable_key_as_valid_false(
    #[case] network: &str,
    #[case] key: String,
    #[case] code: &str,
) {
    let res = post(
        &app(),
        "/v1/keys/validate",
        json!({"network": network, "ufvk": key}),
    )
    .await;
    let body = res.assert_ok();
    assert_eq!(body["valid"], false, "{body}");
    assert_eq!(body["error"]["code"], code, "{body}");
    assert!(body.get("pools").is_none());
    assert!(!body.to_string().contains(&key), "key echoed back: {body}");
}

#[tokio::test]
async fn validate_rejects_unknown_network_with_400() {
    post(
        &app(),
        "/v1/keys/validate",
        json!({"network": "regtest", "ufvk": ufvk_str(MERCHANT_SEED)}),
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, "INVALID_NETWORK");
}

#[tokio::test]
async fn derive_returns_the_librustzcash_address_for_the_index() {
    let res = post(
        &app(),
        "/v1/address/derive",
        json!({"network": "testnet", "ufvk": ufvk_str(MERCHANT_SEED), "diversifier_index": 42}),
    )
    .await;
    let body = res.assert_ok();
    let (expected, used) = external_ua(MERCHANT_SEED, 42);
    assert_eq!(body["unified_address"], expected.encode(&NETWORK));
    assert_eq!(body["requested_index"], 42);
    assert_eq!(body["used_index"], used);
    assert_eq!(body["receivers"], json!(["orchard", "sapling"]));
}

#[rstest]
#[case::network_mismatch("mainnet", ufvk_str(MERCHANT_SEED), "NETWORK_MISMATCH")]
#[case::invalid_key("testnet", "uview1zzz".to_owned(), "INVALID_KEY")]
#[case::spending_key(
    "testnet",
    sapling_spending_key_str(MERCHANT_SEED),
    "SPENDING_KEY_REJECTED"
)]
#[tokio::test]
async fn derive_rejects_unusable_key(
    #[case] network: &str,
    #[case] key: String,
    #[case] code: &str,
) {
    let res = post(
        &app(),
        "/v1/address/derive",
        json!({"network": network, "ufvk": key, "diversifier_index": 0}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, code);
    assert!(!res.error_message().contains(&key));
}

#[tokio::test]
async fn compact_scan_attributes_each_output_to_its_key() {
    let tx = payment_tx();
    let res = post(&app(), "/v1/compact/scan", scan_request(&tx)).await;
    let m = external_ua(MERCHANT_SEED, 42).1;
    let p = external_ua(PLATFORM_SEED, 0).1;
    assert_eq!(
        res.assert_ok()["matches"],
        json!([
            {"txid": tx.txid, "block_height": tx.block_height, "key_id": "merchant_1", "pool": "orchard", "action_index": 0, "value_zatoshi": 4_950_000, "scope": "external", "diversifier_index": m},
            {"txid": tx.txid, "block_height": tx.block_height, "key_id": "platform_fee", "pool": "orchard", "action_index": 1, "value_zatoshi": 50_000, "scope": "external", "diversifier_index": p},
            {"txid": tx.txid, "block_height": tx.block_height, "key_id": "merchant_1", "pool": "orchard", "action_index": 2, "value_zatoshi": 999, "scope": "internal", "diversifier_index": null},
            {"txid": tx.txid, "block_height": tx.block_height, "key_id": "merchant_1", "pool": "sapling", "action_index": 0, "value_zatoshi": 10_000, "scope": "external", "diversifier_index": m},
        ])
    );
}

/// `ironwood_actions` must reach the Ironwood domain: their v3 plaintexts don't decrypt as Orchard.
#[tokio::test]
async fn compact_scan_reads_ironwood_actions_field() {
    let tx = ironwood_tx();
    assert_eq!(tx.output_counts(), (0, 1, 0));
    let res = post(&app(), "/v1/compact/scan", scan_request(&tx)).await;
    assert_eq!(
        res.assert_ok()["matches"],
        json!([{"txid": tx.txid, "block_height": tx.block_height, "key_id": "merchant_1",
                "pool": "ironwood", "action_index": 0, "value_zatoshi": 70_000,
                "scope": "external", "diversifier_index": external_ua(MERCHANT_SEED, 42).1}])
    );
}

#[rstest]
#[case::non_hex_cmx(|t: &mut Value| t["orchard_actions"][0]["cmx"] = json!("zz"), "INVALID_HEX", "transactions[0].orchard_actions[0].cmx")]
#[case::short_sapling_ciphertext(|t: &mut Value| t["sapling_outputs"][0]["ciphertext"] = json!("00".repeat(51)), "INVALID_HEX", "transactions[0].sapling_outputs[0].ciphertext")]
#[case::non_canonical_nullifier(|t: &mut Value| t["orchard_actions"][0]["nullifier"] = json!("ff".repeat(32)), "INVALID_FIELD_VALUE", "transactions[0].orchard_actions[0].nullifier")]
#[tokio::test]
async fn compact_scan_rejects_invalid_output_field(
    #[case] corrupt: fn(&mut Value),
    #[case] code: &str,
    #[case] field: &str,
) {
    let mut tx = payment_tx().compact_json();
    corrupt(&mut tx);
    let res = post(
        &app(),
        "/v1/compact/scan",
        json!({"network": "testnet", "keys": keys_json(), "transactions": [tx]}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, code);
    assert!(res.error_message().contains(field), "{}", res.body);
}

#[rstest]
#[case::no_keys("testnet", json!([]), "INVALID_REQUEST")]
#[case::duplicate_key_id("testnet", json!([{"key_id": "a", "ufvk": ufvk_str(MERCHANT_SEED)}, {"key_id": "a", "ufvk": ufvk_str(PLATFORM_SEED)}]), "INVALID_REQUEST")]
#[case::key_for_other_network("mainnet", keys_json(), "NETWORK_MISMATCH")]
#[tokio::test]
async fn compact_scan_rejects_invalid_keys(
    #[case] network: &str,
    #[case] keys: Value,
    #[case] code: &str,
) {
    let res = post(
        &app(),
        "/v1/compact/scan",
        json!({"network": network, "keys": keys, "transactions": []}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, code);
    if code == "NETWORK_MISMATCH" {
        assert!(
            res.error_message().contains("merchant_1"),
            "names the key_id"
        );
    }
}

#[tokio::test]
async fn tx_decrypt_returns_notes_with_memo_and_invoice_address() {
    let tx = payment_tx();
    let res = post(&app(), "/v1/tx/decrypt", decrypt_request(&tx)).await;
    let body = res.assert_ok();
    assert_eq!(body["txid"], tx.txid);
    let notes = body["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 4, "merchant ×3 (incl. change) + platform");

    let (ua, used) = external_ua(MERCHANT_SEED, 42);
    let first = &notes[0];
    assert_eq!(first["key_id"], "merchant_1");
    assert_eq!(first["pool"], "orchard");
    assert_eq!(first["output_index"], 0);
    assert_eq!(first["value_zatoshi"], 4_950_000);
    assert_eq!(first["scope"], "external");
    assert_eq!(first["recipient_address"], ua.encode(&NETWORK));
    assert_eq!(first["diversifier_index"], used);
    assert_eq!(first["memo_type"], "text");
    assert_eq!(first["memo_utf8"], "inv:42");
    assert_eq!(
        &first["memo_hex"].as_str().unwrap()[..16],
        "696e763a34320000"
    );

    let change = notes.iter().find(|n| n["scope"] == "internal").unwrap();
    assert_eq!(change["value_zatoshi"], 999);
    assert_eq!(change["diversifier_index"], Value::Null);
    assert!(notes.iter().all(|n| n["key_id"] != "stranger"));
}

#[tokio::test]
async fn tx_decrypt_finds_ironwood_notes() {
    let tx = ironwood_tx();
    let res = post(&app(), "/v1/tx/decrypt", decrypt_request(&tx)).await;
    let notes = res.assert_ok()["notes"].as_array().unwrap().clone();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["pool"], "ironwood");
    assert_eq!(notes[0]["memo_utf8"], "inv:77");
    assert_eq!(notes[0]["value_zatoshi"], 70_000);
}

#[rstest]
#[case::non_hex_tx("testnet", "xyz".to_owned(), "INVALID_HEX")]
#[case::truncated_tx("testnet", "deadbeef".to_owned(), "INVALID_TRANSACTION")]
#[case::unknown_network("foo", "00".to_owned(), "INVALID_NETWORK")]
#[tokio::test]
async fn tx_decrypt_rejects_invalid_input(
    #[case] network: &str,
    #[case] raw_tx_hex: String,
    #[case] code: &str,
) {
    post(
        &app(),
        "/v1/tx/decrypt",
        json!({"network": network, "raw_tx_hex": raw_tx_hex, "keys": keys_json()}),
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, code);
}

#[tokio::test]
async fn tx_decrypt_rejects_invalid_key_naming_its_key_id() {
    let res = post(
        &app(),
        "/v1/tx/decrypt",
        json!({"network": "testnet", "raw_tx_hex": payment_tx().raw_hex(),
               "keys": [{"key_id": "shop_7", "ufvk": "nope"}]}),
    )
    .await;
    res.assert_error(StatusCode::BAD_REQUEST, "INVALID_KEY");
    assert!(res.error_message().contains("shop_7"));
}

#[tokio::test]
async fn disclosure_from_node_with_matching_payment_is_verified() {
    let tx = payment_tx();
    let res = post(&app(), "/v1/tx/verify-disclosure", disclosure_request(&tx)).await;
    let body = res.assert_ok();
    assert_eq!(body["verified"], true, "{body}");
    assert_eq!(body["cryptographic_match"], true);
    assert_eq!(body["tx_source"], "node");
    assert_eq!(body["txid"], tx.txid);
    assert_eq!(body["key_type"], "ufvk");
    assert_eq!(
        body["matched_amount_zatoshi"], 4_960_000,
        "Orchard + Sapling"
    );
    assert_eq!(body["reasons"], json!([]));
    assert_eq!(body["notes"].as_array().unwrap().len(), 3, "incl. change");
}

#[tokio::test]
async fn disclosure_with_uivk_is_verified_without_seeing_change() {
    let tx = payment_tx();
    let mut req = disclosure_request(&tx);
    req.as_object_mut().unwrap().remove("ufvk");
    req["uivk"] = json!(uivk_str(MERCHANT_SEED));
    let res = post(&app(), "/v1/tx/verify-disclosure", req).await;
    let body = res.assert_ok();
    assert_eq!(body["verified"], true, "{body}");
    assert_eq!(body["key_type"], "uivk");
    assert_eq!(body["notes"].as_array().unwrap().len(), 2);
}

#[rstest]
#[case::wrong_txid_and_amount(|r: &mut Value| { r["expected_txid"] = json!("ab".repeat(32)); r["expected_amount_zatoshi"] = json!(1); }, &["TXID_MISMATCH", "AMOUNT_MISMATCH"])]
#[case::foreign_key(|r: &mut Value| r["ufvk"] = json!(ufvk_str(STRANGER_SEED)), &["NO_NOTES_FOR_KEY"])]
#[case::wrong_memo(|r: &mut Value| r["expected_memo_utf8"] = json!("inv:43"), &["MEMO_MISMATCH"])]
#[tokio::test]
async fn disclosure_mismatch_is_reported_with_reasons(
    #[case] change: fn(&mut Value),
    #[case] codes: &[&str],
) {
    let mut req = disclosure_request(&payment_tx());
    change(&mut req);
    let res = post(&app(), "/v1/tx/verify-disclosure", req).await;
    let body = res.assert_ok();
    assert_eq!(body["verified"], false);
    assert_eq!(body["cryptographic_match"], false);
    assert_eq!(reason_codes(body), codes);
}

#[rstest]
#[case::both_keys(|r: &mut Value| r["uivk"] = json!(uivk_str(MERCHANT_SEED)), "INVALID_REQUEST")]
#[case::neither_key(|r: &mut Value| { r.as_object_mut().unwrap().remove("ufvk"); }, "INVALID_REQUEST")]
#[case::non_hex_txid(|r: &mut Value| r["expected_txid"] = json!("abc"), "INVALID_HEX")]
#[case::ufvk_in_uivk_field(|r: &mut Value| { r.as_object_mut().unwrap().remove("ufvk"); r["uivk"] = json!(ufvk_str(MERCHANT_SEED)); }, "INVALID_KEY")]
#[case::unknown_tx_source(|r: &mut Value| r["tx_source"] = json!("trusted"), "INVALID_REQUEST")]
#[tokio::test]
async fn disclosure_rejects_malformed_request(#[case] change: fn(&mut Value), #[case] code: &str) {
    let mut req = disclosure_request(&payment_tx());
    change(&mut req);
    post(&app(), "/v1/tx/verify-disclosure", req)
        .await
        .assert_error(StatusCode::BAD_REQUEST, code);
}

/// The fixture has all-zero proofs and signatures, so payer-supplied bytes must never yield `verified: true`.
#[rstest]
#[case::tx_source_omitted(None)]
#[case::tx_source_payer(Some("payer"))]
#[tokio::test]
async fn disclosure_never_trusts_payer_supplied_bytes(#[case] source: Option<&str>) {
    let mut req = disclosure_request(&payment_tx());
    match source {
        Some(s) => req["tx_source"] = json!(s),
        None => {
            req.as_object_mut().unwrap().remove("tx_source");
        }
    }
    let res = post(&app(), "/v1/tx/verify-disclosure", req).await;
    let body = res.assert_ok();
    assert_eq!(body["verified"], false, "{body}");
    assert_eq!(body["cryptographic_match"], true);
    assert_eq!(body["tx_source"], "payer");
    assert_eq!(body["matched_amount_zatoshi"], 4_960_000);
    assert_eq!(reason_codes(body), ["TX_NOT_FROM_NODE"]);
}

#[tokio::test]
async fn zip321_builds_split_payment_uri_that_round_trips() {
    let merchant = external_ua(MERCHANT_SEED, 42).0.encode(&NETWORK);
    let platform = external_ua(PLATFORM_SEED, 0).0.encode(&NETWORK);
    let res = post(
        &app(),
        "/v1/zip321/build",
        json!({"network": "testnet", "payments": [
            {"address": merchant, "amount_zatoshi": 4_950_000, "memo_utf8": "inv:42", "label": "Order #42"},
            {"address": platform, "amount_zatoshi": 50_000, "memo_utf8": "inv:42"},
        ]}),
    )
    .await;
    let body = res.assert_ok();
    assert_eq!(body["total_zatoshi"], 5_000_000);
    let uri = body["uri"].as_str().unwrap();
    assert!(uri.starts_with("zcash:?address="), "{uri}");
    assert!(
        uri.contains("&amount=0.0495")
            && uri.contains("&address.1=")
            && uri.contains("&amount.1=0.0005"),
        "{uri}"
    );
    let parsed = zip321::TransactionRequest::from_uri(uri).unwrap();
    assert_eq!(parsed.total().unwrap().unwrap().into_u64(), 5_000_000);
}

#[rstest]
#[case::address_for_other_network("mainnet", json!({"amount_zatoshi": 1}), "NETWORK_MISMATCH")]
#[case::memo_too_long("testnet", json!({"amount_zatoshi": 1, "memo_utf8": "x".repeat(513)}), "INVALID_MEMO")]
#[case::zero_amount("testnet", json!({"amount_zatoshi": 0}), "INVALID_AMOUNT")]
#[case::bogus_address("testnet", json!({"address": "utest1bogus", "amount_zatoshi": 1}), "INVALID_ADDRESS")]
#[tokio::test]
async fn zip321_rejects_invalid_payment(
    #[case] network: &str,
    #[case] overrides: Value,
    #[case] code: &str,
) {
    let mut payment = json!({"address": external_ua(MERCHANT_SEED, 42).0.encode(&NETWORK)});
    for (k, v) in overrides.as_object().unwrap() {
        payment[k] = v.clone();
    }
    post(
        &app(),
        "/v1/zip321/build",
        json!({"network": network, "payments": [payment]}),
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, code);
}

#[tokio::test]
async fn zip321_rejects_empty_payment_list() {
    post(
        &app(),
        "/v1/zip321/build",
        json!({"network": "testnet", "payments": []}),
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, "INVALID_PAYMENT_REQUEST");
}

/// Every `examples/requests/*.json` must still match the contract (regenerate with `gen_examples`).
#[rstest]
#[case::keys_validate("keys_validate", "/v1/keys/validate")]
#[case::address_derive("address_derive", "/v1/address/derive")]
#[case::compact_scan("compact_scan", "/v1/compact/scan")]
#[case::tx_decrypt("tx_decrypt", "/v1/tx/decrypt")]
#[case::verify_disclosure("verify_disclosure", "/v1/tx/verify-disclosure")]
#[case::zip321_build("zip321_build", "/v1/zip321/build")]
#[tokio::test]
async fn documented_example_request_is_accepted(#[case] name: &str, #[case] path: &str) {
    let file = format!(
        "{}/examples/requests/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let body: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let res = post(&app(), path, body).await;
    let body = res.assert_ok();
    match name {
        "keys_validate" => assert_eq!(body["valid"], true),
        "compact_scan" => assert!(!body["matches"].as_array().unwrap().is_empty()),
        "tx_decrypt" => assert!(!body["notes"].as_array().unwrap().is_empty()),
        "verify_disclosure" => assert_eq!(body["verified"], true, "{body}"),
        _ => {}
    }
}
