//! Regenerates `examples/requests/*.json` from testnet seeds: `cargo test --test gen_examples -- --ignored`.

mod common;

use std::{fs, path::Path};

use common::*;
use serde_json::{json, Value};

fn write(dir: &Path, name: &str, v: &Value) {
    fs::write(
        dir.join(name),
        serde_json::to_string_pretty(v).unwrap() + "\n",
    )
    .unwrap();
}

#[test]
#[ignore = "writes files; run explicitly to refresh examples"]
fn generate_example_requests() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/requests");
    fs::create_dir_all(&dir).unwrap();

    let merchant = ufvk_str(MERCHANT_SEED);
    let platform = ufvk_str(PLATFORM_SEED);
    let (merchant_ua, _) = external_ua(MERCHANT_SEED, 42);
    let (platform_ua, _) = external_ua(PLATFORM_SEED, 0);
    let keys = json!([
        {"key_id": "merchant_1", "ufvk": merchant},
        {"key_id": "platform_fee", "ufvk": platform},
    ]);

    let tx = build_tx(
        &[
            OutputSpec {
                to: Recipient::Orchard(*merchant_ua.orchard().unwrap()),
                value: 4_950_000,
                memo: memo_bytes("inv:42"),
            },
            OutputSpec {
                to: Recipient::Orchard(*platform_ua.orchard().unwrap()),
                value: 50_000,
                memo: memo_bytes("inv:42"),
            },
            OutputSpec {
                to: Recipient::Orchard(internal_orchard_addr(MERCHANT_SEED)),
                value: 1_000_000,
                memo: memo_bytes(""),
            },
        ],
        2026,
    );

    write(
        &dir,
        "keys_validate.json",
        &json!({"network": "testnet", "ufvk": merchant}),
    );
    write(
        &dir,
        "address_derive.json",
        &json!({"network": "testnet", "ufvk": merchant, "diversifier_index": 42}),
    );
    write(
        &dir,
        "compact_scan.json",
        &json!({"network": "testnet", "keys": keys, "transactions": [tx.compact_json()]}),
    );
    write(
        &dir,
        "tx_decrypt.json",
        &json!({"network": "testnet", "block_height": tx.block_height, "raw_tx_hex": tx.raw_hex(), "keys": keys}),
    );
    write(
        &dir,
        "verify_disclosure.json",
        &json!({
            "network": "testnet",
            "raw_tx_hex": tx.raw_hex(),
            "expected_txid": tx.txid,
            "ufvk": merchant,
            "expected_amount_zatoshi": 4_950_000,
            "expected_memo_utf8": "inv:42",
            "tx_source": "node"
        }),
    );
    write(
        &dir,
        "zip321_build.json",
        &json!({"network": "testnet", "payments": [
            {"address": merchant_ua.encode(&NETWORK), "amount_zatoshi": 4_950_000, "memo_utf8": "inv:42", "label": "Order #42"},
            {"address": platform_ua.encode(&NETWORK), "amount_zatoshi": 50_000, "memo_utf8": "inv:42"},
        ]}),
    );
}
