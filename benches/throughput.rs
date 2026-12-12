//! Throughput behind the `MAX_SCAN_WORK` default: `cargo bench --bench throughput`.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{sync::Arc, time::Instant};

use common::*;
use zcash_crypto_sidecar::crypto::{
    batch::{CancelToken, KeySet},
    compact::{self, CompactTx, ScanKey},
    keys::{parse_viewing_key, KeyKind},
};

fn keys(n: usize, distinct: bool) -> Vec<ScanKey> {
    let shared =
        Arc::new(parse_viewing_key(TESTNET, &ufvk_str(MERCHANT_SEED), KeyKind::Ufvk).unwrap());
    (0..n)
        .map(|i| ScanKey {
            key_id: format!("k{i}"),
            key: if distinct {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
                Arc::new(parse_viewing_key(TESTNET, &ufvk_str(seed), KeyKind::Ufvk).unwrap())
            } else {
                shared.clone()
            },
        })
        .collect()
}

/// `n` actions cycling through a payment to the merchant and two foreign outputs.
fn actions(n: u32) -> CompactTx {
    let (ua, _) = external_ua(MERCHANT_SEED, 42);
    let (other, _) = external_ua(STRANGER_SEED, 0);
    let built = build_tx(
        &[
            OutputSpec {
                to: Recipient::Orchard(*ua.orchard().unwrap()),
                value: 1_000,
                memo: memo_bytes("x"),
            },
            OutputSpec {
                to: Recipient::Orchard(*other.orchard().unwrap()),
                value: 1_000,
                memo: memo_bytes("x"),
            },
        ],
        3,
    );
    let tx = built.compact_json();
    let src = tx["orchard_actions"].as_array().unwrap();
    let orchard_actions = (0..n)
        .map(|i| {
            let a = &src[i as usize % src.len()];
            compact::parse_orchard_action(
                "a",
                i,
                a["nullifier"].as_str().unwrap(),
                a["cmx"].as_str().unwrap(),
                a["ephemeral_key"].as_str().unwrap(),
                a["ciphertext"].as_str().unwrap(),
            )
            .unwrap()
        })
        .collect();
    CompactTx {
        txid: built.txid,
        block_height: built.block_height,
        orchard_actions,
        ironwood_actions: vec![],
        sapling_outputs: vec![],
    }
}

fn run(label: &str, keys: &[ScanKey], tx: &CompactTx) {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let set = KeySet::new(keys);
    let work = compact::trial_decryptions_required(&set, std::slice::from_ref(tx));
    let distinct = (set.orchard.len() * tx.orchard_actions.len()) as f64;
    let started = Instant::now();
    let matches = pool
        .install(|| compact::scan(TESTNET, &set, std::slice::from_ref(tx), &CancelToken::new()))
        .unwrap();
    let secs = started.elapsed().as_secs_f64();
    println!(
        "{label}: charged work {work}, {:.0} distinct trials/s on 1 thread, {secs:.2} s, {} matches",
        distinct / secs,
        matches.len()
    );
}

fn main() {
    run(
        "250 distinct UFVKs x 1000 actions",
        &keys(250, true),
        &actions(1_000),
    );
    run(
        "2 distinct UFVKs x 250k actions",
        &keys(2, true),
        &actions(250_000),
    );
    run(
        "worst fan-out: 1000 entries of one UFVK x 500 actions",
        &keys(1_000, false),
        &actions(500),
    );
}
