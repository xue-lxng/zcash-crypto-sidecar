mod common;

use std::collections::{HashMap, HashSet};

use common::*;
use rstest::rstest;
use zcash_crypto_sidecar::crypto::{
    address::derive_address,
    batch::{CancelToken, KeySet},
    compact::{self, CompactMatch, CompactTx, ScanKey},
    keys::{parse_viewing_key, KeyKind},
    memo::MemoType,
    tx::{self, AmountMatch, DecryptedNote, DisclosureClaim, DisclosureReport, TxSource},
    zip321::{build_payment_uri, PaymentInput},
    CryptoError, KeyScope, NetworkName, Pool,
};
use zcash_keys::address::Address;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::memo::{Memo, MemoBytes};

const AMOUNT: u64 = 4_950_000;
const FEE_SHARE: u64 = 50_000;
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

fn scan(keys: &[ScanKey], txs: &[CompactTx]) -> Vec<CompactMatch> {
    compact::scan(TESTNET, &KeySet::new(keys), txs, &CancelToken::new()).unwrap()
}

fn decrypt(height: Option<u32>, tx: &Transaction, keys: &[ScanKey]) -> Vec<DecryptedNote> {
    tx::decrypt_transaction(TESTNET, height, tx, &KeySet::new(keys), &CancelToken::new()).unwrap()
}

fn verify(raw: &[u8], key: ScanKey, claim: &DisclosureClaim) -> DisclosureReport {
    tx::verify_disclosure(
        TESTNET,
        raw,
        None,
        key,
        claim,
        u64::MAX,
        &CancelToken::new(),
    )
    .unwrap()
}

fn codes(report: &DisclosureReport) -> Vec<&'static str> {
    report.reasons.iter().map(|r| r.code).collect()
}

/// v5 transaction: invoice payment to the merchant (Orchard + Sapling, "inv:42"), platform fee, and change.
fn split_payment_tx() -> (BuiltTx, String, u64) {
    let (ua, idx) = external_ua(MERCHANT_SEED, 42);
    let (platform_ua, _) = external_ua(PLATFORM_SEED, 0);
    let mut empty_memo = [0u8; 512];
    empty_memo[0] = 0xF6;
    let specs = vec![
        OutputSpec {
            to: Recipient::Orchard(*ua.orchard().unwrap()),
            value: AMOUNT,
            memo: memo_bytes("inv:42"),
        },
        OutputSpec {
            to: Recipient::Orchard(*platform_ua.orchard().unwrap()),
            value: FEE_SHARE,
            memo: memo_bytes("inv:42"),
        },
        OutputSpec {
            to: Recipient::Orchard(internal_orchard_addr(MERCHANT_SEED)),
            value: 123,
            memo: empty_memo,
        },
        OutputSpec {
            to: Recipient::Sapling(*ua.sapling().unwrap()),
            value: AMOUNT,
            memo: memo_bytes("inv:42"),
        },
        OutputSpec {
            to: Recipient::Sapling(internal_sapling_addr(MERCHANT_SEED)),
            value: 7,
            memo: memo_bytes("change"),
        },
    ];
    (build_tx(&specs, 1), ua.encode(&NETWORK), idx)
}

fn three_keys() -> Vec<ScanKey> {
    vec![
        scan_key("merchant_1", MERCHANT_SEED),
        scan_key("platform_fee", PLATFORM_SEED),
        scan_key("stranger", STRANGER_SEED),
    ]
}

#[test]
fn derived_addresses_match_librustzcash_and_have_both_shielded_receivers() {
    let k = viewing_key(MERCHANT_SEED);
    let mut by_used_index = HashMap::new();
    for i in 0..3u64 {
        let d = derive_address(&k, i).unwrap();
        assert_eq!(d.requested_index, i);
        assert!(d.used_index >= i);
        assert_eq!(d.receivers, vec!["orchard", "sapling"]);
        match Address::decode(&NETWORK, &d.unified_address) {
            Some(Address::Unified(ua)) => {
                assert!(ua.has_orchard() && ua.has_sapling() && !ua.has_transparent())
            }
            other => panic!("not a testnet unified address: {other:?}"),
        }
        let (expected, expected_idx) = external_ua(MERCHANT_SEED, i);
        assert_eq!(d.unified_address, expected.encode(&NETWORK));
        assert_eq!(d.used_index, expected_idx);
        // Same used index <=> same address.
        if let Some(prev) = by_used_index.insert(d.used_index, d.unified_address.clone()) {
            assert_eq!(prev, d.unified_address);
        }
    }
}

/// Sapling index 1 is invalid for this seed, so requests 1 and 2 both resolve to used index 2.
#[test]
fn allocating_from_used_index_plus_one_yields_distinct_addresses() {
    let k = viewing_key(MERCHANT_SEED);
    assert_eq!(
        derive_address(&k, 1).unwrap().unified_address,
        derive_address(&k, 2).unwrap().unified_address,
        "fixture: index 1 is Sapling-invalid for this seed"
    );
    let mut next = 0u64;
    let mut addrs = HashSet::new();
    for _ in 0..3 {
        let d = derive_address(&k, next).unwrap();
        assert!(addrs.insert(d.unified_address), "duplicate address");
        next = d.used_index + 1;
    }
}

#[test]
fn sapling_invalid_diversifier_index_is_skipped_to_next_valid() {
    let k = viewing_key(MERCHANT_SEED);
    let dfvk = ufvk(MERCHANT_SEED).sapling().unwrap().clone();
    let invalid = (0u64..1000)
        .find(|j| dfvk.address(zip32::DiversifierIndex::from(*j)).is_none())
        .expect("an invalid Sapling diversifier index below 1000");
    let d = derive_address(&k, invalid).unwrap();
    assert_eq!(d.requested_index, invalid);
    assert!(d.used_index > invalid);
    assert!(dfvk
        .address(zip32::DiversifierIndex::from(d.used_index))
        .is_some());
}

#[test]
fn testnet_ufvk_parses_with_both_pools_and_scopes() {
    let k = parse_viewing_key(TESTNET, &ufvk_str(MERCHANT_SEED), KeyKind::Ufvk).unwrap();
    assert_eq!(k.kind(), KeyKind::Ufvk);
    let pools = k.pools();
    assert!(pools.orchard && pools.sapling && !pools.transparent);
    assert_eq!(k.orchard_ivks().len(), 2, "external + internal");
    assert_eq!(k.sapling_ivks().len(), 2, "external + internal");
}

#[test]
fn uivk_parses_with_external_scope_only() {
    let k = parse_viewing_key(TESTNET, &uivk_str(MERCHANT_SEED), KeyKind::Uivk).unwrap();
    assert_eq!(k.kind(), KeyKind::Uivk);
    assert_eq!(k.orchard_ivks().len(), 1);
    assert_eq!(k.sapling_ivks().len(), 1);
}

#[rstest]
#[case::testnet_key_on_mainnet(NetworkName::Mainnet, ufvk_str(MERCHANT_SEED), "mainnet", "testnet")]
#[case::mainnet_key_on_testnet(
    NetworkName::Testnet,
    ufvk_str_mainnet(MERCHANT_SEED),
    "testnet",
    "mainnet"
)]
fn key_for_other_network_is_rejected(
    #[case] network: NetworkName,
    #[case] key: String,
    #[case] expected: &'static str,
    #[case] actual: &'static str,
) {
    assert_eq!(
        parse_viewing_key(network, &key, KeyKind::Ufvk).unwrap_err(),
        CryptoError::NetworkMismatch { expected, actual }
    );
}

fn corrupted_ufvk() -> String {
    let mut bytes = ufvk_str(MERCHANT_SEED).into_bytes();
    let n = bytes.len();
    bytes[n - 10] = if bytes[n - 10] == b'q' { b'p' } else { b'q' };
    String::from_utf8(bytes).unwrap()
}

fn truncated_ufvk() -> String {
    let k = ufvk_str(MERCHANT_SEED);
    k[..k.len() - 5].to_owned()
}

#[rstest]
#[case::garbage("garbage".to_owned())]
#[case::bare_prefix("uviewtest1".to_owned())]
#[case::truncated(truncated_ufvk())]
#[case::checksum_corrupted(corrupted_ufvk())]
#[case::uivk_where_ufvk_expected(uivk_str(MERCHANT_SEED))]
fn invalid_ufvk_is_rejected(#[case] key: String) {
    assert!(matches!(
        parse_viewing_key(TESTNET, &key, KeyKind::Ufvk),
        Err(CryptoError::InvalidKey(_))
    ));
}

#[test]
fn sapling_spending_key_is_rejected_as_spending_key() {
    let sk = sapling_spending_key_str(MERCHANT_SEED);
    assert!(sk.starts_with("secret-extended-key-test1"));
    assert_eq!(
        parse_viewing_key(TESTNET, &sk, KeyKind::Ufvk).unwrap_err(),
        CryptoError::SpendingKey
    );
}

#[test]
fn compact_scan_finds_payments_fee_and_change_for_each_key() {
    let (built, _, merchant_idx) = split_payment_tx();
    let keys = three_keys();
    let matches = scan(&keys, &[built.to_compact_tx()]);
    let summary: Vec<_> = matches
        .iter()
        .map(|m| {
            (
                m.key_id.as_str(),
                m.pool,
                m.action_index,
                m.value_zatoshi,
                m.scope,
                m.diversifier_index,
            )
        })
        .collect();
    let platform_idx = external_ua(PLATFORM_SEED, 0).1;
    assert_eq!(
        summary,
        vec![
            (
                "merchant_1",
                Pool::Orchard,
                0,
                AMOUNT,
                KeyScope::External,
                Some(merchant_idx)
            ),
            (
                "platform_fee",
                Pool::Orchard,
                1,
                FEE_SHARE,
                KeyScope::External,
                Some(platform_idx)
            ),
            (
                "merchant_1",
                Pool::Orchard,
                2,
                123,
                KeyScope::Internal,
                None
            ),
            (
                "merchant_1",
                Pool::Sapling,
                0,
                AMOUNT,
                KeyScope::External,
                Some(merchant_idx)
            ),
            ("merchant_1", Pool::Sapling, 1, 7, KeyScope::Internal, None),
        ]
    );
    assert!(matches
        .iter()
        .all(|m| m.txid == built.txid && m.block_height == built.block_height));
}

#[test]
fn full_decryption_recovers_memo_value_and_invoice_address() {
    let (built, merchant_ua, merchant_idx) = split_payment_tx();
    let tx = tx::parse_transaction(TESTNET, &built.raw, Some(built.block_height)).unwrap();
    assert_eq!(tx::txid_hex(&tx), built.txid);
    let notes = decrypt(Some(built.block_height), &tx, &three_keys());
    assert_eq!(notes.len(), 5);

    let merchant_orchard = &notes[0];
    assert_eq!(
        (
            merchant_orchard.key_id.as_str(),
            merchant_orchard.pool,
            merchant_orchard.scope
        ),
        ("merchant_1", Pool::Orchard, KeyScope::External)
    );
    assert_eq!(merchant_orchard.value_zatoshi, AMOUNT);
    assert_eq!(merchant_orchard.memo.memo_type, MemoType::Text);
    assert_eq!(merchant_orchard.memo.memo_utf8.as_deref(), Some("inv:42"));
    assert_eq!(&merchant_orchard.memo.memo_hex[..12], "696e763a3432");
    assert_eq!(merchant_orchard.memo.memo_hex.len(), 1024);
    assert_eq!(
        merchant_orchard.recipient_address.as_deref(),
        Some(merchant_ua.as_str())
    );
    assert_eq!(merchant_orchard.diversifier_index, Some(merchant_idx));

    let sapling = notes
        .iter()
        .find(|n| n.pool == Pool::Sapling && n.scope == KeyScope::External)
        .unwrap();
    assert_eq!(sapling.value_zatoshi, AMOUNT);
    assert_eq!(sapling.memo.memo_utf8.as_deref(), Some("inv:42"));
    assert_eq!(
        sapling.recipient_address.as_deref(),
        Some(merchant_ua.as_str())
    );
    assert_eq!(sapling.diversifier_index, Some(merchant_idx));

    let platform = notes.iter().find(|n| n.key_id == "platform_fee").unwrap();
    assert_eq!(platform.value_zatoshi, FEE_SHARE);
}

#[rstest]
#[case::orchard_change(Pool::Orchard, 123, MemoType::Empty, "utest1")]
#[case::sapling_change(Pool::Sapling, 7, MemoType::Text, "ztestsapling1")]
fn change_note_has_bare_receiver_and_no_diversifier_index(
    #[case] pool: Pool,
    #[case] value: u64,
    #[case] memo_type: MemoType,
    #[case] address_prefix: &str,
) {
    let (built, _, _) = split_payment_tx();
    let tx = tx::parse_transaction(TESTNET, &built.raw, None).unwrap();
    let notes = decrypt(None, &tx, &three_keys());
    let change = notes
        .iter()
        .find(|n| n.pool == pool && n.scope == KeyScope::Internal)
        .unwrap();
    assert_eq!(change.key_id, "merchant_1");
    assert_eq!(change.value_zatoshi, value);
    assert_eq!(change.memo.memo_type, memo_type);
    assert_eq!(change.diversifier_index, None);
    assert!(change
        .recipient_address
        .as_deref()
        .unwrap()
        .starts_with(address_prefix));
}

#[test]
fn foreign_key_decrypts_nothing() {
    let (built, _, _) = split_payment_tx();
    let tx = tx::parse_transaction(TESTNET, &built.raw, None).unwrap();
    assert!(decrypt(None, &tx, &[scan_key("stranger", STRANGER_SEED)]).is_empty());
    assert!(scan(
        &[scan_key("stranger", STRANGER_SEED)],
        &[built.to_compact_tx()]
    )
    .is_empty());
}

#[test]
fn ironwood_notes_in_v6_transaction_are_found_in_their_own_pool() {
    let (ua, idx) = external_ua(MERCHANT_SEED, 7);
    let orchard_addr = *ua.orchard().unwrap();
    let built = build_tx(
        &[
            OutputSpec {
                to: Recipient::Ironwood(orchard_addr),
                value: AMOUNT,
                memo: memo_bytes("inv:42"),
            },
            OutputSpec {
                to: Recipient::Orchard(orchard_addr),
                value: 1_000,
                memo: memo_bytes("orchard-in-v6"),
            },
        ],
        2,
    );
    assert_eq!(built.raw[0..4], [6, 0, 0, 0x80], "v6 overwintered header");
    let keys = [
        scan_key("merchant_1", MERCHANT_SEED),
        scan_key("stranger", STRANGER_SEED),
    ];

    let matches: Vec<_> = scan(&keys, &[built.to_compact_tx()])
        .iter()
        .map(|m| (m.pool, m.value_zatoshi))
        .collect();
    assert_eq!(matches, [(Pool::Orchard, 1_000), (Pool::Ironwood, AMOUNT)]);

    let tx = tx::parse_transaction(TESTNET, &built.raw, None).unwrap();
    let notes = decrypt(None, &tx, &keys);
    assert_eq!(notes.len(), 2);
    let iw = notes.iter().find(|n| n.pool == Pool::Ironwood).unwrap();
    assert_eq!(iw.memo.memo_utf8.as_deref(), Some("inv:42"));
    assert_eq!(iw.scope, KeyScope::External);
    assert_eq!(iw.diversifier_index, Some(idx));
    assert_eq!(
        iw.recipient_address.as_deref(),
        Some(ua.encode(&NETWORK).as_str())
    );
}

/// Transactions in the NU7 epoch carry the NU7 branch id: v5 and v6, with and without an Ironwood bundle.
#[rstest]
#[case::v5(zcash_primitives::transaction::TxVersion::V5, false)]
#[case::v6(zcash_primitives::transaction::TxVersion::V6, false)]
#[case::v6_with_ironwood(zcash_primitives::transaction::TxVersion::V6, true)]
fn nu7_epoch_transaction_is_scanned_and_decrypted(
    #[case] version: zcash_primitives::transaction::TxVersion,
    #[case] with_ironwood: bool,
    #[values(Some(NU7_HEIGHT), None)] height: Option<u32>,
) {
    use zcash_protocol::consensus::{BlockHeight, BranchId};
    assert_eq!(
        BranchId::for_height(&NETWORK, BlockHeight::from_u32(NU7_HEIGHT)),
        BranchId::Nu7
    );
    let (ua, idx) = external_ua(MERCHANT_SEED, 42);
    let mut specs = vec![
        OutputSpec {
            to: Recipient::Orchard(*ua.orchard().unwrap()),
            value: AMOUNT,
            memo: memo_bytes("inv:42"),
        },
        OutputSpec {
            to: Recipient::Sapling(*ua.sapling().unwrap()),
            value: 20_000,
            memo: memo_bytes("inv:42"),
        },
    ];
    if with_ironwood {
        specs.push(OutputSpec {
            to: Recipient::Ironwood(*ua.orchard().unwrap()),
            value: 30_000,
            memo: memo_bytes("inv:42"),
        });
    }
    let built = build_tx_at(&specs, 7, version, NU7_HEIGHT);
    let keys = [
        scan_key("merchant_1", MERCHANT_SEED),
        scan_key("stranger", STRANGER_SEED),
    ];

    let matches = scan(&keys, &[built.to_compact_tx()]);
    assert_eq!(matches.len(), specs.len());
    assert!(matches
        .iter()
        .all(|m| m.key_id == "merchant_1" && m.scope == KeyScope::External));

    let tx = tx::parse_transaction(TESTNET, &built.raw, height).unwrap();
    assert_eq!(tx.consensus_branch_id(), BranchId::Nu7);
    assert_eq!(tx::txid_hex(&tx), built.txid);
    let notes = decrypt(height, &tx, &keys);
    assert_eq!(notes.len(), specs.len());
    for n in &notes {
        assert_eq!(n.memo.memo_utf8.as_deref(), Some("inv:42"));
        assert_eq!(n.diversifier_index, Some(idx));
        assert_eq!(
            n.recipient_address.as_deref(),
            Some(ua.encode(&NETWORK).as_str())
        );
    }
    assert_eq!(
        notes
            .iter()
            .any(|n| n.pool == Pool::Ironwood && n.value_zatoshi == 30_000),
        with_ironwood
    );
}

#[test]
fn tampered_compact_ciphertext_is_not_matched() {
    let (built, _, _) = split_payment_tx();
    let mut tampered = built.compact.clone();
    let CompactOut::Orchard { ciphertext, .. } = &mut tampered[0] else {
        panic!("fixture changed: output 0 is not Orchard");
    };
    let mut b = hex::decode(&*ciphertext).unwrap();
    b[0] ^= 1;
    *ciphertext = hex::encode(b);
    let t = BuiltTx {
        compact: tampered,
        raw: vec![],
        ..built
    };
    let matches = scan(
        &[scan_key("merchant_1", MERCHANT_SEED)],
        &[t.to_compact_tx()],
    );
    let found: Vec<_> = matches.iter().map(|m| (m.pool, m.action_index)).collect();
    // Only the tampered action is lost; the merchant's other outputs are still found.
    assert_eq!(
        found,
        [(Pool::Orchard, 2), (Pool::Sapling, 0), (Pool::Sapling, 1)]
    );
}

#[test]
fn transaction_with_trailing_bytes_is_rejected() {
    let (built, _, _) = split_payment_tx();
    let mut raw = built.raw.clone();
    raw.push(0);
    assert!(matches!(
        tx::parse_transaction(TESTNET, &raw, None),
        Err(CryptoError::InvalidTransaction(m)) if m.contains("trailing")
    ));
}

fn claim(
    txid: &str,
    amount: u64,
    memo: Option<&str>,
    amount_match: AmountMatch,
) -> DisclosureClaim {
    DisclosureClaim {
        expected_txid: txid.into(),
        expected_amount_zatoshi: amount,
        expected_memo_utf8: memo.map(Into::into),
        amount_match,
        // The bytes come from the test's own builder, standing in for the caller's node.
        tx_source: TxSource::Node,
    }
}

/// External notes carrying "inv:42" sum to 2 × AMOUNT (Orchard + Sapling).
#[rstest]
#[case::exact_claim_equals_received(AmountMatch::Exact, 2 * AMOUNT, &[])]
#[case::exact_claim_above_received(AmountMatch::Exact, 2 * AMOUNT + 1, &["AMOUNT_MISMATCH"])]
#[case::exact_claim_below_received(AmountMatch::Exact, 2 * AMOUNT - 1, &["AMOUNT_MISMATCH"])]
#[case::at_least_claim_equals_received(AmountMatch::AtLeast, 2 * AMOUNT, &[])]
#[case::at_least_claim_below_received(AmountMatch::AtLeast, 2 * AMOUNT - 1, &[])]
#[case::at_least_claim_above_received(AmountMatch::AtLeast, 2 * AMOUNT + 1, &["AMOUNT_MISMATCH"])]
fn disclosure_amount_rules(
    #[case] amount_match: AmountMatch,
    #[case] expected_amount: u64,
    #[case] expected_codes: &[&str],
) {
    let (built, _, _) = split_payment_tx();
    let report = verify(
        &built.raw,
        scan_key("disclosure", MERCHANT_SEED),
        &claim(&built.txid, expected_amount, Some("inv:42"), amount_match),
    );
    assert_eq!(codes(&report), expected_codes);
    assert_eq!(report.verified, expected_codes.is_empty());
    assert_eq!(report.matched_amount_zatoshi, 2 * AMOUNT);
}

#[test]
fn disclosure_counts_external_notes_and_reports_all_notes() {
    let (built, _, _) = split_payment_tx();
    let report = verify(
        &built.raw,
        scan_key("disclosure", MERCHANT_SEED),
        &claim(&built.txid, 2 * AMOUNT, None, AmountMatch::Exact),
    );
    assert!(report.verified, "{:?}", report.reasons);
    assert!(report.cryptographic_match);
    assert_eq!(
        report.notes.len(),
        4,
        "incl. change notes, which never count"
    );
}

#[test]
fn disclosure_txid_comparison_is_case_insensitive() {
    let (built, _, _) = split_payment_tx();
    let report = verify(
        &built.raw,
        scan_key("disclosure", MERCHANT_SEED),
        &claim(
            &built.txid.to_uppercase(),
            2 * AMOUNT,
            None,
            AmountMatch::Exact,
        ),
    );
    assert!(report.verified);
}

#[rstest]
#[case::wrong_txid(Some("00".repeat(32)), MERCHANT_SEED, Some("inv:42"), &["TXID_MISMATCH"])]
#[case::wrong_memo(None, MERCHANT_SEED, Some("inv:43"), &["MEMO_MISMATCH"])]
#[case::foreign_key(None, STRANGER_SEED, None, &["NO_NOTES_FOR_KEY"])]
fn disclosure_mismatch_reasons(
    #[case] txid: Option<String>,
    #[case] seed: [u8; 32],
    #[case] memo: Option<&str>,
    #[case] expected_codes: &[&str],
) {
    let (built, _, _) = split_payment_tx();
    let txid = txid.unwrap_or_else(|| built.txid.clone());
    let report = verify(
        &built.raw,
        scan_key("disclosure", seed),
        &claim(&txid, 2 * AMOUNT, memo, AmountMatch::Exact),
    );
    assert_eq!(codes(&report), expected_codes);
    assert!(!report.verified && !report.cryptographic_match);
}

#[test]
fn disclosure_of_unparseable_bytes_reports_parse_failure() {
    let (built, _, _) = split_payment_tx();
    let report = verify(
        &[1, 2, 3],
        scan_key("disclosure", MERCHANT_SEED),
        &claim(&built.txid, AMOUNT, None, AmountMatch::Exact),
    );
    assert_eq!(codes(&report), ["TX_PARSE_FAILED"]);
    assert!(report.txid.is_none());
}

#[test]
fn disclosure_with_uivk_sees_only_external_notes() {
    let (built, _, _) = split_payment_tx();
    let uivk = ScanKey {
        key_id: "disclosure".into(),
        key: std::sync::Arc::new(
            parse_viewing_key(TESTNET, &uivk_str(MERCHANT_SEED), KeyKind::Uivk).unwrap(),
        ),
    };
    let report = verify(
        &built.raw,
        uivk,
        &claim(&built.txid, 2 * AMOUNT, Some("inv:42"), AmountMatch::Exact),
    );
    assert!(report.verified);
    assert_eq!(report.notes.len(), 2);
    assert!(report.notes.iter().all(|n| n.scope == KeyScope::External));
}

#[test]
fn disclosure_from_payer_matches_but_is_not_verified() {
    let (built, _, _) = split_payment_tx();
    let mut c = claim(&built.txid, 2 * AMOUNT, Some("inv:42"), AmountMatch::Exact);
    c.tx_source = TxSource::Payer;
    let report = verify(&built.raw, scan_key("disclosure", MERCHANT_SEED), &c);
    assert!(report.cryptographic_match);
    assert!(!report.verified);
    assert_eq!(codes(&report), ["TX_NOT_FROM_NODE"]);
}

#[test]
fn zip321_split_payment_round_trips_through_the_parser() {
    let merchant = external_ua(MERCHANT_SEED, 42).0.encode(&NETWORK);
    let platform = external_ua(PLATFORM_SEED, 0).0.encode(&NETWORK);
    let built = build_payment_uri(
        TESTNET,
        &[
            PaymentInput {
                address: merchant.clone(),
                amount_zatoshi: AMOUNT,
                memo_utf8: Some("inv:42".into()),
                label: Some("Order #42".into()),
                message: None,
            },
            PaymentInput {
                address: platform.clone(),
                amount_zatoshi: FEE_SHARE,
                memo_utf8: Some("inv:42".into()),
                ..Default::default()
            },
        ],
    )
    .unwrap();
    assert_eq!(built.total_zatoshi, AMOUNT + FEE_SHARE);
    assert!(built.uri.contains("amount=0.0495"), "{}", built.uri);
    assert!(built.uri.contains("amount.1=0.0005"), "{}", built.uri);

    let parsed = zip321::TransactionRequest::from_uri(&built.uri).unwrap();
    let payments: Vec<_> = parsed.payments().values().collect();
    let expected_memo = MemoBytes::from_bytes(b"inv:42").unwrap();
    assert_eq!(payments.len(), 2);
    for (p, (addr, amt)) in payments
        .iter()
        .zip([(&merchant, AMOUNT), (&platform, FEE_SHARE)])
    {
        assert_eq!(&p.recipient_address().encode(), addr);
        assert_eq!(p.amount().unwrap().into_u64(), amt);
        assert_eq!(p.memo(), Some(&expected_memo));
        assert!(matches!(
            Memo::try_from(p.memo().unwrap().clone()).unwrap(),
            Memo::Text(t) if &*t == "inv:42"
        ));
    }
    assert_eq!(payments[0].label().map(String::as_str), Some("Order #42"));
}

#[test]
fn zip321_single_payment_uses_short_form() {
    let ua = external_ua(MERCHANT_SEED, 0).0.encode(&NETWORK);
    let built = build_payment_uri(
        TESTNET,
        &[PaymentInput {
            address: ua.clone(),
            amount_zatoshi: 100_000_000,
            ..Default::default()
        }],
    )
    .unwrap();
    assert_eq!(built.uri, format!("zcash:{ua}?amount=1"));
}

fn taddr() -> String {
    <zcash_address::ZcashAddress as zcash_address::ToAddress>::from_transparent_p2pkh(
        zcash_protocol::consensus::NetworkType::Test,
        [7u8; 20],
    )
    .encode()
}

fn ua0() -> String {
    external_ua(MERCHANT_SEED, 0).0.encode(&NETWORK)
}

#[rstest]
#[case::max_money(ua0(), MAX_MONEY, None)]
#[case::memo_512_bytes(ua0(), 1, Some("a".repeat(512)))]
#[case::transparent_without_memo(taddr(), 1, None)]
fn zip321_accepts_boundary_payment(
    #[case] address: String,
    #[case] amount: u64,
    #[case] memo: Option<String>,
) {
    let res = build_payment_uri(
        TESTNET,
        &[PaymentInput {
            address,
            amount_zatoshi: amount,
            memo_utf8: memo,
            ..Default::default()
        }],
    );
    assert_eq!(res.unwrap().total_zatoshi, amount);
}

#[rstest]
#[case::zero_amount(ua0(), 0, None, "InvalidAmount")]
#[case::above_max_money(ua0(), MAX_MONEY + 1, None, "InvalidAmount")]
#[case::garbage_address("zzz".to_owned(), 1, None, "InvalidAddress")]
#[case::memo_513_bytes(ua0(), 1, Some("a".repeat(513)), "InvalidMemo")]
#[case::empty_memo(ua0(), 1, Some(String::new()), "InvalidMemo")]
#[case::memo_to_transparent(taddr(), 1, Some("x".to_owned()), "InvalidMemo")]
fn zip321_rejects_invalid_payment(
    #[case] address: String,
    #[case] amount: u64,
    #[case] memo: Option<String>,
    #[case] error: &str,
) {
    let err = build_payment_uri(
        TESTNET,
        &[PaymentInput {
            address,
            amount_zatoshi: amount,
            memo_utf8: memo,
            ..Default::default()
        }],
    )
    .unwrap_err();
    assert!(format!("{err:?}").starts_with(error), "{err:?}");
}

#[test]
fn zip321_rejects_address_for_other_network() {
    let res = build_payment_uri(
        NetworkName::Mainnet,
        &[PaymentInput {
            address: ua0(),
            amount_zatoshi: 1,
            ..Default::default()
        }],
    );
    assert!(matches!(
        res,
        Err(CryptoError::AddressNetworkMismatch { .. })
    ));
}

#[test]
fn zip321_rejects_empty_request() {
    assert!(matches!(
        build_payment_uri(TESTNET, &[]),
        Err(CryptoError::InvalidPaymentRequest(_))
    ));
}
