//! Proofs and signatures are dummy bytes: parsing and trial decryption never verify them, and real ones need the excluded prover.
#![allow(dead_code)]

pub mod http;

use std::sync::Arc;

use nonempty::NonEmpty;
use orchard::{
    bundle::{Authorized as OrchardAuthorized, BundleVersion},
    note::{
        ExtractedNoteCommitment, NoteVersion, Nullifier, RandomSeed, Rho, TransmittedNoteCiphertext,
    },
    note_encryption::{
        IronwoodDomain, IronwoodNoteEncryption, OrchardDomain, OrchardNoteEncryption,
    },
    primitives::redpallas,
    value::{NoteValue, ValueCommitment},
    Action, Anchor, Proof,
};
use rand::{rngs::StdRng, RngExt, SeedableRng};
use sapling::{
    bundle::{Authorized as SaplingAuthorized, OutputDescription},
    note_encryption::{sapling_note_encryption, SaplingDomain},
    value::{NoteValue as SaplingNoteValue, ValueCommitTrapdoor, ValueCommitment as SaplingCv},
    Rseed,
};
use serde_json::{json, Value};
use zcash_crypto_sidecar::crypto::{
    compact::{self, CompactTx, ScanKey},
    keys::{parse_viewing_key, KeyKind, ViewingKey},
    NetworkName,
};
use zcash_keys::{
    address::UnifiedAddress,
    keys::{ReceiverRequirement, UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_note_encryption::Domain;
use zcash_primitives::transaction::{
    components::orchard::bundle_version_for_branch, Transaction, TransactionData, TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Network},
    value::ZatBalance,
};
use zip32::{AccountId, DiversifierIndex};

pub const TESTNET: NetworkName = NetworkName::Testnet;

pub const NETWORK: Network = Network::TestNetwork;
pub const MERCHANT_SEED: [u8; 32] = [0x11; 32];
pub const PLATFORM_SEED: [u8; 32] = [0x22; 32];
pub const STRANGER_SEED: [u8; 32] = [0x33; 32];

/// The spec's example testnet height, in the NU7 epoch (after NU6.3 Ironwood).
pub const NU7_HEIGHT: u32 = 4_736_728;
/// A testnet height in the NU6.3 epoch (Ironwood active, before NU7).
pub const NU6_3_HEIGHT: u32 = 4_200_000;
/// A testnet height in the NU6.1 epoch (v5 transactions, pre-Ironwood).
pub const NU6_1_HEIGHT: u32 = 3_600_000;

pub fn usk(seed: [u8; 32]) -> UnifiedSpendingKey {
    UnifiedSpendingKey::from_seed(&NETWORK, &seed, AccountId::ZERO).expect("valid seed")
}

pub fn ufvk(seed: [u8; 32]) -> UnifiedFullViewingKey {
    usk(seed).to_unified_full_viewing_key()
}

pub fn ufvk_str(seed: [u8; 32]) -> String {
    ufvk(seed).encode(&NETWORK).expect("encode UFVK")
}

pub fn ufvk_str_mainnet(seed: [u8; 32]) -> String {
    UnifiedSpendingKey::from_seed(&Network::MainNetwork, &seed, AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key()
        .encode(&Network::MainNetwork)
        .expect("encode UFVK")
}

pub fn uivk_str(seed: [u8; 32]) -> String {
    ufvk(seed)
        .to_unified_incoming_viewing_key()
        .encode(&NETWORK)
        .expect("encode UIVK")
}

/// Sapling extended spending key encoding (`secret-extended-key-test1…`).
pub fn sapling_spending_key_str(seed: [u8; 32]) -> String {
    zcash_keys::encoding::encode_extended_spending_key(
        zcash_keys::constants::testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
        usk(seed).sapling(),
    )
}

/// External-scope UA at the first valid index `>= j` (same request as the service).
pub fn external_ua(seed: [u8; 32], j: u64) -> (UnifiedAddress, u64) {
    let (ua, idx) = ufvk(seed)
        .find_address(
            DiversifierIndex::from(j),
            UnifiedAddressRequest::custom(
                ReceiverRequirement::Require,
                ReceiverRequirement::Require,
                ReceiverRequirement::Omit,
            )
            .unwrap(),
        )
        .unwrap();
    let mut le = [0u8; 8];
    le.copy_from_slice(&idx.as_bytes()[..8]);
    (ua, u64::from_le_bytes(le))
}

/// Internal-scope (change) Orchard and Sapling addresses.
pub fn internal_orchard_addr(seed: [u8; 32]) -> orchard::Address {
    ufvk(seed)
        .orchard()
        .unwrap()
        .address_at(0u32, zip32::Scope::Internal)
}

pub fn internal_sapling_addr(seed: [u8; 32]) -> sapling::PaymentAddress {
    ufvk(seed).sapling().unwrap().change_address().1
}

pub fn viewing_key(seed: [u8; 32]) -> Arc<ViewingKey> {
    Arc::new(parse_viewing_key(TESTNET, &ufvk_str(seed), KeyKind::Ufvk).unwrap())
}

pub fn scan_key(id: &str, seed: [u8; 32]) -> ScanKey {
    ScanKey {
        key_id: id.into(),
        key: viewing_key(seed),
    }
}

/// A distinct deterministic seed per `i` (does not collide with the named seeds).
pub fn nth_seed(i: u32) -> [u8; 32] {
    let mut seed = [0xA5u8; 32];
    seed[..4].copy_from_slice(&i.to_le_bytes());
    seed
}

/// Polls `cond` until it holds, failing after `timeout` (instead of a fixed sleep).
pub async fn wait_until(what: &str, timeout: std::time::Duration, cond: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + timeout;
    while !cond() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for: {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

pub fn memo_bytes(text: &str) -> [u8; 512] {
    let mut m = [0u8; 512];
    m[..text.len()].copy_from_slice(text.as_bytes());
    m
}

#[derive(Clone)]
pub enum Recipient {
    Orchard(orchard::Address),
    Ironwood(orchard::Address),
    /// Sapling note with a ZIP-212 (post-Canopy) plaintext, lead byte 0x02.
    Sapling(sapling::PaymentAddress),
    /// Sapling note with a pre-ZIP-212 plaintext, lead byte 0x01.
    SaplingPreZip212(sapling::PaymentAddress),
}

#[derive(Clone)]
pub struct OutputSpec {
    pub to: Recipient,
    pub value: u64,
    pub memo: [u8; 512],
}

#[derive(Clone, Debug)]
pub enum CompactOut {
    Orchard {
        index: u32,
        nullifier: String,
        cmx: String,
        ephemeral_key: String,
        ciphertext: String,
    },
    Ironwood {
        index: u32,
        nullifier: String,
        cmx: String,
        ephemeral_key: String,
        ciphertext: String,
    },
    Sapling {
        index: u32,
        cmu: String,
        ephemeral_key: String,
        ciphertext: String,
    },
}

pub struct BuiltTx {
    pub raw: Vec<u8>,
    pub txid: String,
    pub block_height: u32,
    pub compact: Vec<CompactOut>,
}

impl BuiltTx {
    pub fn raw_hex(&self) -> String {
        hex::encode(&self.raw)
    }

    /// Number of (Orchard, Ironwood, Sapling) outputs as serialized in the transaction.
    pub fn output_counts(&self) -> (usize, usize, usize) {
        self.compact.iter().fold((0, 0, 0), |(o, i, s), c| match c {
            CompactOut::Orchard { .. } => (o + 1, i, s),
            CompactOut::Ironwood { .. } => (o, i + 1, s),
            CompactOut::Sapling { .. } => (o, i, s + 1),
        })
    }

    /// The compact form, parsed into the crypto layer's types (the HTTP layer's job).
    pub fn to_compact_tx(&self) -> CompactTx {
        let mut tx = CompactTx {
            txid: self.txid.clone(),
            block_height: self.block_height,
            orchard_actions: vec![],
            ironwood_actions: vec![],
            sapling_outputs: vec![],
        };
        for c in &self.compact {
            match c {
                CompactOut::Orchard {
                    index,
                    nullifier,
                    cmx,
                    ephemeral_key,
                    ciphertext,
                } => tx.orchard_actions.push(
                    compact::parse_orchard_action(
                        "o",
                        *index,
                        nullifier,
                        cmx,
                        ephemeral_key,
                        ciphertext,
                    )
                    .unwrap(),
                ),
                CompactOut::Ironwood {
                    index,
                    nullifier,
                    cmx,
                    ephemeral_key,
                    ciphertext,
                } => tx.ironwood_actions.push(
                    compact::parse_orchard_action(
                        "i",
                        *index,
                        nullifier,
                        cmx,
                        ephemeral_key,
                        ciphertext,
                    )
                    .unwrap(),
                ),
                CompactOut::Sapling {
                    index,
                    cmu,
                    ephemeral_key,
                    ciphertext,
                } => tx.sapling_outputs.push(
                    compact::parse_sapling_output("s", *index, cmu, ephemeral_key, ciphertext)
                        .unwrap(),
                ),
            }
        }
        tx
    }

    /// The `transactions[]` element for `/v1/compact/scan`.
    pub fn compact_json(&self) -> Value {
        let mut orchard = vec![];
        let mut ironwood = vec![];
        let mut sapling = vec![];
        for c in &self.compact {
            match c {
                CompactOut::Orchard {
                    index,
                    nullifier,
                    cmx,
                    ephemeral_key,
                    ciphertext,
                } => orchard.push(json!({"index": index, "nullifier": nullifier, "cmx": cmx,
                        "ephemeral_key": ephemeral_key, "ciphertext": ciphertext})),
                CompactOut::Ironwood {
                    index,
                    nullifier,
                    cmx,
                    ephemeral_key,
                    ciphertext,
                } => ironwood.push(json!({"index": index, "nullifier": nullifier, "cmx": cmx,
                        "ephemeral_key": ephemeral_key, "ciphertext": ciphertext})),
                CompactOut::Sapling {
                    index,
                    cmu,
                    ephemeral_key,
                    ciphertext,
                } => sapling.push(json!({"index": index, "cmu": cmu,
                        "ephemeral_key": ephemeral_key, "ciphertext": ciphertext})),
            }
        }
        json!({
            "txid": self.txid,
            "block_height": self.block_height,
            "orchard_actions": orchard,
            "ironwood_actions": ironwood,
            "sapling_outputs": sapling,
        })
    }
}

fn random_nullifier(rng: &mut StdRng) -> Nullifier {
    loop {
        let mut b: [u8; 32] = rng.random();
        b[31] &= 0x3f; // < Pallas base field modulus
        if let Some(nf) = Option::from(Nullifier::from_bytes(&b)) {
            return nf;
        }
    }
}

/// A valid, non-identity Pallas point to use as a dummy `rk`.
fn dummy_rk() -> redpallas::VerificationKey<redpallas::SpendAuth> {
    let ak: [u8; 32] = ufvk(STRANGER_SEED).orchard().unwrap().to_bytes()[..32]
        .try_into()
        .unwrap();
    redpallas::VerificationKey::try_from(ak).unwrap()
}

/// Builds one real Orchard-style action paying `value` to `recipient`.
fn orchard_action(
    rng: &mut StdRng,
    recipient: orchard::Address,
    value: u64,
    memo: [u8; 512],
    ironwood: bool,
) -> Action<redpallas::Signature<redpallas::SpendAuth>> {
    let nf = random_nullifier(rng);
    let rho = Rho::from_bytes(&nf.to_bytes()).unwrap();
    let rseed = loop {
        if let Some(r) = Option::from(RandomSeed::from_bytes(rng.random(), &rho)) {
            break r;
        }
    };
    let version = if ironwood {
        NoteVersion::V3
    } else {
        NoteVersion::V2
    };
    let note =
        orchard::Note::from_parts(recipient, NoteValue::from_raw(value), rho, rseed, version)
            .unwrap();
    let cmx = ExtractedNoteCommitment::from(note.commitment());

    let (epk_bytes, enc_ciphertext, out_with) = if ironwood {
        let ne = IronwoodNoteEncryption::new(None, note, memo);
        let epk = IronwoodDomain::epk_bytes(ne.epk()).0;
        let enc = ne.encrypt_note_plaintext();
        (
            epk,
            enc,
            Box::new(
                move |cv: &ValueCommitment, cmx: &ExtractedNoteCommitment, r: &mut StdRng| {
                    ne.encrypt_outgoing_plaintext(cv, cmx, r)
                },
            )
                as Box<
                    dyn FnOnce(&ValueCommitment, &ExtractedNoteCommitment, &mut StdRng) -> [u8; 80],
                >,
        )
    } else {
        let ne = OrchardNoteEncryption::new(None, note, memo);
        let epk = OrchardDomain::epk_bytes(ne.epk()).0;
        let enc = ne.encrypt_note_plaintext();
        (
            epk,
            enc,
            Box::new(
                move |cv: &ValueCommitment, cmx: &ExtractedNoteCommitment, r: &mut StdRng| {
                    ne.encrypt_outgoing_plaintext(cv, cmx, r)
                },
            )
                as Box<
                    dyn FnOnce(&ValueCommitment, &ExtractedNoteCommitment, &mut StdRng) -> [u8; 80],
                >,
        )
    };
    // Any valid Pallas point works as a (dummy) value commitment.
    let cv_net = ValueCommitment::from_bytes(&epk_bytes).unwrap();
    let out_ciphertext = out_with(&cv_net, &cmx, rng);

    Action::from_parts(
        nf,
        dummy_rk(),
        cmx,
        TransmittedNoteCiphertext {
            epk_bytes,
            enc_ciphertext,
            out_ciphertext,
        },
        cv_net,
        redpallas::Signature::from([0u8; 64]),
    )
    .unwrap()
}

fn orchard_bundle(
    actions: Vec<Action<redpallas::Signature<redpallas::SpendAuth>>>,
    version: BundleVersion,
) -> Option<orchard::Bundle<OrchardAuthorized, ZatBalance>> {
    let actions = NonEmpty::from_vec(actions)?;
    let proof = Proof::new(vec![0u8; Proof::expected_proof_size(actions.len())]);
    Some(
        orchard::Bundle::try_from_parts(
            actions,
            version.default_flags(),
            ZatBalance::zero(),
            Anchor::from_bytes([0u8; 32]).unwrap(),
            OrchardAuthorized::from_parts(proof, redpallas::Signature::from([0u8; 64])),
            version,
        )
        .unwrap(),
    )
}

fn sapling_output(
    rng: &mut StdRng,
    recipient: sapling::PaymentAddress,
    value: u64,
    memo: [u8; 512],
    pre_zip212: bool,
) -> OutputDescription<[u8; 192]> {
    let rseed = if pre_zip212 {
        Rseed::BeforeZip212(jubjub::Fr::from(rng.random::<u64>()))
    } else {
        Rseed::AfterZip212(rng.random())
    };
    let note = sapling::Note::from_parts(recipient, SaplingNoteValue::from_raw(value), rseed);
    let cmu = note.cmu();
    let cv = SaplingCv::derive(note.value(), ValueCommitTrapdoor::random(&mut *rng));
    let ne = sapling_note_encryption(None, note, memo, rng);
    let epk = SaplingDomain::epk_bytes(ne.epk());
    let enc = ne.encrypt_note_plaintext();
    let out = ne.encrypt_outgoing_plaintext(&cv, &cmu, rng);
    OutputDescription::from_parts(cv, cmu, epk, enc.0, out, [0u8; 192])
}

/// Orchard/Sapling-only specs give a v5 transaction in NU6.1; any Ironwood output gives v6 in NU6.3.
pub fn build_tx(specs: &[OutputSpec], rng_seed: u64) -> BuiltTx {
    if specs.iter().any(|s| matches!(s.to, Recipient::Ironwood(_))) {
        build_tx_at(specs, rng_seed, TxVersion::V6, NU6_3_HEIGHT)
    } else {
        build_tx_at(specs, rng_seed, TxVersion::V5, NU6_1_HEIGHT)
    }
}

/// Uses the branch active at `block_height`, so header and bundle versions match the height.
pub fn build_tx_at(
    specs: &[OutputSpec],
    rng_seed: u64,
    version: TxVersion,
    block_height: u32,
) -> BuiltTx {
    let mut rng = StdRng::seed_from_u64(rng_seed);
    let branch = BranchId::for_height(&NETWORK, BlockHeight::from_u32(block_height));
    let has_ironwood = specs.iter().any(|s| matches!(s.to, Recipient::Ironwood(_)));
    assert!(
        !has_ironwood || version == TxVersion::V6,
        "Ironwood bundles only exist in v6 transactions"
    );

    let mut orchard_actions = vec![];
    let mut ironwood_actions = vec![];
    let mut sapling_outputs = vec![];
    for s in specs {
        match &s.to {
            Recipient::Orchard(a) => {
                orchard_actions.push(orchard_action(&mut rng, *a, s.value, s.memo, false))
            }
            Recipient::Ironwood(a) => {
                ironwood_actions.push(orchard_action(&mut rng, *a, s.value, s.memo, true))
            }
            Recipient::Sapling(pa) => {
                sapling_outputs.push(sapling_output(&mut rng, *pa, s.value, s.memo, false))
            }
            Recipient::SaplingPreZip212(pa) => {
                sapling_outputs.push(sapling_output(&mut rng, *pa, s.value, s.memo, true))
            }
        }
    }

    let mut compact = vec![];
    for (i, a) in orchard_actions.iter().enumerate() {
        compact.push(compact_orchard(i as u32, a, false));
    }
    for (i, a) in ironwood_actions.iter().enumerate() {
        compact.push(compact_orchard(i as u32, a, true));
    }
    for (i, o) in sapling_outputs.iter().enumerate() {
        compact.push(CompactOut::Sapling {
            index: i as u32,
            cmu: hex::encode(o.cmu().to_bytes()),
            ephemeral_key: hex::encode(o.ephemeral_key().0),
            ciphertext: hex::encode(&o.enc_ciphertext().as_ref()[..52]),
        });
    }

    let orchard = orchard_bundle(
        orchard_actions,
        bundle_version_for_branch(branch, orchard::ValuePool::Orchard).unwrap(),
    );
    let sapling = if sapling_outputs.is_empty() {
        None
    } else {
        sapling::Bundle::from_parts(
            vec![],
            sapling_outputs,
            ZatBalance::zero(),
            SaplingAuthorized {
                binding_sig: [0u8; 64].into(),
            },
        )
    };
    let expiry = BlockHeight::from_u32(block_height + 40);
    let data = if version == TxVersion::V6 {
        let ironwood = orchard_bundle(
            ironwood_actions,
            bundle_version_for_branch(branch, orchard::ValuePool::Ironwood).unwrap(),
        );
        TransactionData::from_parts_v6(branch, 0, expiry, None, sapling, orchard, ironwood)
    } else {
        TransactionData::from_parts(
            TxVersion::V5,
            branch,
            0,
            expiry,
            None,
            None,
            sapling,
            orchard,
        )
    };
    let tx: Transaction = data.freeze().expect("freeze");
    let mut raw = vec![];
    tx.write(&mut raw).expect("serialize");
    BuiltTx {
        txid: tx.txid().to_string(),
        raw,
        block_height,
        compact,
    }
}

fn compact_orchard(
    index: u32,
    a: &Action<redpallas::Signature<redpallas::SpendAuth>>,
    ironwood: bool,
) -> CompactOut {
    let nullifier = hex::encode(a.nullifier().to_bytes());
    let cmx = hex::encode(a.cmx().to_bytes());
    let ephemeral_key = hex::encode(a.encrypted_note().epk_bytes);
    let ciphertext = hex::encode(&a.encrypted_note().enc_ciphertext.as_ref()[..52]);
    if ironwood {
        CompactOut::Ironwood {
            index,
            nullifier,
            cmx,
            ephemeral_key,
            ciphertext,
        }
    } else {
        CompactOut::Orchard {
            index,
            nullifier,
            cmx,
            ephemeral_key,
            ciphertext,
        }
    }
}
