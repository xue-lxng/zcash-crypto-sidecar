use std::sync::Arc;

use serde::Serialize;
use zcash_address::unified::{self, Container, Encoding};
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedIncomingViewingKey};
use zip32::Scope;

use super::{network_type_name, CryptoError, NetworkName};

const MAX_KEY_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
    /// Unified Full Viewing Key (`uview1…` / `uviewtest1…`): External + Internal scopes.
    Ufvk,
    /// Unified Incoming Viewing Key (`uivk1…` / `uivktest1…`): External scope only.
    Uivk,
}

/// Which value pools a key has components for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Pools {
    pub orchard: bool,
    pub sapling: bool,
    pub transparent: bool,
}

/// One scope's Orchard IVK, pre-computed; the same keys serve the Ironwood pool.
#[derive(Clone)]
pub struct OrchardScopedIvk {
    pub scope: Scope,
    pub ivk: orchard::keys::IncomingViewingKey,
    pub prepared: orchard::keys::PreparedIncomingViewingKey,
}

#[derive(Clone)]
pub struct SaplingScopedIvk {
    pub scope: Scope,
    /// Canonical encoding of the IVK scalar; identifies the key for de-duplication.
    pub id: [u8; 32],
    pub prepared: sapling::keys::PreparedIncomingViewingKey,
}

pub struct ViewingKey {
    kind: KeyKind,
    network: NetworkName,
    pools: Pools,
    uivk: UnifiedIncomingViewingKey,
    orchard: Vec<OrchardScopedIvk>,
    sapling: Vec<SaplingScopedIvk>,
}

impl std::fmt::Debug for ViewingKey {
    // Never print key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewingKey")
            .field("kind", &self.kind)
            .field("network", &self.network)
            .field("pools", &self.pools)
            .finish_non_exhaustive()
    }
}

impl ViewingKey {
    pub fn kind(&self) -> KeyKind {
        self.kind
    }
    pub fn network(&self) -> NetworkName {
        self.network
    }
    pub fn pools(&self) -> Pools {
        self.pools
    }
    /// External-scope IVK (derived from the UFVK if needed), used for address derivation and diversifier-index recovery.
    pub fn uivk(&self) -> &UnifiedIncomingViewingKey {
        &self.uivk
    }
    /// Orchard IVKs, External first, then Internal (UFVK only).
    pub fn orchard_ivks(&self) -> &[OrchardScopedIvk] {
        &self.orchard
    }
    /// Sapling IVKs, External first, then Internal (UFVK only).
    pub fn sapling_ivks(&self) -> &[SaplingScopedIvk] {
        &self.sapling
    }

    fn from_ufvk(network: NetworkName, ufvk: &UnifiedFullViewingKey, pools: Pools) -> Self {
        let scopes = [Scope::External, Scope::Internal];
        let orchard = ufvk
            .orchard()
            .map(|fvk| {
                scopes
                    .iter()
                    .map(|&scope| {
                        let ivk = fvk.to_ivk(scope);
                        let prepared = orchard::keys::PreparedIncomingViewingKey::new(&ivk);
                        OrchardScopedIvk {
                            scope,
                            ivk,
                            prepared,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let sapling = ufvk
            .sapling()
            .map(|dfvk| {
                scopes
                    .iter()
                    .map(|&scope| {
                        let ivk = dfvk.to_ivk(scope);
                        SaplingScopedIvk {
                            scope,
                            id: ivk.to_repr(),
                            prepared: sapling::keys::PreparedIncomingViewingKey::new(&ivk),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            kind: KeyKind::Ufvk,
            network,
            pools,
            uivk: ufvk.to_unified_incoming_viewing_key(),
            orchard,
            sapling,
        }
    }

    fn from_uivk(network: NetworkName, uivk: UnifiedIncomingViewingKey, pools: Pools) -> Self {
        let orchard = uivk
            .orchard()
            .iter()
            .map(|ivk| OrchardScopedIvk {
                scope: Scope::External,
                ivk: ivk.clone(),
                prepared: orchard::keys::PreparedIncomingViewingKey::new(ivk),
            })
            .collect();
        let sapling = uivk
            .sapling()
            .iter()
            .map(|ivk| {
                let mut id = [0u8; 32];
                id.copy_from_slice(&ivk.to_bytes()[32..]);
                SaplingScopedIvk {
                    scope: Scope::External,
                    id,
                    prepared: ivk.prepare(),
                }
            })
            .collect();
        Self {
            kind: KeyKind::Uivk,
            network,
            pools,
            uivk,
            orchard,
            sapling,
        }
    }
}

/// Spending material gets its own error code and is never cached, logged or echoed.
fn looks_like_spending_key(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    // Sapling extended spending keys, legacy spending-key encodings, BIP-32 private keys.
    const PREFIXES: &[&str] = &["secret-", "xprv", "tprv", "zxsk", "uprv"];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    // Sprout spending keys: Base58Check, 52 chars, prefix "SK" (main) / "ST" (test).
    if s.len() == 52 && (s.starts_with("SK") || s.starts_with("ST")) {
        return true;
    }
    // BIP-39 mnemonic seed phrase: 12+ alphabetic words.
    let words: Vec<&str> = s.split_whitespace().collect();
    words.len() >= 12 && words.iter().all(|w| w.chars().all(|c| c.is_alphabetic()))
}

/// Rejects spending keys, keys for the other network, unknown encodings and keys with no Orchard or Sapling component.
pub fn parse_viewing_key(
    network: NetworkName,
    encoded: &str,
    expected: KeyKind,
) -> Result<ViewingKey, CryptoError> {
    let s = encoded.trim();
    if s.is_empty() {
        return Err(CryptoError::InvalidKey("key is empty".into()));
    }
    if looks_like_spending_key(s) {
        tracing::warn!("rejected spending key material supplied as a viewing key");
        return Err(CryptoError::SpendingKey);
    }
    if s.len() > MAX_KEY_LEN {
        return Err(CryptoError::InvalidKey(format!(
            "key is longer than {MAX_KEY_LEN} characters"
        )));
    }

    let lower = s.to_ascii_lowercase();
    let actual_kind = if lower.starts_with("uview") {
        KeyKind::Ufvk
    } else if lower.starts_with("uivk") {
        KeyKind::Uivk
    } else if lower.starts_with("zxview") {
        return Err(CryptoError::InvalidKey(
            "legacy Sapling extended full viewing keys are not supported; supply a UFVK".into(),
        ));
    } else {
        return Err(CryptoError::InvalidKey(
            "unrecognised encoding; expected a unified viewing key (uview… / uivk…)".into(),
        ));
    };
    if actual_kind != expected {
        let (want, got) = match expected {
            KeyKind::Ufvk => ("a UFVK (uview…)", "a UIVK"),
            KeyKind::Uivk => ("a UIVK (uivk…)", "a UFVK"),
        };
        return Err(CryptoError::InvalidKey(format!(
            "expected {want}, got {got}"
        )));
    }

    let check_network = |actual: zcash_protocol::consensus::NetworkType| {
        if actual == network.network_type() {
            Ok(())
        } else {
            Err(CryptoError::NetworkMismatch {
                expected: network.as_str(),
                actual: network_type_name(actual),
            })
        }
    };

    let key = match actual_kind {
        KeyKind::Ufvk => {
            let (net, _rev, container) = unified::Ufvk::decode(s)
                .map_err(|e| CryptoError::InvalidKey(format!("not a valid UFVK: {e}")))?;
            check_network(net)?;
            let transparent = container
                .items()
                .iter()
                .any(|i| matches!(i, unified::Fvk::P2pkh(_) | unified::Fvk::P2sh(_)));
            let ufvk = UnifiedFullViewingKey::parse(&container)
                .map_err(|e| CryptoError::InvalidKey(format!("UFVK item is invalid: {e}")))?;
            let pools = Pools {
                orchard: ufvk.orchard().is_some(),
                sapling: ufvk.sapling().is_some(),
                transparent,
            };
            ViewingKey::from_ufvk(network, &ufvk, pools)
        }
        KeyKind::Uivk => {
            let (net, _rev, container) = unified::Uivk::decode(s)
                .map_err(|e| CryptoError::InvalidKey(format!("not a valid UIVK: {e}")))?;
            check_network(net)?;
            let transparent = container
                .items()
                .iter()
                .any(|i| matches!(i, unified::Ivk::P2pkh(_) | unified::Ivk::P2sh(_)));
            let uivk = UnifiedIncomingViewingKey::decode(&network.params(), s)
                .map_err(|e| CryptoError::InvalidKey(format!("UIVK item is invalid: {e}")))?;
            let pools = Pools {
                orchard: uivk.orchard().is_some(),
                sapling: uivk.sapling().is_some(),
                transparent,
            };
            ViewingKey::from_uivk(network, uivk, pools)
        }
    };

    if !key.pools.orchard && !key.pools.sapling {
        return Err(CryptoError::InvalidKey(
            "key has no Orchard or Sapling component; shielded payments cannot be detected".into(),
        ));
    }
    Ok(key)
}

/// Bech32m forbids mixed case: all-uppercase is folded to lowercase, anything else kept verbatim so it can't hit a valid entry.
fn cache_key(network: NetworkName, kind: KeyKind, encoded: &str) -> (NetworkName, KeyKind, String) {
    let s = encoded.trim();
    let s = if s.bytes().any(|b| b.is_ascii_lowercase()) {
        s.to_owned()
    } else {
        s.to_ascii_lowercase()
    };
    (network, kind, s)
}

/// UFVK decoding and IVK pre-computation cost far more than a lookup, and scans reuse the same keys every block.
pub struct KeyCache {
    inner: moka::sync::Cache<(NetworkName, KeyKind, String), Arc<ViewingKey>>,
    parses: std::sync::atomic::AtomicU64,
}

impl KeyCache {
    pub fn new(capacity: u64) -> Self {
        Self {
            inner: moka::sync::Cache::new(capacity),
            parses: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Number of times a key was actually parsed (cache misses, failures included).
    pub fn parses(&self) -> u64 {
        self.parses.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Parses and caches on a miss (failures are not cached); concurrent misses for one key share a single parse.
    pub fn get_or_parse(
        &self,
        network: NetworkName,
        encoded: &str,
        expected: KeyKind,
    ) -> Result<Arc<ViewingKey>, CryptoError> {
        self.inner
            .try_get_with(cache_key(network, expected, encoded), || {
                self.parses
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                parse_viewing_key(network, encoded, expected).map(Arc::new)
            })
            .map_err(|e| (*e).clone())
    }

    /// Approximate number of cached entries.
    pub fn len(&self) -> u64 {
        self.inner.run_pending_tasks();
        self.inner.entry_count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MNEMONIC_12: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const MNEMONIC_11: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[rstest::rstest]
    #[case::sapling_extended_spending_key("secret-extended-key-test1qqqq", true)]
    #[case::sapling_extended_spending_key_upper("SECRET-EXTENDED-KEY-MAIN1QQQQ", true)]
    #[case::bip32_xprv("xprv9s21ZrQH143K", true)]
    #[case::bip32_tprv("tprv8ZgxMBicQKsP", true)]
    #[case::legacy_zxsk("zxsktest1qqqq", true)]
    #[case::unified_spending_key("uprv1qqqq", true)]
    #[case::sprout_mainnet_52("SKxoo5QkFQgTbdc6EWRKyHPMdmtNDJhqudrAVhen9b4kjCwN6CeV", true)]
    #[case::sprout_testnet_52("ST1t2TaGfmuGCYMXAqjD2DsNqDcrzr9nVMUAtomhPPTdbDS7Gkc5", true)]
    #[case::sprout_prefix_wrong_length(
        "SKxoo5QkFQgTbdc6EWRKyHPMdmtNDJhqudrAVhen9b4kjCwN6Ce",
        false
    )]
    #[case::mnemonic_12_words(MNEMONIC_12, true)]
    #[case::eleven_words_is_not_a_mnemonic(MNEMONIC_11, false)]
    #[case::words_with_digits_are_not_a_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon 42", false)]
    #[case::ufvk("uviewtest1abcdef", false)]
    #[case::uivk("uivktest1abcdef", false)]
    #[case::short_phrase("hello world", false)]
    fn spending_key_heuristics(#[case] input: &str, #[case] is_spending_key: bool) {
        assert_eq!(looks_like_spending_key(input), is_spending_key, "{input:?}");
    }

    #[test]
    fn garbage_is_rejected() {
        for bad in [
            "",
            "   ",
            "uviewtest1notavalidkey",
            "hello",
            "zxviewtestsapling1abc",
        ] {
            let err = parse_viewing_key(NetworkName::Testnet, bad, KeyKind::Ufvk).unwrap_err();
            assert!(
                matches!(err, CryptoError::InvalidKey(_)),
                "{bad:?} -> {err:?}"
            );
        }
    }
}
