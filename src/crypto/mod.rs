//! Watch-only: nothing here touches spending keys, proving keys or persistent state.

pub mod address;
pub mod batch;
pub mod compact;
pub mod keys;
pub mod memo;
pub mod tx;
pub mod zip321;

use serde::Serialize;
use zcash_protocol::consensus::{Network, NetworkType, NetworkUpgrade, Parameters};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkName {
    Mainnet,
    Testnet,
}

impl NetworkName {
    /// Parses the API `network` field (`"mainnet"` / `"testnet"`, exact match).
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        match s {
            "mainnet" => Ok(Self::Mainnet),
            "testnet" => Ok(Self::Testnet),
            other => Err(CryptoError::InvalidNetwork(echo_short(other))),
        }
    }

    pub fn params(self) -> Network {
        match self {
            Self::Mainnet => Network::MainNetwork,
            Self::Testnet => Network::TestNetwork,
        }
    }

    pub fn network_type(self) -> NetworkType {
        match self {
            Self::Mainnet => NetworkType::Main,
            Self::Testnet => NetworkType::Test,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
        }
    }
}

pub(crate) fn network_type_name(n: NetworkType) -> &'static str {
    match n {
        NetworkType::Main => "mainnet",
        NetworkType::Test => "testnet",
        NetworkType::Regtest => "regtest",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Pool {
    Orchard,
    Sapling,
    /// The NU6.3 Ironwood pool (Orchard keys, note plaintext version 3).
    Ironwood,
}

/// ZIP-32 key scope of the incoming viewing key that decrypted a note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyScope {
    /// Payments received on addresses handed out to payers.
    External,
    /// Wallet-internal change.
    Internal,
}

impl From<zip32::Scope> for KeyScope {
    fn from(s: zip32::Scope) -> Self {
        match s {
            zip32::Scope::External => Self::External,
            zip32::Scope::Internal => Self::Internal,
        }
    }
}

/// Messages never include key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("unsupported network {0:?}; expected \"mainnet\" or \"testnet\"")]
    InvalidNetwork(String),
    #[error("key is encoded for {actual}, but the request network is {expected}")]
    NetworkMismatch {
        expected: &'static str,
        actual: &'static str,
    },
    #[error("invalid viewing key: {0}")]
    InvalidKey(String),
    #[error("spending keys and seed phrases are never accepted; supply a unified full viewing key (UFVK)")]
    SpendingKey,
    #[error("{field}: {reason}")]
    InvalidHex { field: String, reason: String },
    #[error("{field}: {reason}")]
    InvalidFieldValue { field: String, reason: String },
    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),
    #[error("{field}: invalid address: {reason}")]
    InvalidAddress { field: String, reason: String },
    #[error("{field}: address is for {actual}, but the request network is {expected}")]
    AddressNetworkMismatch {
        field: String,
        expected: &'static str,
        actual: &'static str,
    },
    #[error("{field}: {reason}")]
    InvalidAmount { field: String, reason: String },
    #[error("{field}: {reason}")]
    InvalidMemo { field: String, reason: String },
    #[error("invalid ZIP-321 payment request: {0}")]
    InvalidPaymentRequest(String),
    #[error("address generation failed: {0}")]
    AddressGeneration(String),
    #[error("{field}: {reason}")]
    InvalidBlockHeight { field: String, reason: String },
    /// The request would need more trial decryptions than `MAX_SCAN_WORK` allows.
    #[error(
        "request needs {work} trial decryptions (outputs × incoming viewing keys of all key \
         entries), MAX_SCAN_WORK is {max}; split it into smaller batches"
    )]
    ScanWorkExceeded { work: u64, max: u64 },
    /// The request was abandoned (timeout / client gone) and the work was stopped.
    #[error("processing was cancelled")]
    Cancelled,
}

pub fn check_scan_work(work: u64, max: u64) -> Result<(), CryptoError> {
    if work > max {
        return Err(CryptoError::ScanWorkExceeded { work, max });
    }
    Ok(())
}

/// Heights below Sapling activation usually mean an unset `0`; accepting them would pick ZIP-212 `Off` and drop every current Sapling note.
pub fn check_block_height(
    network: NetworkName,
    field: &str,
    height: u32,
) -> Result<(), CryptoError> {
    let sapling = network
        .params()
        .activation_height(NetworkUpgrade::Sapling)
        .map(u32::from)
        .unwrap_or(0);
    if height < sapling {
        return Err(CryptoError::InvalidBlockHeight {
            field: field.to_owned(),
            reason: format!(
                "{height} is below Sapling activation ({sapling}) on {}; \
                 pass the height of the block that contains the transaction",
                network.as_str()
            ),
        });
    }
    Ok(())
}

pub fn decode_hex_array<const N: usize>(field: &str, s: &str) -> Result<[u8; N], CryptoError> {
    let bytes = decode_hex(field, s)?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| CryptoError::InvalidHex {
        field: field.to_owned(),
        reason: format!("expected {N} bytes ({} hex chars), got {len} bytes", N * 2),
    })
}

pub fn decode_hex(field: &str, s: &str) -> Result<Vec<u8>, CryptoError> {
    hex::decode(s.trim()).map_err(|e| CryptoError::InvalidHex {
        field: field.to_owned(),
        reason: format!("not valid hex: {e}"),
    })
}

/// Longer `network` values may be a key sent in the wrong field, so none of them is echoed.
const MAX_ECHOED_NETWORK_LEN: usize = 16;

fn echo_short(s: &str) -> String {
    let n = s.chars().count();
    if n > MAX_ECHOED_NETWORK_LEN {
        format!("<{n} chars redacted>")
    } else {
        s.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_parse_is_strict() {
        assert_eq!(NetworkName::parse("testnet").unwrap(), NetworkName::Testnet);
        assert_eq!(NetworkName::parse("mainnet").unwrap(), NetworkName::Mainnet);
        for bad in ["Testnet", "main", "regtest", ""] {
            assert!(matches!(
                NetworkName::parse(bad),
                Err(CryptoError::InvalidNetwork(_))
            ));
        }
    }

    #[test]
    fn invalid_network_echoes_only_short_values() {
        let typo = NetworkName::parse("regtest").unwrap_err().to_string();
        assert!(typo.contains("\"regtest\""), "{typo}");
        let long = NetworkName::parse(&"q".repeat(17)).unwrap_err().to_string();
        assert!(!long.contains("qqq"), "{long}");
        assert!(long.contains("17 chars redacted"), "{long}");
    }

    #[test]
    fn block_height_floor() {
        assert!(check_block_height(NetworkName::Testnet, "h", 0).is_err());
        assert!(check_block_height(NetworkName::Testnet, "h", 279_999).is_err());
        assert!(check_block_height(NetworkName::Testnet, "h", 280_000).is_ok());
        assert!(check_block_height(NetworkName::Mainnet, "h", 419_199).is_err());
        assert!(check_block_height(NetworkName::Mainnet, "h", 419_200).is_ok());
    }

    #[test]
    fn hex_helpers() {
        assert_eq!(decode_hex_array::<2>("f", "abcd").unwrap(), [0xab, 0xcd]);
        assert!(matches!(
            decode_hex_array::<3>("f", "abcd"),
            Err(CryptoError::InvalidHex { .. })
        ));
        assert!(matches!(
            decode_hex("f", "zz"),
            Err(CryptoError::InvalidHex { .. })
        ));
    }
}
