use zcash_keys::{
    address::UnifiedAddress,
    keys::{AddressGenerationError, ReceiverRequirement, UnifiedAddressRequest},
};
use zip32::DiversifierIndex;

use super::{keys::ViewingKey, CryptoError};

/// Requires (not allows) every shielded receiver, so Sapling-invalid indices are skipped; decryption reuses it so addresses match byte for byte.
pub fn address_request(key: &ViewingKey) -> Result<UnifiedAddressRequest, CryptoError> {
    let req = |present: bool| {
        if present {
            ReceiverRequirement::Require
        } else {
            ReceiverRequirement::Omit
        }
    };
    let pools = key.pools();
    UnifiedAddressRequest::custom(
        req(pools.orchard),
        req(pools.sapling),
        ReceiverRequirement::Omit,
    )
    .map_err(|e| CryptoError::AddressGeneration(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedAddress {
    pub unified_address: String,
    pub requested_index: u64,
    /// First index `>= requested_index` valid for Sapling; equals `requested_index` for Orchard-only keys.
    pub used_index: u64,
    pub receivers: Vec<&'static str>,
}

/// Derives the Unified Address at the first valid diversifier index `>= index`.
pub fn derive_address(key: &ViewingKey, index: u64) -> Result<DerivedAddress, CryptoError> {
    let (ua, used) = key
        .uivk()
        .find_address(DiversifierIndex::from(index), address_request(key)?)
        .map_err(describe_generation_error)?;
    let used_index = diversifier_index_to_u64(used).ok_or_else(|| {
        CryptoError::AddressGeneration(
            "no valid diversifier index within the u64 range at or above the requested index"
                .into(),
        )
    })?;
    Ok(DerivedAddress {
        unified_address: ua.encode(&key.network().params()),
        requested_index: index,
        used_index,
        receivers: receivers(&ua),
    })
}

/// Re-derives the Unified Address at exactly diversifier index `j` (no search).
pub(crate) fn address_at(key: &ViewingKey, j: DiversifierIndex) -> Option<String> {
    key.uivk()
        .address(j, address_request(key).ok()?)
        .ok()
        .map(|ua| ua.encode(&key.network().params()))
}

/// Receiver types present in `ua`, in preference order.
pub fn receivers(ua: &UnifiedAddress) -> Vec<&'static str> {
    let mut out = Vec::with_capacity(3);
    if ua.has_orchard() {
        out.push("orchard");
    }
    if ua.has_sapling() {
        out.push("sapling");
    }
    if ua.has_transparent() {
        out.push("transparent");
    }
    out
}

/// Converts an 88-bit diversifier index to `u64` if it fits.
pub fn diversifier_index_to_u64(j: DiversifierIndex) -> Option<u64> {
    let bytes = j.as_bytes();
    if bytes[8..].iter().any(|b| *b != 0) {
        return None;
    }
    let mut le = [0u8; 8];
    le.copy_from_slice(&bytes[..8]);
    Some(u64::from_le_bytes(le))
}

fn describe_generation_error(e: AddressGenerationError) -> CryptoError {
    CryptoError::AddressGeneration(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diversifier_index_roundtrip() {
        for v in [0u64, 1, 42, u64::MAX] {
            assert_eq!(diversifier_index_to_u64(DiversifierIndex::from(v)), Some(v));
        }
        let mut big = [0u8; 11];
        big[10] = 1;
        assert_eq!(diversifier_index_to_u64(DiversifierIndex::from(big)), None);
    }
}
