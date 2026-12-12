//! Chunks cost about [`TARGET_TRIALS_PER_CHUNK`] trials each and check the cancel token first, so an abandoned request stops within one chunk.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use std::collections::HashMap;

use rayon::prelude::*;
use zcash_note_encryption::{batch, BatchDomain, ShieldedOutput};
use zip32::Scope;

use super::{compact::ScanKey, CryptoError};

/// Who owns a de-duplicated IVK: `(index into the request's key list, scope)`.
pub type Owner = (usize, Scope);

/// Batched decryption reports only the first matching IVK, so IVKs are de-duplicated and each match goes to every owning `key_id`.
pub struct IvkSet<I> {
    pub ivks: Vec<I>,
    pub owners: Vec<Vec<Owner>>,
}

impl<I> IvkSet<I> {
    fn build<Id: std::hash::Hash + Eq>(items: impl Iterator<Item = (Id, I, Owner)>) -> Self {
        let mut index: HashMap<Id, usize> = HashMap::new();
        let mut set = IvkSet {
            ivks: Vec::new(),
            owners: Vec::new(),
        };
        for (id, ivk, owner) in items {
            match index.get(&id) {
                Some(&i) => set.owners[i].push(owner),
                None => {
                    index.insert(id, set.ivks.len());
                    set.ivks.push(ivk);
                    set.owners.push(vec![owner]);
                }
            }
        }
        set
    }

    pub fn len(&self) -> usize {
        self.ivks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ivks.is_empty()
    }
}

/// Shares a per-key result across owners of one parsed key, so a key under N `key_id`s is computed once.
pub(crate) struct PerKey<T> {
    seen: Vec<(*const super::keys::ViewingKey, T)>,
}

impl<T: Clone> PerKey<T> {
    pub(crate) fn new() -> Self {
        Self { seen: Vec::new() }
    }

    pub(crate) fn get(
        &mut self,
        key: &Arc<super::keys::ViewingKey>,
        compute: impl FnOnce() -> T,
    ) -> T {
        let ptr = Arc::as_ptr(key);
        if let Some((_, v)) = self.seen.iter().find(|(p, _)| *p == ptr) {
            return v.clone();
        }
        let v = compute();
        self.seen.push((ptr, v.clone()));
        v
    }
}

pub struct KeySet<'a> {
    pub keys: &'a [ScanKey],
    pub orchard: IvkSet<orchard::keys::PreparedIncomingViewingKey>,
    pub sapling: IvkSet<sapling::keys::PreparedIncomingViewingKey>,
    /// Orchard / Sapling IVKs summed over all key entries, duplicates included.
    orchard_entries: u64,
    sapling_entries: u64,
}

impl<'a> KeySet<'a> {
    pub fn new(keys: &'a [ScanKey]) -> Self {
        let orchard = IvkSet::build(keys.iter().enumerate().flat_map(|(ki, k)| {
            k.key
                .orchard_ivks()
                .iter()
                .map(move |s| (s.ivk.to_bytes(), s.prepared.clone(), (ki, s.scope)))
        }));
        let sapling = IvkSet::build(keys.iter().enumerate().flat_map(|(ki, k)| {
            k.key
                .sapling_ivks()
                .iter()
                .map(move |s| (s.id, s.prepared.clone(), (ki, s.scope)))
        }));
        let orchard_entries = keys.iter().map(|k| k.key.orchard_ivks().len() as u64).sum();
        let sapling_entries = keys.iter().map(|k| k.key.sapling_ivks().len() as u64).sum();
        Self {
            keys,
            orchard,
            sapling,
            orchard_entries,
            sapling_entries,
        }
    }

    /// Charged per key entry, not per distinct IVK: matches fan out to every entry, so this bounds both CPU and response size.
    pub fn work(&self, orchard_outputs: u64, sapling_outputs: u64) -> u64 {
        orchard_outputs
            .saturating_mul(self.orchard_entries)
            .saturating_add(sapling_outputs.saturating_mul(self.sapling_entries))
    }
}

/// Approximate number of (output × IVK) trial decryptions per chunk.
pub const TARGET_TRIALS_PER_CHUNK: usize = 8_192;

/// Cooperative cancellation flag shared between a request and its CPU work.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub fn check(&self) -> Result<(), CryptoError> {
        if self.is_cancelled() {
            Err(CryptoError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Cancels the token when dropped, e.g. on timeout or client disconnect.
    pub fn cancel_on_drop(&self) -> CancelOnDrop {
        CancelOnDrop(self.clone())
    }
}

#[derive(Debug)]
pub struct CancelOnDrop(CancelToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn chunk_len(ivks: usize) -> usize {
    (TARGET_TRIALS_PER_CHUNK / ivks.max(1)).clamp(1, 4_096)
}

/// One result per output: the decrypted value and the index of the IVK that matched.
pub type CompactResult<D> = Option<(
    (
        <D as zcash_note_encryption::Domain>::Note,
        <D as zcash_note_encryption::Domain>::Recipient,
    ),
    usize,
)>;

/// One result per output, including the memo.
pub type FullResult<D> = Option<(
    (
        <D as zcash_note_encryption::Domain>::Note,
        <D as zcash_note_encryption::Domain>::Recipient,
        <D as zcash_note_encryption::Domain>::Memo,
    ),
    usize,
)>;

/// Compact (52-byte ciphertext) trial decryption of every output with every IVK.
pub fn compact<D, O>(
    ivks: &[D::IncomingViewingKey],
    outputs: &[(D, O)],
    cancel: &CancelToken,
) -> Result<Vec<CompactResult<D>>, CryptoError>
where
    D: BatchDomain + Sync,
    D::IncomingViewingKey: Sync,
    D::Note: Send,
    D::Recipient: Send,
    O: ShieldedOutput<D> + Sync,
{
    if ivks.is_empty() {
        return Ok(outputs.iter().map(|_| None).collect());
    }
    let chunks = outputs
        .par_chunks(chunk_len(ivks.len()))
        .map(|chunk| {
            cancel.check()?;
            Ok(batch::try_compact_note_decryption(ivks, chunk))
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    Ok(chunks.into_iter().flatten().collect())
}

/// Full (580-byte ciphertext) trial decryption of every output with every IVK.
pub fn full<D, O>(
    ivks: &[D::IncomingViewingKey],
    outputs: &[(D, O)],
    cancel: &CancelToken,
) -> Result<Vec<FullResult<D>>, CryptoError>
where
    D: BatchDomain + Sync,
    D::IncomingViewingKey: Sync,
    D::Note: Send,
    D::Recipient: Send,
    D::Memo: Send,
    O: ShieldedOutput<D> + Sync,
{
    if ivks.is_empty() {
        return Ok(outputs.iter().map(|_| None).collect());
    }
    let chunks = outputs
        .par_chunks(chunk_len(ivks.len()))
        .map(|chunk| {
            cancel.check()?;
            Ok(batch::try_note_decryption(ivks, chunk))
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    Ok(chunks.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_and_guard() {
        let t = CancelToken::new();
        assert!(t.check().is_ok());
        {
            let _g = t.cancel_on_drop();
            assert!(!t.is_cancelled());
        }
        assert!(t.is_cancelled());
        assert_eq!(t.check(), Err(CryptoError::Cancelled));
    }

    /// A chunk stays within the trial budget unless one output alone exceeds it, and always makes progress.
    #[test]
    fn chunks_respect_the_trial_budget_and_make_progress() {
        for ivks in [0, 1, 2, 3, 7, 64, 2_000, 8_192, 8_193, 100_000] {
            let len = chunk_len(ivks);
            assert!(len >= 1, "ivks={ivks}");
            assert!(
                len * ivks.max(1) <= TARGET_TRIALS_PER_CHUNK || len == 1,
                "ivks={ivks}: {len} outputs per chunk"
            );
        }
    }
}
