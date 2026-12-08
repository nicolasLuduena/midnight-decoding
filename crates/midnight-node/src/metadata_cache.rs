//! A small least-recently-used cache of runtime metadata keyed by runtime
//! spec version, holding the raw SCALE bytes and, once first asked for, the
//! parsed [`Metadata`].
//!
//! The node decides which runtime versions a block claims (through its `MNSV`
//! digest log), so the number of distinct keys is attacker-controlled. The cache
//! holds at most `capacity` versions and evicts the least recently used one
//! when full. A capacity of zero disables caching.
//!
//! Metadata is parsed lazily, at most once per cached version: blocks of the
//! same runtime version share one [`ParsedMetadata`] cell, so the first block
//! asked for its parsed metadata parses it for all of them. Metadata that does
//! not parse leaves the cell empty, so no broken state is cached and each
//! attempt reports the [`DecodeError`] again.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, OnceLock};

use midnight_decoding::block::{DecodeError, Metadata};

/// The parsed form of one runtime version's metadata, filled on first use and
/// shared by every block of that version that was served from the same cache
/// entry.
#[derive(Clone, Default)]
pub(crate) struct ParsedMetadata(Arc<OnceLock<Arc<Metadata>>>);

impl ParsedMetadata {
    /// Returns the parsed metadata, parsing `bytes` if no block sharing this
    /// cell has done so yet. A parse failure is returned and not remembered.
    pub(crate) fn get_or_decode(&self, bytes: &[u8]) -> Result<Arc<Metadata>, DecodeError> {
        if let Some(parsed) = self.0.get() {
            return Ok(Arc::clone(parsed));
        }

        let decoded = Arc::new(Metadata::decode(bytes)?);
        // Another clone may have parsed concurrently; keep whichever won.
        Ok(Arc::clone(self.0.get_or_init(|| decoded)))
    }
}

impl fmt::Debug for ParsedMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.0.get().is_some() {
            "parsed"
        } else {
            "not parsed"
        };
        f.debug_tuple("ParsedMetadata").field(&state).finish()
    }
}

/// The cell is derived from the raw metadata bytes it sits beside, so it never
/// distinguishes two values: comparing the bytes is enough.
impl PartialEq for ParsedMetadata {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ParsedMetadata {}

/// One cached runtime version: its raw SCALE metadata and its parsed form.
#[derive(Debug, Clone)]
pub(crate) struct CachedMetadata {
    /// Raw SCALE runtime metadata bytes, as `state_getMetadata` returned them.
    pub(crate) bytes: Arc<Vec<u8>>,
    /// The parsed metadata, filled the first time a block asks for it.
    pub(crate) parsed: ParsedMetadata,
}

impl CachedMetadata {
    /// Wraps freshly fetched metadata bytes, not yet parsed.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Arc::new(bytes),
            parsed: ParsedMetadata::default(),
        }
    }
}

/// Bounded LRU cache of runtime metadata by `runtime_version`.
#[derive(Debug)]
pub(crate) struct MetadataCache {
    capacity: usize,
    /// Cached entries, least recently used first.
    entries: VecDeque<(u32, CachedMetadata)>,
}

impl MetadataCache {
    /// Creates an empty cache holding at most `capacity` runtime versions.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: VecDeque::new(),
        }
    }

    /// Returns the metadata cached for `version`, marking it most recently used.
    pub(crate) fn get(&mut self, version: u32) -> Option<CachedMetadata> {
        let position = self.entries.iter().position(|(v, _)| *v == version)?;
        let entry = self.entries.remove(position)?;
        let metadata = entry.1.clone();
        self.entries.push_back(entry);
        Some(metadata)
    }

    /// Caches `metadata` for `version` as most recently used, evicting the
    /// least recently used versions beyond capacity.
    pub(crate) fn insert(&mut self, version: u32, metadata: CachedMetadata) {
        if self.capacity == 0 {
            return;
        }

        self.entries.retain(|(v, _)| *v != version);
        while self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((version, metadata));
    }

    /// Number of runtime versions currently cached.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(tag: &str) -> CachedMetadata {
        CachedMetadata::new(tag.as_bytes().to_vec())
    }

    fn raw(cached: Option<CachedMetadata>) -> Option<Vec<u8>> {
        cached.map(|c| c.bytes.as_ref().clone())
    }

    #[test]
    fn metadata_that_does_not_parse_is_not_remembered() {
        let parsed = ParsedMetadata::default();

        assert!(matches!(
            parsed.get_or_decode(b"not metadata"),
            Err(DecodeError::Malformed(_))
        ));
        assert!(parsed.0.get().is_none());
        assert!(matches!(
            parsed.get_or_decode(b"not metadata"),
            Err(DecodeError::Malformed(_))
        ));
    }

    #[test]
    fn a_cached_entry_shares_its_parsed_cell_with_every_copy() {
        let mut cache = MetadataCache::new(1);
        let entry = bytes("v1");
        cache.insert(1, entry.clone());

        let copy = cache.get(1).unwrap();

        assert!(Arc::ptr_eq(&entry.parsed.0, &copy.parsed.0));
        assert!(Arc::ptr_eq(&entry.bytes, &copy.bytes));
    }

    #[test]
    fn returns_what_was_inserted() {
        let mut cache = MetadataCache::new(2);
        cache.insert(1, bytes("v1"));
        assert_eq!(raw(cache.get(1)).as_deref(), Some(&b"v1"[..]));
        assert!(cache.get(2).is_none());
    }

    #[test]
    fn evicts_least_recently_used_when_full() {
        let mut cache = MetadataCache::new(2);
        cache.insert(1, bytes("v1"));
        cache.insert(2, bytes("v2"));
        // Touch v1 so v2 becomes the least recently used.
        assert!(cache.get(1).is_some());
        cache.insert(3, bytes("v3"));

        assert!(cache.get(2).is_none());
        assert!(cache.get(1).is_some());
        assert!(cache.get(3).is_some());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn reinserting_a_version_replaces_it_without_growing() {
        let mut cache = MetadataCache::new(2);
        cache.insert(1, bytes("old"));
        cache.insert(1, bytes("new"));
        assert_eq!(cache.len(), 1);
        assert_eq!(raw(cache.get(1)).as_deref(), Some(&b"new"[..]));
    }

    #[test]
    fn zero_capacity_caches_nothing() {
        let mut cache = MetadataCache::new(0);
        cache.insert(1, bytes("v1"));
        assert_eq!(cache.len(), 0);
        assert!(cache.get(1).is_none());
    }

    #[test]
    fn never_exceeds_capacity_under_many_distinct_versions() {
        let mut cache = MetadataCache::new(4);
        for version in 0..1_000 {
            cache.insert(version, bytes("x"));
            assert!(cache.len() <= 4);
        }
        assert!(cache.get(999).is_some());
        assert!(cache.get(995).is_none());
    }
}
