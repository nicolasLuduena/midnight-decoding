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
//! same runtime version share one [`ParsedMetadata`] entry, so the first block
//! asked for its parsed metadata parses it for all of them. Metadata that does
//! not parse is not remembered: each attempt reports the [`DecodeError`]
//! again, and the cache drops the entry so the next block of that version
//! fetches the metadata afresh.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use midnight_decoding::block::{DecodeError, Metadata};

/// One runtime version's metadata as fetched from the node: its raw SCALE
/// bytes and, once a block first asks for it, its parsed form.
///
/// Clones share one entry, so a parse done through any of them serves all.
#[derive(Clone)]
pub(crate) struct ParsedMetadata(Arc<Entry>);

struct Entry {
    /// Raw SCALE runtime metadata bytes, as `state_getMetadata` returned them.
    bytes: Arc<Vec<u8>>,
    /// `bytes` parsed, filled by the first successful parse.
    parsed: OnceLock<Arc<Metadata>>,
    /// Held while parsing, so concurrent callers parse only once.
    parsing: Mutex<()>,
    /// Whether parsing `bytes` failed, so the cache should fetch them again.
    failed: AtomicBool,
}

impl ParsedMetadata {
    /// Wraps freshly fetched metadata bytes, not yet parsed.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Entry {
            bytes: Arc::new(bytes),
            parsed: OnceLock::new(),
            parsing: Mutex::new(()),
            failed: AtomicBool::new(false),
        }))
    }

    /// The raw SCALE metadata bytes this entry holds.
    pub(crate) fn bytes(&self) -> Arc<Vec<u8>> {
        Arc::clone(&self.0.bytes)
    }

    /// Returns `bytes` parsed.
    ///
    /// When `bytes` are this entry's own bytes, the parse is shared: done once
    /// and then handed out to every caller. Other bytes (a caller replaced
    /// them) are parsed on their own and never touch the shared entry. A
    /// parse failure is returned and not remembered.
    pub(crate) fn get_or_decode(&self, bytes: &Arc<Vec<u8>>) -> Result<Arc<Metadata>, DecodeError> {
        let entry = &self.0;
        if !Arc::ptr_eq(&entry.bytes, bytes) {
            return Metadata::decode(bytes).map(Arc::new);
        }

        if let Some(parsed) = entry.parsed.get() {
            return Ok(Arc::clone(parsed));
        }

        let _parsing = entry.parsing.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(parsed) = entry.parsed.get() {
            return Ok(Arc::clone(parsed));
        }

        match Metadata::decode(bytes) {
            Ok(metadata) => Ok(Arc::clone(entry.parsed.get_or_init(|| Arc::new(metadata)))),
            Err(error) => {
                entry.failed.store(true, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    /// Whether parsing this entry's bytes has failed.
    fn failed(&self) -> bool {
        self.0.failed.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for ParsedMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.0.parsed.get().is_some() {
            "parsed"
        } else if self.failed() {
            "failed to parse"
        } else {
            "not parsed"
        };
        f.debug_tuple("ParsedMetadata").field(&state).finish()
    }
}

/// The entry is derived from the raw metadata bytes a [`crate::FollowedBlock`]
/// holds beside it, so it never distinguishes two blocks: comparing the bytes
/// is enough.
impl PartialEq for ParsedMetadata {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ParsedMetadata {}

/// Bounded LRU cache of runtime metadata by `runtime_version`.
#[derive(Debug)]
pub(crate) struct MetadataCache {
    capacity: usize,
    /// Cached entries, least recently used first.
    entries: VecDeque<(u32, ParsedMetadata)>,
}

impl MetadataCache {
    /// Creates an empty cache holding at most `capacity` runtime versions.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: VecDeque::new(),
        }
    }

    /// Returns the metadata cached for `version`, marking it most recently
    /// used. Metadata that failed to parse is dropped and reported missing,
    /// so it is fetched again.
    pub(crate) fn get(&mut self, version: u32) -> Option<ParsedMetadata> {
        let position = self.entries.iter().position(|(v, _)| *v == version)?;
        let entry = self.entries.remove(position)?;
        if entry.1.failed() {
            return None;
        }
        let metadata = entry.1.clone();
        self.entries.push_back(entry);
        Some(metadata)
    }

    /// Caches `metadata` for `version` as most recently used, evicting the
    /// least recently used versions beyond capacity.
    pub(crate) fn insert(&mut self, version: u32, metadata: ParsedMetadata) {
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

    fn bytes(tag: &str) -> ParsedMetadata {
        ParsedMetadata::new(tag.as_bytes().to_vec())
    }

    fn raw(cached: Option<ParsedMetadata>) -> Option<Vec<u8>> {
        cached.map(|c| c.bytes().as_ref().clone())
    }

    fn preprod_metadata() -> Vec<u8> {
        let text = include_str!("../../../tests/fixtures/preprod_metadata.hex").trim();
        hex::decode(text.strip_prefix("0x").unwrap_or(text)).unwrap()
    }

    #[test]
    fn metadata_that_does_not_parse_is_not_remembered() {
        let entry = bytes("not metadata");

        assert!(matches!(
            entry.get_or_decode(&entry.bytes()),
            Err(DecodeError::Malformed(_))
        ));
        assert!(entry.0.parsed.get().is_none());
        assert!(matches!(
            entry.get_or_decode(&entry.bytes()),
            Err(DecodeError::Malformed(_))
        ));
    }

    #[test]
    fn metadata_that_failed_to_parse_is_dropped_from_the_cache() {
        let mut cache = MetadataCache::new(2);
        let broken = bytes("not metadata");
        cache.insert(1, broken.clone());
        cache.insert(2, bytes("v2"));

        assert!(cache.get(1).is_some(), "not yet known to be broken");
        assert!(broken.get_or_decode(&broken.bytes()).is_err());

        assert!(cache.get(1).is_none());
        assert_eq!(cache.len(), 1);
        assert!(cache.get(2).is_some());
    }

    #[test]
    fn copies_of_an_entry_share_one_parse() {
        let mut cache = MetadataCache::new(1);
        let entry = ParsedMetadata::new(preprod_metadata());
        cache.insert(1, entry.clone());
        let copy = cache.get(1).unwrap();

        let first = entry.get_or_decode(&entry.bytes()).unwrap();
        let second = copy.get_or_decode(&copy.bytes()).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn other_bytes_are_parsed_on_their_own_without_touching_the_entry() {
        let entry = ParsedMetadata::new(preprod_metadata());
        let replaced = Arc::new(preprod_metadata());

        let parsed = entry.get_or_decode(&replaced).unwrap();
        assert!(
            entry.0.parsed.get().is_none(),
            "the entry must stay unparsed"
        );

        let garbage = Arc::new(b"garbage".to_vec());
        assert!(entry.get_or_decode(&garbage).is_err());
        assert!(
            !entry.failed(),
            "a caller's bytes must not mark the entry failed"
        );

        let shared = entry.get_or_decode(&entry.bytes()).unwrap();
        assert!(!Arc::ptr_eq(&parsed, &shared));
    }

    #[test]
    fn concurrent_callers_parse_once_and_share_the_result() {
        let entry = ParsedMetadata::new(preprod_metadata());

        let parsed: Vec<Arc<Metadata>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| entry.get_or_decode(&entry.bytes()).unwrap()))
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });

        for each in &parsed {
            assert!(Arc::ptr_eq(each, &parsed[0]));
        }
    }

    #[test]
    fn debug_shows_the_parse_state_without_the_metadata() {
        let unparsed = bytes("not metadata");
        assert_eq!(format!("{unparsed:?}"), r#"ParsedMetadata("not parsed")"#);

        assert!(unparsed.get_or_decode(&unparsed.bytes()).is_err());
        assert_eq!(
            format!("{unparsed:?}"),
            r#"ParsedMetadata("failed to parse")"#
        );

        let parsed = ParsedMetadata::new(preprod_metadata());
        assert!(parsed.get_or_decode(&parsed.bytes()).is_ok());
        assert_eq!(format!("{parsed:?}"), r#"ParsedMetadata("parsed")"#);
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
