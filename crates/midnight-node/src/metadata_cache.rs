//! A small least-recently-used cache of raw runtime metadata keyed by runtime
//! spec version.
//!
//! The node decides which runtime versions a block claims (through its `MNSV`
//! digest log), so the number of distinct keys is attacker-controlled. The cache
//! holds at most `capacity` versions and evicts the least recently used one
//! when full. A capacity of zero disables caching.

use std::collections::VecDeque;
use std::sync::Arc;

/// Bounded LRU cache of SCALE runtime metadata bytes by `runtime_version`.
#[derive(Debug)]
pub(crate) struct MetadataCache {
    capacity: usize,
    /// Cached entries, least recently used first.
    entries: VecDeque<(u32, Arc<Vec<u8>>)>,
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
    pub(crate) fn get(&mut self, version: u32) -> Option<Arc<Vec<u8>>> {
        let position = self.entries.iter().position(|(v, _)| *v == version)?;
        let entry = self.entries.remove(position)?;
        let metadata = Arc::clone(&entry.1);
        self.entries.push_back(entry);
        Some(metadata)
    }

    /// Caches `metadata` for `version` as most recently used, evicting the
    /// least recently used versions beyond capacity.
    pub(crate) fn insert(&mut self, version: u32, metadata: Arc<Vec<u8>>) {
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

    fn bytes(tag: &str) -> Arc<Vec<u8>> {
        Arc::new(tag.as_bytes().to_vec())
    }

    #[test]
    fn returns_what_was_inserted() {
        let mut cache = MetadataCache::new(2);
        cache.insert(1, bytes("v1"));
        assert_eq!(cache.get(1).as_deref().map(Vec::as_slice), Some(&b"v1"[..]));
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
        assert_eq!(
            cache.get(1).as_deref().map(Vec::as_slice),
            Some(&b"new"[..])
        );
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
