//! In-memory credential cache of the daemon, with a fixed lifetime per entry.

use std::collections::BTreeMap;

use crate::locked::LockedBuf;
use crate::proto::MAX_ENTRIES;

pub struct Entry {
    /// Unix time in seconds. Wall clock, so time spent suspended counts.
    pub deadline: u64,
    pub value: LockedBuf,
}

#[derive(Default)]
pub struct Store {
    entries: BTreeMap<Vec<u8>, Entry>,
}

impl Store {
    /// Drops expired entries, which wipes their memory.
    pub fn purge(&mut self, now: u64) {
        self.entries.retain(|_, entry| entry.deadline > now);
    }

    pub fn get(&mut self, key: &[u8], now: u64) -> Option<&Entry> {
        self.purge(now);
        self.entries.get(key)
    }

    pub fn put(
        &mut self,
        key: Vec<u8>,
        value: LockedBuf,
        ttl: u32,
        now: u64,
    ) -> Result<(), &'static str> {
        self.purge(now);
        if ttl == 0 {
            return Err("lifetime must be positive");
        }
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&key) {
            return Err("cache is full");
        }
        self.entries.insert(
            key,
            Entry {
                deadline: now + u64::from(ttl),
                value,
            },
        );
        Ok(())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.entries.values().map(|entry| entry.deadline).min()
    }

    pub fn list(&self) -> impl ExactSizeIterator<Item = (&[u8], u64)> {
        self.entries
            .iter()
            .map(|(key, entry)| (key.as_slice(), entry.deadline))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(bytes: &[u8]) -> LockedBuf {
        let mut buf = LockedBuf::new(bytes.len()).unwrap();
        buf.as_mut_slice().copy_from_slice(bytes);
        buf
    }

    #[test]
    fn entry_is_served_until_its_deadline_and_not_after() {
        let mut store = Store::default();
        store
            .put(b"k".to_vec(), secret(b"s3cret"), 60, 1000)
            .unwrap();
        assert_eq!(store.get(b"k", 1059).unwrap().value.as_slice(), b"s3cret");
        assert_eq!(store.get(b"k", 1059).unwrap().deadline, 1060);
        assert!(store.get(b"k", 1060).is_none());
        assert_eq!(store.next_deadline(), None);
    }

    #[test]
    fn reading_does_not_extend_the_lifetime() {
        let mut store = Store::default();
        store.put(b"k".to_vec(), secret(b"x"), 60, 0).unwrap();
        for now in [10, 30, 59] {
            assert!(store.get(b"k", now).is_some());
        }
        assert_eq!(store.next_deadline(), Some(60));
    }

    #[test]
    fn rejects_zero_lifetime_and_overflowing_the_cache() {
        let mut store = Store::default();
        assert!(store.put(b"k".to_vec(), secret(b"x"), 0, 0).is_err());
        for i in 0..MAX_ENTRIES {
            store
                .put(i.to_string().into_bytes(), secret(b"x"), 60, 0)
                .unwrap();
        }
        assert!(store.put(b"extra".to_vec(), secret(b"x"), 60, 0).is_err());
        assert!(store.put(b"0".to_vec(), secret(b"y"), 60, 0).is_ok());
        assert!(store.put(b"extra".to_vec(), secret(b"x"), 60, 61).is_ok());
    }
}
