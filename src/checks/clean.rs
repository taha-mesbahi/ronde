//! Files already scanned and found clean, so that the next round only reads what changed.
//!
//! A file is recognised by its disk, number, size and dates. The date of last change is kept by the
//! kernel: a program cannot set it back. Any new detection rule empties this memory.
use crate::store::{Store, write_private};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;

/// Files without known malware, and documents that ransomware did not damage.
pub const FILES: &str = "clean-files";
pub const DOCUMENTS: &str = "clean-documents";
const RULES: usize = 32;
const KEY: usize = 16;

pub type Key = [u8; KEY];

pub struct CleanFiles {
    rules: [u8; RULES],
    keys: HashSet<Key>,
}

pub fn key(info: &Metadata) -> Key {
    let mut hash = Sha256::new();
    for number in [info.dev(), info.ino(), info.size()] {
        hash.update(number.to_ne_bytes());
    }
    for number in [info.mtime(), info.mtime_nsec(), info.ctime(), info.ctime_nsec()] {
        hash.update(number.to_ne_bytes());
    }
    let mut key = Key::default();
    key.copy_from_slice(&hash.finalize()[..KEY]);
    key
}

impl CleanFiles {
    pub fn empty(rules: [u8; RULES]) -> CleanFiles {
        CleanFiles { rules, keys: HashSet::new() }
    }

    /// A missing, damaged or older memory is simply empty: everything is scanned.
    pub fn load(store: &Store, name: &str, rules: [u8; RULES]) -> CleanFiles {
        let bytes = fs::read(store.path(name)).unwrap_or_default();
        let keys = match bytes.split_at_checked(RULES) {
            Some((saved, keys)) if saved == rules && keys.len() % KEY == 0 => keys,
            _ => &[],
        };
        CleanFiles { rules, keys: keys.as_chunks::<KEY>().0.iter().copied().collect() }
    }

    /// False once the rules changed: what they found clean has to be read again.
    pub fn is_for(&self, rules: &[u8; RULES]) -> bool {
        self.rules == *rules
    }

    pub fn contains(&self, key: &Key) -> bool {
        self.keys.contains(key)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn add(&mut self, keys: &[Key]) {
        self.keys.extend(keys);
    }

    /// Keeps only what this round saw, so the memory never grows with deleted files.
    pub fn replace(&mut self, keys: Vec<Key>) {
        self.keys = keys.into_iter().collect();
    }

    pub fn save(&self, store: &Store, name: &str) -> io::Result<()> {
        self.save_with(&[], store, name)
    }

    /// Saves these keys too, while a scan is still using this memory.
    pub fn save_with(&self, new: &[Key], store: &Store, name: &str) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(RULES + (self.keys.len() + new.len()) * KEY);
        bytes.extend_from_slice(&self.rules);
        self.keys.iter().chain(new).for_each(|key| bytes.extend_from_slice(key));
        write_private(&store.path(name), &bytes)
    }
}
