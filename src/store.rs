//! Ronde's private folder: what it already knows about this Mac, spyware lists, extra rules, reports.
use crate::incident::Incident;
use crate::lists::{Source, Update};
use crate::quarantine::Isolated;
use crate::round::AiTest;
use crate::settings::Settings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

pub struct Store {
    folder: PathBuf,
    /// Two jobs of the live watch must not change the same list at the same time.
    turn: Mutex<()>,
}

/// Things the user has already seen. Anything else is reported at every round until it is accepted.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Known {
    pub seen: BTreeSet<String>,
}

impl Store {
    pub fn open(folder: PathBuf) -> io::Result<Store> {
        DirBuilder::new().recursive(true).mode(0o700).create(&folder)?;
        Ok(Store { folder, turn: Mutex::new(()) })
    }

    pub fn default_folder() -> PathBuf {
        crate::mac::home().join("Library/Application Support/Ronde")
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.folder.join(name)
    }

    /// `None` before the first round. A damaged file is an error, never an empty memory.
    pub fn known(&self) -> io::Result<Option<Known>> {
        self.load("known.json")
    }

    pub fn remember(&self, known: &Known) -> io::Result<()> {
        self.save("known.json", known)
    }

    /// Things the owner chose to trust, one by one. Kept apart from what was merely seen.
    pub fn trusted(&self) -> io::Result<BTreeSet<String>> {
        Ok(self.load("trusted.json")?.unwrap_or_default())
    }

    pub fn trust(&self, ids: impl IntoIterator<Item = String>) -> io::Result<()> {
        let mut trusted = self.trusted()?;
        trusted.extend(ids);
        self.save("trusted.json", &trusted)
    }

    /// Programs the owner does not want to run.
    pub fn blocked(&self) -> io::Result<BTreeSet<PathBuf>> {
        Ok(self.load("blocked.json")?.unwrap_or_default())
    }

    pub fn save_blocked(&self, programs: &BTreeSet<PathBuf>) -> io::Result<()> {
        self.save("blocked.json", programs)
    }

    pub fn settings(&self) -> io::Result<Settings> {
        Ok(self.load("settings.json")?.unwrap_or_default())
    }

    pub fn save_settings(&self, settings: &Settings) -> io::Result<()> {
        self.save("settings.json", settings)
    }

    /// Held while a list is read, changed and saved.
    pub fn alone(&self) -> MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn isolated(&self) -> io::Result<Vec<Isolated>> {
        Ok(self.load("quarantine.json")?.unwrap_or_default())
    }

    pub fn save_isolated(&self, list: &[Isolated]) -> io::Result<()> {
        self.save("quarantine.json", &list)
    }

    /// The last search for new lists of threats.
    pub fn list_update(&self, source: Source) -> io::Result<Update> {
        Ok(self.load(&source.file())?.unwrap_or_default())
    }

    pub fn save_list_update(&self, source: Source, update: &Update) -> io::Result<()> {
        self.save(&source.file(), update)
    }

    pub fn ai_test(&self) -> io::Result<Option<AiTest>> {
        self.load("ai-test.json")
    }

    pub fn save_ai_test(&self, test: &AiTest) -> io::Result<()> {
        self.save("ai-test.json", test)
    }

    /// What the live watch noticed on this Mac, oldest first.
    pub fn incidents(&self) -> io::Result<Vec<Incident>> {
        Ok(self.load("incidents.json")?.unwrap_or_default())
    }

    pub fn save_incidents(&self, incidents: &[Incident]) -> io::Result<()> {
        self.save("incidents.json", &incidents)
    }

    /// Held by `ronde watch` as long as it runs. macOS releases it even after a crash.
    /// `None` when another one is already watching.
    pub fn watch_lock(&self) -> io::Result<Option<File>> {
        self.lock("watch.lock")
    }

    pub fn lock(&self, name: &str) -> io::Result<Option<File>> {
        let file = self.lock_file(name)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    pub fn is_watched(&self) -> bool {
        self.lock_file("watch.lock").is_ok_and(|file| matches!(file.try_lock_shared(), Err(TryLockError::WouldBlock)))
    }

    fn lock_file(&self, name: &str) -> io::Result<File> {
        OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(self.path(name))
    }

    fn load<T: serde::de::DeserializeOwned>(&self, name: &str) -> io::Result<Option<T>> {
        match fs::read(self.path(name)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|error| io::Error::other(format!("{} is damaged: {error}", self.path(name).display()))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn save(&self, name: &str, value: &impl Serialize) -> io::Result<()> {
        write_private(&self.path(name), &serde_json::to_vec_pretty(value)?)
    }
}

/// Reports name programs and files of this Mac, so only its owner may read them.
/// Written beside the target, then swapped in: an older file's wider permissions never apply.
pub fn write_private(target: &Path, content: &[u8]) -> io::Result<()> {
    let mut name = target.file_name().ok_or_else(|| io::Error::other("no file name"))?.to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let draft = target.with_file_name(name);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&draft)
        .and_then(|mut file| file.write_all(content))
        .and_then(|()| fs::rename(&draft, target));
    if written.is_err() {
        let _ = fs::remove_file(&draft);
    }
    written
}

/// Why a file was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Unread {
    TooLarge,
    /// In iCloud only. Reading it would download it.
    Online,
    /// A folder, a pipe, a device or a link.
    NotAFile,
    /// An archive that is damaged, too large once open, or locked with a password.
    Locked,
    Refused,
}

const SF_DATALESS: u32 = 0x4000_0000;

/// True for what iCloud, OneDrive and their like only keep on their servers.
pub fn is_only_online(path: &Path) -> bool {
    use std::os::macos::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|info| info.st_flags() & SF_DATALESS != 0)
}

/// Reads a file somebody else controls, whole or not at all.
pub fn read_untrusted(path: &Path, limit: u64) -> Result<Vec<u8>, Unread> {
    let (file, info) = open_untrusted(path)?;
    if info.len() > limit {
        return Err(Unread::TooLarge);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(info.len()).map_err(|_| Unread::TooLarge)? + 1);
    file.take(limit + 1).read_to_end(&mut bytes).map_err(|_| Unread::Refused)?;
    if bytes.len() as u64 > limit { Err(Unread::TooLarge) } else { Ok(bytes) }
}

/// SHA-256 of a file somebody else controls, in hexadecimal. Read piece by piece, whatever its size.
pub fn fingerprint_untrusted(path: &Path, limit: u64) -> Result<String, Unread> {
    let (file, info) = open_untrusted(path)?;
    let mut hash = Sha256::new();
    let read = io::copy(&mut file.take(limit + 1), &mut hash).map_err(|_| Unread::Refused)?;
    if info.len().max(read) > limit { Err(Unread::TooLarge) } else { Ok(format!("{:x}", hash.finalize())) }
}

/// Opens a file somebody else controls: never follows a link, never waits on a pipe
/// and never downloads from iCloud.
pub fn open_untrusted(path: &Path) -> Result<(File, Metadata), Unread> {
    use std::os::macos::fs::MetadataExt;
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let before = fs::symlink_metadata(path).map_err(|_| Unread::Refused)?;
    if !before.is_file() {
        return Err(Unread::NotAFile);
    }
    if before.st_flags() & SF_DATALESS != 0 {
        return Err(Unread::Online);
    }
    let file: File = OpenOptions::new().read(true).custom_flags(flags).open(path).map_err(|_| Unread::Refused)?;
    // Asked again on the open file: the path could have been swapped since.
    let info = file.metadata().map_err(|_| Unread::Refused)?;
    if info.is_file() { Ok((file, info)) } else { Err(Unread::NotAFile) }
}
