//! Safe copies of the documents, to give them back after ransomware. Only when the user asks for them.
//!
//! On a Mac disk, a copy shares the space of its original until one of them changes, so these copies
//! cost almost nothing at first. Each document has one copy: the last healthy version.
use crate::checks::files::walk_where;
use crate::guard::is_ignored;
use crate::health::{self, Health, is_document};
use crate::mac;
use crate::store::Store;
use jiff::{Timestamp, tz::TimeZone};
use rayon::prelude::*;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Ronde never fills the disk for these copies.
const KEEP_FREE: u64 = 20 * 1024 * 1024 * 1024;
/// How long the copy of a deleted document stays.
const AFTER_DELETION: Duration = Duration::from_secs(7 * 24 * 3600);

pub struct Copies {
    folder: PathBuf,
    /// Where recovered documents are put.
    destination: PathBuf,
}

fn private_folder(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

impl Copies {
    pub fn open(store: &Store, destination: PathBuf) -> io::Result<Copies> {
        let folder = store.path("copies");
        private_folder(&folder)?;
        Ok(Copies { folder, destination })
    }

    /// The same path as the original, under Ronde's own folder.
    fn place(&self, document: &Path) -> Option<PathBuf> {
        let mut parts = document.components();
        let absolute = parts.next() == Some(Component::RootDir);
        let rest = parts.as_path();
        let plain = rest.components().all(|part| matches!(part, Component::Normal(_)));
        (absolute && plain).then(|| self.folder.join(rest))
    }

    /// Copies a healthy document that changed. Returns false when there was nothing to do.
    pub fn keep(&self, document: &Path) -> io::Result<bool> {
        let Some(place) = self.place(document) else { return Ok(false) };
        let info = fs::symlink_metadata(document)?;
        let same = |copy: fs::Metadata| copy.len() == info.len() && copy.modified().ok() == info.modified().ok();
        // Without a shared disk, a copy would really double the space used.
        let shares_space = fs::metadata(&self.folder)?.dev() == info.dev();
        if !info.is_file() || !shares_space || fs::symlink_metadata(&place).is_ok_and(same) {
            return Ok(false);
        }
        // Never replaces a good copy by a damaged document.
        if !matches!(health::check(document), Ok(Health::Healthy | Health::Unknown)) || !self.has_space() {
            return Ok(false);
        }
        let folder = place.parent().ok_or_else(|| io::Error::other("no folder"))?;
        private_folder(folder)?;
        let draft = folder.join(format!(".ronde-{}-{:?}", std::process::id(), std::thread::current().id()));
        let copied = fs::copy(document, &draft)
            .and_then(|_| File::open(&draft)?.set_modified(info.modified()?))
            // The document may have been damaged while it was copied.
            .and_then(|()| match health::check(&draft) {
                Ok(Health::Healthy | Health::Unknown) => fs::rename(&draft, &place),
                _ => Err(io::Error::other("damaged during the copy")),
            });
        if copied.is_err() {
            let _ = fs::remove_file(&draft);
        }
        copied.map(|()| true)
    }

    fn has_space(&self) -> bool {
        mac::free_space(&self.folder).is_some_and(|free| free > KEEP_FREE)
    }

    /// Copies what changed since last time. Code repositories are left out: they have their own history.
    pub fn keep_all(&self, folders: &[PathBuf]) -> usize {
        let enter = |folder: &Path| {
            let name = folder.file_name().unwrap_or_default().to_string_lossy();
            !is_ignored(&name) && !folder.join(".git").exists()
        };
        let documents = folders.par_iter().flat_map(|folder| walk_where(folder, &enter).files);
        let copied = documents.filter(|file| is_document(file) && self.keep(file).is_ok_and(|copied| copied)).count();
        self.forget_deleted();
        copied
    }

    fn forget_deleted(&self) {
        walk_where(&self.folder, &|_| true).files.par_iter().for_each(|copy| {
            let original = copy.strip_prefix(&self.folder).map(|rest| Path::new("/").join(rest));
            // Set by the kernel when the copy was made or last read here with its original gone.
            let age = fs::metadata(copy).ok().and_then(|info| {
                let changed = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(info.ctime()).ok()?);
                changed.elapsed().ok()
            });
            if original.is_ok_and(|original| !original.exists()) && age.is_some_and(|age| age > AFTER_DELETION) {
                let _ = fs::remove_file(copy);
            }
        });
    }

    /// Puts healthy copies in a new folder. Nothing that exists is ever replaced.
    pub fn recover(&self, documents: &[PathBuf], at: Timestamp) -> Option<(PathBuf, usize)> {
        let time = at.to_zoned(TimeZone::system()).strftime("%Y-%m-%d %H.%M.%S").to_string();
        let folder = self.destination.join(format!("Ronde {time}"));
        let given_back = documents.iter().filter(|document| self.give_back(document, &folder).is_ok()).count();
        (given_back > 0).then_some((folder, given_back))
    }

    fn give_back(&self, document: &Path, folder: &Path) -> io::Result<()> {
        let copy = self.place(document).ok_or_else(|| io::Error::other("no copy"))?;
        if !fs::symlink_metadata(&copy)?.is_file() {
            return Err(io::Error::other("no copy"));
        }
        let home = mac::home();
        let rest = document.strip_prefix(&home).or_else(|_| document.strip_prefix("/")).map_err(io::Error::other)?;
        let target = folder.join(rest);
        if fs::symlink_metadata(&target).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        private_folder(target.parent().unwrap_or(folder))?;
        fs::copy(copy, target).map(drop)
    }
}
