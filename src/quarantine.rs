//! A folder where dangerous files wait, unable to be opened, until their owner decides.
//! Nothing is deleted without being asked.
use crate::store::{Store, fingerprint_untrusted};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

const LARGEST: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Isolated {
    /// Name of the file inside the quarantine folder.
    pub id: String,
    pub original: PathBuf,
    pub threat: String,
    pub at: Timestamp,
    /// Permissions to give back.
    mode: u32,
}

/// Names a file by its content, so that the owner's trust ends when the file changes.
pub fn trust_id(path: &Path) -> Option<String> {
    Some(format!("file {}", fingerprint_untrusted(path, LARGEST).ok()?))
}

/// Moves a file away. Fails, and changes nothing, when it is on another disk.
pub fn isolate(store: &Store, path: &Path, threat: &str) -> io::Result<Isolated> {
    let _alone = store.alone();
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() {
        return Err(io::Error::other("not a file"));
    }
    let folder = store.path("quarantine");
    DirBuilder::new().recursive(true).mode(0o700).create(&folder)?;
    let at = Timestamp::now();
    let id = format!("{}-{:x}", at.as_nanosecond(), Sha256::digest(path.as_os_str().as_encoded_bytes()));
    let isolated = Isolated {
        id: id.chars().take(60).collect(),
        original: path.to_path_buf(),
        threat: threat.to_owned(),
        at,
        mode: info.permissions().mode() & 0o777,
    };
    // Written first: a file must never be moved without a trace of where it came from.
    let mut list = store.isolated()?;
    list.push(isolated.clone());
    store.save_isolated(&list)?;
    let place = folder.join(&isolated.id);
    if let Err(error) = fs::rename(path, &place) {
        list.pop();
        store.save_isolated(&list)?;
        return Err(error);
    }
    fs::set_permissions(&place, Permissions::from_mode(0o400))?;
    Ok(isolated)
}

/// Puts a file back where it was, and trusts this exact content from now on.
pub fn restore(store: &Store, id: &str) -> io::Result<PathBuf> {
    take(store, id, |place, isolated| {
        if fs::symlink_metadata(&isolated.original).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "another file has taken its place"));
        }
        if let Some(folder) = isolated.original.parent() {
            fs::create_dir_all(folder)?;
        }
        if let Some(id) = trust_id(place) {
            store.trust([id])?;
        }
        fs::set_permissions(place, Permissions::from_mode(isolated.mode))?;
        fs::rename(place, &isolated.original)
    })
}

/// Where each file in quarantine is. Anything else in that folder is judged like the rest of the Mac.
pub fn places(store: &Store) -> BTreeSet<PathBuf> {
    let Ok(folder) = store.path("quarantine").canonicalize() else { return BTreeSet::new() };
    store.isolated().unwrap_or_default().iter().map(|isolated| folder.join(&isolated.id)).collect()
}

/// Deletes a file for good.
pub fn delete(store: &Store, id: &str) -> io::Result<PathBuf> {
    take(store, id, |place, _| match fs::remove_file(place) {
        // Someone emptied the folder: only its name was left.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    })
}

fn take(store: &Store, id: &str, act: impl FnOnce(&Path, &Isolated) -> io::Result<()>) -> io::Result<PathBuf> {
    let _alone = store.alone();
    let mut list = store.isolated()?;
    let index = list.iter().position(|isolated| isolated.id == id).ok_or(io::ErrorKind::NotFound)?;
    // The name comes from Ronde's own list, never from the caller.
    act(&store.path("quarantine").join(&list[index].id), &list[index])?;
    let isolated = list.remove(index);
    store.save_isolated(&list)?;
    Ok(isolated.original)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_leaves_and_comes_back_unchanged() {
        let root = std::env::temp_dir().join(format!("ronde-quarantine-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let store = Store::open(root.join("data")).unwrap();
        let file = root.join("tool.sh");
        fs::write(&file, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o755)).unwrap();

        let isolated = isolate(&store, &file, "TEST").unwrap();
        assert!(!file.exists());
        let place = store.path("quarantine").join(&isolated.id);
        assert_eq!(fs::metadata(&place).unwrap().permissions().mode() & 0o777, 0o400);

        // Something else took its place: nothing is replaced.
        fs::write(&file, "new").unwrap();
        assert!(restore(&store, &isolated.id).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        fs::remove_file(&file).unwrap();

        assert_eq!(restore(&store, &isolated.id).unwrap(), file);
        assert_eq!(fs::read_to_string(&file).unwrap(), "#!/bin/sh\n");
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(store.trusted().unwrap().contains(&trust_id(&file).unwrap()));

        let again = isolate(&store, &file, "TEST").unwrap();
        for bad in ["", "..", "../known.json", "nothing"] {
            assert!(delete(&store, bad).is_err() && restore(&store, bad).is_err());
        }
        delete(&store, &again.id).unwrap();
        let gone = isolate(&store, &store.path("known.json"), "TEST");
        assert!(gone.is_err() && delete(&store, &again.id).is_err());
        assert!(!file.exists() && store.isolated().unwrap().is_empty());
        assert!(isolate(&store, &root, "TEST").is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
