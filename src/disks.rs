//! Documents kept outside the usual folders: on external disks, as soon as they are plugged in, and in the
//! folders of iCloud, OneDrive and their like.
//!
//! macOS may ask the owner about each of them, and wait for hours. Each question is asked apart, so that
//! nothing else waits for the answer.
//!
//! The disks of Time Machine are left alone. macOS protects its backups itself, and reading along would slow
//! them down.
use crate::guard::{cloud_folders, is_protected};
use crate::mac;
use crate::sentinel::{Live, Pace};
use crate::store::is_only_online;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

const VOLUMES: &str = "/Volumes";
/// How often Ronde looks whether a disk came or left.
const LOOK: Duration = Duration::from_secs(5);
const NAP: Duration = Duration::from_secs(1);

/// Follows these places until the watch ends.
pub fn stand(home: &Path, documents: &Sender<PathBuf>, live: &Live, over: &AtomicBool) {
    let (allowed, answers) = mpsc::channel();
    let mut present = BTreeSet::new();
    let mut followed: HashMap<PathBuf, RecommendedWatcher> = HashMap::new();
    let mut pace = Pace::new(LOOK);
    let (home, first) = (home.to_path_buf(), allowed.clone());
    // Even their list may lead to a question.
    thread::spawn(move || cloud_folders(&home).into_iter().for_each(|cloud| ask(cloud, first.clone())));
    while !over.load(Ordering::Relaxed) && !live.is_stopping() {
        if pace.is_due() {
            let now = volumes();
            if now != present {
                followed.retain(|place, _| !present.contains(place) || now.contains(place));
                let new: Vec<&PathBuf> = now.iter().filter(|disk| !present.contains(*disk)).collect();
                followable(&new).into_iter().for_each(|disk| ask(disk.clone(), allowed.clone()));
                present = now;
            }
        }
        for place in answers.try_iter() {
            if let Some(watcher) = follow(&place, documents.clone()) {
                followed.insert(place, watcher);
            }
        }
        thread::sleep(NAP);
    }
}

/// Opens this place, which makes macOS ask when it has to. A refusal is an answer too. The thread is on its
/// own: when the watch ends before the answer, nobody waits for it.
fn ask(place: PathBuf, allowed: Sender<PathBuf>) {
    thread::spawn(move || {
        // Listing a folder that is only in the cloud would fetch it.
        if !is_only_online(&place) && place.read_dir().is_ok() {
            let _ = allowed.send(place);
        }
    });
}

fn volumes() -> BTreeSet<PathBuf> {
    let entries = Path::new(VOLUMES).read_dir().into_iter().flatten().flatten();
    entries.map(|entry| entry.path()).collect()
}

/// Disks of the owner that can be written, except those that hold backups. When macOS does not say which
/// ones those are, none is followed.
fn followable<'a>(new: &[&'a PathBuf]) -> Vec<&'a PathBuf> {
    let disks: Vec<&PathBuf> = new.iter().copied().filter(|disk| mac::is_writable_disk(disk)).collect();
    if disks.is_empty() {
        return disks;
    }
    let Ok(answer) = mac::run("/usr/bin/tmutil", &["destinationinfo", "-X"]) else { return Vec::new() };
    let Some(backups) = backup_disks(answer.as_bytes()) else { return Vec::new() };
    let holds_backups = |disk: &Path| {
        backups.iter().any(|backup| backup == disk)
            || ["Backups.backupdb", "backup_manifest.plist"].iter().any(|name| disk.join(name).exists())
    };
    disks.into_iter().filter(|disk| !holds_backups(disk)).collect()
}

/// Where Time Machine writes, in its own words.
fn backup_disks(answer: &[u8]) -> Option<Vec<PathBuf>> {
    let answer = plist::Value::from_reader(std::io::Cursor::new(answer)).ok()?;
    // Without this entry, Time Machine is not used.
    let destinations = answer.as_dictionary()?.get("Destinations").and_then(plist::Value::as_array);
    let mounted = |one: &plist::Value| one.as_dictionary()?.get("MountPoint")?.as_string().map(PathBuf::from);
    Some(destinations.into_iter().flatten().filter_map(mounted).collect())
}

fn follow(place: &Path, documents: Sender<PathBuf>) -> Option<RecommendedWatcher> {
    let folders = [place.to_path_buf()];
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
        let Ok(event) = event else { return };
        if matches!(event.kind, EventKind::Access(_)) {
            return;
        }
        for path in event.paths.into_iter().filter(|path| is_protected(path, &folders)) {
            // Nobody listens when the watch is ending.
            let _ = documents.send(path);
        }
    })
    .ok()?;
    watcher.watch(place, RecursiveMode::Recursive).ok()?;
    Some(watcher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_the_disks_of_time_machine_alone() {
        let plist = |inside: &str| {
            format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>{inside}</dict></plist>").into_bytes()
        };
        let one = "<key>Destinations</key><array><dict><key>Kind</key><string>Local</string><key>MountPoint</key><string>/Volumes/Backup</string></dict><dict><key>Kind</key><string>Network</string></dict></array>";
        assert_eq!(backup_disks(&plist(one)), Some(vec![PathBuf::from("/Volumes/Backup")]));
        assert_eq!(backup_disks(&plist("")), Some(Vec::new()));
        assert_eq!(backup_disks(b"tmutil: an error"), None, "not knowing is not the same as none");
    }

    #[test]
    fn an_ordinary_folder_is_not_a_disk() {
        assert!(!mac::is_writable_disk(&std::env::temp_dir()) && !mac::is_writable_disk(Path::new("/nowhere")));
        // The system itself cannot be written.
        assert!(!mac::is_writable_disk(Path::new("/")));
    }
}
