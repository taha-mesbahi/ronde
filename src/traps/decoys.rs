//! Lookouts for ransomware: two small documents of Ronde's own, among those of the owner.
//!
//! The Finder does not show them, but a program that encrypts everything meets them like any other document.
//! Nobody has a reason to turn them into noise, so one of them is enough to raise the alarm, even against
//! ransomware that works slowly to go unnoticed.
use crate::health::{self, Health};
use crate::mac;
use crate::store::read_untrusted;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// What ransomware looks for. A letter in rich text is an honest `.doc`, and all of it is plain text: noise
/// shows wherever it is.
const NAMES: [&str; 2] = ["Ronde lookout.txt", "Ronde lookout.doc"];
const LARGEST: u64 = 64 * 1024;
const MARK: &str = "Ronde put this document here";
/// Enough for a program that leaves small files alone.
const LINES: usize = 60;

/// Folders of this Mac only: elsewhere, the lookouts would show up on the owner's other devices.
fn folders(home: &Path) -> Vec<PathBuf> {
    // There, the two folders that iCloud can take over.
    let is_shared = home.join("Library/Mobile Documents/com~apple~CloudDocs/Documents").symlink_metadata().is_ok();
    let names: &[&str] =
        if is_shared { &["Pictures", "Downloads"] } else { &["Documents", "Desktop", "Pictures", "Downloads"] };
    let is_real = |folder: &PathBuf| folder.symlink_metadata().is_ok_and(|info| info.is_dir());
    names.iter().map(|name| home.join(name)).filter(is_real).collect()
}

/// Every place where a lookout can be.
pub fn places(home: &Path) -> Vec<PathBuf> {
    folders(home).iter().flat_map(|folder| NAMES.map(|name| folder.join(name))).collect()
}

fn text() -> String {
    let line = format!(
        "{MARK} to notice ransomware. You can delete it. / Ronde a mis ce document ici pour repérer un rançongiciel. Vous pouvez le supprimer.\n"
    );
    line.repeat(LINES)
}

fn content(place: &Path) -> Vec<u8> {
    let text = text();
    if place.extension().is_some_and(|extension| extension == "doc") {
        // Rich text only knows the letters of English: the others are written by their number.
        let plain: String = text
            .chars()
            .map(|one| if one.is_ascii() { one.to_string() } else { format!("\\u{}?", u32::from(one)) })
            .collect();
        return format!("{{\\rtf1\\ansi {}}}", plain.replace('\n', "\\par\n")).into_bytes();
    }
    text.into_bytes()
}

fn is_ours(place: &Path) -> bool {
    read_untrusted(place, LARGEST).is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(MARK))
}

/// Puts the lookouts that are missing in these folders. A file of the owner is never replaced.
pub fn set(home: &Path, watched: &[PathBuf]) {
    let is_watched = |place: &PathBuf| watched.iter().any(|folder| place.starts_with(folder));
    for place in places(home).iter().filter(|place| is_watched(place)) {
        // One that an attack damaged is made again.
        if matches!(health::check_whole(place), Ok(Health::Scrambled)) {
            let _ = fs::remove_file(place);
        }
        // Without this one, the others still keep watch.
        let _ = put(place);
    }
}

fn put(place: &Path) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(place)?;
    file.write_all(&content(place))?;
    mac::hide(place)
}

/// Takes away what Ronde put there, and nothing else.
pub fn clear(home: &Path) {
    places(home).iter().filter(|place| is_ours(place)).for_each(|place| drop(fs::remove_file(place)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::tests::noise;

    #[test]
    fn come_and_go_without_touching_anything_else() {
        let home = std::env::temp_dir().join(format!("ronde-decoys-{}", std::process::id()));
        let (documents, desktop) = (home.join("Documents"), home.join("Desktop"));
        fs::create_dir_all(&documents).unwrap();
        fs::create_dir_all(&desktop).unwrap();
        let mine = documents.join(NAMES[0]);
        fs::write(&mine, "the owner wrote this").unwrap();
        set(&home, std::slice::from_ref(&documents));
        let letter = documents.join(NAMES[1]);
        assert!(is_ours(&letter) && fs::read_dir(&desktop).unwrap().next().is_none(), "only where Ronde watches");
        assert!(matches!(health::check_whole(&letter), Ok(Health::Healthy)));

        // Noise in the middle only, as a program in a hurry does.
        let mut bytes = fs::read(&letter).unwrap();
        bytes[3000..3200].copy_from_slice(&noise(1, 200));
        fs::write(&letter, bytes).unwrap();
        assert!(matches!(health::check_whole(&letter), Ok(Health::Scrambled)));
        set(&home, std::slice::from_ref(&documents));
        assert!(matches!(health::check_whole(&letter), Ok(Health::Healthy)), "made again");

        clear(&home);
        assert!(!letter.exists() && fs::read(&mine).unwrap() == b"the owner wrote this");
        // On a Mac that shares its documents with others, they stay out of them.
        fs::create_dir_all(home.join("Library/Mobile Documents/com~apple~CloudDocs/Documents")).unwrap();
        assert!(places(&home).iter().all(|place| !place.starts_with(&documents)));
        fs::remove_dir_all(&home).unwrap();
    }
}
