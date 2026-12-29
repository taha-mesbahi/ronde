//! Is there a newer Ronde? It reads one number, once a day. It never downloads nor installs anything:
//! its owner does that, from the page of the project.
use crate::mac;
use crate::store::{Store, write_private};
use std::fmt;
use std::fs;
use std::str::FromStr;
use std::time::Duration;

/// Where the newest version is downloaded.
pub const PAGE: &str = "https://github.com/taha-mesbahi/ronde/releases/latest";
/// Where its number is read. Drafts are not shown there.
const SOURCE: &str = "https://api.github.com/repos/taha-mesbahi/ronde/releases/latest";
const LARGEST: usize = 1024 * 1024;
const TIME_LIMIT: Duration = Duration::from_secs(60);
const FILE: &str = "version";

/// Three numbers and nothing else, because it comes from the internet and is shown to the owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u16; 3]);

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Version, String> {
        let number = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit()).then(|| part.parse().ok()).flatten();
        let numbers: Option<Vec<u16>> = text.split('.').map(number).collect();
        let numbers = numbers.and_then(|numbers| numbers.try_into().ok());
        numbers.map(Version).ok_or_else(|| "this is not a version of Ronde".to_owned())
    }
}

impl fmt::Display for Version {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Version([major, minor, fix]) = self;
        write!(out, "{major}.{minor}.{fix}")
    }
}

/// The newest version, when it is newer than this one.
pub fn newer(store: &Store) -> Option<Version> {
    let newest: Version = fs::read_to_string(store.path(FILE)).ok()?.parse().ok()?;
    let current: Version = env!("CARGO_PKG_VERSION").parse().ok()?;
    (newest > current).then_some(newest)
}

pub fn forget(store: &Store) {
    let _ = fs::remove_file(store.path(FILE));
}

/// Works in a process of its own, in a closed room: it reads one public page, and writes one file.
pub fn fetch(store: &Store) -> Result<(), String> {
    mac::confine_reader(&store.path(FILE))?;
    let newest = read(&mac::download(SOURCE, LARGEST, TIME_LIMIT)?)?;
    write_private(&store.path(FILE), newest.to_string().as_bytes()).map_err(|error| error.to_string())
}

fn read(page: &[u8]) -> Result<Version, String> {
    let page: serde_json::Value = serde_json::from_slice(page).map_err(|_| "the page is not what it should be")?;
    page["tag_name"].as_str().and_then(|tag| tag.strip_prefix('v')).unwrap_or_default().parse()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_number_and_nothing_else() {
        let version = |text: &str| read(format!("{{\"tag_name\": {text:?}}}").as_bytes());
        assert_eq!(version("v0.10.2").unwrap().to_string(), "0.10.2");
        for wrong in ["", "v1", "1.2.3", "v1.2.3.4", "v1.2.x", "v1..3", "v+1.2.3", "v1.2.3 <b>", "v99999.0.0"] {
            assert!(version(wrong).is_err(), "{wrong}");
        }
        assert!(read(b"<html>").is_err() && read(b"{}").is_err());
    }

    #[test]
    fn tells_only_of_a_newer_one() {
        let folder = std::env::temp_dir().join(format!("ronde-version-{}", std::process::id()));
        let store = Store::open(folder.clone()).unwrap();
        let told = |text: &str| {
            fs::write(store.path(FILE), text).unwrap();
            newer(&store).map(|version| version.to_string())
        };
        assert_eq!(newer(&store), None);
        assert_eq!((told("0.1.0"), told(env!("CARGO_PKG_VERSION")), told("nonsense")), (None, None, None));
        // Numbers, not letters: 0.10 comes after 0.9.
        assert!("0.10.0".parse::<Version>().unwrap() > "0.9.9".parse().unwrap());
        assert_eq!(told("999.0.0").as_deref(), Some("999.0.0"));
        forget(&store);
        assert_eq!(newer(&store), None);
        fs::remove_dir_all(folder).unwrap();
    }
}
