//! The filter of outgoing connections inside Ronde.app: LuLu, by Objective-See, under the GPL-3.0.
//!
//! Apple lets only the developers it approves filter each connection, and LuLu is one of them. Ronde carries it
//! exactly as its author signed it, because the slightest change would end this approval.
use crate::install;
use crate::mac;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// Ronde's own copy, inside `Ronde.app/Contents`.
const EMBEDDED: &str = "Helpers/LuLu.app";
/// Where its owner may already have it.
const INSTALLED: &str = "/Applications/LuLu.app";
/// The part that macOS starts by itself, once its owner agreed.
const EXTENSION: &str = "com.objective-see.lulu.extension";
/// Written once its owner went through its first window.
const CHOICES: &str = "/Library/Objective-See/LuLu/preferences.plist";
/// Written in Apple's code requirement language: this app, by this author, with a certificate from Apple.
pub const AUTHOR: &str = "anchor apple generic and identifier \"com.objective-see.lulu.app\" \
    and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"VBG97UB4TA\"";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    /// This Ronde came without it, like the plain command does.
    Missing,
    Off,
    /// It is open, and macOS waits for its owner's agreement.
    Waiting,
    /// macOS runs it, but it lets everything through until its owner finishes its first window.
    Unfinished,
    /// Its owner paused it: it lets everything through.
    Paused,
    On,
    /// Another product already does this work.
    Other,
}

/// What the filter really does. Running is not enough: it must never look like a protection that it is not.
pub fn of<'a>(programs: impl Iterator<Item = &'a Path>) -> Filter {
    match among(programs) {
        Filter::On => ready(plist::Value::from_file(CHOICES).ok().as_ref()),
        state => state,
    }
}

fn ready(choices: Option<&plist::Value>) -> Filter {
    let read = |name| choices?.as_dictionary()?.get(name);
    if read("installTime").is_none() {
        Filter::Unfinished
    } else if read("disabled").and_then(plist::Value::as_boolean) == Some(true) {
        Filter::Paused
    } else {
        Filter::On
    }
}

/// Judges by the programs that run, because the filter works even without its app.
fn among<'a>(programs: impl Iterator<Item = &'a Path>) -> Filter {
    let mut found = Filter::Off;
    for program in programs {
        let path = program.to_string_lossy();
        if path.starts_with("/Library/SystemExtensions/") && path.contains(EXTENSION) {
            return Filter::On;
        } else if path.contains("/LuLu.app/") {
            found = Filter::Waiting;
        } else if found == Filter::Off
            && ["/Little Snitch.app/", "/Radio Silence.app/"].iter().any(|app| path.contains(app))
        {
            found = Filter::Other;
        }
    }
    found
}

pub fn state() -> Filter {
    let programs: Vec<PathBuf> = mac::pids().into_iter().filter_map(mac::path_of).collect();
    match of(programs.iter().map(PathBuf::as_path)) {
        Filter::Off if place().is_none() => Filter::Missing,
        state => state,
    }
}

fn place() -> Option<PathBuf> {
    let embedded = install::app_program().and_then(|program| Some(program.parent()?.parent()?.join(EMBEDDED)));
    // The owner's own one comes first: two copies would fight over the same filter.
    [Some(PathBuf::from(INSTALLED)), embedded].into_iter().flatten().find(|app| app.is_dir())
}

/// Opens it. The first time, it asks macOS for two agreements, which only the owner can give.
pub fn open() -> Result<(), String> {
    let app = place().ok_or("This Ronde came without the filter.")?;
    if !app.starts_with("/Applications") {
        return Err("macOS only allows a filter in the Applications folder. Move Ronde there first.".to_owned());
    }
    // It will see every connection of this Mac: a changed copy must never start.
    if !mac::is_made_by(&app, AUTHOR) {
        return Err("The filter inside Ronde was changed since its author signed it. It was not opened.".to_owned());
    }
    if state() == Filter::Unfinished {
        close(&app);
    }
    let answer = mac::run("/usr/bin/open", &[&app.to_string_lossy()])?;
    if answer.trim().is_empty() { Ok(()) } else { Err(answer.trim().to_owned()) }
}

/// It shows its first window only when it starts, so the copy that already runs has to leave.
fn close(app: &Path) {
    let programs =
        || mac::pids().into_iter().filter(|pid| mac::path_of(*pid).is_some_and(|path| path.starts_with(app)));
    for run in programs().filter_map(mac::Run::of) {
        // It may have just left by itself.
        let _ = run.ask_to_leave();
    }
    for _ in 0..20 {
        if programs().next().is_none() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_part_started_by_macos_proves_that_it_filters() {
        let judge = |programs: &[&str]| among(programs.iter().map(Path::new));
        let app = "/Applications/Ronde.app/Contents/Helpers/LuLu.app/Contents/MacOS/LuLu";
        let part = "/Library/SystemExtensions/1/com.objective-see.lulu.extension.systemextension/Contents/MacOS/x";
        assert_eq!(judge(&["/bin/zsh"]), Filter::Off);
        assert_eq!(judge(&[app]), Filter::Waiting);
        assert_eq!(judge(&[app, part]), Filter::On);
        assert_eq!(judge(&[part]), Filter::On);
        assert_eq!(judge(&["/tmp/com.objective-see.lulu.extension"]), Filter::Off);
        assert_eq!(judge(&["/Applications/Little Snitch.app/Contents/MacOS/x"]), Filter::Other);
    }

    #[test]
    fn a_filter_that_lets_everything_through_is_never_called_on() {
        let choices = |entries: &[(&str, bool)]| {
            let entries = entries.iter().map(|(name, value)| ((*name).to_owned(), plist::Value::from(*value)));
            plist::Value::Dictionary(entries.collect())
        };
        assert_eq!(ready(None), Filter::Unfinished);
        assert_eq!(ready(Some(&choices(&[("disabled", false)]))), Filter::Unfinished);
        assert_eq!(ready(Some(&choices(&[("installTime", true), ("disabled", true)]))), Filter::Paused);
        assert_eq!(ready(Some(&choices(&[("installTime", true), ("disabled", false)]))), Filter::On);
        assert_eq!(ready(Some(&choices(&[("installTime", true)]))), Filter::On);
    }

    #[test]
    fn a_changed_filter_is_refused() {
        let original = Path::new(env!("CARGO_MANIFEST_DIR")).join("embedded/LuLu.app");
        assert!(mac::is_made_by(&original, AUTHOR));
        assert!(!mac::is_made_by(Path::new("/System/Applications/Calculator.app"), AUTHOR));
        let copy = std::env::temp_dir().join(format!("ronde-filter-{}.app", std::process::id()));
        mac::run("/usr/bin/ditto", &[&original.to_string_lossy(), &copy.to_string_lossy()]).unwrap();
        assert!(mac::is_made_by(&copy, AUTHOR));
        std::fs::write(copy.join("Contents/Resources/added.txt"), "one more file").unwrap();
        assert!(!mac::is_made_by(&copy, AUTHOR));
        std::fs::remove_dir_all(&copy).unwrap();
    }
}
