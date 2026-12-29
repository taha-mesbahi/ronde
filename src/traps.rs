//! Traps for thieves: empty drawers where they always look for passwords and money.
//!
//! Each one bears the name of a browser or a wallet that this Mac does not have, so no honest program has a
//! reason to open it. It is a pipe with a name, not a file: macOS holds whoever opens it at the door until
//! Ronde answers. Ronde sleeps meanwhile, and the thief is caught before it could send anything away.
pub mod decoys;

use crate::checks::behaviour::{self, Behaviour};
use crate::checks::shown;
use crate::incident::Alarm;
use crate::mac::{self, Run, Signature};
use crate::sentinel::Live;
use rayon::prelude::*;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// How long Ronde looks for the program that stands at the door.
const SEARCH: Duration = Duration::from_millis(100);
/// Between two visitors of one trap, so that a program in a hurry cannot keep Ronde busy.
const BREATH: Duration = Duration::from_millis(50);

struct Trap {
    /// The app whose name it bears.
    owner: &'static str,
    /// The folder of that app, from the home folder.
    folder: &'static str,
    /// What thieves take there.
    file: &'static str,
}

/// All of them are on the lists of today's Mac thieves, and seldom installed. Browsers that others offer to
/// import from are left out: such an import is honest.
const TRAPS: [Trap; 7] = [
    Trap { owner: "CocCoc", folder: "Library/Application Support/CocCoc", file: "Browser/Default/Login Data" },
    Trap { owner: "Yandex", folder: "Library/Application Support/Yandex", file: "YandexBrowser/Default/Login Data" },
    Trap { owner: "Coinomi", folder: "Library/Application Support/Coinomi", file: "wallets/default_wallet" },
    Trap { owner: "Dash-Qt", folder: "Library/Application Support/DashCore", file: "wallets/wallet.dat" },
    Trap { owner: "Electrum-LTC", folder: ".electrum-ltc", file: "wallets/default_wallet" },
    Trap { owner: "Electron-Cash", folder: ".electron-cash", file: "wallets/default_wallet" },
    Trap { owner: "Wasabi", folder: ".walletwasabi", file: "client/Wallets/Wallet.json" },
];

impl Trap {
    fn folder(&self, home: &Path) -> PathBuf {
        home.join(self.folder)
    }

    fn door(&self, home: &Path) -> PathBuf {
        self.folder(home).join(self.file)
    }

    /// Only where the app itself has nothing: its own files are never touched.
    fn set(&self, home: &Path) -> bool {
        let door = self.door(home);
        // Left by a Ronde that could not leave properly. An old pipe may still have somebody at its door.
        self.clear(home);
        let is_free = self.folder(home).symlink_metadata().is_err();
        let parent = door.parent().unwrap_or(&door);
        is_free && DirBuilder::new().recursive(true).mode(0o700).create(parent).is_ok() && mac::make_pipe(&door).is_ok()
    }

    /// Takes away what Ronde made, and nothing else: a pipe, then folders that are empty.
    fn clear(&self, home: &Path) {
        let (door, folder) = (self.door(home), self.folder(home));
        if !is_pipe(&door) || fs::remove_file(&door).is_err() {
            return;
        }
        for parent in door.ancestors().skip(1).take_while(|parent| parent.starts_with(&folder)) {
            if fs::remove_dir(parent).is_err() {
                return;
            }
        }
    }
}

fn is_pipe(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|info| info.file_type().is_fifo())
}

/// Takes every trap away.
pub fn clear(home: &Path) {
    TRAPS.iter().for_each(|trap| trap.clear(home));
    decoys::clear(home);
}

/// Tools that copy whole folders: a pipe inside is made again, not opened.
const COPIERS: [&str; 7] = ["cp", "ditto", "rsync", "tar", "bsdtar", "zip", "cat"];
/// Tools their owner starts by hand to go through every folder.
const SEARCHERS: [&str; 9] = ["grep", "zgrep", "find", "du", "file", "rsync", "ditto", "tar", "bsdtar"];

fn is_one_of(program: &Path, names: &[&str]) -> bool {
    program.file_name().and_then(|name| name.to_str()).is_some_and(|name| names.contains(&name))
}

/// The trap this command takes with its folder.
pub fn taken<'a>(program: &Path, files: &'a [PathBuf], folders: &[PathBuf]) -> Option<&'a PathBuf> {
    let is_inside = |file: &&PathBuf| folders.iter().any(|folder| file.starts_with(folder));
    is_one_of(program, &COPIERS).then(|| files.iter().find(is_inside)).flatten()
}

/// What to do with a visitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Visitor {
    /// The app whose name the trap bears has been installed since.
    Owner,
    Allowed,
    /// Its author is known, or Ronde is not certain that it was this one.
    Doubtful,
    Thief,
}

fn judge(program: &Path, is_alone: bool, signature: Signature, owner: &str) -> Visitor {
    // A thief may take the name of the app, but not its place.
    if program.to_string_lossy().contains(&format!("/Applications/{owner}")) {
        Visitor::Owner
    } else if behaviour::is_service(program) || (is_alone && is_one_of(program, &SEARCHERS)) {
        Visitor::Allowed
    } else if behaviour::may_pause_reader(signature, program) {
        Visitor::Thief
    } else {
        Visitor::Doubtful
    }
}

/// True for a search typed by itself: it opens every file and keeps none.
pub fn is_typed_search(run: Run, program: &Path) -> bool {
    is_typed(run, program) && !is_one_of(program, &COPIERS)
}

/// True for a command typed by itself, not called by a script.
pub fn is_typed(run: Run, program: &Path) -> bool {
    run.pid == run.group && is_one_of(program, &SEARCHERS)
}

/// The program that holds this pipe open. macOS keeps it there while Ronde looks.
fn at_the_door(door: &Path) -> Option<i32> {
    let me = i32::try_from(std::process::id()).ok()?;
    let start = Instant::now();
    loop {
        let holds = |pid: &i32| *pid != me && mac::files_open(*pid).iter().any(|file| file == door);
        // The newest programs come first in the list of macOS.
        let found = mac::pids().into_par_iter().find_first(holds);
        if found.is_some() || start.elapsed() > SEARCH {
            return found;
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// AppleScript asks for the size of a pipe, gets no answer and leaves at once. Thieves often use it.
fn scripts() -> Vec<i32> {
    let is_script = |pid: &i32| mac::path_of(*pid).is_some_and(|path| path == Path::new("/usr/bin/osascript"));
    mac::pids().into_iter().filter(is_script).collect()
}

/// Stands behind every trap until `over`, then takes them all away.
pub fn stand(alarm: &Alarm, live: &Live, home: &Path, over: &AtomicBool) {
    // macOS names files by their real path.
    let Ok(home) = home.canonicalize() else { return };
    let set: Vec<&Trap> = TRAPS.iter().filter(|trap| trap.set(&home)).collect();
    publish(live, set.iter().map(|trap| trap.folder(&home)).collect());
    thread::scope(|scope| {
        let guards: Vec<_> = set
            .iter()
            .map(|trap| (trap, scope.spawn(|| Guard { trap, alarm, live, home: &home, over }.wait())))
            .collect();
        while !over.load(Ordering::Relaxed) && !live.is_stopping() {
            thread::park_timeout(Duration::from_millis(500));
        }
        over.store(true, Ordering::Relaxed);
        for (trap, guard) in guards {
            // Each guard sleeps in macOS, behind its own door: somebody has to knock.
            while !guard.is_finished() {
                let _ = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(trap.door(&home));
                thread::sleep(Duration::from_millis(5));
            }
        }
    });
    publish(live, Vec::new());
    clear(&home);
}

fn publish(live: &Live, folders: Vec<PathBuf>) {
    *live.traps.lock().unwrap_or_else(PoisonError::into_inner) = folders;
}

struct Guard<'a> {
    trap: &'a Trap,
    alarm: &'a Alarm<'a>,
    live: &'a Live,
    home: &'a Path,
    over: &'a AtomicBool,
}

impl Guard<'_> {
    fn wait(&self) {
        let door = self.trap.door(self.home);
        while !self.over.load(Ordering::Relaxed) {
            // Sleeps here, at no cost, until somebody opens the other end.
            let Ok(visit) = File::options().write(true).open(&door) else { return self.withdraw() };
            if self.over.load(Ordering::Relaxed) {
                return;
            }
            let is_owner = self.receive(&door) == Visitor::Owner;
            // The next one gets a new door. Closing the old one gives this visitor an empty file.
            let _ = fs::remove_file(&door);
            if is_owner {
                drop(visit);
                return self.withdraw();
            }
            if mac::make_pipe(&door).is_err() {
                return self.withdraw();
            }
            drop(visit);
            thread::sleep(BREATH);
        }
    }

    /// Finds out who opened the trap, and stops it.
    fn receive(&self, door: &Path) -> Visitor {
        let place = vec![shown(door, self.home)];
        if let Some((run, program)) = at_the_door(door).and_then(|pid| Some((Run::of(pid)?, mac::path_of(pid)?))) {
            let visitor = judge(&program, run.pid == run.group, Signature::of(&program), self.trap.owner);
            if matches!(visitor, Visitor::Thief | Visitor::Doubtful) {
                self.alarm.raise(Behaviour::Trap, run, place, visitor == Visitor::Thief);
            }
            return visitor;
        }
        // Gone already. One script at work is a likely culprit, though not a certain one.
        if let [script] = scripts()[..]
            && let Some(run) = Run::of(script)
        {
            self.alarm.raise(Behaviour::Trap, run, place, false);
        }
        Visitor::Doubtful
    }

    /// This place now belongs to a real app.
    fn withdraw(&self) {
        let folder = self.trap.folder(self.home);
        self.live.traps.lock().unwrap_or_else(PoisonError::into_inner).retain(|other| *other != folder);
        self.trap.clear(self.home);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(name: &str) -> PathBuf {
        let home =
            std::env::temp_dir().canonicalize().unwrap().join(format!("ronde-traps-{name}-{}", std::process::id()));
        fs::create_dir_all(&home).unwrap();
        home
    }

    #[test]
    fn leaves_real_apps_alone_and_nothing_behind() {
        let home = home("clean");
        let wallet = home.join(".electrum-ltc/wallets/mine");
        fs::create_dir_all(wallet.parent().unwrap()).unwrap();
        fs::write(&wallet, "real").unwrap();
        let set = || TRAPS.iter().filter(|trap| trap.set(&home)).count();
        // Twice: the second time, those of a Ronde that ended badly are still there.
        assert_eq!((set(), set()), (TRAPS.len() - 1, TRAPS.len() - 1));
        assert!(is_pipe(&TRAPS[0].door(&home)));
        // An app that was installed since keeps its files, even beside a trap.
        let settings = home.join("Library/Application Support/Coinomi/settings");
        fs::write(&settings, "real").unwrap();
        clear(&home);
        assert!(!home.join("Library/Application Support/CocCoc").exists() && !home.join(".walletwasabi").exists());
        assert_eq!((fs::read(&wallet).unwrap(), fs::read(&settings).unwrap()), (b"real".to_vec(), b"real".to_vec()));
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn knows_a_thief_from_a_neighbour() {
        let judged = |program: &str, alone, signature| judge(Path::new(program), alone, signature, "CocCoc");
        assert_eq!(judged("/bin/cat", false, Signature::Apple), Visitor::Thief);
        assert_eq!(judged("/private/tmp/update", true, Signature::Anonymous), Visitor::Thief);
        assert_eq!(judged("/usr/bin/tar", false, Signature::Apple), Visitor::Thief);
        assert_eq!(judged("/usr/bin/grep", true, Signature::Apple), Visitor::Allowed);
        assert_eq!(judged("/System/Library/CoreServices/backupd", true, Signature::Apple), Visitor::Allowed);
        assert_eq!(judged("/Applications/Arc.app/Contents/MacOS/Arc", true, Signature::Identified), Visitor::Doubtful);
        let owner = "/Applications/CocCoc.app/Contents/MacOS/CocCoc";
        assert_eq!(judged(owner, true, Signature::Identified), Visitor::Owner);
        assert_eq!(judged("/private/tmp/CocCoc/CocCoc", true, Signature::Anonymous), Visitor::Thief);
    }

    #[test]
    fn sees_a_trap_taken_with_its_folder() {
        let folder = PathBuf::from("/Users/a/Library/Application Support/CocCoc");
        let folders = std::slice::from_ref(&folder);
        let files = [PathBuf::from("/Users/a"), folder.join("Browser")];
        assert_eq!(taken(Path::new("/bin/cp"), &files, folders), Some(&files[1]));
        assert_eq!(taken(Path::new("/bin/ls"), &files, folders), None);
        // Someone who saves the whole home folder is not a thief.
        assert_eq!(taken(Path::new("/bin/cp"), &files[..1], folders), None);
    }
}
