//! Keeps the lists of threats up to date: ClamAV's, with its own updater `freshclam`, and the list of
//! dangerous sites (`sites`). At the same time it looks for a newer Ronde (`version`).
//!
//! ClamAV's updater sits in a folder that any program of the owner can change, so it works in a closed
//! room: it may talk to ClamAV's servers and write its own lists. It can neither read the owner's
//! files nor start another program.
use crate::checks::clamav::{HOMES, LISTS_IN};
use crate::mac;
use crate::sites::{self, Sites};
use crate::store::Store;
use crate::version;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

/// The hidden command that becomes the updater.
pub const COMMAND: &str = "freshclam";
/// The hidden command that fetches everything else.
pub const FETCH: &str = "fetch";

/// ClamAV says by the name service whether a list is new: when none is, nothing is downloaded.
/// The signature of each list is always verified. Loading them once more would only take memory.
const SETTINGS: &str = "DNSDatabaseInfo current.cvd.clamav.net\nDatabaseMirror database.clamav.net\n\
                        ConnectTimeout 30\nTestDatabases no\n";
/// After a failure, such as a Mac without internet.
const AGAIN: SignedDuration = SignedDuration::from_mins(30);
/// How often Ronde looks at the clock, which goes on while the Mac sleeps.
const LOOK: Duration = Duration::from_secs(300);
/// The first lists are more than 100 MB, and some connections are slow.
const TIME_LIMIT: Duration = Duration::from_secs(3600);

/// What Ronde gets from the internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    ClamAv,
    Sites,
    /// The number of the newest Ronde.
    Version,
}

impl Source {
    pub const ALL: [Source; 3] = [Source::ClamAv, Source::Sites, Source::Version];

    fn name(self) -> &'static str {
        match self {
            Source::ClamAv => "lists",
            Source::Sites => "sites",
            Source::Version => "version",
        }
    }

    /// Where its last update is written.
    pub fn file(self) -> String {
        format!("{}.json", self.name())
    }

    /// The list of sites is made once a day, and comes whole each time.
    fn every(self) -> SignedDuration {
        match self {
            Source::ClamAv => SignedDuration::from_hours(4),
            Source::Sites | Source::Version => SignedDuration::from_hours(24),
        }
    }

    pub fn is_possible(self) -> bool {
        self != Source::ClamAv || is_possible()
    }

    fn fetch(self, store: &Store) -> Result<(), String> {
        let text = |error: std::io::Error| format!("it could not be fetched: {error}");
        let _alone = store.lock(&format!("{}.lock", self.name())).map_err(text)?.ok_or("another update is running")?;
        let mut command = Command::new(std::env::current_exe().map_err(text)?);
        if self == Source::ClamAv {
            return run_updater(command.arg(COMMAND));
        }
        // In a process of its own, which leaves with the memory it took.
        command.args([FETCH, self.name(), "--data"]).arg(store.path("")).stdin(Stdio::null());
        let (is_success, answer) = mac::Child::start(&mut command).map_err(text)?.finish(TIME_LIMIT)?;
        if is_success { Ok(()) } else { Err(answer.trim().trim_start_matches("ronde: ").to_owned()) }
    }

    /// The owner no longer wants it: nothing of it stays, and it comes back at once if they change their mind.
    pub fn forget(self, store: &Store) {
        match self {
            // They belong to ClamAV.
            Source::ClamAv => return,
            Source::Sites => Sites::forget(store),
            Source::Version => version::forget(store),
        }
        let _ = fs::remove_file(store.path(&self.file()));
    }
}

/// What the process started above does.
pub fn fetch_here(store: &Store, name: &Path) -> Result<(), String> {
    match Source::ALL.into_iter().find(|source| Path::new(source.name()) == name) {
        Some(Source::Sites) => sites::fetch(store),
        Some(Source::Version) => version::fetch(store),
        _ => Err("there is no such list".to_owned()),
    }
}

/// What the owner chose, for each source.
#[derive(Debug, Default)]
pub struct Wanted([AtomicBool; Source::ALL.len()]);

impl Wanted {
    pub fn set(&self, source: Source, is_wanted: bool) {
        self.0[source as usize].store(is_wanted, Ordering::Relaxed);
    }

    fn has(&self, source: Source) -> bool {
        self.0[source as usize].load(Ordering::Relaxed)
    }
}

/// The last search for new lists.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Update {
    pub tried: Option<Timestamp>,
    /// The last time the lists were certainly the newest ones.
    pub done: Option<Timestamp>,
    /// Why the last try failed.
    pub problem: Option<String>,
}

impl Update {
    fn is_due(&self, now: Timestamp, every: SignedDuration) -> bool {
        let wait = if self.problem.is_some() { AGAIN } else { every };
        // A clock that was set back must not stop the updates.
        self.tried.is_none_or(|tried| tried > now || now.duration_since(tried) >= wait)
    }
}

struct Updater {
    program: PathBuf,
    lists: PathBuf,
    /// What newer versions of ClamAV verify signatures with.
    certificates: Option<PathBuf>,
}

impl Updater {
    fn find() -> Option<Updater> {
        HOMES.iter().map(Path::new).find_map(|home| {
            let program = home.join("bin/freshclam").canonicalize().ok().filter(|program| program.is_file())?;
            let certificates = Some(home.join("etc/clamav/certs")).filter(|folder| folder.is_dir());
            Some(Updater { program, lists: home.join(LISTS_IN), certificates })
        })
    }
}

/// True when ClamAV is on this Mac.
pub fn is_possible() -> bool {
    Updater::find().is_some()
}

/// Looks for new lists several times a day, for ever. `wanted` is the choice of the owner.
/// The live watch notices new lists by itself, and reads everything again with them.
pub fn keep_fresh(store: &Store, wanted: &Wanted, tell: &dyn Fn()) {
    loop {
        for source in Source::ALL {
            let is_due = || store.list_update(source).unwrap_or_default().is_due(Timestamp::now(), source.every());
            if wanted.has(source) && source.is_possible() && is_due() {
                update(store, source);
                tell();
            }
        }
        // Cut short when the owner turns this on.
        thread::park_timeout(LOOK);
    }
}

/// Asks for new lists, now.
pub fn update(store: &Store, source: Source) -> Update {
    let problem = source.fetch(store).err();
    let now = Timestamp::now();
    let before = store.list_update(source).unwrap_or_default();
    let done = if problem.is_none() { Some(now) } else { before.done };
    let update = Update { tried: Some(now), done, problem };
    if let Err(error) = store.save_list_update(source, &update) {
        eprintln!("The last search for new lists could not be saved: {error}");
    }
    update
}

fn run_updater(command: &mut Command) -> Result<(), String> {
    let text = |error: std::io::Error| format!("ClamAV's updater could not start: {error}");
    let mut updater = mac::Child::start(command.stdin(Stdio::piped())).map_err(text)?;
    updater.tell(SETTINGS.as_bytes()).map_err(text)?;
    let (is_success, answer) = updater.finish(TIME_LIMIT)?;
    judge(is_success, &answer)
}

/// Turns this process into ClamAV's updater, in a closed room. Its settings come by its input: a file
/// could be changed on the way. Only returns when this failed.
pub fn become_updater() -> String {
    let Some(updater) = Updater::find() else {
        return "ClamAV is not on this Mac. To add it: brew install clamav".to_owned();
    };
    let start = || -> Result<std::io::Error, String> {
        fs::create_dir_all(&updater.lists).map_err(|error| error.to_string())?;
        let lists = updater.lists.canonicalize().map_err(|error| error.to_string())?;
        mac::give_way();
        mac::confine_updater(&updater.program, &lists)?;
        let mut command = Command::new(&updater.program);
        command.args(["--config-file=/dev/stdin", "--stdout"]).arg(option("--datadir=", &lists));
        command.args(updater.certificates.as_deref().map(|folder| option("--cvdcertsdir=", folder)));
        Ok(command.env_clear().exec())
    };
    start().map_or_else(|problem| problem, |error| error.to_string())
}

fn option(name: &str, value: &Path) -> std::ffi::OsString {
    let mut option = std::ffi::OsString::from(name);
    option.push(value);
    option
}

/// What the updater really did. It ends without an error even when ClamAV's servers told it to come
/// back tomorrow: only its own words about each list are a proof.
fn judge(is_success: bool, answer: &str) -> Result<(), String> {
    let is_current = |list: &&str| {
        let words = |line: &str| line.contains(" is up-to-date ") || line.contains(" updated (");
        answer.lines().any(|line| line.starts_with(*list) && words(line))
    };
    if is_success && ["daily.", "main."].iter().all(is_current) {
        return Ok(());
    }
    let after = |mark: &str| answer.lines().find_map(|line| line.split_once(mark)).map(|(_, rest)| rest.trim());
    Err(match (after("cool-down until after: "), after("ERROR: ")) {
        (Some(date), _) => format!("ClamAV's servers ask to wait until {date}"),
        (_, Some(problem)) => problem.to_owned(),
        _ => "ClamAV's updater did not say that the lists are up to date".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURRENT: &str = "ClamAV update process started at Fri Dec 25 22:41:20 2026\n\
        daily.cld updated (version: 28222, sigs: 355842, f-level: 90, builder: svc.clamav-publisher)\n\
        main.cvd database is up-to-date (version: 63, sigs: 3287027, f-level: 90, builder: tomjudge)\n";

    #[test]
    fn only_believes_a_proof() {
        assert_eq!(judge(true, CURRENT), Ok(()));
        assert!(judge(false, CURRENT).is_err());
        // What the real program answers, with the code of a success.
        let waiting = "WARNING: You are on cool-down until after: 2026-12-26 22:41:50\n";
        assert_eq!(judge(true, waiting), Err("ClamAV's servers ask to wait until 2026-12-26 22:41:50".to_owned()));
        let offline = "WARNING: Can't query current.cvd.clamav.net\nERROR: Update failed for database: daily\nERROR: x";
        assert_eq!(judge(false, offline), Err("Update failed for database: daily".to_owned()));
        for silent in ["", "daily.cvd updated (version: 1)\n", "main.cvd found\ndaily.cvd found\n"] {
            assert!(judge(true, silent).is_err(), "{silent}");
        }
    }

    #[test]
    fn comes_back_at_the_right_time() {
        let now = Timestamp::now();
        let tried = |minutes| Some(now - SignedDuration::from_mins(minutes));
        let update = |minutes, problem: Option<&str>| Update {
            tried: tried(minutes),
            done: None,
            problem: problem.map(str::to_owned),
        };
        let is_due = |update: Update| update.is_due(now, Source::ClamAv.every());
        assert!(is_due(Update::default()));
        assert!(!is_due(update(239, None)) && is_due(update(240, None)));
        assert!(!is_due(update(29, Some("offline"))) && is_due(update(30, Some("offline"))));
        assert!(is_due(update(-600, None)), "the clock was set back");
    }
}
