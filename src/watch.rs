//! Keeps an eye on this Mac all day, and starts again by itself after any problem.
//!
//! Four jobs run side by side, so that none delays the others: files that arrive, programs that
//! start, what these programs do, and ransomware at work.
use crate::checks::clean::{self, CleanFiles, key};
use crate::checks::files::{self, Match, to_report, untrusted};
use crate::checks::{origin, programs, shell};
use crate::copies::Copies;
use crate::disks;
use crate::guard::{self, is_protected, protected_folders};
use crate::incident::{self, Alarm, Incident, Kind};
use crate::mac::{self, Run, Signature};
use crate::outside::Outside;
use crate::quarantine;
use crate::round::{Action, Finding, Severity};
use crate::scanner::{Request, Scanner};
use crate::sentinel::{Live, Pace, Sentinel};
use crate::store::Store;
use crate::text::both;
use crate::traps::{self, decoys};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Lets a download finish and groups the events of one file.
const SETTLE: Duration = Duration::from_millis(400);
/// A file that never stops changing is read anyway after this time.
const PATIENCE: Duration = Duration::from_secs(5);
/// How often Ronde looks which files are ready.
const LOOK: Duration = Duration::from_millis(100);
/// Events taken at once, so that a flood of them never delays the reading for long.
const HANDFUL: usize = 10_000;
/// How often Ronde looks at what starts with the Terminal and with Git.
const STARTS_CHECK: Duration = Duration::from_secs(5);
/// How often Ronde looks for new malware rules.
const RULES_CHECK: Duration = Duration::from_secs(600);
/// The file scanner takes much memory and is seldom needed: unused for this long, it is closed.
const REST: Duration = Duration::from_secs(30);
/// Wait after a problem: doubles each time, up to the longest.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(300);

pub struct Options {
    /// Pause dangerous programs, instead of only saying so.
    pub pause: bool,
    /// Keep a safe copy of each document.
    pub copies: bool,
    /// Move a file that matches known malware or adware to quarantine as soon as it arrives.
    pub isolate: bool,
    /// Set traps where thieves look for passwords.
    pub traps: bool,
    pub home: PathBuf,
    /// One folder to watch, such as an external disk, instead of the usual ones.
    pub only: Option<PathBuf>,
}

/// What the live watch says while it works.
pub enum Message {
    Started {
        folders: usize,
    },
    /// Folders macOS does not let Ronde read. Empty when all is well.
    Refused(Vec<PathBuf>),
    /// Everything that was already there has been read.
    Ready {
        signatures: usize,
    },
    Alert(Box<Finding>),
    /// Already told today, and nothing new since: it is counted, without a new notification.
    Again(Box<Finding>),
    Note(String),
}

pub type Tell<'a> = &'a (dyn Fn(Message) + Sync);

enum News {
    Changed(PathBuf),
    /// macOS lost track of some changes: everything has to be looked at again.
    Lost,
}

/// Files that just arrived or changed. Each one waits for its own calm: a program that writes all the
/// time must not hide what arrives beside it.
#[derive(Default)]
struct Arrivals {
    /// When each file changed for the first time since it was last read, and for the last time.
    changes: HashMap<PathBuf, (Instant, Instant)>,
}

impl Arrivals {
    fn notice(&mut self, path: PathBuf, now: Instant) {
        self.changes.entry(path).or_insert((now, now)).1 = now;
    }

    /// Takes the files that can be read now.
    fn ready(&mut self, now: Instant) -> Vec<PathBuf> {
        let is_ready = |first: Instant, last: Instant| now - last >= SETTLE || now - first >= PATIENCE;
        self.changes.extract_if(|_, (first, last)| is_ready(*first, *last)).map(|(path, _)| path).collect()
    }
}

/// Watches until `live.stop` is set. Fails only when another Ronde is already watching.
pub fn watch(store: &Store, options: &Options, live: &Live, tell: Tell) -> Result<(), String> {
    let lock = store.watch_lock().map_err(|error| error.to_string())?;
    let _lock = lock.ok_or("Ronde is already watching this Mac")?;
    let mut wait = FIRST_WAIT;
    loop {
        let start = Instant::now();
        let problem = Job { store, options, live, tell }.session();
        if live.is_stopping() {
            return Ok(());
        }
        if start.elapsed() > LONGEST_WAIT {
            wait = FIRST_WAIT;
        }
        let problem = problem.err().unwrap_or_else(|| "the watch ended".to_owned());
        tell(Message::Note(format!("{problem}. Starting again in {} s.", wait.as_secs())));
        let again = Instant::now() + wait;
        while Instant::now() < again {
            if live.is_stopping() {
                return Ok(());
            }
            thread::sleep(SETTLE);
        }
        wait = (wait * 2).min(LONGEST_WAIT);
    }
}

/// The file scanner, shared by the jobs that read a few files at a time.
type Shared = Mutex<Scanner>;

fn locked(scanner: &Shared) -> MutexGuard<'_, Scanner> {
    scanner.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Folders of the owner that macOS does not let this program open.
pub fn refused_folders<'a>(folders: impl IntoIterator<Item = &'a PathBuf>, home: &Path) -> Vec<PathBuf> {
    let refuses = |folder: &&PathBuf| {
        folder.starts_with(home)
            && folder.read_dir().is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
    };
    folders.into_iter().filter(refuses).cloned().collect()
}

struct Job<'a> {
    store: &'a Store,
    options: &'a Options,
    live: &'a Live,
    tell: Tell<'a>,
}

impl Job<'_> {
    fn session(&self) -> Result<(), String> {
        let Job { store, options, live, tell } = *self;
        let existing =
            |folders: Vec<PathBuf>| -> Vec<PathBuf> { folders.into_iter().filter(|folder| folder.is_dir()).collect() };
        let (malware, documents) = match &options.only {
            Some(folder) => (vec![folder.clone()], vec![folder.clone()]),
            None => (existing(files::watched_folders(&options.home)), existing(protected_folders(&options.home))),
        };
        let lookouts = if options.traps { decoys::places(&options.home) } else { Vec::new() };
        let copies = if options.copies {
            Some(Copies::open(store, options.home.join("Desktop")).map_err(|error| error.to_string())?)
        } else {
            None
        };

        let (malware_sender, malware_news) = mpsc::channel();
        let (document_sender, document_news) = mpsc::channel();
        let disk_documents = options.only.is_none().then(|| document_sender.clone());
        let (malware_folders, document_folders) = (malware.clone(), documents.clone());
        let mut watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
            let Ok(event) = event else {
                let _ = malware_sender.send(News::Lost);
                return;
            };
            if event.need_rescan() {
                let _ = malware_sender.send(News::Lost);
            }
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            for path in event.paths {
                if is_protected(&path, &document_folders) {
                    let _ = document_sender.send(path.clone());
                }
                if malware_folders.iter().any(|folder| path.starts_with(folder)) {
                    let _ = malware_sender.send(News::Changed(path));
                }
            }
        })
        .map_err(|error| error.to_string())?;
        let all: BTreeSet<PathBuf> = malware.iter().chain(&documents).cloned().collect();
        let over = AtomicBool::new(false);
        let (launch_sender, launched) = mpsc::channel();
        let report = |incident: Incident| self.report(incident);
        let alarm = Alarm::new(store, options.pause, &report);
        let safe_copies = copies.as_ref();
        let scanner = Mutex::new(Scanner::new(store));
        thread::scope(|scope| {
            // Started first: they work while the rules are still being read, and while macOS asks the owner
            // whether Ronde may open the folders. That question can stay on the screen for hours.
            let (home, (doubt_sender, doubtful)) = (&options.home, mpsc::channel());
            let sentinel = Sentinel { alarm: &alarm, live, home, launched: launch_sender, doubtful };
            let outside = Outside { alarm: &alarm, live, home, doubtful: doubt_sender };
            let over = &over;
            let guards = vec![
                scope.spawn(|| sentinel.stand(over)),
                scope.spawn(|| outside.stand(over)),
                scope.spawn(move || {
                    if let Some(documents) = disk_documents {
                        disks::stand(&options.home, &documents, live, over);
                    }
                }),
                scope.spawn(|| match options.traps {
                    true => traps::stand(&alarm, live, &options.home, over),
                    false => traps::clear(&options.home),
                }),
                scope.spawn(move || {
                    let is_released = |run: Run| incident::is_released(store, run);
                    guard::protect(&document_news, lookouts, safe_copies, options.pause, is_released, report);
                }),
            ];
            if let Some(copies) = &copies {
                scope.spawn(|| {
                    let copied = copies.keep_all(&documents);
                    tell(Message::Note(format!("{copied} safe copies made or renewed.")));
                });
            }
            let scanner = &scanner;
            let judge = scope.spawn(move || self.judge_programs(scanner, &launched));
            let result = self.open_folders(&mut watcher, &all).and_then(|()| {
                // Only now: before, macOS may still be asking the owner about these folders.
                if options.traps {
                    decoys::set(&options.home, &documents);
                }
                let (read_again, orders) = mpsc::channel();
                let folders = &malware;
                // Apart, because it is slow: a file that arrives now must not wait for it.
                let reader = scope.spawn(move || self.catch_up(folders, &orders));
                let result = self.look_for_malware(scanner, &malware, &malware_news, &read_again);
                drop(read_again);
                reader.join().unwrap_or_else(|_| Err("reading the folders stopped unexpectedly".to_owned())).and(result)
            });
            over.store(true, Ordering::Relaxed);
            // Closes the channel, which ends the ransomware job.
            drop(watcher);
            let ended = guards.into_iter().chain([judge]).filter_map(|job| job.join().err()).count();
            if ended > 0 { Err("one of the jobs stopped unexpectedly".to_owned()) } else { result }
        })
    }

    /// Asks macOS for news of these folders. Waits for as long as the owner has not allowed or refused it.
    fn open_folders(&self, watcher: &mut impl Watcher, folders: &BTreeSet<PathBuf>) -> Result<(), String> {
        // Those that need no answer first: each question of macOS waits for its owner.
        let (own, others): (Vec<_>, Vec<_>) = folders.iter().partition(|folder| folder.starts_with(&self.options.home));
        let mut refused = Vec::new();
        for folder in others.into_iter().chain(own) {
            // Asked before following it: the job that protects documents must never wait for an answer.
            refused.extend(refused_folders([folder], &self.options.home));
            let problem = |error| format!("{}: {error}", folder.display());
            watcher.watch(folder, RecursiveMode::Recursive).map_err(problem)?;
        }
        (self.tell)(Message::Started { folders: folders.len() });
        (self.tell)(Message::Refused(refused));
        Ok(())
    }

    fn report(&self, incident: Incident) {
        let known = incident::remember(self.store, &incident).unwrap_or_else(|error| {
            // A journal that cannot be written must not silence the alert.
            (self.tell)(Message::Note(format!("the incident could not be saved: {error}")));
            None
        });
        let is_known = known.is_some();
        let finding = Box::new(known.unwrap_or(incident).finding(&self.options.home));
        let is_quiet = is_known && finding.severity != Severity::Urgent;
        (self.tell)(if is_quiet { Message::Again(finding) } else { Message::Alert(finding) });
    }

    /// Compares each program that starts with known malware. Those already found clean cost nothing.
    fn judge_programs(&self, scanner: &Shared, launched: &Receiver<(Run, PathBuf)>) {
        let mut memory = CleanFiles::empty([0; 32]);
        for (run, path) in launched {
            if fs::symlink_metadata(&path).is_ok_and(|info| memory.contains(&key(&info))) {
                continue;
            }
            if let Err(problem) = self.judge_program(scanner, &mut memory, run, &path) {
                (self.tell)(Message::Note(problem));
            }
        }
    }

    fn judge_program(&self, scanner: &Shared, memory: &mut CleanFiles, run: Run, path: &Path) -> Result<(), String> {
        let (answer, rules) = {
            let mut scanner = locked(scanner);
            (scanner.files(vec![path.to_path_buf()])?, scanner.rules()?)
        };
        if !memory.is_for(&rules.fingerprint) {
            *memory = CleanFiles::load(self.store, clean::FILES, rules.fingerprint);
        }
        memory.add(&answer.clean);
        for found in untrusted(answer.threats, self.store) {
            if !incident::is_released(self.store, run) {
                let culprit = incident::stop(run, self.options.pause);
                let details = vec![path.display().to_string()];
                self.report(Incident::new(Kind::Malware(found.threat), culprit.into_iter().collect(), details));
            }
        }
        Ok(())
    }

    /// Judges each file as it arrives.
    fn look_for_malware(
        &self,
        scanner: &Shared,
        folders: &[PathBuf],
        news: &Receiver<News>,
        read_again: &Sender<()>,
    ) -> Result<(), String> {
        let mut stamp = files::rules_stamp(self.store);
        // What arrived while Ronde was not running.
        let mut lost = true;

        let (mut starts, mut starts_pace) = (shell::Starts::new(&self.options.home), Pace::new(STARTS_CHECK));
        let mut arrivals = Arrivals::default();
        let mut last_look = Instant::now();
        let mut last_check = Instant::now();
        while !self.live.is_stopping() {
            // Nothing waits to be read: Ronde can sleep longer.
            let pause = if arrivals.changes.is_empty() { SETTLE } else { LOOK };
            match news.recv_timeout(pause) {
                Ok(first) => {
                    for news in std::iter::once(first).chain(news.try_iter().take(HANDFUL)) {
                        match news {
                            News::Changed(path) => arrivals.notice(path, Instant::now()),
                            News::Lost => lost = true,
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err("macOS stopped sending file events".to_owned()),
            }
            if starts_pace.is_due() {
                for finding in starts.news(self.store) {
                    (self.tell)(Message::Alert(Box::new(finding)));
                }
            }
            if last_check.elapsed() > RULES_CHECK {
                last_check = Instant::now();
                let new_stamp = files::rules_stamp(self.store);
                if new_stamp != stamp {
                    stamp = new_stamp;
                    lost = true;
                    *locked(scanner) = Scanner::new(self.store);
                }
                (self.tell)(Message::Refused(refused_folders(folders, &self.options.home)));
            }
            if last_look.elapsed() < LOOK {
                continue;
            }
            last_look = Instant::now();
            if std::mem::take(&mut lost) && read_again.send(()).is_err() {
                return Err("the folders can no longer be read".to_owned());
            }
            let mut changed = arrivals.ready(last_look);
            changed.retain(|path| path.is_file());
            if changed.is_empty() {
                locked(scanner).rest_after(REST);
                continue;
            }
            let answer = locked(scanner).files(changed.clone())?;
            for found in to_report(answer.threats, self.store) {
                self.meet_threat(&found);
            }
            let mut findings = new_startup_items(&changed, &self.options.home);
            // What is already in quarantine is no longer there.
            changed.retain(|path| path.exists());
            findings.extend(origin::judge(&changed, self.store, &self.options.home));
            for finding in findings {
                (self.tell)(Message::Alert(Box::new(finding)));
            }
        }
        Ok(())
    }

    /// Reads every folder at each order: at the start, and when macOS lost track of some changes.
    fn catch_up(&self, folders: &[PathBuf], orders: &Receiver<()>) -> Result<(), String> {
        while orders.recv().is_ok() {
            // Several orders at once are only one.
            while orders.try_recv().is_ok() {}
            let signatures = self.read_all(folders)?;
            (self.tell)(Message::Ready { signatures });
        }
        Ok(())
    }

    /// Folder by folder: a threat in Downloads is announced before the larger folders are read.
    /// Returns how many malware descriptions were used.
    fn read_all(&self, folders: &[PathBuf]) -> Result<usize, String> {
        let mut scanner = Scanner::in_background(self.store);
        for folder in folders {
            let answer = scanner.ask(&Request { folders: vec![folder.clone()], ..Request::default() })?;
            for found in to_report(answer.threats, self.store) {
                self.meet_threat(&found);
            }
            if self.live.is_stopping() {
                break;
            }
        }
        Ok(scanner.rules()?.signatures)
    }

    /// A file that matches known malware goes to quarantine: it can neither be opened nor started there.
    fn meet_threat(&self, found: &Match) {
        if !found.path.exists() {
            // Already moved, by the other job that reads files or by its owner.
            return;
        }
        let mut finding = files::finding(found, &self.options.home);
        if self.options.isolate {
            match quarantine::isolate(self.store, &found.path, &found.threat) {
                Ok(isolated) => {
                    finding.title =
                        both("A dangerous file was put in quarantine", "Un fichier dangereux a été mis en quarantaine");
                    finding.steps = vec![both(
                        "Nothing more to do. In the app, you can delete it for good, or give it back if it is yours.",
                        "Rien de plus à faire. Dans l'app, vous pouvez le supprimer pour de bon, ou le reprendre s'il est à vous.",
                    )];
                    finding.actions = vec![Action::ShowQuarantine];
                    (self.tell)(Message::Note(format!("in quarantine: {}", isolated.original.display())));
                }
                Err(error) => {
                    (self.tell)(Message::Note(format!("{} could not be moved: {error}", found.path.display())));
                }
            }
        }
        (self.tell)(Message::Alert(Box::new(finding)));
    }
}

/// Judges the startup items that just appeared or changed.
pub fn new_startup_items(changed: &[PathBuf], home: &Path) -> Vec<Finding> {
    let folders = mac::startup_folders();
    if !changed.iter().any(|path| folders.iter().any(|folder| path.starts_with(folder))) {
        return Vec::new();
    }
    let (items, _) = mac::startup_items(&folders);
    let new = items.iter().filter(|item| changed.contains(&item.file)).filter_map(|item| {
        let program = programs::payload(item);
        if crate::install::is_ours(&item.file, program.as_deref()) {
            return None;
        }
        let signature = program.map_or(Signature::Unknown, |path| Signature::of(&path));
        programs::startup_finding(item, signature, true, home)
    });
    new.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_file_does_not_hide_the_others() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let (journal, invoice) = (PathBuf::from("journal"), PathBuf::from("invoice"));
        let mut arrivals = Arrivals::default();
        arrivals.notice(invoice.clone(), at(0));
        let mut read = Vec::new();
        for millis in (0..=6000).step_by(100) {
            arrivals.notice(journal.clone(), at(millis));
            read.extend(arrivals.ready(at(millis)).into_iter().map(|path| (millis, path)));
        }
        // The one that never rests is read too, though not at each change.
        assert_eq!(read, [(400, invoice), (5000, journal)]);
    }
}
