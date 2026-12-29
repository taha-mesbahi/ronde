//! Notices ransomware while it works, and pauses it.
//!
//! The sign is always the same, whatever the program: within seconds, several documents turn into
//! noise, or are replaced by files full of noise. No list of known ransomware is needed.
use crate::copies::Copies;
use crate::health::{self, Health, is_document, original_name};
use crate::incident::{Culprit, Incident, Kind, stop};
use crate::mac::{self, Run};
use jiff::Timestamp;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

/// Damaged documents that make an attack, and the time in which they count together.
const ENOUGH: usize = 5;
const WINDOW: Duration = Duration::from_secs(10);
/// A document that became noise under its own name counts for longer: people encrypt a file to a new name.
const ATTACK: Duration = Duration::from_secs(600);
/// How long Ronde looks for the program once the attack is certain.
const SEARCH: Duration = Duration::from_millis(1500);
/// How long only the programs that write are asked. Some write in ways that macOS does not count.
const QUICK_SEARCH: Duration = Duration::from_millis(100);
/// Events of files damaged just before the pause still arrive during this time.
const LAST_EVENTS: Duration = Duration::from_millis(500);
/// An attack Ronde could not stop is announced again after this time, not at every file.
const REPEAT: Duration = Duration::from_secs(30);

/// Folders with personal documents.
pub fn protected_folders(home: &Path) -> Vec<PathBuf> {
    ["Documents", "Desktop", "Downloads", "Pictures", "Movies", "Music"].map(|name| home.join(name)).to_vec()
}

/// Those that iCloud, OneDrive and their like keep on this Mac.
pub fn cloud_folders(home: &Path) -> Vec<PathBuf> {
    let mut folders = vec![home.join("Library/Mobile Documents/com~apple~CloudDocs")];
    let services = home.join("Library/CloudStorage").read_dir().into_iter().flatten().flatten();
    // Some services leave a link there to a folder they keep elsewhere.
    folders.extend(services.filter_map(|entry| entry.path().canonicalize().ok()));
    folders.retain(|folder| folder.is_dir());
    folders
}

/// Folders that tools fill and empty all day, and the libraries of Apple's apps.
pub fn is_ignored(name: &str) -> bool {
    name.starts_with('.') || name == "node_modules" || name == "target" || name.ends_with("library")
}

/// True for a file inside one of these folders, outside the ignored ones. Files whose name starts with a dot
/// are the drafts and the notes of programs.
pub fn is_protected(path: &Path, folders: &[PathBuf]) -> bool {
    folders.iter().any(|folder| {
        path.strip_prefix(folder).is_ok_and(|rest| {
            let is_draft = rest.file_name().is_some_and(|name| name.to_string_lossy().starts_with('.'));
            let parents = rest.parent().unwrap_or(rest).components();
            !is_draft && !parents.into_iter().any(|part| is_ignored(&part.as_os_str().to_string_lossy()))
        })
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Sign {
    Nothing,
    HealthyDocument,
    Damage,
}

/// Changed during this attack, by the kernel's own clock: a program can lie about the other dates.
fn is_recent(file: &Path) -> bool {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
    file.symlink_metadata()
        .is_ok_and(|info| u64::try_from(info.ctime()).is_ok_and(|changed| changed + ATTACK.as_secs() > now))
}

/// What happened to the documents in the last minutes.
#[derive(Default)]
pub struct Guard {
    /// Ronde's own documents, among those of the owner.
    lookouts: HashSet<PathBuf>,
    /// The document as it was called, and the damaged file that took its place.
    damaged: HashMap<PathBuf, (Instant, PathBuf)>,
    /// By folder: documents that disappeared, and files full of noise that appeared.
    lost: HashMap<PathBuf, Vec<(Instant, PathBuf)>>,
    noise: HashMap<PathBuf, Vec<(Instant, PathBuf)>>,
    /// Encrypted copies whose original was still there, by the name of the original.
    copies: HashMap<PathBuf, (Instant, PathBuf)>,
    /// Damaged documents the owner already heard about.
    told: HashSet<PathBuf>,
}

impl Guard {
    pub fn new(lookouts: impl IntoIterator<Item = PathBuf>) -> Guard {
        Guard { lookouts: lookouts.into_iter().collect(), ..Guard::default() }
    }

    /// Judges one file that was just created, changed, renamed or deleted.
    pub fn notice(&mut self, path: &Path, now: Instant) -> Sign {
        self.forget_old(now);
        let exists = path.is_file();
        if exists && self.lookouts.contains(path) {
            let is_damaged = matches!(health::check_whole(path), Ok(Health::Scrambled));
            return if is_damaged { self.damage(path.to_path_buf(), path, now) } else { Sign::Nothing };
        }
        if is_document(path) {
            return match exists.then(|| health::check(path)) {
                None => match self.copies.remove(path) {
                    // Moved together, or deleted together: nobody holds the document hostage.
                    Some((_, copy)) if copy.is_file() => self.damage(path.to_path_buf(), &copy, now),
                    _ => self.pair(path, now, true),
                },
                Some(Ok(Health::Scrambled)) => self.damage(path.to_path_buf(), path, now),
                Some(Ok(Health::Healthy)) => Sign::HealthyDocument,
                Some(_) => Sign::Nothing,
            };
        }
        if !exists || !matches!(health::check(path), Ok(Health::Scrambled)) {
            return Sign::Nothing;
        }
        match original_name(path) {
            // An encrypted copy beside the original is a choice. Without the original, it is damage.
            Some(original) if !original.exists() => self.damage(original, path, now),
            Some(original) => {
                self.copies.insert(original, (now, path.to_path_buf()));
                Sign::Nothing
            }
            None => self.pair(path, now, false),
        }
    }

    fn damage(&mut self, original: PathBuf, file: &Path, now: Instant) -> Sign {
        self.damaged.insert(original, (now, file.to_path_buf()));
        Sign::Damage
    }

    /// Ransomware may give files a random name: a document lost and a file of noise found in the
    /// same folder count as one damaged document.
    fn pair(&mut self, path: &Path, now: Instant, is_lost: bool) -> Sign {
        let folder = path.parent().unwrap_or(path);
        if self.damaged.contains_key(path) || self.damaged.values().any(|(_, file)| file == path) {
            return Sign::Nothing;
        }
        let (mine, other) = if is_lost { (&mut self.lost, &mut self.noise) } else { (&mut self.noise, &mut self.lost) };
        while let Some((_, counterpart)) = other.get_mut(folder).and_then(Vec::pop) {
            if is_lost && !counterpart.is_file() {
                // Moved or deleted since, like the document.
                continue;
            }
            let (original, file) = if is_lost { (path, counterpart.as_path()) } else { (counterpart.as_path(), path) };
            return self.damage(original.to_path_buf(), file, now);
        }
        let waiting = mine.entry(folder.to_path_buf()).or_default();
        if !waiting.iter().any(|(_, known)| known == path) {
            waiting.push((now, path.to_path_buf()));
        }
        Sign::Nothing
    }

    fn forget_old(&mut self, now: Instant) {
        let recent = |time: &Instant| now.saturating_duration_since(*time) < WINDOW;
        let is_kept = |document: &PathBuf, time: Instant, file: &PathBuf| {
            recent(&time) || (document == file && now.saturating_duration_since(time) < ATTACK)
        };
        self.damaged.retain(|document, (time, file)| is_kept(document, *time, file));
        self.copies.retain(|_, (time, _)| recent(time));
        for waiting in [&mut self.lost, &mut self.noise] {
            waiting.retain(|_, files| {
                files.retain(|(time, _)| recent(time));
                !files.is_empty()
            });
        }
    }

    pub fn is_attack(&self) -> bool {
        self.damaged.len() >= ENOUGH || self.lookouts.iter().any(|lookout| self.damaged.contains_key(lookout))
    }

    /// True for a document of this attack, under the name it had or has, and for the draft of its new version.
    fn is_hit(&self, file: &Path) -> bool {
        let is_known = |name: &Path| self.damaged.contains_key(name);
        is_known(file)
            || original_name(file).is_some_and(|original| is_known(&original))
            || matches!(health::check(file), Ok(Health::Scrambled))
    }

    fn folders(&self) -> HashSet<PathBuf> {
        self.damaged.values().filter_map(|(_, file)| file.parent()).map(Path::to_path_buf).collect()
    }

    /// macOS may tell of a file late, or before it is whole. Once the program is stopped, the folders
    /// it touched are read again, so that no document is forgotten.
    fn sweep(&mut self, now: Instant) {
        let folders = self.folders();
        let listed = folders.iter().filter_map(|folder| folder.read_dir().ok()).flatten().flatten();
        let files: Vec<PathBuf> = listed.map(|entry| entry.path()).collect();
        let is_noise = |file: &PathBuf| is_recent(file) && matches!(health::check(file), Ok(Health::Scrambled));
        let noise: Vec<PathBuf> = files.into_par_iter().filter(is_noise).collect();
        for file in noise {
            let original = if is_document(&file) { Some(file.clone()) } else { original_name(&file) };
            if let Some(original) = original.filter(|original| *original == file || !original.exists()) {
                self.damage(original, &file, now);
            }
        }
        for folder in &folders {
            for (_, document) in self.lost.remove(folder).unwrap_or_default() {
                if !document.exists() {
                    self.damage(document.clone(), &document, now);
                }
            }
        }
    }

    /// The damaged documents the owner has not heard about.
    fn tell(&mut self) -> Vec<PathBuf> {
        let new = self.damaged.keys().filter(|document| !self.told.contains(*document));
        let mut documents: Vec<PathBuf> = new.cloned().collect();
        documents.sort();
        self.told.extend(documents.iter().cloned());
        documents
    }

    /// This attack is over.
    fn reset(&mut self) {
        *self = Guard::new(std::mem::take(&mut self.lookouts));
    }
}

/// Programs seen working on the documents of a folder under attack.
#[derive(Default)]
struct Suspects {
    seen: HashMap<Run, HashSet<PathBuf>>,
    /// Every program at the last look, and what it had written so far. `None` when macOS does not say.
    written: HashMap<i32, Option<u64>>,
    last_count: Option<Instant>,
    /// Programs that just started, and since when.
    young: Vec<(i32, Instant)>,
    /// Those that wrote something between the last two counts.
    writers: Vec<i32>,
}

impl Suspects {
    /// Between two counts of what each program has written.
    const PAUSE: Duration = Duration::from_millis(2);
    /// Programs met at the first look whose orders are read. macOS lists the newest first, and a tool that a
    /// script calls is always new.
    const NEWEST: usize = 100;
    /// A program is born as a copy of the one that starts it, and only then receives its orders: those that
    /// are younger than this are asked again.
    const YOUNG: Duration = Duration::from_millis(30);

    /// Asking every program which files it holds open takes a fifth of a second when many of them run,
    /// and ransomware goes through hundreds of documents meanwhile. macOS also counts what each program
    /// writes: only those whose count went up are asked, unless `everyone` is.
    fn look(&mut self, folders: &HashSet<PathBuf>, everyone: bool) {
        // An old count says nothing about this moment, and an old suspect nothing about this attack.
        let age = self.last_count.map(|last| last.elapsed()).unwrap_or_default();
        if age > ATTACK {
            *self = Suspects::default();
        } else if age > WINDOW {
            self.written.clear();
        }
        let pids = mac::pids();
        let is_first = self.written.is_empty();
        // First of all the new ones: a tool called by a script ends within milliseconds.
        let new: Vec<i32> = pids.iter().copied().filter(|pid| !self.written.contains_key(pid)).collect();
        let now = Instant::now();
        self.young.retain(|(_, since)| now - *since < Self::YOUNG);
        if is_first {
            let named = |pid: i32| Self::at_work(pid, folders, mac::files_named);
            let newest = &new[..new.len().min(Self::NEWEST)];
            self.remember(newest.par_iter().copied().filter_map(named).collect());
            self.young.extend(newest.iter().take(8).map(|pid| (*pid, now)));
        } else {
            self.young.extend(new.iter().map(|pid| (*pid, now)));
        }
        let all = |pid: i32| [mac::files_being_written(pid), mac::files_named(pid)].concat();
        self.remember(self.young.iter().filter_map(|(pid, _)| Self::at_work(*pid, folders, all)).collect());
        if everyone || self.last_count.is_none_or(|last| last.elapsed() >= Self::PAUSE) {
            self.count(&pids);
        } else {
            // Their first count comes later: until then, whatever they write is news.
            self.written.extend(new.into_iter().map(|pid| (pid, Some(0))));
        }
        // The writers are few, so they are asked each time: ransomware changes file every millisecond.
        let asked = if everyone { &pids } else { &self.writers };
        let open = |pid: i32| Self::at_work(pid, folders, mac::files_being_written);
        self.remember(asked.par_iter().copied().filter_map(open).collect());
    }

    fn count(&mut self, pids: &[i32]) {
        let written: HashMap<i32, Option<u64>> = pids.par_iter().map(|pid| (*pid, mac::bytes_written(*pid))).collect();
        let has_written = |pid: &i32| self.written.get(pid).is_some_and(|before| written[pid] > *before);
        self.writers = pids.iter().copied().filter(has_written).collect();
        self.written = written;
        self.last_count = Some(Instant::now());
    }

    /// This program with the files it works on, when some are in these folders.
    fn at_work(
        pid: i32,
        folders: &HashSet<PathBuf>,
        files: impl Fn(i32) -> Vec<PathBuf>,
    ) -> Option<(Run, HashSet<PathBuf>)> {
        // First, because the program may end at any moment.
        let run = Run::of(pid)?;
        let in_reach = |file: &PathBuf| file.parent().is_some_and(|folder| folders.contains(folder));
        let files: HashSet<PathBuf> = files(pid).into_iter().filter(in_reach).collect();
        (!files.is_empty()).then_some((run, files))
    }

    fn remember(&mut self, found: Vec<(Run, HashSet<PathBuf>)>) {
        for (run, files) in found {
            self.seen.entry(run).or_default().extend(files);
        }
    }

    /// Programs seen on at least this many files, one of which was hit. Whoever saves documents in the same
    /// folder at that moment is left alone.
    ///
    /// Counted by group: a script may call a new tool for each file.
    fn culprits(&self, enough: usize, is_hit: impl Fn(&Path) -> bool) -> Vec<Run> {
        let mut groups: HashMap<i32, (Run, HashSet<&PathBuf>)> = HashMap::new();
        for (run, files) in &self.seen {
            groups.entry(run.group).or_insert_with(|| (*run, HashSet::new())).1.extend(files);
        }
        let is_culprit = |files: &HashSet<&PathBuf>| files.len() >= enough && files.iter().any(|file| is_hit(file));
        groups.into_values().filter(|(_, files)| is_culprit(files)).map(|(run, _)| run).collect()
    }
}

/// Follows every change to the documents until `events` closes.
pub fn protect(
    events: &Receiver<PathBuf>,
    lookouts: Vec<PathBuf>,
    copies: Option<&Copies>,
    may_pause: bool,
    is_released: impl Fn(Run) -> bool,
    mut report: impl FnMut(Incident),
) {
    let mut guard = Guard::new(lookouts);
    let mut suspects = Suspects::default();
    let mut last_alarm: Option<Instant> = None;
    while let Ok(path) = events.recv() {
        match guard.notice(&path, Instant::now()) {
            Sign::Nothing => continue,
            Sign::HealthyDocument => {
                if let Some(copies) = copies {
                    // A copy that fails now is made again at the next change.
                    let _ = copies.keep(&path);
                }
                continue;
            }
            // From the first damaged document, before being sure: the program may be quick.
            Sign::Damage => suspects.look(&guard.folders(), false),
        }
        if !guard.is_attack() {
            continue;
        }
        let start = Instant::now();
        let mut runs = suspects.culprits(2, |file| guard.is_hit(file));
        while runs.is_empty() && start.elapsed() < SEARCH {
            suspects.look(&guard.folders(), start.elapsed() > QUICK_SEARCH);
            drain(events, &mut guard, Duration::from_micros(200));
            runs = suspects.culprits(2, |file| guard.is_hit(file));
        }
        if runs.is_empty() {
            runs = suspects.culprits(1, |file| guard.is_hit(file));
        }
        if runs.is_empty() {
            // Its files change name too quickly to be found again. So many of them at that moment are no chance.
            runs = suspects.culprits(ENOUGH, |_| true);
        }
        // The owner already let this program continue: it may finish its work.
        if !runs.is_empty() && runs.iter().all(|run| is_released(*run)) {
            guard.reset();
            suspects = Suspects::default();
            continue;
        }
        let culprits: Vec<Culprit> = runs.into_iter().filter_map(|run| stop(run, may_pause)).collect();
        let at = Timestamp::now();
        drain(events, &mut guard, LAST_EVENTS);
        guard.sweep(Instant::now());
        let is_stopped = culprits.iter().any(|culprit| !culprit.paused.is_empty());
        if !is_stopped && last_alarm.is_some_and(|last| last.elapsed() < REPEAT) {
            // It goes on. What was seen of it still counts at its next document.
            continue;
        }
        let damaged = guard.tell();
        let of_the_owner = damaged.iter().filter(|document| !guard.lookouts.contains(*document)).cloned();
        let of_the_owner: Vec<PathBuf> = of_the_owner.collect();
        let recovered = copies.and_then(|copies| copies.recover(&of_the_owner, at));
        last_alarm = Some(Instant::now());
        report(Incident::new(Kind::Ransomware { damaged, recovered }, culprits, Vec::new()));
        if is_stopped {
            guard.reset();
            suspects = Suspects::default();
        }
    }
}

/// Reads the events that arrive during this time.
fn drain(events: &Receiver<PathBuf>, guard: &mut Guard, time: Duration) {
    let end = Instant::now() + time;
    loop {
        match events.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(path) => drop(guard.notice(&path, Instant::now())),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return,
        }
        if Instant::now() >= end {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::tests::noise;
    use std::fs;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let path = std::env::temp_dir().join(format!("ronde-guard-{name}-{}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Folder(path)
        }

        fn write(&self, name: &str, content: &[u8]) -> PathBuf {
            fs::write(self.0.join(name), content).unwrap();
            self.0.join(name)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const TEXT: &[u8] = &[b'a'; 1000];

    /// Plays the events of `count` documents and says whether it looks like an attack.
    fn plays(name: &str, count: u64, act: impl Fn(&Folder, u64) -> Vec<PathBuf>) -> bool {
        let folder = Folder::new(name);
        let mut guard = Guard::default();
        for index in 0..count {
            for path in act(&folder, index) {
                guard.notice(&path, Instant::now());
            }
        }
        guard.is_attack()
    }

    #[test]
    fn recognises_each_way_to_take_documents_hostage() {
        let in_place = |folder: &Folder, n| vec![folder.write(&format!("{n}.docx"), &noise(n, 5000))];
        let new_ending = |folder: &Folder, n| vec![folder.write(&format!("{n}.docx.locked"), &noise(n, 5000))];
        let random_name = |folder: &Folder, n| {
            vec![folder.write(&format!("x{n}"), &noise(n, 5000)), folder.0.join(format!("{n}.docx"))]
        };
        let deleted_later = |folder: &Folder, n| {
            let original = folder.write(&format!("{n}.docx"), TEXT);
            vec![folder.write(&format!("{n}.docx.locked"), &noise(n, 5000)), original]
        };
        let mut guard = Guard::default();
        let folder = Folder::new("later");
        for n in 0..5 {
            for path in deleted_later(&folder, n) {
                guard.notice(&path, Instant::now());
            }
            fs::remove_file(folder.0.join(format!("{n}.docx"))).unwrap();
            guard.notice(&folder.0.join(format!("{n}.docx")), Instant::now());
        }
        assert!(guard.is_attack());
        assert!(plays("in-place", 5, in_place) && !plays("in-place", 4, in_place));
        assert!(plays("ending", 5, new_ending) && !plays("ending", 4, new_ending));
        assert!(plays("random", 5, random_name) && !plays("random", 4, random_name));
    }

    #[test]
    fn everyday_work_is_not_an_attack() {
        // Saved documents, deleted documents, encrypted copies beside the originals, downloads, a vault elsewhere.
        assert!(!plays("saved", 50, |folder, n| vec![folder.write(&format!("{n}.txt"), TEXT)]));
        assert!(!plays("deleted", 50, |folder, n| vec![folder.0.join(format!("{n}.docx"))]));
        assert!(!plays("copies", 50, |folder, n| {
            folder.write(&format!("{n}.pdf"), TEXT);
            vec![folder.write(&format!("{n}.pdf.gpg"), &noise(n, 5000))]
        }));
        // Copies encrypted beside their originals, then everything goes to another folder.
        let folder = Folder::new("moved");
        let mut guard = Guard::default();
        let names: Vec<String> = (0..20).flat_map(|n| [format!("{n}.pdf"), format!("{n}.pdf.gpg")]).collect();
        for (n, name) in (0..).zip(&names) {
            let is_copy = name.ends_with("gpg");
            guard.notice(&folder.write(name, &if is_copy { noise(n, 5000) } else { TEXT.to_vec() }), Instant::now());
        }
        fs::create_dir(folder.0.join("old")).unwrap();
        names.iter().for_each(|name| fs::rename(folder.0.join(name), folder.0.join("old").join(name)).unwrap());
        for name in &names {
            guard.notice(&folder.0.join(name), Instant::now());
            guard.notice(&folder.0.join("old").join(name), Instant::now());
        }
        assert!(guard.damaged.is_empty(), "{:?}", guard.damaged);
        let zip = |n| [b"PK\x03\x04".as_slice(), &noise(n, 5000)].concat();
        assert!(!plays("downloads", 50, |folder, n| vec![folder.write(&format!("{n}.zip.part"), &zip(n))]));
        assert!(!plays("vault", 50, |folder, n| {
            fs::create_dir_all(folder.0.join("vault")).unwrap();
            vec![folder.write(&format!("vault/{n}.c9r"), &noise(n, 5000)), folder.0.join(format!("{n}.docx"))]
        }));
    }

    #[test]
    fn one_document_counts_once_and_old_damage_is_forgotten() {
        let folder = Folder::new("once");
        let mut guard = Guard::default();
        let start = Instant::now();
        let locked = folder.write("a.docx.locked", &noise(1, 5000));
        for _ in 0..10 {
            guard.notice(&locked, start);
            guard.notice(&folder.0.join("a.docx"), start);
        }
        assert!(!guard.is_attack());
        for n in 0..4 {
            let file = folder.write(&format!("{n}.pdf"), &noise(n, 5000));
            guard.notice(&file, start + WINDOW);
        }
        assert!(!guard.is_attack());
    }

    #[test]
    fn a_slow_attack_is_seen_in_the_end() {
        let folder = Folder::new("slow");
        let start = Instant::now();
        let after = |guard: &mut Guard, minutes: u64, name: String| {
            let file = folder.write(&name, &noise(minutes, 5000));
            guard.notice(&file, start + Duration::from_secs(60 * minutes));
        };
        let mut guard = Guard::default();
        for n in 0..5 {
            assert!(!guard.is_attack());
            after(&mut guard, n, format!("{n}.docx"));
        }
        assert!(guard.is_attack());
        // Somebody who encrypts a file by hand, now and then, gives it another name.
        let mut guard = Guard::default();
        (10..20).for_each(|n| after(&mut guard, n, format!("{n}.docx.gpg")));
        assert!(!guard.is_attack());
    }

    #[test]
    fn one_lookout_is_enough() {
        let folder = Folder::new("lookout");
        let lookout = folder.write("Ronde lookout.txt", TEXT);
        let attacks = |guard: &mut Guard, path: &Path| {
            guard.notice(path, Instant::now());
            guard.is_attack()
        };
        let mut guard = Guard::new([lookout.clone()]);
        // Changed or deleted by its owner: nothing to say.
        folder.write("Ronde lookout.txt", b"hello");
        assert!(!attacks(&mut guard, &lookout));
        let renamed = folder.write("Ronde lookout.txt.locked", &noise(1, 5000));
        fs::remove_file(&lookout).unwrap();
        assert!(!attacks(&mut Guard::new([lookout.clone()]), &lookout));
        assert!(attacks(&mut guard, &renamed));
        // Told once, and forgotten once the program is stopped.
        assert_eq!((guard.tell().len(), guard.tell().len()), (1, 0));
        guard.reset();
        assert!(!guard.is_attack() && guard.lookouts.contains(&lookout));
        folder.write("Ronde lookout.txt", &[TEXT, &noise(2, 200)].concat());
        assert!(attacks(&mut guard, &lookout));
    }

    #[test]
    fn work_folders_of_tools_are_left_out() {
        let folders = protected_folders(Path::new("/Users/a"));
        let protected = |path: &str| is_protected(Path::new(path), &folders);
        assert!(protected("/Users/a/Documents/work/report.docx") && protected("/Users/a/Desktop/x.pdf"));
        for ignored in [
            "Documents/app/node_modules/a.js",
            "Documents/.git/a.txt",
            "Documents/.draft.docx",
            "Pictures/Photos.photoslibrary/a.jpg",
            "Library/Mail/a.eml",
        ] {
            assert!(!protected(&format!("/Users/a/{ignored}")), "{ignored}");
        }
    }
}
