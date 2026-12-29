//! Looks for known malware in files, inside archives too: Apple's own detection rules and ClamAV's
//! lists, run by the YARA-X engine.
use super::archive::{self, Budget};
pub use super::clamav::CACHE as CLAMAV_CACHE;
use super::clamav::ClamLists;
use super::clean::{self, CleanFiles, Key, key};
use super::{Report, Scene, counted, evidence, joined, origin, shown};
use crate::lists::Source;
use crate::mac;
use crate::quarantine;
use crate::round::{Action, AiAnswer, Area, Finding, Severity};
use crate::scanner::{Request, Scanner};
use crate::share::Share;
use crate::store::{Store, Unread, is_only_online, open_untrusted};
use crate::text::both;
use jiff::{SignedDuration, Timestamp};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{ErrorKind, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};
use yara_x::{Compiler, MetaValue, Rules};

pub const NAME: &str = "files";

/// macOS keeps two copies of its rules and updates either one.
const APPLE_RULES: [&str; 2] = [
    "/private/var/protected/xprotect/XProtect.bundle/Contents",
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents",
];
/// In days. Older lists are reported.
const OLDEST_LISTS: usize = 7;
const LARGEST_FILE: u64 = 128 * 1024 * 1024;
/// Larger files share the place of the largest one: many cores never hold many large files.
const SMALL_FILE: u64 = 4 * 1024 * 1024;
static LARGE_FILES: Share = Share::new(LARGEST_FILE);
const TIME_PER_FILE: Duration = Duration::from_secs(20);
/// Photos and videos cannot be run by macOS. Their start is scanned, not their pixels.
const MEDIA_PART: u64 = 1024 * 1024;

pub struct Detector {
    rules: Rules,
    lists: Option<ClamLists>,
    /// How many malware descriptions are in use, all sources together.
    pub signatures: usize,
    pub version: String,
    pub date: Option<Timestamp>,
    /// When ClamAV published its newest list.
    pub lists_date: Option<Timestamp>,
    /// Extra rule files that could not be used.
    pub rejected: Vec<String>,
    /// Changes as soon as one rule changes.
    pub fingerprint: [u8; 32],
}

#[derive(Default)]
pub struct Scan {
    pub matches: Vec<Match>,
    pub unread: Vec<(PathBuf, Unread)>,
    /// Files found clean, now or earlier.
    pub clean: Vec<Key>,
}

enum Outcome {
    Clean(Key),
    Threat(Match),
    Unread(PathBuf, Unread),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Match {
    pub path: PathBuf,
    pub threat: String,
}

/// Changes when any source of rules changes, without reading them.
pub fn rules_stamp(store: &Store) -> Vec<(PathBuf, Option<SystemTime>)> {
    let mut sources: Vec<PathBuf> =
        APPLE_RULES.iter().map(|root| Path::new(root).join("Resources/XProtect.yara")).collect();
    sources.extend(super::clamav::list_files());
    sources.push(store.path("rules"));
    sources.extend(walk(&store.path("rules")).files);
    sources.sort();
    let date = |path: &PathBuf| fs::metadata(path).and_then(|info| info.modified()).ok();
    sources.into_iter().map(|path| (path.clone(), date(&path))).collect()
}

/// Apple's rules. A Mac that was never updated may not have the ones about scripts yet:
/// Ronde then works with the others, instead of not working at all.
fn apple_sources(folder: &Path) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let mut sources = Vec::new();
    for (name, is_needed) in [("XProtect.yara", true), ("XPScripts.yr", false)] {
        match fs::read(folder.join(name)) {
            Ok(source) => sources.push((name, source)),
            Err(error) if !is_needed && error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{name}: {error}")),
        }
    }
    Ok(sources)
}

impl Detector {
    /// Apple's newest rules, ClamAV's lists when they are here, and the user's own `.yar` files.
    pub fn load(store: &Store) -> Result<Detector, String> {
        let version = |root: &&str| {
            let info = mac::read_plist(Path::new(root).join("Info.plist"))?;
            info.get("CFBundleShortVersionString")?.as_string()?.parse::<u64>().ok()
        };
        let root = APPLE_RULES.iter().max_by_key(|root| version(root)).ok_or("no rules")?;
        let version = version(root).ok_or("Apple's malware rules were not found on this Mac")?;
        let folder = Path::new(root).join("Resources");
        let mut compiler = Compiler::new();
        compiler.relaxed_re_syntax(true).enable_includes(false);
        let mut fingerprint = Sha256::new_with_prefix(env!("CARGO_PKG_VERSION"));
        for (name, source) in apple_sources(&folder)? {
            compiler.new_namespace(name);
            compiler.add_source(source.as_slice()).map_err(|error| format!("{name}: {error}"))?;
            fingerprint.update(Sha256::digest(&source));
        }
        let mut rejected = Vec::new();
        let mut extra: Vec<PathBuf> =
            store.path("rules").read_dir().into_iter().flatten().flatten().map(|entry| entry.path()).collect();
        extra.sort();
        for file in extra {
            let is_rule = file.extension().is_some_and(|extension| extension == "yar" || extension == "yara");
            let name = file.display().to_string();
            // Tried alone first: a broken extra file must not spoil Apple's rules.
            let usable = fs::read(&file).ok().filter(|source| {
                let mut trial = Compiler::new();
                trial.relaxed_re_syntax(true).enable_includes(false);
                trial.add_source(source.as_slice()).is_ok()
            });
            match usable {
                _ if !is_rule => {}
                Some(source) => {
                    compiler.new_namespace(&name);
                    compiler.add_source(source.as_slice()).map_err(|error| error.to_string())?;
                    fingerprint.update(Sha256::digest(&source));
                }
                None => rejected.push(name),
            }
        }
        let lists = ClamLists::load(store);
        if let Some(lists) = &lists {
            compiler.new_namespace("clamav");
            // One rule per line, added one by one: a rule YARA refuses does not take the others with it.
            for rule in lists.rules.lines() {
                let _ = compiler.add_source(rule);
            }
            fingerprint.update(lists.digest());
        }
        let date = fs::metadata(folder.join("XProtect.yara")).and_then(|info| info.modified()).ok();
        let lists_date = lists.as_ref().and_then(|lists| lists.date);
        let rules = compiler.build();
        Ok(Detector {
            signatures: rules.iter().len() + lists.as_ref().map_or(0, ClamLists::count),
            rules,
            lists,
            version: version.to_string(),
            date: date.and_then(|date| Timestamp::try_from(date).ok()).max(lists_date),
            lists_date,
            rejected,
            fingerprint: fingerprint.finalize().into(),
        })
    }

    /// Names every source, for the report.
    pub fn sources(&self) -> String {
        let clamav = if self.lists.is_some() { " + ClamAV" } else { "" };
        format!("YARA-X + Apple {}{clamav}", self.version)
    }

    /// Looks at one content, whether it is a file or something found in an archive.
    fn threat(&self, scanner: &mut yara_x::Scanner, content: &[u8]) -> Result<Option<String>, Unread> {
        let results = scanner.scan(content).map_err(|_| Unread::Refused)?;
        let by_rule = results.matching_rules().next().map(|rule| threat_name(&rule));
        Ok(by_rule.or_else(|| self.lists.as_ref()?.find(content)))
    }

    fn scanner(&self) -> yara_x::Scanner<'_> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(TIME_PER_FILE);
        scanner
    }

    /// Scans files on every core, except those already known to be clean.
    pub fn scan(&self, files: &[PathBuf], known: &CleanFiles) -> Scan {
        self.scan_with(files, known, &|_| {})
    }

    /// The same, telling `on_clean` about each clean file as soon as it is read.
    fn scan_with(&self, files: &[PathBuf], known: &CleanFiles, on_clean: &(impl Fn(Key) + Sync)) -> Scan {
        let outcomes: Vec<Outcome> = files
            .par_iter()
            .map_init(
                || (self.scanner(), Vec::new()),
                |(scanner, buffer), path| {
                    // A hostile file that crashes the engine counts as not read, and the scan goes on.
                    let outcome = catch_unwind(AssertUnwindSafe(|| self.examine(scanner, buffer, path, known)));
                    let outcome = outcome.unwrap_or_else(|_| {
                        *scanner = self.scanner();
                        Err(Unread::Refused)
                    });
                    outcome.unwrap_or_else(|reason| Outcome::Unread(path.clone(), reason))
                },
            )
            .inspect(|outcome| {
                if let Outcome::Clean(key) = outcome {
                    on_clean(*key);
                }
            })
            .collect();
        let mut scan = Scan::default();
        for outcome in outcomes {
            match outcome {
                Outcome::Clean(key) => scan.clean.push(key),
                Outcome::Threat(found) => scan.matches.push(found),
                Outcome::Unread(path, reason) => scan.unread.push((path, reason)),
            }
        }
        scan
    }

    fn examine(
        &self,
        scanner: &mut yara_x::Scanner,
        buffer: &mut Vec<u8>,
        path: &Path,
        known: &CleanFiles,
    ) -> Result<Outcome, Unread> {
        // Asked before opening: most files did not change since the last round.
        let info = fs::symlink_metadata(path).map_err(|_| Unread::Refused)?;
        let identity = key(&info);
        if info.is_file() && known.contains(&identity) {
            return Ok(Outcome::Clean(identity));
        }
        let (mut file, info) = open_untrusted(path)?;
        buffer.clear();
        read_more(&mut file, MEDIA_PART, buffer)?;
        // In this order: a large content is given back before the place it took.
        let _place;
        let mut large = Vec::new();
        let content = if is_media(buffer) {
            buffer
        } else if info.len() > LARGEST_FILE {
            return Err(Unread::TooLarge);
        } else {
            let content = if info.len() > SMALL_FILE {
                _place = LARGE_FILES.take(info.len());
                large.reserve_exact(info.len() as usize);
                large.extend_from_slice(buffer);
                &mut large
            } else {
                buffer
            };
            // What is added meanwhile changes the file, so it is read next time.
            read_more(&mut file, info.len().saturating_sub(content.len() as u64), content)?;
            content
        };
        let mut threat = self.threat(scanner, content)?;
        if threat.is_none() && archive::is_archive(content) {
            let mut budget = Budget::default();
            threat = archive::search(content, &mut budget, &mut |content| self.threat(scanner, content).ok().flatten());
            if threat.is_none() && budget.incomplete {
                return Err(Unread::Locked);
            }
        }
        Ok(match threat {
            Some(threat) => Outcome::Threat(Match { path: path.to_path_buf(), threat }),
            None => Outcome::Clean(key(&info)),
        })
    }
}

fn read_more(file: &mut fs::File, limit: u64, buffer: &mut Vec<u8>) -> Result<(), Unread> {
    file.take(limit).read_to_end(buffer).map(drop).map_err(|_| Unread::Refused)
}

/// Recognised by content, never by extension: a program renamed `photo.png` is scanned whole.
fn is_media(start: &[u8]) -> bool {
    const MOVIES: [&[u8]; 7] = [b"heic", b"heix", b"mif1", b"avif", b"isom", b"mp42", b"qt  "];
    let movie = start.get(4..8) == Some(b"ftyp") && start.get(8..12).is_some_and(|brand| MOVIES.contains(&brand));
    movie
        || start.starts_with(b"\x89PNG\r\n\x1a\n")
        || start.starts_with(b"\xff\xd8\xff")
        || start.starts_with(b"GIF89a")
}

/// Apple describes each rule with the family it detects, such as `MACOS.ADLOAD`.
fn threat_name(rule: &yara_x::Rule) -> String {
    let described = rule.metadata().find_map(|(key, value)| match value {
        MetaValue::String(text) if key == "description" => Some(text.to_owned()),
        _ => None,
    });
    described.unwrap_or_else(|| rule.identifier().to_owned())
}

/// Where unwanted files arrive or hide.
pub fn watched_folders(home: &Path) -> Vec<PathBuf> {
    let mut folders = vec![home.join("Downloads"), home.join("Desktop")];
    folders.extend(["/Users/Shared", "/private/tmp", "/private/var/tmp"].map(PathBuf::from));
    folders.extend(mac::startup_folders());
    folders
}

/// Regular files under a folder, and the folders that refused to open.
#[derive(Default)]
pub struct Walk {
    pub files: Vec<PathBuf>,
    pub refused: Vec<PathBuf>,
}

impl Walk {
    pub fn join(mut self, mut other: Walk) -> Walk {
        self.files.append(&mut other.files);
        self.refused.append(&mut other.refused);
        self
    }
}

/// Reads a folder on every core, without following links.
pub fn walk(folder: &Path) -> Walk {
    walk_where(folder, &|_| true)
}

/// The same, entering only the folders `enter` accepts.
pub fn walk_where(folder: &Path, enter: &(impl Fn(&Path) -> bool + Sync)) -> Walk {
    let mut found = Walk::default();
    // Listing a folder that is only in the cloud would fetch it.
    if is_only_online(folder) {
        return found;
    }
    let entries = match folder.read_dir() {
        Ok(entries) => entries,
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                found.refused.push(folder.to_path_buf());
            }
            return found;
        }
    };
    let mut folders = Vec::new();
    for entry in entries.flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => folders.extend(Some(entry.path()).filter(|folder| enter(folder))),
            Ok(kind) if kind.is_file() => found.files.push(entry.path()),
            _ => {}
        }
    }
    folders.par_iter().map(|folder| walk_where(folder, enter)).reduce(Walk::default, Walk::join).join(found)
}

/// The main program of each installed app.
pub fn installed_apps(home: &Path) -> Vec<PathBuf> {
    let folders = [PathBuf::from("/Applications"), home.join("Applications")];
    let apps = folders.iter().filter_map(|folder| folder.read_dir().ok()).flatten().flatten().map(|entry| entry.path());
    apps.filter_map(|app| {
        let info = mac::read_plist(app.join("Contents/Info.plist"))?;
        Some(app.join("Contents/MacOS").join(info.get("CFBundleExecutable")?.as_string()?))
    })
    .collect()
}

/// Scans, and saves what is clean every few seconds: a round that is stopped, or a Mac that
/// restarts, continues where it was.
pub fn scan_and_remember(detector: &Detector, files: &[PathBuf], memory: &CleanFiles, store: &Store) -> Scan {
    const SAVE_EVERY: Duration = Duration::from_secs(2);
    let progress = Mutex::new((Vec::new(), Instant::now()));
    detector.scan_with(files, memory, &|key| {
        let Ok(mut progress) = progress.lock() else { return };
        let (new, last) = &mut *progress;
        if !memory.contains(&key) {
            new.push(key);
        }
        if last.elapsed() > SAVE_EVERY {
            // Without this copy, an interrupted round only starts from further back.
            let _ = memory.save_with(new, store, clean::FILES);
            *last = Instant::now();
        }
    })
}

pub fn check(scene: &Scene) -> Report {
    let request = Request {
        folders: watched_folders(&scene.home),
        files: scene.added_programs().into_iter().map(Path::to_path_buf).collect(),
        full: scene.manner.full,
        is_round: true,
    };
    let mut scanner = if scene.manner.quiet { Scanner::in_background(scene.store) } else { Scanner::new(scene.store) };
    let answer = scanner.ask(&request).and_then(|answer| Ok((answer, scanner.rules()?)));
    let (answer, rules) = match answer {
        Ok(answer) => answer,
        Err(reason) => {
            let fix = both(
                "Install the latest macOS update, then run a new round.",
                "Installez la dernière mise à jour de macOS, puis relancez une ronde.",
            );
            return Report { engine: "YARA-X".to_owned(), missed: Some((reason, fix)), ..Report::default() };
        }
    };
    let skipped = answer.unread.iter().filter(|(_, reason)| *reason != Unread::NotAFile).count();
    let read = counted(answer.files.saturating_sub(answer.unread.len()), ("file", "files"), ("fichier", "fichiers"));
    let looked = if skipped == 0 {
        read
    } else {
        joined(read, ", ", counted(skipped, ("skipped", "skipped"), ("ignoré", "ignorés")))
    };
    let threats = to_report(answer.threats, scene.store);
    let mut findings: Vec<Finding> = threats.iter().map(|found| finding(found, &scene.home)).collect();
    findings.extend(origin::judge(&origin::downloads(&scene.home), scene.store, &scene.home));
    findings.extend(rules.lists_date.and_then(|date| old_lists(Timestamp::now().duration_since(date), scene.store)));
    Report {
        engine: rules.sources,
        looked,
        findings,
        rules_date: rules.date,
        missed: missed(&answer.refused, &rules.rejected, &scene.home),
        ..Report::default()
    }
}

/// Leaves out the files whose exact content the owner chose to trust.
pub fn untrusted(mut matches: Vec<Match>, store: &Store) -> Vec<Match> {
    let trusted = store.trusted().unwrap_or_default();
    matches.retain(|found| {
        trusted.is_empty() || quarantine::trust_id(&found.path).is_none_or(|id| !trusted.contains(&id))
    });
    matches
}

/// The same, without the files already in quarantine: they would be found again for ever.
/// Not for programs that run: what starts from the quarantine folder is an escape.
pub fn to_report(matches: Vec<Match>, store: &Store) -> Vec<Match> {
    let mut matches = untrusted(matches, store);
    let isolated = quarantine::places(store);
    matches.retain(|found| !isolated.contains(&found.path));
    matches
}

/// Folders of other users in the shared temporary folder are expected to refuse.
fn missed(refused: &[PathBuf], rejected: &[String], home: &Path) -> Option<(String, crate::text::Both)> {
    let ours: Vec<String> =
        refused.iter().filter(|path| path.starts_with(home)).map(|path| shown(path, home)).collect();
    if !ours.is_empty() {
        return Some((
            format!("macOS refused access to: {}", ours.join(", ")),
            both(
                "In System Settings, Privacy & Security, Full Disk Access, allow the app you run Ronde from.",
                "Dans Réglages Système, Confidentialité et sécurité, Accès complet au disque, autorisez l'app qui lance Ronde.",
            ),
        ));
    }
    (!rejected.is_empty()).then(|| {
        (
            format!("extra rules with an error: {}", rejected.join(", ")),
            both(
                "Fix or remove these rule files, then run a new round.",
                "Corrigez ou retirez ces fichiers de règles, puis relancez une ronde.",
            ),
        )
    })
}

pub fn finding(found: &Match, home: &Path) -> Finding {
    let test_file = found.threat.contains("eicar");
    let meaning = if test_file {
        both(
            "This is EICAR, a harmless file made to test antivirus tools. A real virus would look the same here.",
            "C'est EICAR, un fichier inoffensif fait pour tester les antivirus. Un vrai virus s'afficherait de la même façon.",
        )
    } else {
        both(
            "The content of this file matches a malware family known to Apple or ClamAV. It is a match on content, not on the name.",
            "Le contenu de ce fichier correspond à une famille de logiciels malveillants connue d'Apple ou de ClamAV. C'est le contenu qui correspond, pas seulement le nom.",
        )
    };
    Finding {
        severity: Severity::Urgent,
        area: Area::Files,
        check: NAME,
        title: if super::adware::is_adware(&found.threat) {
            both("A file is known adware", "Un fichier est un publiciel connu")
        } else {
            both("A file matches known malware", "Un fichier correspond à un logiciel malveillant connu")
        },
        summary: crate::text::Both::same(found.path.file_name().unwrap_or_default().to_string_lossy()),
        meaning,
        steps: vec![
            both("Do not open the file.", "N'ouvrez pas le fichier."),
            both(
                "Put it in quarantine: button in the app. Or move it to the Trash, then empty the Trash.",
                "Mettez-le en quarantaine : bouton de l'app. Ou mettez-le à la corbeille, puis videz la corbeille.",
            ),
            both(
                "If you already opened it, change your main passwords from another device.",
                "Si vous l'avez déjà ouvert, changez vos mots de passe principaux depuis un autre appareil.",
            ),
        ],
        evidence: vec![
            evidence("File", "Fichier", shown(&found.path, home)),
            evidence("Matched rule", "Règle reconnue", &found.threat),
        ],
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: vec![Action::Isolate(found.path.clone(), found.threat.clone())],
    }
}

/// ClamAV publishes new descriptions almost every day.
fn old_lists(age: SignedDuration, store: &Store) -> Option<Finding> {
    let days = usize::try_from(age.as_hours() / 24).ok().filter(|days| *days > OLDEST_LISTS)?;
    let problem = store.list_update(Source::ClamAv).unwrap_or_default().problem;
    Some(Finding {
        severity: Severity::Review,
        area: Area::Files,
        check: NAME,
        title: both("ClamAV's malware lists are old", "Les listes de ClamAV sont anciennes"),
        summary: joined(both("", "Elles ont "), "", counted(days, ("day old", "days old"), ("jour", "jours"))),
        meaning: both(
            "Ronde still works, but it does not know the malware discovered since then.",
            "Ronde fonctionne toujours, mais elle ne connaît pas les logiciels malveillants découverts depuis.",
        ),
        steps: vec![
            both(
                "Open the settings of Ronde and check that ClamAV's lists are kept up to date.",
                "Ouvrez les réglages de Ronde et vérifiez que les listes de ClamAV sont tenues à jour.",
            ),
            both(
                "If they are, connect this Mac to the internet, then wait half an hour.",
                "Si c'est le cas, connectez ce Mac à internet, puis attendez une demi-heure.",
            ),
            both(
                "If nothing changes, update ClamAV in the Terminal: brew upgrade clamav",
                "Si rien ne change, mettez ClamAV à jour dans le Terminal : brew upgrade clamav",
            ),
        ],
        evidence: problem.iter().map(|problem| evidence("Last try", "Dernier essai", problem)).collect(),
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_lists_are_reported() {
        let folder = std::env::temp_dir().join(format!("ronde-old-{}", std::process::id()));
        let store = Store::open(folder.clone()).unwrap();
        let after = |days: i64| old_lists(SignedDuration::from_hours(24 * days), &store);
        assert!(after(-3).is_none() && after(0).is_none() && after(7).is_none());
        assert_eq!(after(8).unwrap().summary, both("8 days old", "Elles ont 8 jours"));
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_mac_without_apples_newest_rules_is_still_protected() {
        let folder = std::env::temp_dir().join(format!("ronde-apple-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let names = |folder| apple_sources(folder).map(|sources| sources.into_iter().map(|(name, _)| name).collect());
        let missing: Result<Vec<_>, _> = names(&folder);
        assert!(missing.unwrap_err().starts_with("XProtect.yara"));
        fs::write(folder.join("XProtect.yara"), "").unwrap();
        assert_eq!(names(&folder), Ok(vec!["XProtect.yara"]));
        fs::write(folder.join("XPScripts.yr"), "").unwrap();
        assert_eq!(names(&folder), Ok(vec!["XProtect.yara", "XPScripts.yr"]));
        fs::remove_dir_all(&folder).unwrap();
    }
}
