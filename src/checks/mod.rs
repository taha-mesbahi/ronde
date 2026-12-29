//! The round itself. Every check runs at the same time, and one that breaks is reported as missed.
pub mod acts;
pub mod adware;
mod apple_archive;
pub mod archive;
pub mod behaviour;
pub mod clamav;
pub mod clean;
pub mod files;
pub mod origin;
pub mod pipeline;
pub mod ports;
pub mod programs;
pub mod ransomware;
pub mod settings;
pub mod shell;
pub mod spyware;
pub mod traces;

use crate::mac::{self, Process, Signature, StartupItem};
use crate::round::{Area, Check, Evidence, Finding, Protection, Round, Status};
use crate::store::{Known, Store};
use crate::text::{Both, both};
use jiff::Timestamp;
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// What every check needs to know about this Mac, read once.
/// How a round is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Manner {
    /// Scan every file again, even those already found clean.
    pub full: bool,
    /// Nobody waits for it: every other program of the Mac goes first.
    pub quiet: bool,
}

pub struct Scene<'a> {
    pub home: PathBuf,
    pub store: &'a Store,
    pub startup: Vec<StartupItem>,
    pub unreadable_startup: Vec<PathBuf>,
    pub processes: Vec<Process>,
    pub signatures: HashMap<PathBuf, Signature>,
    /// Main program of each app in the Applications folders.
    pub apps: Vec<PathBuf>,
    pub manner: Manner,
    pub took: Duration,
    /// `None` during the first round: there is nothing to compare with yet.
    pub known: Option<Known>,
    /// What the owner chose to trust.
    pub trusted: BTreeSet<String>,
}

impl<'a> Scene<'a> {
    pub fn read(store: &'a Store, manner: Manner) -> std::io::Result<Scene<'a>> {
        let start = Instant::now();
        let home = mac::home();
        // Ronde does not judge itself, but it does judge anything that only looks like it.
        let is_other = |path: &PathBuf| !crate::install::is_this_program(path);
        let apps: Vec<PathBuf> = files::installed_apps(&home).into_iter().filter(is_other).collect();
        let (startup, unreadable_startup) = mac::startup_items(&mac::startup_folders());
        let processes: Vec<Process> = mac::running().into_iter().filter(|process| is_other(&process.path)).collect();
        let mut paths: Vec<PathBuf> = processes.iter().map(|process| process.path.clone()).collect();
        paths.extend(startup.iter().filter_map(programs::payload));
        paths.extend(apps.iter().cloned());
        paths.sort();
        paths.dedup();
        let signatures = paths.into_par_iter().map(|path| (path.clone(), Signature::of(&path))).collect();
        let known = store.known()?;
        Ok(Scene {
            home,
            store,
            startup,
            unreadable_startup,
            processes,
            signatures,
            apps,
            manner,
            took: start.elapsed(),
            known,
            trusted: store.trusted()?,
        })
    }

    pub fn signature(&self, path: &Path) -> Signature {
        self.signatures.get(path).copied().unwrap_or_else(|| Signature::of(path))
    }

    pub fn is_new(&self, id: &str) -> bool {
        self.known.is_some() && !self.is_trusted(id)
    }

    pub fn is_trusted(&self, id: &str) -> bool {
        self.trusted.contains(id) || self.known.as_ref().is_some_and(|known| known.seen.contains(id))
    }

    /// Programs that did not come with macOS: running, installed, or starting by themselves.
    pub fn added_programs(&self) -> Vec<&Path> {
        let mut paths: Vec<&Path> =
            self.signatures.keys().map(PathBuf::as_path).filter(|path| !mac::is_sealed(path)).collect();
        paths.sort();
        paths
    }
}

/// What one check brings back.
#[derive(Default)]
pub struct Report {
    pub engine: String,
    pub looked: Both,
    pub findings: Vec<Finding>,
    pub protections: Vec<Protection>,
    pub rules_date: Option<Timestamp>,
    pub missed: Option<(String, Both)>,
    /// Everything this check noticed, to recognise what is new next time.
    pub seen: BTreeSet<String>,
    /// Doubtful things that only `ronde accept` may silence. Never holds anything urgent.
    pub doubtful: BTreeSet<String>,
}

pub struct Job {
    pub name: &'static str,
    pub area: Area,
    label: (&'static str, &'static str),
    /// What it is for, in words anyone knows.
    aim: (&'static str, &'static str),
    run: fn(&Scene) -> Report,
}

pub const JOBS: [Job; 9] = [
    Job {
        name: files::NAME,
        area: Area::Files,
        label: ("Files", "Fichiers"),
        aim: (
            "Viruses in your downloads, on your Desktop, inside archives",
            "Les virus dans vos téléchargements, sur le Bureau, dans les archives",
        ),
        run: files::check,
    },
    Job {
        name: ransomware::NAME,
        area: Area::Files,
        label: ("Ransomware", "Rançongiciels"),
        aim: ("Documents that someone locked to ask for money", "Les documents verrouillés contre une rançon"),
        run: ransomware::check,
    },
    Job {
        name: programs::NAME,
        area: Area::Programs,
        label: ("Programs", "Programmes"),
        aim: (
            "Who made each program, and what starts with your Mac",
            "Qui a fait chaque programme, et ce qui démarre avec votre Mac",
        ),
        run: programs::check,
    },
    Job {
        name: behaviour::NAME,
        area: Area::Programs,
        label: ("Suspicious acts", "Gestes suspects"),
        aim: ("Programs that steal, spy or hide", "Les programmes qui volent, espionnent ou se cachent"),
        run: behaviour::check,
    },
    Job {
        name: adware::NAME,
        area: Area::Programs,
        label: ("Unwanted ads", "Pubs indésirables"),
        aim: (
            "Settings that force ads or another search engine on you",
            "Les réglages qui imposent des pubs ou un autre moteur de recherche",
        ),
        run: adware::check,
    },
    Job {
        name: ports::NAME,
        area: Area::Programs,
        label: ("Open doors", "Portes ouvertes"),
        aim: ("Programs that other computers can reach", "Les programmes que d'autres ordinateurs peuvent joindre"),
        run: ports::check,
    },
    Job {
        name: settings::NAME,
        area: Area::System,
        label: ("Mac settings", "Réglages du Mac"),
        aim: (
            "Protections turned off, and updates that wait",
            "Les protections coupées et les mises à jour en attente",
        ),
        run: settings::check,
    },
    Job {
        name: traces::NAME,
        area: Area::Spyware,
        label: ("Attack traces", "Traces d'attaque"),
        aim: ("Marks that a break-in leaves behind", "Ce qu'une intrusion laisse derrière elle"),
        run: traces::check,
    },
    Job {
        name: spyware::NAME,
        area: Area::Spyware,
        label: ("Known spyware", "Espions connus"),
        aim: ("Traces published by researchers", "Les traces publiées par les chercheurs"),
        run: spyware::check,
    },
];

impl Job {
    pub fn label(&self) -> Both {
        both(self.label.0, self.label.1)
    }

    pub fn aim_of(name: &str) -> Both {
        JOBS.iter().find(|job| job.name == name).map(|job| both(job.aim.0, job.aim.1)).unwrap_or_default()
    }
}

fn perform(job: &Job, scene: &Scene) -> (Check, Report) {
    let start = Instant::now();
    // A hostile file that crashes one check must not silence the others.
    let mut report = catch_unwind(AssertUnwindSafe(|| (job.run)(scene))).unwrap_or_else(|_| Report {
        missed: Some((
            "the check stopped unexpectedly".to_owned(),
            both(
                "Run a new round. If it happens again, report it.",
                "Relancez une ronde. Si cela recommence, signalez-le.",
            ),
        )),
        ..Report::default()
    });
    let check = Check {
        name: job.name,
        engine: std::mem::take(&mut report.engine),
        area: job.area,
        label: job.label(),
        looked: std::mem::take(&mut report.looked),
        status: match report.missed.take() {
            Some((reason, fix)) => Status::Missed { reason, fix },
            None => Status::Done,
        },
        rules_date: report.rules_date,
        // Signatures are read before the checks start, for this one.
        duration: start.elapsed() + if job.name == programs::NAME { scene.took } else { Duration::ZERO },
    };
    (check, report)
}

/// What a round noticed.
#[derive(Default)]
pub struct Noticed {
    pub seen: BTreeSet<String>,
    pub doubtful: BTreeSet<String>,
}

impl Noticed {
    /// The first round becomes the point of comparison, without trusting anything doubtful.
    pub fn baseline(self) -> Known {
        Known { seen: self.seen }
    }

    pub fn accepted(mut self) -> Known {
        self.seen.append(&mut self.doubtful);
        Known { seen: self.seen }
    }
}

/// Runs every check. With `full`, files already found clean are scanned again.
/// `on_done` hears the name of each check that finishes.
pub fn round(
    store: &Store,
    manner: Manner,
    on_done: &(dyn Fn(&'static str) + Sync),
) -> std::io::Result<(Round, Noticed)> {
    let started_at = Timestamp::now();
    let start = Instant::now();
    let scene = Scene::read(store, manner)?;
    let results: Vec<(Check, Report)> = thread::scope(|scope| {
        let threads: Vec<_> = JOBS
            .iter()
            .map(|job| {
                scope.spawn(|| {
                    let result = perform(job, &scene);
                    on_done(job.name);
                    result
                })
            })
            .collect();
        threads.into_iter().filter_map(|thread| thread.join().ok()).collect()
    });
    let mut round = Round {
        sample: false,
        system: mac::system_name(),
        started_at,
        duration: Duration::ZERO,
        ai_name: "Silex".to_owned(),
        checks: Vec::new(),
        findings: Vec::new(),
        protections: Vec::new(),
        ai_test: store.ai_test()?,
    };
    let mut noticed = Noticed::default();
    for (check, report) in results {
        round.checks.push(check);
        round.findings.extend(report.findings);
        round.protections.extend(report.protections);
        noticed.seen.extend(report.seen);
        noticed.doubtful.extend(report.doubtful);
    }
    round.findings.sort_by_key(|finding| finding.severity);
    round.duration = start.elapsed();
    Ok((round, noticed))
}

pub fn evidence(en: &str, fr: &str, value: impl Into<String>) -> Evidence {
    // Long enough for any path or command, short enough that nobody can flood the report.
    Evidence { label: both(en, fr), value: Both::same(crate::text::clip(&value.into(), 4_000)) }
}

/// Paths are shown from the home folder: shorter, and without the user's name.
pub fn shown(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

/// "1 file" or "3 files", in both languages. French counts zero as singular.
pub fn counted(n: usize, en: (&str, &str), fr: (&str, &str)) -> Both {
    both(
        format!("{} {}", grouped(n, ','), if n == 1 { en.0 } else { en.1 }),
        format!("{} {}", grouped(n, '\u{202F}'), if n < 2 { fr.0 } else { fr.1 }),
    )
}

fn grouped(n: usize, separator: char) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(separator);
        }
        out.push(digit);
    }
    out
}

/// Joins two texts, language by language.
pub fn joined(first: Both, separator: &str, second: Both) -> Both {
    both(format!("{}{separator}{}", first.en, second.en), format!("{}{separator}{}", first.fr, second.fr))
}

/// Lists only have to be recognisable: ten entries, then a count.
pub fn listed(mut values: Vec<String>) -> String {
    const SHOWN: usize = 10;
    values.sort();
    values.dedup();
    let more = values.len().saturating_sub(SHOWN);
    values.truncate(SHOWN);
    if more > 0 {
        values.push(format!("+ {more}"));
    }
    values.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_read_well_in_both_languages() {
        let files = |n| counted(n, ("file", "files"), ("fichier", "fichiers"));
        assert_eq!(files(0), both("0 files", "0 fichier"));
        assert_eq!(files(1), both("1 file", "1 fichier"));
        assert_eq!(files(68_279), both("68,279 files", "68\u{202F}279 fichiers"));
    }

    #[test]
    fn a_check_that_crashes_is_missed_not_clean() {
        let folder = std::env::temp_dir().join(format!("ronde-crash-{}", std::process::id()));
        let store = Store::open(folder.clone()).unwrap();
        let scene = Scene {
            home: folder.clone(),
            store: &store,
            startup: Vec::new(),
            unreadable_startup: Vec::new(),
            processes: Vec::new(),
            signatures: HashMap::new(),
            apps: Vec::new(),
            manner: Manner::default(),
            took: Duration::ZERO,
            known: None,
            trusted: BTreeSet::new(),
        };
        let job =
            Job { name: "x", area: Area::Files, label: ("x", "x"), aim: ("", ""), run: |_| panic!("hostile file") };
        assert!(!perform(&job, &scene).0.done());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
