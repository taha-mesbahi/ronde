//! What the live watch stopped or noticed, kept on disk so that the report and the app can show it.
use crate::checks::programs::author;
use crate::checks::{behaviour::Behaviour, counted, evidence, joined, listed, shown};
use crate::mac::{self, Run, Signature};
use crate::round::{Action, AiAnswer, Area, Evidence, Finding, Link, Severity};
use crate::store::Store;
use crate::text::{Both, both};
use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Incidents kept on disk.
const MOST: usize = 100;
/// How long an incident stays in the report when nobody settles it.
const REMEMBERED: i64 = 7 * DAY;
/// The same alert is counted for this long. After that it is told again: it may have been forgotten.
const COUNTED: i64 = DAY;
const DAY: i64 = 24 * 3600;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    Ransomware {
        damaged: Vec<PathBuf>,
        /// Where healthy copies were put, and how many.
        recovered: Option<(PathBuf, usize)>,
    },
    /// A program was started and its file is known malware.
    Malware(String),
    Behaviour(Behaviour),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Culprit {
    pub program: PathBuf,
    /// The program and those started with it. Empty when Ronde did not pause it.
    pub paused: Vec<Run>,
}

/// The same programs did exactly the same thing again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Again {
    /// How many times in all, the first one included.
    pub times: usize,
    pub last: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    /// The first time. Also tells this incident from the others.
    pub at: Timestamp,
    pub kind: Kind,
    pub culprits: Vec<Culprit>,
    /// What the program was asked to do, or touched. Hostile text.
    pub details: Vec<String>,
    /// The owner dealt with it.
    pub settled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub again: Option<Again>,
}

/// Pauses a program with everything started together with it.
/// macOS itself, and whatever started Ronde, are never paused.
pub fn stop(run: Run, may_pause: bool) -> Option<Culprit> {
    let me = i32::try_from(std::process::id()).ok().and_then(Run::of);
    // The first of the group is the script or the app, the others are the tools it calls.
    let program = mac::path_of(run.group).or_else(|| mac::path_of(run.pid))?;
    let is_macos = program.starts_with("/System");
    let allowed = may_pause && !is_macos && me.is_some_and(|me| me.group != run.group);
    let paused = if allowed && run.pause_group().is_ok() { run.whole_group() } else { Vec::new() };
    Some(Culprit { program, paused })
}

/// Where every job of the live watch brings a program that behaves badly.
pub struct Alarm<'a> {
    pub store: &'a Store,
    pub may_pause: bool,
    pub report: &'a (dyn Fn(Incident) + Sync),
    /// What was already said, by group of programs.
    told: Mutex<HashSet<(Behaviour, i32)>>,
}

impl<'a> Alarm<'a> {
    pub fn new(store: &'a Store, may_pause: bool, report: &'a (dyn Fn(Incident) + Sync)) -> Alarm<'a> {
        Alarm { store, may_pause, report, told: Mutex::default() }
    }

    /// Reports a behaviour once for each group of programs, unless the owner allowed it.
    pub fn raise(&self, behaviour: Behaviour, run: Run, details: Vec<String>, pause: bool) {
        let is_new = self.told.lock().unwrap_or_else(PoisonError::into_inner).insert((behaviour, run.group));
        if is_new && !is_released(self.store, run) {
            self.tell(behaviour, run, details, pause);
        }
    }

    pub fn tell(&self, behaviour: Behaviour, run: Run, details: Vec<String>, pause: bool) {
        // Paused before anything else: the rest can wait, the program does not.
        let Some(culprit) = stop(run, pause && self.may_pause) else { return };
        if is_trusted(self.store, behaviour, &culprit.program) {
            culprit.paused.iter().for_each(|run| drop(run.resume()));
            return;
        }
        (self.report)(Incident::new(Kind::Behaviour(behaviour), vec![culprit], details));
    }
}

impl Incident {
    pub fn new(kind: Kind, culprits: Vec<Culprit>, details: Vec<String>) -> Incident {
        Incident { at: Timestamp::now(), kind, culprits, details, settled: false, again: None }
    }

    pub fn is_stopped(&self) -> bool {
        self.culprits.iter().any(|culprit| !culprit.paused.is_empty())
    }

    /// Programs of this incident that are still waiting for a decision.
    pub fn still_paused(&self) -> Vec<Run> {
        self.culprits.iter().flat_map(|culprit| &culprit.paused).copied().filter(|run| run.is_paused()).collect()
    }

    pub fn times(&self) -> usize {
        self.again.as_ref().map_or(1, |again| again.times)
    }

    pub fn last(&self) -> Timestamp {
        self.again.as_ref().map_or(self.at, |again| again.last)
    }

    /// Nothing new since `known`: the owner has the same thing to decide about both. An attack, a paused
    /// program and what was already dealt with always stay apart.
    fn repeats(&self, known: &Incident) -> bool {
        let is_open = |one: &Incident| !one.settled && !one.is_stopped();
        let is_attack = matches!(self.kind, Kind::Ransomware { .. });
        let is_recent = (0..COUNTED).contains(&(self.at.as_second() - known.at.as_second()));
        let is_same = (&self.kind, &self.culprits, &self.details) == (&known.kind, &known.culprits, &known.details);
        is_same && is_recent && !is_attack && is_open(self) && is_open(known)
    }

    pub fn is_shown(&self) -> bool {
        let recent = Timestamp::now().as_second() - self.last().as_second() < REMEMBERED;
        !self.settled && (recent || !self.still_paused().is_empty())
    }

    /// Names of the programs, for a menu or a title.
    pub fn names(&self) -> String {
        let names = self.culprits.iter().map(|culprit| culprit.program.file_name().unwrap_or_default());
        let mut names: Vec<String> = names.map(|name| name.to_string_lossy().into_owned()).collect();
        names.dedup();
        names.join(", ")
    }

    /// Shows it in the report, the app and the notification.
    pub fn finding(&self, home: &Path) -> Finding {
        let stopped = self.is_stopped();
        let name = self.names();
        let (check, area) = match &self.kind {
            Kind::Ransomware { .. } => (crate::checks::ransomware::NAME, Area::Files),
            _ => (crate::checks::behaviour::NAME, Area::Programs),
        };
        let (severity, title, meaning, count) = self.describe(stopped);
        let summary = match (name.is_empty(), count) {
            (true, Some(count)) => count,
            (false, Some(count)) => joined(Both::same(name.clone()), ", ", count),
            (_, None) => Both::same(name.clone()),
        };
        let summary = match self.times() {
            1 => summary,
            times => joined(summary, ", ", counted(times, ("time", "times"), ("fois", "fois"))),
        };
        Finding {
            severity,
            area,
            check,
            title,
            summary,
            meaning,
            steps: self.steps(stopped, &name),
            evidence: self.evidence(home),
            links: self.links(),
            ai: AiAnswer::None,
            actions: self.actions(),
        }
    }

    fn actions(&self) -> Vec<Action> {
        let mut actions = if self.still_paused().is_empty() {
            vec![Action::Settle(self.at)]
        } else {
            vec![Action::End(self.at), Action::Release(self.at)]
        };
        if self.is_about_passwords() {
            actions.push(Action::ShowHelp);
        }
        actions
    }

    fn is_about_passwords(&self) -> bool {
        matches!(&self.kind, Kind::Behaviour(behaviour) if behaviour.is_about_passwords())
    }

    fn describe(&self, stopped: bool) -> (Severity, Both, Both, Option<Both>) {
        match &self.kind {
            Kind::Ransomware { damaged, .. } => (
                Severity::Urgent,
                if stopped {
                    both("Ransomware was paused", "Un rançongiciel a été mis en pause")
                } else {
                    both("Your documents are being encrypted", "Vos documents sont en train d'être chiffrés")
                },
                both(
                    "Several documents turned into noise within seconds. Ransomware does this, then asks for money to give them back.",
                    "Plusieurs documents sont devenus illisibles en quelques secondes. Un rançongiciel fait cela, puis demande de l'argent pour les rendre.",
                ),
                Some(counted(
                    damaged.len(),
                    ("document damaged", "documents damaged"),
                    ("document abîmé", "documents abîmés"),
                )),
            ),
            Kind::Malware(threat) => (
                Severity::Urgent,
                if stopped {
                    both("Malware was paused as it started", "Un logiciel malveillant a été mis en pause au démarrage")
                } else {
                    both("Malware is running", "Un logiciel malveillant est lancé")
                },
                both(
                    "The content of this program matches known malware. It is a match on content, not on the name.",
                    "Le contenu de ce programme correspond à un logiciel malveillant connu. C'est le contenu qui correspond, pas seulement le nom.",
                ),
                Some(Both::same(threat.clone())),
            ),
            Kind::Behaviour(behaviour) => (behaviour.severity(), behaviour.title(), behaviour.meaning(), None),
        }
    }

    fn steps(&self, stopped: bool, name: &str) -> Vec<Both> {
        let is_ransomware = matches!(self.kind, Kind::Ransomware { .. });
        let mut steps = if stopped {
            vec![
                both(
                    format!(
                        "“{name}” is paused, not removed. If you do not know it, end it: button in the app, or Activity Monitor."
                    ),
                    format!(
                        "« {name} » est en pause, pas supprimé. Si vous ne le connaissez pas, arrêtez-le : bouton de l'app, ou Moniteur d'activité."
                    ),
                ),
                both(
                    "If you started it yourself on purpose, let it continue: button in the app, or: ronde release",
                    "Si vous l'avez lancé vous-même exprès, laissez-le continuer : bouton de l'app, ou : ronde release",
                ),
            ]
        } else if is_ransomware {
            vec![both(
                "Turn the Mac off now: hold the power button for ten seconds. Each second saves files.",
                "Éteignez le Mac tout de suite : gardez le bouton d'alimentation appuyé dix secondes. Chaque seconde sauve des fichiers.",
            )]
        } else {
            vec![both(
                "If you did not start it yourself, quit it in Activity Monitor.",
                "Si vous ne l'avez pas lancé vous-même, quittez-le dans le Moniteur d'activité.",
            )]
        };
        if self.is_about_passwords() {
            steps.push(both(
                "If you typed your password in a window you did not expect, change it now, from another device.",
                "Si vous avez tapé votre mot de passe dans une fenêtre inattendue, changez-le maintenant, depuis un autre appareil.",
            ));
        }
        steps.push(both(
            "Then run a new round, to see what starts with your Mac.",
            "Lancez ensuite une ronde, pour voir ce qui démarre avec votre Mac.",
        ));
        steps
    }

    fn evidence(&self, home: &Path) -> Vec<Evidence> {
        let mut list = Vec::new();
        if let Kind::Ransomware { damaged, .. } = &self.kind {
            let files = damaged.iter().map(|path| shown(path, home)).collect();
            list.push(evidence("Damaged documents", "Documents abîmés", listed(files)));
        }
        for culprit in &self.culprits {
            list.push(evidence("Program", "Programme", shown(&culprit.program, home)));
            let value = author(Signature::of(&culprit.program), Some(&culprit.program));
            list.push(Evidence { label: both("Author", "Auteur"), value });
        }
        if let Kind::Behaviour(behaviour) = &self.kind
            && let Some(technique) = behaviour.technique()
        {
            list.push(evidence("MITRE ATT&CK", "MITRE ATT&CK", technique));
        }
        if !self.details.is_empty() {
            list.push(evidence("What it did", "Ce qu'il a fait", self.details.join("\n")));
        }
        if let Some(again) = &self.again {
            list.push(evidence("First time", "Première fois", clock(self.at)));
            list.push(evidence("Last time", "Dernière fois", clock(again.last)));
        }
        if let Kind::Ransomware { recovered: Some((folder, count)), .. } = &self.kind {
            list.push(evidence("Healthy copies", "Copies saines", format!("{} ({count})", shown(folder, home))));
        }
        list
    }

    fn links(&self) -> Vec<Link> {
        match self.kind {
            Kind::Ransomware { .. } => {
                vec![Link { label: "nomoreransom.org", url: "https://www.nomoreransom.org" }]
            }
            _ => Vec::new(),
        }
    }
}

fn clock(at: Timestamp) -> String {
    at.to_zoned(TimeZone::system()).strftime("%Y-%m-%d %H:%M").to_string()
}

/// Adds one incident to those already known. Returns the known one instead when this one only repeats it.
pub fn remember(store: &Store, incident: &Incident) -> io::Result<Option<Incident>> {
    change(store, |incidents| {
        let repeated = add(incidents, incident.clone());
        while incidents.len() > MOST {
            // A noisy program must not push out the one that waits for its owner.
            let oldest = incidents.iter().position(|one| one.settled || one.still_paused().is_empty());
            incidents.remove(oldest.unwrap_or_default());
        }
        repeated
    })
}

/// Counts together the alerts that an older version of Ronde wrote one by one.
pub fn gather(store: &Store) -> io::Result<()> {
    change(store, |incidents| {
        for incident in std::mem::take(incidents) {
            add(incidents, incident);
        }
    })
}

/// The list stays in order: what happened last comes last.
fn add(incidents: &mut Vec<Incident>, new: Incident) -> Option<Incident> {
    let Some(place) = incidents.iter().rposition(|known| new.repeats(known)) else {
        incidents.push(new);
        return None;
    };
    let mut known = incidents.remove(place);
    known.again = Some(Again { times: known.times().saturating_add(new.times()), last: new.last() });
    incidents.push(known.clone());
    Some(known)
}

fn change<T>(store: &Store, act: impl FnOnce(&mut Vec<Incident>) -> T) -> io::Result<T> {
    let _alone = store.alone();
    let mut incidents = store.incidents()?;
    let result = act(&mut incidents);
    store.save_incidents(&incidents)?;
    Ok(result)
}

/// True when the owner already let this very run continue.
pub fn is_released(store: &Store, run: Run) -> bool {
    let incidents = store.incidents().unwrap_or_default();
    let released = incidents.iter().filter(|incident| incident.settled).flat_map(|incident| &incident.culprits);
    released.flat_map(|culprit| &culprit.paused).any(|paused| paused.group == run.group && paused.is_alive())
}

/// Trust in one behaviour of one program. Tools of macOS are never trusted for good: everybody uses them.
fn trust_id(behaviour: Behaviour, program: &Path) -> Option<String> {
    let lasting = !mac::is_sealed(program) && behaviour != Behaviour::Blocked;
    lasting.then(|| format!("behaviour {behaviour:?} {}", program.display()))
}

pub fn is_trusted(store: &Store, behaviour: Behaviour, program: &Path) -> bool {
    let trusted = store.trusted().unwrap_or_default();
    trust_id(behaviour, program).is_some_and(|id| trusted.contains(&id))
}

/// Lets the paused programs continue: those of one incident, or all of them. Returns how many.
pub fn release(store: &Store, at: Option<Timestamp>) -> io::Result<usize> {
    let incidents = store.incidents()?;
    let chosen = incidents.iter().filter(|incident| at.is_none_or(|at| incident.at == at) && !incident.settled);
    let ids = chosen.flat_map(|incident| {
        incident.culprits.iter().filter_map(|culprit| match &incident.kind {
            Kind::Behaviour(behaviour) => trust_id(*behaviour, &culprit.program),
            Kind::Malware(_) => crate::quarantine::trust_id(&culprit.program),
            Kind::Ransomware { .. } => None,
        })
    });
    store.trust(ids.collect::<Vec<_>>())?;
    decide(store, at, |run| run.resume().is_ok())
}

/// Ends the paused programs of one incident.
pub fn end(store: &Store, at: Timestamp) -> io::Result<usize> {
    decide(store, Some(at), |run| run.end().is_ok())
}

/// The owner saw it and has nothing more to do.
pub fn settle(store: &Store, at: Timestamp) -> io::Result<usize> {
    decide(store, Some(at), |_| true)
}

fn decide(store: &Store, at: Option<Timestamp>, act: impl Fn(Run) -> bool) -> io::Result<usize> {
    change(store, |incidents| {
        let chosen = incidents.iter_mut().filter(|incident| at.is_none_or(|at| incident.at == at));
        chosen
            .map(|incident| {
                incident.settled = true;
                incident.still_paused().into_iter().filter(|run| act(*run)).count()
            })
            .sum()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    fn alert(command: &str) -> Incident {
        let culprit = Culprit { program: "/bin/zsh".into(), paused: Vec::new() };
        Incident::new(Kind::Behaviour(Behaviour::HiddenStart), vec![culprit], vec![command.to_owned()])
    }

    fn with_store(name: &str, act: impl FnOnce(&Store)) {
        let folder = std::env::temp_dir().join(format!("ronde-incident-{name}-{}", std::process::id()));
        act(&Store::open(folder.clone()).unwrap());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn counts_the_same_alert_instead_of_repeating_it() {
        with_store("count", |store| {
            let first = alert("launchctl bootstrap gui/501 a.plist");
            assert_eq!(remember(store, &first).unwrap(), None);
            for times in 2..=6 {
                let again = alert("launchctl bootstrap gui/501 a.plist");
                let known = remember(store, &again).unwrap().expect("the same alert");
                assert_eq!((known.at, known.times(), known.last()), (first.at, times, again.at));
            }
            let journal = store.incidents().unwrap();
            assert_eq!(journal.len(), 1);
            let finding = journal[0].finding(Path::new("/Users/sample"));
            assert_eq!((finding.summary.en.as_str(), finding.summary.fr.as_str()), ("zsh, 6 times", "zsh, 6 fois"));
            // One answer is enough for all of them.
            settle(store, first.at).unwrap();
            assert!(!store.incidents().unwrap()[0].is_shown());
        });
    }

    #[test]
    fn never_hides_something_new_behind_a_known_alert() {
        let known = alert("launchctl bootstrap gui/501 a.plist");
        let same = || Incident { at: Timestamp::now(), ..known.clone() };
        assert!(same().repeats(&known));

        let other_command = alert("launchctl bootstrap gui/501 b.plist");
        let mut other_program = same();
        other_program.culprits[0].program = "/tmp/zsh".into();
        let other_act = Incident { kind: Kind::Behaviour(Behaviour::BackupLoss), ..same() };
        let mut paused = same();
        paused.culprits[0].paused.extend(Run::of(std::process::id().cast_signed()));
        assert!(paused.is_stopped());
        let next_day = Incident { at: known.at + jiff::SignedDuration::from_hours(25), ..known.clone() };
        let before = Incident { at: known.at - jiff::SignedDuration::from_hours(1), ..known.clone() };
        for new in [other_command, other_program, other_act, paused.clone(), next_day, before] {
            assert!(!new.repeats(&known), "{new:?}");
        }
        assert!(!same().repeats(&Incident { settled: true, ..known.clone() }));
        assert!(!Incident { at: Timestamp::now(), ..paused.clone() }.repeats(&paused));
        let attack = || Incident { kind: Kind::Ransomware { damaged: Vec::new(), recovered: None }, ..same() };
        assert!(!attack().repeats(&attack()));
    }

    #[test]
    fn gathers_what_an_older_version_wrote() {
        with_store("gather", |store| {
            let old = r#"{"at":"2026-12-29T12:07:12Z","kind":{"Behaviour":"HiddenStart"},"culprits":[],"details":["a"],"settled":false}"#;
            let old: Incident = serde_json::from_str(old).unwrap();
            let later = Incident { at: old.at + jiff::SignedDuration::from_mins(20), ..old.clone() };
            let other = Incident { details: vec!["b".to_owned()], ..old.clone() };
            store.save_incidents(&[old.clone(), other.clone(), later.clone()]).unwrap();
            for _ in 0..2 {
                gather(store).unwrap();
                let both = Incident { again: Some(Again { times: 2, last: later.at }), ..old.clone() };
                assert_eq!(store.incidents().unwrap(), [other.clone(), both]);
            }
        });
    }

    #[test]
    fn noise_never_pushes_out_a_program_that_waits() {
        with_store("noise", |store| {
            let mut program = Command::new("/bin/sleep").arg("60").process_group(0).spawn().unwrap();
            let run = Run::of(program.id().cast_signed()).unwrap();
            let culprit = stop(run, true).unwrap();
            let waiting = Incident { culprits: vec![culprit], ..alert("waits") };
            remember(store, &waiting).unwrap();
            for number in 0..MOST + 20 {
                remember(store, &alert(&format!("noise {number}"))).unwrap();
            }
            let journal = store.incidents().unwrap();
            program.kill().unwrap();
            program.wait().unwrap();
            assert_eq!((journal.len(), &journal[0]), (MOST, &waiting));
        });
    }
}
