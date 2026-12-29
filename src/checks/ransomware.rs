//! Looks for documents that were taken hostage, and shows the attacks Ronde saw live.
use super::clean::{self, CleanFiles, key};
use super::files::{Walk, walk_where};
use super::{Report, Scene, counted, evidence, joined, listed, shown};
use crate::guard::{cloud_folders, is_ignored, protected_folders};
use crate::health::{self, Health, is_document};
use crate::incident::Kind;
use crate::round::{Action, AiAnswer, Area, Finding, Protection, Severity, Switch};
use crate::text::both;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

pub const NAME: &str = "ransomware";

/// Fewer damaged documents than this can be an accident.
const ENOUGH: usize = 5;
/// Changes when the way to judge a document changes: everything is then read again.
const METHOD: [u8; 32] = [2; 32];

pub fn check(scene: &Scene) -> Report {
    let enter = |folder: &Path| !is_ignored(&folder.file_name().unwrap_or_default().to_string_lossy());
    let folders = [protected_folders(&scene.home), cloud_folders(&scene.home)].concat();
    let walk = folders.par_iter().map(|folder| walk_where(folder, &enter)).reduce(Walk::default, Walk::join);
    let documents: Vec<PathBuf> = walk.files.into_par_iter().filter(|file| is_document(file)).collect();
    let mut memory = if scene.manner.full {
        CleanFiles::empty(METHOD)
    } else {
        CleanFiles::load(scene.store, clean::DOCUMENTS, METHOD)
    };
    let judged: Vec<Result<clean::Key, &PathBuf>> = documents
        .par_iter()
        .filter_map(|document| {
            let key = key(&fs::symlink_metadata(document).ok()?);
            if memory.contains(&key) {
                return Some(Ok(key));
            }
            // A document that cannot be read, or lives in iCloud only, says nothing.
            match health::check(document).ok()? {
                Health::Scrambled => Some(Err(document)),
                Health::Healthy | Health::Unknown => Some(Ok(key)),
            }
        })
        .collect();
    let damaged: Vec<&PathBuf> = judged.iter().filter_map(|judged| judged.as_ref().err().copied()).collect();
    let count = counted(judged.len(), ("document", "documents"), ("document", "documents"));
    memory.replace(judged.iter().filter_map(|judged| judged.as_ref().ok().copied()).collect());
    // Without this memory the next round is only slower.
    let _ = memory.save(scene.store, clean::DOCUMENTS);

    let live = scene.store.is_watched();
    let mut report = Report { engine: "Ronde".to_owned(), protections: vec![protection(live)], ..Report::default() };
    report.looked = joined(
        count,
        ", ",
        if live {
            both("live watch on", "surveillance active")
        } else {
            both("live watch off", "surveillance arrêtée")
        },
    );
    report.findings.extend(damaged_finding(&damaged, &scene.home));
    match scene.store.incidents() {
        Ok(incidents) => {
            let attacks = incidents.iter().rev().filter(|incident| matches!(incident.kind, Kind::Ransomware { .. }));
            report.findings.extend(attacks.filter(|one| one.is_shown()).map(|one| one.finding(&scene.home)));
        }
        Err(error) => {
            report.missed = Some((
                error.to_string(),
                both("Delete this file, then run a new round.", "Supprimez ce fichier, puis relancez une ronde."),
            ));
        }
    }
    if !walk.refused.is_empty() {
        let refused = walk.refused.iter().map(|path| shown(path, &scene.home)).collect();
        report.missed = Some((
            format!("macOS refused access to: {}", listed(refused).replace('\n', ", ")),
            both(
                "In System Settings, Privacy & Security, Files and Folders, allow the app you run Ronde from.",
                "Dans Réglages Système, Confidentialité et sécurité, Fichiers et dossiers, autorisez l'app qui lance Ronde.",
            ),
        ));
    }
    if !live {
        report.findings.push(watch_off());
    }
    report
}

pub fn protection(live: bool) -> Protection {
    Protection {
        label: both("Live watch", "Surveillance en direct"),
        detail: both(
            "Pauses a program that encrypts your documents",
            "Met en pause un programme qui chiffre vos documents",
        ),
        state: if live { Switch::On } else { Switch::Off },
        pane: None,
    }
}

fn watch_off() -> Finding {
    Finding {
        severity: Severity::Info,
        area: Area::Files,
        check: NAME,
        title: both("The live watch is off", "La surveillance en direct est arrêtée"),
        summary: both("Ransomware would not be stopped", "Un rançongiciel ne serait pas arrêté"),
        meaning: both(
            "A round sees damage once it is done. Only the live watch can pause ransomware after its first files.",
            "Une ronde voit les dégâts une fois faits. Seule la surveillance en direct peut mettre en pause un rançongiciel dès ses premiers fichiers.",
        ),
        steps: vec![both("Turn it on in the app.", "Activez-la dans l'app.")],
        evidence: Vec::new(),
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: vec![Action::StartWatch],
    }
}

fn damaged_finding(damaged: &[&PathBuf], home: &Path) -> Option<Finding> {
    let is_attack = damaged.len() >= ENOUGH;
    let files = damaged.iter().map(|path| shown(path, home)).collect();
    (!damaged.is_empty()).then(|| Finding {
        severity: if is_attack { Severity::Urgent } else { Severity::Info },
        area: Area::Files,
        check: NAME,
        title: if is_attack {
            both("Documents look encrypted", "Des documents semblent chiffrés")
        } else {
            both("A few documents are unreadable", "Quelques documents sont illisibles")
        },
        summary: counted(damaged.len(), ("document", "documents"), ("document", "documents")),
        meaning: both(
            "Their content is pure noise, while their name announces a normal document. Ransomware does this, and so do some encryption tools and damaged disks.",
            "Leur contenu n'est que du bruit, alors que leur nom annonce un document normal. Un rançongiciel fait cela, certains outils de chiffrement et des disques abîmés aussi.",
        ),
        steps: vec![
            both("Open one of these files to see if it still works.", "Ouvrez l'un de ces fichiers pour voir s'il fonctionne encore."),
            both(
                "If you did not encrypt them yourself, disconnect the Mac from the network and do not plug in your backup disk.",
                "Si vous ne les avez pas chiffrés vous-même, coupez le réseau du Mac et ne branchez pas votre disque de sauvegarde.",
            ),
            both("Never pay: look for a free solution first.", "Ne payez jamais : cherchez d'abord une solution gratuite."),
        ],
        evidence: vec![evidence("Files", "Fichiers", listed(files))],
        links: vec![crate::round::Link { label: "nomoreransom.org", url: "https://www.nomoreransom.org" }],
        ai: AiAnswer::None,
        actions: Vec::new(),
    })
}
