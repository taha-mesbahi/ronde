//! Where a file comes from. macOS writes on each download the address it came from, and Ronde compares
//! it, on this Mac, with the list of dangerous sites.
use super::files::NAME;
use super::{evidence, shown};
use crate::mac;
use crate::round::{Action, AiAnswer, Area, Finding, Severity};
use crate::sites::{Sites, hosts_in};
use crate::store::Store;
use crate::text::{Both, both};
use std::path::{Path, PathBuf};

/// What can act once it is opened, or hold something that can. A picture cannot.
const ACTIVE: [&str; 24] = [
    "dmg",
    "pkg",
    "mpkg",
    "app",
    "iso",
    "zip",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "7z",
    "rar",
    "command",
    "tool",
    "sh",
    "scpt",
    "applescript",
    "workflow",
    "jar",
    "py",
    "js",
    "html",
    "mobileconfig",
];

fn can_act(file: &Path) -> bool {
    file.extension().is_none_or(|extension| ACTIVE.contains(&extension.to_string_lossy().to_lowercase().as_str()))
}

/// The dangerous site this file came from, or the page that led to it.
fn dangerous_site(file: &Path, sites: &Sites) -> Option<String> {
    let note = mac::attribute(file, c"com.apple.metadata:kMDItemWhereFroms")?;
    hosts_in(&note).into_iter().find(|host| sites.knows(host))
}

fn trust_id(file: &Path, site: &str) -> String {
    format!("origin {site} {}", file.display())
}

/// Judges these files. Nothing to say while there is no list.
pub fn judge(files: &[PathBuf], store: &Store, home: &Path) -> Vec<Finding> {
    let Some(sites) = Sites::open(store) else { return Vec::new() };
    let trusted = store.trusted().unwrap_or_default();
    let found = files.iter().filter(|file| can_act(file)).filter_map(|file| {
        let site = dangerous_site(file, &sites)?;
        (!trusted.contains(&trust_id(file, &site))).then(|| finding(file, &site, home))
    });
    found.collect()
}

/// Files that sit where downloads land.
pub fn downloads(home: &Path) -> Vec<PathBuf> {
    let folders = [home.join("Downloads"), home.join("Desktop")];
    let entries = folders.iter().filter_map(|folder| folder.read_dir().ok()).flatten().flatten();
    entries.map(|entry| entry.path()).collect()
}

fn finding(file: &Path, site: &str, home: &Path) -> Finding {
    Finding {
        severity: Severity::Review,
        area: Area::Files,
        check: NAME,
        title: both("A file comes from a dangerous site", "Un fichier vient d'un site dangereux"),
        summary: Both::same(file.file_name().unwrap_or_default().to_string_lossy()),
        meaning: both(
            "The site it was downloaded from is on a public list of sites that spread malware or steal data. Ronde recognised nothing inside the file, but new malware is not on any list yet.",
            "Le site d'où il a été téléchargé est sur une liste publique de sites qui répandent des logiciels malveillants ou volent des données. Ronde n'a rien reconnu dans le fichier, mais un logiciel malveillant tout neuf n'est encore sur aucune liste.",
        ),
        steps: vec![
            both(
                "Do not open it, unless you are certain of this site.",
                "Ne l'ouvrez pas, sauf si vous êtes certain de ce site.",
            ),
            both(
                "If you need this app, get it from the App Store or its author's own site.",
                "Si vous avez besoin de cette app, prenez-la dans l'App Store ou sur le site de son auteur.",
            ),
            both(
                "If you already opened it, open “Been hacked?” in Ronde.",
                "Si vous l'avez déjà ouvert, allez dans « Piraté ? » dans Ronde.",
            ),
        ],
        evidence: vec![
            evidence("File", "Fichier", shown(file, home)),
            evidence("Site", "Site", site),
            evidence("List", "Liste", "HaGeZi, Threat Intelligence Feeds"),
        ],
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: vec![
            Action::Isolate(file.to_path_buf(), format!("site: {site}")),
            Action::Trust(vec![trust_id(file, site)]),
            Action::ShowHelp,
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_can_act_is_judged() {
        let can = |name: &str| can_act(Path::new(name));
        assert!(can("a.dmg") && can("A.DMG") && can("installer") && can("b.tar.gz"));
        assert!(!can("photo.jpg") && !can("invoice.pdf") && !can("notes.txt"));
    }
}
