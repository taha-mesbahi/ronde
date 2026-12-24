//! Compares this Mac with public lists of traces left by known spyware such as Pegasus or Predator.
//! The lists use STIX, the format of Amnesty International, Citizen Lab and the MVT project.
use super::{Report, Scene, counted, evidence, joined, shown};
use crate::round::{AiAnswer, Area, Finding, Link, Severity, Status};
use crate::store::{Store, fingerprint_untrusted, read_untrusted, write_private};
use crate::text::{Both, both};
use jiff::Timestamp;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::DirBuilder;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

pub const NAME: &str = "spyware";

const FOLDER: &str = "spyware-lists";
const LARGEST_LIST: u64 = 64 * 1024 * 1024;
const LARGEST_PROGRAM: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Default, PartialEq)]
pub struct Traces {
    names: HashSet<String>,
    paths: HashSet<PathBuf>,
    hashes: HashSet<String>,
    /// Web addresses. Ronde does not read your browsing history, so it cannot compare them.
    addresses: usize,
}

impl Traces {
    pub fn parse(json: &[u8]) -> Result<Traces, String> {
        let list: serde_json::Value =
            serde_json::from_slice(json).map_err(|error| format!("not a STIX list: {error}"))?;
        let objects =
            list.get("objects").and_then(|objects| objects.as_array()).ok_or("not a STIX list: no objects")?;
        let mut traces = Traces::default();
        for pattern in objects.iter().filter_map(|object| object.get("pattern")?.as_str()) {
            for (kind, value) in comparisons(pattern) {
                traces.add(kind, value);
            }
        }
        if traces.usable() + traces.addresses == 0 {
            Err("this list holds no trace Ronde understands".to_owned())
        } else {
            Ok(traces)
        }
    }

    fn add(&mut self, kind: &str, value: &str) {
        match kind {
            // A very short name would match innocent programs.
            "process:name" | "file:name" if value.len() > 1 => {
                self.names.insert(value.to_owned());
            }
            "file:path" if value.starts_with('/') => {
                self.paths.insert(value.into());
            }
            kind if kind.to_ascii_lowercase().replace(['-', '\'', '"'], "") == "file:hashes.sha256" => {
                self.hashes.insert(value.to_ascii_lowercase());
            }
            "domain-name:value" | "url:value" | "ipv4-addr:value" => self.addresses += 1,
            _ => {}
        }
    }

    pub fn usable(&self) -> usize {
        self.names.len() + self.paths.len() + self.hashes.len()
    }

    fn merge(&mut self, other: Traces) {
        self.names.extend(other.names);
        self.paths.extend(other.paths);
        self.hashes.extend(other.hashes);
        self.addresses += other.addresses;
    }
}

/// `[process:name = 'x' OR file:path='y']` gives (process:name, x) and (file:path, y).
fn comparisons(pattern: &str) -> Vec<(&str, &str)> {
    let mut found = Vec::new();
    let mut rest = pattern;
    while let Some((before, after)) = rest.split_once('=') {
        let kind = before.trim_end().rsplit([' ', '[', '(']).next().unwrap_or_default();
        let Some(quoted) = after.trim_start().strip_prefix('\'') else {
            rest = after;
            continue;
        };
        let Some((value, next)) = quoted.split_once('\'') else { break };
        found.push((kind, value));
        rest = next;
    }
    found
}

/// What an import brought in.
#[derive(Debug, Default, PartialEq)]
pub struct Imported {
    pub lists: usize,
    pub traces: usize,
    /// Web addresses Ronde cannot compare.
    pub addresses: usize,
}

/// Imports one list, or every `.stix2` file of a folder.
pub fn import(store: &Store, source: &Path) -> io::Result<Imported> {
    let mut files = Vec::new();
    if source.is_dir() {
        files = super::files::walk(source).files;
        files.retain(|file| file.extension().is_some_and(|extension| extension == "stix2"));
    } else {
        files.push(source.to_path_buf());
    }
    if files.is_empty() {
        return Err(io::Error::other(format!("no .stix2 list in {}", source.display())));
    }
    let mut total = Imported::default();
    for file in files {
        let (traces, addresses) = import_file(store, &file)?;
        total =
            Imported { lists: total.lists + 1, traces: total.traces + traces, addresses: total.addresses + addresses };
    }
    Ok(total)
}

/// Checks a list, then copies it into Ronde's folder.
fn import_file(store: &Store, file: &Path) -> io::Result<(usize, usize)> {
    let bytes = read_untrusted(file, LARGEST_LIST)
        .map_err(|reason| io::Error::other(format!("{}: {reason:?}", file.display())))?;
    let traces = Traces::parse(&bytes).map_err(|error| io::Error::other(format!("{}: {error}", file.display())))?;
    let folder = store.path(FOLDER);
    DirBuilder::new().recursive(true).mode(0o700).create(&folder)?;
    // Named by content: importing the same list twice changes nothing.
    let name = hex(&Sha256::digest(&bytes));
    write_private(&folder.join(format!("{}.stix2", &name[..16])), &bytes)?;
    Ok((traces.usable(), traces.addresses))
}

fn load(folder: &Path) -> Result<Option<(Traces, usize, Option<Timestamp>)>, String> {
    let mut traces = Traces::default();
    let mut lists = 0;
    let mut newest = None;
    for file in folder.read_dir().into_iter().flatten().flatten().map(|entry| entry.path()) {
        let bytes = read_untrusted(&file, LARGEST_LIST).map_err(|reason| format!("{}: {reason:?}", file.display()))?;
        traces.merge(Traces::parse(&bytes).map_err(|error| format!("{}: {error}", file.display()))?);
        lists += 1;
        newest = newest.max(file.metadata().and_then(|info| info.modified()).ok());
    }
    let date = newest.and_then(|date| Timestamp::try_from(date).ok());
    Ok((lists > 0).then_some((traces, lists, date)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What the round says until the user installs a list.
pub fn no_list() -> Status {
    Status::Missed {
        reason: String::new(),
        fix: both(
            "Download the lists from github.com/mvt-project/mvt-indicators, then run: ronde import and the folder's path",
            "Téléchargez les listes sur github.com/mvt-project/mvt-indicators, puis lancez : ronde import suivi du chemin du dossier",
        ),
    }
}

pub fn check(scene: &Scene) -> Report {
    let mut report = Report { engine: "STIX lists".to_owned(), ..Report::default() };
    let (traces, lists, date) = match load(&scene.store.path(FOLDER)) {
        Ok(Some(loaded)) => loaded,
        Ok(None) => {
            let Status::Missed { reason, fix } = no_list() else { return report };
            return Report { missed: Some((reason, fix)), ..report };
        }
        Err(reason) => {
            let fix = both("Remove this list and import it again.", "Retirez cette liste et importez-la de nouveau.");
            return Report { missed: Some((reason, fix)), ..report };
        }
    };
    report.rules_date = date;
    report.looked = joined(
        counted(traces.usable(), ("trace", "traces"), ("trace", "traces")),
        ", ",
        counted(lists, ("list", "lists"), ("liste", "listes")),
    );
    report.findings = compare(&traces, &scene.added_programs(), &scene.home);
    report
}

fn compare(traces: &Traces, programs: &[&Path], home: &Path) -> Vec<Finding> {
    let mut findings: Vec<Finding> = programs
        .par_iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy();
            let why = if traces.paths.contains(*path) {
                both("Same location", "Même emplacement")
            } else if traces.names.contains(name.as_ref()) {
                both("Same name", "Même nom")
            } else if !traces.hashes.is_empty()
                && traces.hashes.contains(&fingerprint_untrusted(path, LARGEST_PROGRAM).ok()?)
            {
                both("Same content", "Même contenu")
            } else {
                return None;
            };
            Some(finding(path, why, home))
        })
        .collect();
    let running: HashSet<&Path> = programs.iter().copied().collect();
    let on_disk =
        traces.paths.iter().filter(|path| !running.contains(path.as_path()) && path.symlink_metadata().is_ok());
    findings.extend(on_disk.map(|path| finding(path, both("Same location", "Même emplacement"), home)));
    findings
}

fn finding(path: &Path, why: Both, home: &Path) -> Finding {
    Finding {
        severity: Severity::Urgent,
        area: Area::Spyware,
        check: NAME,
        title: both("A trace of known spyware is on this Mac", "Une trace de logiciel espion connu est sur ce Mac"),
        summary: Both::same(path.file_name().unwrap_or_default().to_string_lossy()),
        meaning: both(
            "Researchers saw this same trace on devices infected by spyware sold to governments. One match is a strong reason to ask an expert, not yet a proof.",
            "Des chercheurs ont vu cette même trace sur des appareils infectés par un logiciel espion vendu à des États. Une correspondance suffit pour consulter un expert, ce n'est pas encore une preuve.",
        ),
        steps: vec![
            both("Do not delete anything: an expert will need it.", "Ne supprimez rien : un expert en aura besoin."),
            both(
                "Contact Access Now's helpline from another device.",
                "Contactez l'assistance d'Access Now depuis un autre appareil.",
            ),
            both(
                "Turn on Lockdown Mode and install every update.",
                "Activez le mode Isolement et installez toutes les mises à jour.",
            ),
        ],
        evidence: vec![
            evidence("Program", "Programme", shown(path, home)),
            crate::round::Evidence { label: both("What matches", "Ce qui correspond"), value: why },
        ],
        links: vec![Link { label: "Access Now", url: "https://www.accessnow.org/help/" }],
        ai: AiAnswer::None,
        actions: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"{"type":"bundle","objects":[
        {"type":"malware","name":"Example"},
        {"type":"indicator","pattern":"[process:name = 'roleaboutd' OR file:path='/private/var/db/example.trace']"},
        {"type":"indicator","pattern":"[file:hashes.'SHA-256' = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855']"},
        {"type":"indicator","pattern":"[domain-name:value='spy.example']"}]}"#;

    #[test]
    fn reads_every_kind_of_trace() {
        let traces = Traces::parse(LIST.as_bytes()).unwrap();
        assert!(traces.names.contains("roleaboutd"));
        assert!(traces.paths.contains(Path::new("/private/var/db/example.trace")));
        assert!(traces.hashes.iter().all(|hash| hash.starts_with("e3b0c442")));
        assert_eq!((traces.usable(), traces.addresses), (3, 1));
        for wrong in ["", "[]", "{}", r#"{"objects":[]}"#, r#"{"objects":[{"pattern":"[file:name='"}]}"#] {
            assert!(Traces::parse(wrong.as_bytes()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn matches_by_name_place_and_content() {
        let folder = std::env::temp_dir().join(format!("ronde-spyware-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let empty = folder.join("innocent-name");
        std::fs::write(&empty, "").unwrap();
        let traces = Traces::parse(LIST.as_bytes()).unwrap();
        let found = compare(&traces, &[Path::new("/opt/roleaboutd"), Path::new("/bin/ls"), &empty], &folder);
        let summaries: Vec<&str> = found.iter().map(|finding| finding.summary.en.as_str()).collect();
        assert_eq!(summaries, ["roleaboutd", "innocent-name"]);
        assert!(found.iter().all(|finding| finding.severity == Severity::Urgent));
        std::fs::remove_dir_all(folder).unwrap();
    }
}
