//! Programs that other devices on the network can talk to.
use super::{Report, Scene, counted, evidence, joined, listed, shown};
use crate::mac::{self, Listener, Signature};
use crate::round::{Action, AiAnswer, Area, Finding, Severity};
use crate::text::{Both, both};
use rayon::prelude::*;
use std::path::Path;

pub const NAME: &str = "ports";

/// macOS hands these numbers out at random, so they say nothing from one round to the next.
const FIRST_RANDOM_PORT: u16 = 49_152;

fn id(path: &Path, port: u16) -> String {
    if port < FIRST_RANDOM_PORT {
        format!("port {port} {}", path.display())
    } else {
        format!("port any {}", path.display())
    }
}

pub fn check(scene: &Scene) -> Report {
    let open: Vec<(&Path, Listener)> = scene
        .processes
        .par_iter()
        .flat_map_iter(|process| {
            mac::listeners(process.pid).into_iter().map(|listener| (process.path.as_path(), listener))
        })
        .collect();
    let mut reachable: Vec<(&Path, u16)> = open
        .iter()
        .filter(|(_, listener)| !listener.address.is_loopback())
        .map(|(path, listener)| (*path, listener.port))
        .collect();
    reachable.sort();
    reachable.dedup();

    let mut report = Report { engine: "macOS kernel".to_owned(), ..Report::default() };
    let mut familiar = Vec::new();
    for (path, port) in &reachable {
        let id = id(path, *port);
        let signature = scene.signature(path);
        if signature != Signature::Apple {
            if scene.is_new(&id) {
                report.findings.push(new_port(path, *port, &scene.home));
            } else {
                familiar.push(format!("{} · {port}", path.file_name().unwrap_or_default().to_string_lossy()));
            }
        }
        report.seen.insert(id);
    }
    if !familiar.is_empty() {
        report.findings.push(familiar_ports(familiar));
    }
    report.looked = joined(
        counted(open.len(), ("open port", "open ports"), ("port ouvert", "ports ouverts")),
        ", ",
        both(
            format!("{} reachable from the network", reachable.len()),
            format!("{} joignables du réseau", reachable.len()),
        ),
    );
    report
}

pub fn new_port(path: &Path, port: u16, home: &Path) -> Finding {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    Finding {
        severity: Severity::Review,
        area: Area::Programs,
        check: NAME,
        title: both(
            "A program now accepts connections from your network",
            "Un programme accepte désormais des connexions du réseau",
        ),
        summary: Both::same(format!("{name}, port {port}")),
        meaning: both(
            "Any device on the same Wi-Fi can talk to this program. This is normal while you test a website, and a problem if you did not start it.",
            "Tout appareil sur le même Wi-Fi peut parler à ce programme. C'est normal pendant le test d'un site web, et anormal si vous ne l'avez pas lancé.",
        ),
        steps: vec![
            both(
                "If you did not start it, quit it in Activity Monitor.",
                "Si vous ne l'avez pas lancé, quittez-le dans le Moniteur d'activité.",
            ),
            both(
                "If you trust it, say so: button in the app, or: ronde accept",
                "Si vous lui faites confiance, dites-le : bouton de l'app, ou : ronde accept",
            ),
        ],
        evidence: vec![evidence("Program", "Programme", shown(path, home)), evidence("Port", "Port", port.to_string())],
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: vec![Action::Trust(vec![id(path, port)])],
    }
}

fn familiar_ports(programs: Vec<String>) -> Finding {
    Finding {
        severity: Severity::Info,
        area: Area::Programs,
        check: NAME,
        title: both(
            "Some programs accept connections from your network",
            "Des programmes acceptent des connexions du réseau",
        ),
        summary: counted(
            programs.len(),
            ("open port, already known", "open ports, already known"),
            ("port ouvert, déjà connu", "ports ouverts, déjà connus"),
        ),
        meaning: both(
            "They were there in an earlier round, or this is the first one. On a public Wi-Fi, other people could reach them.",
            "Ils étaient là lors d'une ronde précédente, ou c'est la première. Sur un Wi-Fi public, d'autres personnes pourraient les joindre.",
        ),
        steps: vec![both(
            "Check that you recognise each program. The firewall can block them all outside your home.",
            "Vérifiez que vous reconnaissez chaque programme. Le coupe-feu peut tous les bloquer hors de chez vous.",
        )],
        evidence: vec![evidence("Programs and ports", "Programmes et ports", listed(programs))],
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: Vec::new(),
    }
}
