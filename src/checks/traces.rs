//! Marks an attack can leave even when nobody knows the malware: crashes of the programs that read
//! your messages, and certificates that let somebody read secure connections.
use super::{Report, Scene, counted, evidence, joined, listed};
use crate::round::{AiAnswer, Area, Finding, Link, Severity};
use crate::text::both;
use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

pub const NAME: &str = "traces";

const PERIOD: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// They open messages before you do. Attacks that need no click go through them, and often crash them.
const MESSAGE_READERS: [&str; 7] = [
    "MessagesBlastDoorService",
    "IDSBlastDoorService",
    "IMTransferAgent",
    "IMDPersistenceAgent",
    "imagent",
    "identityservicesd",
    "ImageIOXPCService",
];

/// `imagent-2026-12-01-101010.ips` gives `imagent`.
fn crashed_program(file: &str) -> Option<&str> {
    let bytes = file.as_bytes();
    let is_date = |at: usize| {
        bytes.get(at + 1..at + 11).is_some_and(|date| {
            date.iter()
                .enumerate()
                .all(|(i, byte)| if i == 4 || i == 7 { *byte == b'-' } else { byte.is_ascii_digit() })
        })
    };
    let end = (0..bytes.len()).find(|at| matches!(bytes[*at], b'-' | b'_') && is_date(*at))?;
    file.get(..end)
}

pub fn check(scene: &Scene) -> Report {
    let mut report = Report { engine: "Crash reports, certificates".to_owned(), ..Report::default() };
    let since = SystemTime::now().checked_sub(PERIOD).unwrap_or(SystemTime::UNIX_EPOCH);
    let folders = [scene.home.join("Library/Logs/DiagnosticReports"), PathBuf::from("/Library/Logs/DiagnosticReports")];
    let mut read = 0;
    let mut crashes = Vec::new();
    let mut refused = Vec::new();
    for folder in folders {
        let entries = match folder.read_dir() {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                refused.push(format!("{}: {error}", folder.display()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let recent = entry.metadata().and_then(|info| info.modified()).is_ok_and(|date| date > since);
            let name = entry.file_name().to_string_lossy().into_owned();
            if recent && let Some(program) = crashed_program(&name) {
                read += 1;
                if MESSAGE_READERS.contains(&program) {
                    crashes.push(name);
                }
            }
        }
    }
    if !crashes.is_empty() {
        report.findings.push(message_crashes(crashes));
    }

    let certificates = added_certificates();
    let new: Vec<String> =
        certificates.iter().filter(|name| scene.is_new(&format!("certificate {name}"))).cloned().collect();
    if !new.is_empty() {
        report.findings.push(certificate_finding(new, Severity::Review));
    } else if !certificates.is_empty() {
        report.findings.push(certificate_finding(certificates.clone(), Severity::Info));
    }
    report.looked = joined(
        counted(read, ("crash report", "crash reports"), ("rapport de plantage", "rapports de plantage")),
        ", ",
        counted(
            certificates.len(),
            ("added certificate", "added certificates"),
            ("certificat ajouté", "certificats ajoutés"),
        ),
    );
    report.seen = certificates.iter().map(|name| format!("certificate {name}")).collect();
    if !refused.is_empty() {
        let fix = both("Run Ronde from an administrator account.", "Lancez Ronde depuis un compte administrateur.");
        report.missed = Some((refused.join("; "), fix));
    }
    report
}

/// Certificates somebody told this Mac to trust as much as Apple's own.
fn added_certificates() -> Vec<String> {
    let mut names: Vec<String> = [Domain::User, Domain::Admin]
        .into_iter()
        .filter_map(|domain| {
            let settings = TrustSettings::new(domain);
            let certificates = settings.iter().ok()?;
            let trusted = certificates.filter(|certificate| {
                matches!(
                    settings.tls_trust_settings_for_certificate(certificate),
                    Ok(Some(TrustSettingsForCertificate::TrustRoot | TrustSettingsForCertificate::TrustAsRoot))
                )
            });
            Some(trusted.map(|certificate| certificate.subject_summary()).collect::<Vec<_>>())
        })
        .flatten()
        .collect();
    names.sort();
    names.dedup();
    names
}

fn message_crashes(files: Vec<String>) -> Finding {
    Finding {
        severity: Severity::Review,
        area: Area::Spyware,
        check: NAME,
        title: both("A program that reads your messages crashed", "Un programme qui lit vos messages a planté"),
        summary: counted(
            files.len(),
            ("crash in 30 days", "crashes in 30 days"),
            ("plantage en 30 jours", "plantages en 30 jours"),
        ),
        meaning: both(
            "Most of the time this is an ordinary bug. But the most advanced spyware enters through a message you never open, and failed attempts leave exactly this kind of crash.",
            "Le plus souvent, c'est un simple bug. Mais les logiciels espions les plus avancés entrent par un message que vous n'ouvrez jamais, et les tentatives ratées laissent exactement ce type de plantage.",
        ),
        steps: vec![
            both(
                "Install every waiting macOS and iPhone update.",
                "Installez toutes les mises à jour en attente du Mac et de l'iPhone.",
            ),
            both(
                "Did Apple send you a threat notification? Sign in at account.apple.com to check.",
                "Apple vous a-t-elle envoyé une alerte de menace ? Connectez-vous sur account.apple.com pour vérifier.",
            ),
            both(
                "If you may be a target, turn on Lockdown Mode and ask Access Now's helpline for an expert check.",
                "Si vous pouvez être une cible, activez le mode Isolement et demandez une analyse à l'assistance d'Access Now.",
            ),
        ],
        evidence: vec![evidence("Crash reports", "Rapports de plantage", listed(files))],
        links: vec![
            Link { label: "Apple", url: "https://support.apple.com/102174" },
            Link { label: "Access Now", url: "https://www.accessnow.org/help/" },
        ],
        ai: AiAnswer::None,
        actions: Vec::new(),
    }
}

fn certificate_finding(names: Vec<String>, severity: Severity) -> Finding {
    Finding {
        severity,
        area: Area::Spyware,
        check: NAME,
        title: both("Your Mac trusts an added certificate", "Votre Mac fait confiance à un certificat ajouté"),
        summary: counted(names.len(), ("certificate", "certificates"), ("certificat", "certificats")),
        meaning: both(
            "Whoever owns this certificate can read your secure connections on a network they control. Companies, antivirus tools and developers add some. So does spyware.",
            "Le propriétaire de ce certificat peut lire vos connexions sécurisées sur un réseau qu'il contrôle. Des entreprises, des antivirus et des développeurs en ajoutent. Des logiciels espions aussi.",
        ),
        steps: vec![
            both("Check that you know who added it and why.", "Vérifiez que vous savez qui l'a ajouté et pourquoi."),
            both("If not, delete it in Keychain Access.", "Sinon, supprimez-le dans Trousseaux d'accès."),
        ],
        evidence: vec![evidence("Certificates", "Certificats", listed(names))],
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_program_name_of_a_crash_report() {
        assert_eq!(crashed_program("imagent-2026-12-01-101010.ips"), Some("imagent"));
        assert_eq!(crashed_program("CleanMyMac_5_Menu_2026-12-01-101010_Mac.ips"), Some("CleanMyMac_5_Menu"));
        assert_eq!(crashed_program("com.apple.WebKit-é-2026-12-01-1.ips"), Some("com.apple.WebKit-é"));
        assert_eq!(crashed_program("Retired"), None);
        assert_eq!(crashed_program("-2026"), None);
    }
}
