//! The protections built into macOS, and the updates that are waiting.
use super::{Report, Scene, evidence};
use crate::filter::{self, Filter};
use crate::mac;
use crate::round::{Action, AiAnswer, Area, Finding, Link, Pane, Protection, Severity, Switch};
use crate::text::{Both, both};
use std::thread;

pub const NAME: &str = "settings";

/// A protection macOS reports through one of its own tools.
struct Setting {
    tool: &'static str,
    args: &'static [&'static str],
    /// What the tool says when all is well, and when it is not.
    on: &'static [&'static str],
    off: &'static [&'static str],
    severity: Severity,
    /// None when System Settings cannot change it.
    pane: Option<Pane>,
    label: (&'static str, &'static str),
    detail: (&'static str, &'static str),
    title: (&'static str, &'static str),
    step: (&'static str, &'static str),
}

const SETTINGS: [Setting; 7] = [
    Setting {
        tool: "/usr/libexec/ApplicationFirewall/socketfilterfw",
        args: &["--getglobalstate"],
        on: &["enabled"],
        off: &["disabled"],
        severity: Severity::Review,
        pane: Some(Pane::Firewall),
        label: ("Firewall", "Coupe-feu"),
        detail: ("Blocks unwanted incoming connections", "Bloque les connexions entrantes non voulues"),
        title: ("The firewall is off", "Le coupe-feu est désactivé"),
        step: (
            "Open System Settings, Network, Firewall and turn it on.",
            "Ouvrez Réglages Système, Réseau, Coupe-feu et activez-le.",
        ),
    },
    Setting {
        tool: "/usr/bin/fdesetup",
        args: &["status"],
        on: &["FileVault is On"],
        off: &["FileVault is Off"],
        severity: Severity::Review,
        pane: Some(Pane::FileVault),
        label: ("Disk encryption (FileVault)", "Chiffrement du disque (FileVault)"),
        detail: ("Protects your files if the Mac is stolen", "Protège vos fichiers si le Mac est volé"),
        title: ("Your disk is not encrypted", "Votre disque n'est pas chiffré"),
        step: (
            "Open System Settings, Privacy & Security, FileVault and turn it on.",
            "Ouvrez Réglages Système, Confidentialité et sécurité, FileVault et activez-le.",
        ),
    },
    Setting {
        tool: "/usr/sbin/spctl",
        args: &["--status"],
        on: &["assessments enabled"],
        off: &["assessments disabled"],
        severity: Severity::Urgent,
        pane: Some(Pane::Security),
        label: ("App checks (Gatekeeper)", "Contrôle des apps (Gatekeeper)"),
        detail: ("Blocks apps from unknown developers", "Bloque les apps de développeurs inconnus"),
        title: ("macOS no longer checks new apps", "macOS ne contrôle plus les nouvelles apps"),
        step: (
            "Open System Settings, Privacy & Security and allow apps only from the App Store and known developers.",
            "Ouvrez Réglages Système, Confidentialité et sécurité et n'autorisez que l'App Store et les développeurs connus.",
        ),
    },
    Setting {
        tool: "/usr/bin/csrutil",
        args: &["status"],
        on: &["status: enabled"],
        off: &["status: disabled"],
        severity: Severity::Urgent,
        pane: None,
        label: ("System protection (SIP)", "Protection du système (SIP)"),
        detail: ("Stops programs changing macOS itself", "Empêche un programme de modifier macOS"),
        title: ("macOS is not protected against changes", "macOS n'est plus protégé contre les modifications"),
        step: (
            "Restart in recovery mode, open Terminal there and type: csrutil enable",
            "Redémarrez en mode récupération, ouvrez-y le Terminal et tapez : csrutil enable",
        ),
    },
    Setting {
        tool: "/usr/sbin/sysadminctl",
        args: &["-screenLock", "status"],
        on: &["screenLock delay is"],
        off: &["screenLock is off"],
        severity: Severity::Review,
        pane: Some(Pane::LockScreen),
        label: ("Locked screen", "Écran verrouillé"),
        detail: ("Asks for your password after a break", "Demande votre mot de passe après une pause"),
        title: ("Your Mac opens again without a password", "Votre Mac se rouvre sans mot de passe"),
        step: (
            "Open System Settings, Lock Screen, and ask for the password at once.",
            "Ouvrez Réglages Système, Écran verrouillé, et demandez le mot de passe immédiatement.",
        ),
    },
    Setting {
        tool: "/bin/launchctl",
        args: &["print-disabled", "system"],
        // Never turned on, macOS does not even name them.
        on: &["disabled services"],
        off: &[
            "\"com.openssh.sshd\" => enabled",
            "\"com.openssh.sshd\" => false",
            "\"com.apple.screensharing\" => enabled",
            "\"com.apple.screensharing\" => false",
        ],
        severity: Severity::Review,
        pane: Some(Pane::Sharing),
        label: ("Closed to remote control", "Fermé au contrôle à distance"),
        detail: (
            "Nobody opens a session from another computer",
            "Personne n'ouvre de session depuis un autre ordinateur",
        ),
        title: ("This Mac can be controlled from another one", "Ce Mac peut être contrôlé depuis un autre"),
        step: (
            "If you do not use it, open System Settings, General, Sharing, and turn off Screen Sharing and Remote Login.",
            "Si vous ne vous en servez pas, ouvrez Réglages Système, Général, Partage, et coupez Partage d'écran et Session à distance.",
        ),
    },
    Setting {
        tool: "/usr/bin/tmutil",
        args: &["destinationinfo"],
        on: &["Mount Point", "Kind"],
        off: &["No destinations configured"],
        severity: Severity::Info,
        pane: Some(Pane::Backup),
        label: ("Backup (Time Machine)", "Sauvegarde (Time Machine)"),
        detail: ("Gives everything back after a theft or ransomware", "Rend tout après un vol ou un rançongiciel"),
        title: ("No backup of this Mac is set up", "Aucune sauvegarde de ce Mac n'est réglée"),
        step: (
            "Plug in an external disk, then open System Settings, General, Time Machine. Unplug the disk between two backups.",
            "Branchez un disque externe, puis ouvrez Réglages Système, Général, Time Machine. Débranchez le disque entre deux sauvegardes.",
        ),
    },
];

impl Setting {
    /// An answer Ronde does not recognise is "unknown", never "on".
    fn read(&self) -> Result<Switch, String> {
        let answer = mac::run(self.tool, self.args)?;
        let has = |signs: &[&str]| signs.iter().any(|sign| answer.contains(sign));
        // A thing that is merely advised is never shown as a protection that failed.
        let off = if self.severity == Severity::Info { Switch::Optional } else { Switch::Off };
        match (has(self.on), has(self.off)) {
            (_, true) => Ok(off),
            (true, false) => Ok(Switch::On),
            _ => Err(format!("{}: {}", self.tool, crate::text::clip(answer.trim(), 200))),
        }
    }

    fn finding(&self) -> Finding {
        let text = |pair: (&str, &str)| both(pair.0, pair.1);
        Finding {
            severity: self.severity,
            area: Area::System,
            check: NAME,
            title: text(self.title),
            summary: text(self.label),
            meaning: joined_meaning(text(self.detail)),
            steps: vec![text(self.step), both("Run a new round to confirm.", "Relancez une ronde pour confirmer.")],
            evidence: vec![evidence("Asked to", "Demandé à", self.tool)],
            links: Vec::new(),
            ai: AiAnswer::None,
            actions: self.pane.map(Action::Open).into_iter().chain(self.trust()).collect(),
        }
    }

    /// What its owner may want on purpose. A protection of macOS itself is never one of them.
    fn trust_id(&self) -> Option<String> {
        matches!(self.pane, Some(Pane::Sharing | Pane::Backup)).then(|| format!("setting {}", self.label.0))
    }

    fn trust(&self) -> Option<Action> {
        self.trust_id().map(|id| Action::Trust(vec![id]))
    }
}

/// Used by the sample report.
pub fn firewall_off() -> Option<Finding> {
    SETTINGS.first().map(Setting::finding)
}

fn joined_meaning(detail: Both) -> Both {
    both(
        format!("What this protection does: {}. It is off right now.", lower(&detail.en)),
        format!("Ce que fait cette protection : {}. Elle est désactivée en ce moment.", lower(&detail.fr)),
    )
}

fn lower(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| first.to_lowercase().chain(chars).collect())
}

pub fn check(scene: &Scene) -> Report {
    let mut report = Report {
        engine: "macOS settings".to_owned(),
        looked: both("Protections and waiting updates", "Protections et mises à jour en attente"),
        ..Report::default()
    };
    let states: Vec<Result<Switch, String>> = thread::scope(|scope| {
        let threads: Vec<_> = SETTINGS.iter().map(|setting| scope.spawn(|| setting.read())).collect();
        threads.into_iter().map(|thread| thread.join().unwrap_or_else(|_| Err("stopped".to_owned()))).collect()
    });
    let mut problems = Vec::new();
    for (setting, state) in SETTINGS.iter().zip(states) {
        let state = state.unwrap_or_else(|problem| {
            problems.push(problem);
            Switch::Unknown
        });
        let is_wanted = setting.trust_id().is_some_and(|id| scene.is_trusted(&id));
        if matches!(state, Switch::Off | Switch::Optional) && !is_wanted {
            report.findings.push(setting.finding());
        }
        report.protections.push(Protection {
            label: both(setting.label.0, setting.label.1),
            detail: both(setting.detail.0, setting.detail.1),
            state: if is_wanted && state == Switch::Off { Switch::Optional } else { state },
            pane: setting.pane,
        });
    }
    let login = mac::read_plist("/Library/Preferences/com.apple.loginwindow.plist");
    if login.is_some_and(|login| login.contains_key("autoLoginUser")) {
        report.findings.push(opens_alone());
    }

    let globals = mac::read_plist(scene.home.join("Library/Preferences/.GlobalPreferences.plist"));
    let lockdown =
        globals.is_some_and(|all| all.get("LDMGlobalEnabled").and_then(|value| value.as_boolean()) == Some(true));
    report.protections.push(Protection {
        label: both("Lockdown Mode", "Mode Isolement"),
        detail: both(
            "Apple's shield against targeted spyware",
            "Le bouclier d'Apple contre les logiciels espions ciblés",
        ),
        state: if lockdown { Switch::On } else { Switch::Optional },
        pane: Some(Pane::Lockdown),
    });
    report.protections.push(outgoing_filter(scene));
    if !lockdown {
        report.findings.push(lockdown_off());
    }

    match mac::read_plist("/Library/Preferences/com.apple.SoftwareUpdate.plist") {
        Some(updates) => {
            report.findings.extend(waiting_update(&updates));
            if ["CriticalUpdateInstall", "ConfigDataInstall"].iter().any(|key| is_off(&updates, key)) {
                report.findings.push(security_updates_off());
            }
        }
        None => problems.push("the list of waiting updates could not be read".to_owned()),
    }
    if !problems.is_empty() {
        let fix = both(
            "Look at System Settings, Privacy & Security yourself: macOS did not answer as expected.",
            "Vérifiez vous-même Réglages Système, Confidentialité et sécurité : macOS n'a pas répondu comme prévu.",
        );
        report.missed = Some((problems.join("; "), fix));
    }
    report
}

/// Apple only lets approved programs filter each connection. Ronde.app carries one, and its owner turns it on.
fn outgoing_filter(scene: &Scene) -> Protection {
    let state = match filter::of(scene.processes.iter().map(|process| process.path.as_path())) {
        Filter::On | Filter::Other => Switch::On,
        // Its owner wanted it, and it lets everything through.
        Filter::Unfinished | Filter::Paused => Switch::Off,
        Filter::Missing | Filter::Off | Filter::Waiting => Switch::Optional,
    };
    Protection {
        label: both("Outgoing connection filter", "Filtre des connexions sortantes"),
        detail: both(
            "Asks you before a new program uses the internet",
            "Demande avant qu'un nouveau programme utilise internet",
        ),
        state,
        pane: None,
    }
}

/// macOS stores these as a boolean or a number. Absent means on, which is Apple's default.
fn is_off(settings: &plist::Dictionary, key: &str) -> bool {
    settings.get(key).is_some_and(|value| value.as_boolean() == Some(false) || value.as_signed_integer() == Some(0))
}

fn waiting_update(updates: &plist::Dictionary) -> Option<Finding> {
    let waiting = updates.get("RecommendedUpdates")?.as_array()?;
    let name = waiting.iter().find_map(|update| {
        let update = update.as_dictionary()?;
        let is_system = update.get("Identifier")?.as_string()?.starts_with("MSU_UPDATE");
        is_system.then(|| update.get("Display Name")?.as_string()).flatten()
    })?;
    Some(Finding {
        severity: Severity::Review,
        area: Area::System,
        check: NAME,
        title: both("A macOS update is waiting", "Une mise à jour de macOS vous attend"),
        summary: Both::same(name),
        meaning: both(
            "Updates close flaws that attackers already know. Against advanced spyware, being up to date is the protection that counts most.",
            "Les mises à jour corrigent des failles que les attaquants connaissent déjà. Contre un logiciel espion avancé, être à jour est la protection qui compte le plus.",
        ),
        steps: vec![
            both(
                "Open System Settings, General, Software Update.",
                "Ouvrez Réglages Système, Général, Mise à jour de logiciels.",
            ),
            both("Install it, then run a new round.", "Installez-la, puis relancez une ronde."),
        ],
        evidence: vec![evidence("Installed", "Installé", mac::system_name()), evidence("Waiting", "En attente", name)],
        links: vec![Link { label: "Apple", url: "https://support.apple.com/100100" }],
        ai: AiAnswer::None,
        actions: vec![Action::Open(Pane::Updates)],
    })
}

fn opens_alone() -> Finding {
    Finding {
        severity: Severity::Review,
        area: Area::System,
        check: NAME,
        title: both("Your Mac opens your session by itself", "Votre Mac ouvre votre session tout seul"),
        summary: both("Without a password when it starts", "Sans mot de passe au démarrage"),
        meaning: both(
            "Whoever turns it on is at once in your files, your mail and your passwords.",
            "Celui qui l'allume est aussitôt dans vos fichiers, vos e-mails et vos mots de passe.",
        ),
        steps: vec![both(
            "Open System Settings, Users & Groups, and turn automatic login off.",
            "Ouvrez Réglages Système, Utilisateurs et groupes, et désactivez l'ouverture de session automatique.",
        )],
        evidence: Vec::new(),
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: vec![Action::Open(Pane::Users)],
    }
}

fn security_updates_off() -> Finding {
    Finding {
        severity: Severity::Review,
        area: Area::System,
        check: NAME,
        title: both("Automatic security fixes are off", "Les correctifs de sécurité automatiques sont désactivés"),
        summary: both("Apple cannot fix a flaw on its own", "Apple ne peut pas corriger une faille seul"),
        meaning: both(
            "Apple sends small fixes and new malware rules between two updates. Your Mac is set not to install them.",
            "Apple envoie de petits correctifs et de nouvelles règles antivirus entre deux mises à jour. Votre Mac est réglé pour ne pas les installer.",
        ),
        steps: vec![both(
            "Open System Settings, General, Software Update, Automatic Updates and turn on security responses.",
            "Ouvrez Réglages Système, Général, Mise à jour de logiciels, Mises à jour automatiques et activez les réponses de sécurité.",
        )],
        evidence: Vec::new(),
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: vec![Action::Open(Pane::Updates)],
    }
}

pub fn lockdown_off() -> Finding {
    Finding {
        severity: Severity::Info,
        area: Area::System,
        check: NAME,
        title: both("Lockdown Mode is available", "Le mode Isolement est disponible"),
        summary: both("For people targeted by spyware", "Pour les personnes visées par un logiciel espion"),
        meaning: both(
            "This is Apple's strongest defence against mercenary spyware. It closes the doors such attacks use, but it also limits some websites, attachments and calls. It is meant for journalists, activists, lawyers and others who may be targeted.",
            "C'est la défense la plus forte d'Apple contre les logiciels espions mercenaires. Elle ferme les portes que ces attaques utilisent, mais limite aussi certains sites, pièces jointes et appels. Elle s'adresse aux journalistes, militants, avocats et autres personnes qui peuvent être visées.",
        ),
        steps: vec![both(
            "If this is you, turn it on in System Settings, Privacy & Security, Lockdown Mode, and on your iPhone too.",
            "Si c'est votre cas, activez-le dans Réglages Système, Confidentialité et sécurité, Mode Isolement, et aussi sur votre iPhone.",
        )],
        evidence: Vec::new(),
        links: vec![Link { label: "Apple", url: "https://support.apple.com/105120" }],
        ai: AiAnswer::None,
        actions: vec![Action::Open(Pane::Lockdown)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_macos_update_counts_and_absent_settings_mean_on() {
        let mut tools = plist::Dictionary::new();
        tools.insert("Identifier".into(), "Command Line Tools".into());
        tools.insert("Display Name".into(), "Command Line Tools".into());
        let mut system = plist::Dictionary::new();
        system.insert("Identifier".into(), "MSU_UPDATE_26C91_patch_27.3.1_minor".into());
        system.insert("Display Name".into(), "macOS 27.3.1".into());
        let mut updates = plist::Dictionary::new();
        updates.insert("RecommendedUpdates".into(), plist::Value::Array(vec![tools.clone().into()]));
        assert!(waiting_update(&updates).is_none());
        updates.insert("RecommendedUpdates".into(), plist::Value::Array(vec![tools.into(), system.into()]));
        assert_eq!(waiting_update(&updates).unwrap().summary.en, "macOS 27.3.1");

        assert!(!is_off(&updates, "CriticalUpdateInstall"));
        updates.insert("CriticalUpdateInstall".into(), false.into());
        assert!(is_off(&updates, "CriticalUpdateInstall"));
    }

    #[test]
    fn an_answer_nobody_expected_is_unknown() {
        let odd = |answer: &'static [&'static str], setting: usize| {
            Setting { tool: "/bin/echo", args: answer, ..SETTINGS[setting] }.read()
        };
        assert!(odd(&["hello"], 0).is_err());
        let remote = |state| odd(state, 5).unwrap();
        assert_eq!(remote(&["disabled services = {}"]), Switch::On);
        assert_eq!(remote(&["disabled services = { \"com.openssh.sshd\" => disabled }"]), Switch::On);
        assert_eq!(remote(&["disabled services = { \"com.openssh.sshd\" => enabled }"]), Switch::Off);
        assert_eq!(odd(&["tmutil: No destinations configured."], 6), Ok(Switch::Optional));
        let replaced = Setting { tool: "/usr/local/bin/csrutil", ..SETTINGS[3] };
        assert!(replaced.read().unwrap_err().contains("not part of macOS"));
    }
}
