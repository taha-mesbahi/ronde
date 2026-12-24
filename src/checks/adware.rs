//! Looks for browsers and network settings taken over to show ads or watch the pages you visit.
//! The adware itself is found by the file, program and startup checks.
use super::{Report, Scene, counted, evidence, joined, listed, shown};
use crate::mac;
use crate::round::{Action, AiAnswer, Area, Finding, Severity};
use crate::text::{Both, both};
use plist::{Dictionary, Value};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const NAME: &str = "adware";

const BROWSERS: [(&str, &str); 6] = [
    ("com.google.Chrome", "Google Chrome"),
    ("com.microsoft.Edge", "Microsoft Edge"),
    ("com.brave.Browser", "Brave"),
    ("com.vivaldi.Vivaldi", "Vivaldi"),
    ("org.mozilla.firefox", "Firefox"),
    ("com.apple.Safari", "Safari"),
];
/// Settings that adware forces: home page, search engine, extensions, and the path of the traffic.
const FORCED: [&str; 9] = [
    "ExtensionInstallForcelist",
    "ExtensionSettings",
    "HomepageLocation",
    "NewTabPageLocation",
    "RestoreOnStartupURLs",
    "DefaultSearchProviderSearchURL",
    "ProxyServer",
    "ProxyPacUrl",
    "ProxySettings",
];

/// Families whose business is ads. They are named by Apple's rules and ClamAV's lists.
pub fn is_adware(threat: &str) -> bool {
    const FAMILIES: [&str; 14] = [
        "ADWARE",
        "PUA.",
        "ADLOAD",
        "BUNDLORE",
        "PIRRIT",
        "GENIEO",
        "VSEARCH",
        "CROSSRIDER",
        "MACKEEPER",
        "SURFBUYER",
        "INSTALLCORE",
        "MMINSTALL",
        "TROVI",
        "SYNATAEB",
    ];
    let threat = threat.to_ascii_uppercase();
    FAMILIES.iter().any(|family| threat.contains(family))
}

pub fn check(scene: &Scene) -> Report {
    let mut report = Report { engine: "Ronde".to_owned(), ..Report::default() };
    let user = scene.home.file_name().unwrap_or_default();
    let folders = [
        PathBuf::from("/Library/Managed Preferences"),
        Path::new("/Library/Managed Preferences").join(user),
        PathBuf::from("/Library/Preferences"),
        scene.home.join("Library/Preferences"),
    ];
    for (id, browser) in BROWSERS {
        for folder in &folders {
            let file = folder.join(format!("{id}.plist"));
            let forced = mac::read_plist(&file).map(|settings| forced_settings(&settings)).unwrap_or_default();
            if !forced.is_empty() {
                offer(scene, &mut report, forced_browser(browser, &file, forced, &scene.home));
            }
        }
    }
    let network = mac::read_plist("/Library/Preferences/SystemConfiguration/preferences.plist");
    if let Some(proxies) = network.as_ref().map(proxies).filter(|proxies| !proxies.is_empty()) {
        offer(scene, &mut report, proxy(proxies));
    }
    let redirects = redirected_sites(&fs::read_to_string("/etc/hosts").unwrap_or_default());
    if !redirects.is_empty() {
        offer(scene, &mut report, redirected(redirects));
    }
    report.looked = joined(
        counted(BROWSERS.len(), ("browser", "browsers"), ("navigateur", "navigateurs")),
        ", ",
        both("proxies and redirected sites", "proxys et sites redirigés"),
    );
    if network.is_none() {
        report.missed = Some((
            "the network settings could not be read".to_owned(),
            both(
                "Look at System Settings, Network, Details, Proxies.",
                "Regardez Réglages Système, Réseau, Détails, Proxys.",
            ),
        ));
    }
    report
}

/// Adds a finding, unless the owner already trusts exactly this.
fn offer(scene: &Scene, report: &mut Report, mut finding: Finding) {
    let what: Vec<&str> = finding.evidence.iter().map(|item| item.value.en.as_str()).collect();
    let id = format!("adware {}", what.join(" "));
    if !scene.is_trusted(&id) {
        finding.actions.push(Action::Trust(vec![id.clone()]));
        report.findings.push(finding);
    }
    report.doubtful.insert(id);
}

fn forced_settings(settings: &Dictionary) -> Vec<String> {
    let used = |value: &Value| match value {
        Value::Array(list) => !list.is_empty(),
        Value::Dictionary(list) => !list.is_empty(),
        Value::String(text) => !text.is_empty(),
        _ => false,
    };
    let names = FORCED.iter().filter(|name| settings.get(name).is_some_and(used));
    names.map(|name| format!("{name}: {}", brief(settings.get(name)))).collect()
}

fn brief(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_string).take(5).collect::<Vec<_>>().join(", "),
        Some(Value::Dictionary(list)) => list.keys().take(5).cloned().collect::<Vec<_>>().join(", "),
        _ => String::new(),
    }
}

/// Proxies set on any network of this Mac.
fn proxies(settings: &Dictionary) -> Vec<String> {
    const KINDS: [(&str, &str); 4] = [
        ("HTTPEnable", "HTTPProxy"),
        ("HTTPSEnable", "HTTPSProxy"),
        ("SOCKSEnable", "SOCKSProxy"),
        ("ProxyAutoConfigEnable", "ProxyAutoConfigURLString"),
    ];
    let services = settings.get("NetworkServices").and_then(Value::as_dictionary);
    let services = services.into_iter().flat_map(Dictionary::values).filter_map(Value::as_dictionary);
    let mut found: Vec<String> = services
        .filter_map(|service| service.get("Proxies")?.as_dictionary())
        .flat_map(|proxies| {
            KINDS.iter().filter_map(|(enabled, address)| {
                let is_on = proxies.get(enabled)?.as_signed_integer()? == 1;
                is_on.then(|| format!("{address}: {}", proxies.get(address).and_then(Value::as_string).unwrap_or("?")))
            })
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Names sent to another address. Names sent nowhere, to block ads or to test a site, are fine.
fn redirected_sites(hosts: &str) -> Vec<String> {
    let lines = hosts.lines().map(|line| line.split('#').next().unwrap_or_default());
    lines
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let address: IpAddr = words.next()?.split('%').next()?.parse().ok()?;
            let is_here = match address {
                IpAddr::V4(address) => {
                    address.is_loopback() || address.is_unspecified() || address.is_broadcast() || address.is_private()
                }
                IpAddr::V6(address) => {
                    address.is_loopback() || address.is_unspecified() || address.is_unicast_link_local()
                }
            };
            let names: Vec<&str> = words.collect();
            (!is_here && !names.is_empty()).then(|| format!("{} → {address}", names.join(", ")))
        })
        .collect()
}

fn hijack(title: Both, summary: Both, meaning: Both, steps: Vec<Both>, value: (&str, &str, String)) -> Finding {
    Finding {
        severity: Severity::Review,
        area: Area::Programs,
        check: NAME,
        title,
        summary,
        meaning,
        steps,
        evidence: vec![evidence(value.0, value.1, value.2)],
        links: Vec::new(),
        ai: AiAnswer::None,
        actions: Vec::new(),
    }
}

fn forced_browser(browser: &str, file: &Path, forced: Vec<String>, home: &Path) -> Finding {
    let mut finding = hijack(
        both("Settings are forced on a browser", "Des réglages sont imposés à un navigateur"),
        Both::same(browser),
        both(
            "The home page, the search engine or an extension is imposed, and you cannot change it in the browser. Companies do this on work Macs, and adware does it everywhere.",
            "La page d'accueil, le moteur de recherche ou une extension est imposé, sans que vous puissiez le changer dans le navigateur. Les entreprises font cela sur les Mac de travail, et les publiciels partout.",
        ),
        vec![
            both(
                "If this is a work Mac, ask your IT team. If they know about it, choose Trust.",
                "Si c'est un Mac de travail, demandez à votre service informatique. S'il est au courant, choisissez Faire confiance.",
            ),
            both(
                "Otherwise, look for a profile you do not know in System Settings, General, Device Management, and remove it.",
                "Sinon, cherchez un profil inconnu dans Réglages Système, Général, Gestion des appareils, et supprimez-le.",
            ),
        ],
        ("Forced settings", "Réglages imposés", listed(forced)),
    );
    finding.evidence.push(evidence("File", "Fichier", shown(file, home)));
    finding
}

fn proxy(proxies: Vec<String>) -> Finding {
    hijack(
        both("Your web traffic goes through another machine", "Votre trafic web passe par un intermédiaire"),
        both("Proxy settings", "Réglages de proxy"),
        both(
            "A proxy can see and change the pages you visit. Companies and some VPN tools use one, and so does adware that adds its own ads.",
            "Un proxy peut voir et modifier les pages que vous visitez. Les entreprises et certains VPN en utilisent un, les publiciels qui ajoutent leurs annonces aussi.",
        ),
        vec![both(
            "If you do not know why it is there, turn it off in System Settings, Network, Details, Proxies.",
            "Si vous ne savez pas pourquoi il est là, désactivez-le dans Réglages Système, Réseau, Détails, Proxys.",
        )],
        ("Proxies", "Proxys", listed(proxies)),
    )
}

fn redirected(sites: Vec<String>) -> Finding {
    hijack(
        both("Some websites are sent to another address", "Des sites web sont envoyés vers une autre adresse"),
        counted(
            sites.len(),
            ("line in /etc/hosts", "lines in /etc/hosts"),
            ("ligne dans /etc/hosts", "lignes dans /etc/hosts"),
        ),
        both(
            "Your Mac was told to look for these sites somewhere else. Developers do this to test, and thieves to show a false site.",
            "On a dit à votre Mac de chercher ces sites ailleurs. Les développeurs font cela pour tester, et les voleurs pour montrer un faux site.",
        ),
        vec![both(
            "If you did not write these lines yourself, remove them from /etc/hosts.",
            "Si vous n'avez pas écrit ces lignes vous-même, retirez-les de /etc/hosts.",
        )],
        ("Redirected sites", "Sites redirigés", listed(sites)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_real_redirection_counts() {
        let hosts = "127.0.0.1 localhost\n255.255.255.255 broadcasthost\n::1 localhost\nfe80::1%lo0 localhost\n\
                     0.0.0.0 ads.example\n192.168.1.4 nas.home\n# 9.9.9.9 comment.example\n\
                     203.0.113.7 bank.example www.bank.example # test\nnot an address\n";
        assert_eq!(redirected_sites(hosts), ["bank.example, www.bank.example → 203.0.113.7"]);
    }

    #[test]
    fn finds_what_adware_forces() {
        let mut settings = Dictionary::new();
        settings.insert("LastRunAppBundlePath".into(), "/Applications/Google Chrome.app".into());
        settings.insert("ExtensionInstallForcelist".into(), Value::Array(Vec::new()));
        assert!(forced_settings(&settings).is_empty());
        settings.insert("HomepageLocation".into(), "https://search.example".into());
        assert_eq!(forced_settings(&settings), ["HomepageLocation: https://search.example"]);

        let entry = |on: i64| {
            let mut proxies = Dictionary::new();
            proxies.insert("HTTPEnable".into(), on.into());
            proxies.insert("HTTPProxy".into(), "127.0.0.1".into());
            let mut service = Dictionary::new();
            service.insert("Proxies".into(), proxies.into());
            let mut services = Dictionary::new();
            services.insert("one".into(), service.into());
            let mut all = Dictionary::new();
            all.insert("NetworkServices".into(), services.into());
            all
        };
        assert!(super::proxies(&entry(0)).is_empty());
        assert_eq!(super::proxies(&entry(1)), ["HTTPProxy: 127.0.0.1"]);
        assert!(is_adware("MACOS.ADLOAD.A") && is_adware("Osx.Adware.X") && !is_adware("MACOS.SOMA.B"));
    }
}
