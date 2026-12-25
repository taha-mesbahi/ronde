//! Why a Mac needs a watchman, and what Ronde was measured to do. Every figure has a source or a test.
use super::Page;
use super::icons::tile;
use crate::text::{Both, both};
use maud::{Html, html};

const ESET: &str = "https://www.eset.com/blog/en/home-topics/device-protection/can-macs-get-viruses/";
const OBJECTIVE_SEE: &str = "https://objective-see.org/blog/blog_0x84.html";
const BITDEFENDER: &str =
    "https://www.bitdefender.com/en-us/blog/hotforsecurity/macos-threat-report-2026-browser-attacks";
const COURT: &str = "https://9to5mac.com/2021/05/19/craig-federighi-mac-malware-problem/";

/// The pages these figures come from. The app may open them.
pub const SOURCES: [&str; 4] = [ESET, OBJECTIVE_SEE, BITDEFENDER, COURT];

struct Fact {
    figure: Both,
    text: Both,
    source: Both,
    address: &'static str,
}

fn facts() -> [Fact; 3] {
    [
        Fact {
            figure: both("+38%", "+38\u{A0}%"),
            text: both(
                "malware detections on Macs in the first half of 2026, next to the six months before.",
                "de détections de logiciels malveillants sur Mac au premier semestre 2026, par rapport aux six mois d'avant.",
            ),
            source: both("ESET, December 2026", "ESET, décembre 2026"),
            address: ESET,
        },
        Fact {
            figure: both("No. 1", "N°\u{A0}1"),
            text: both(
                "Password thieves were the most common new kind of Mac malware in 2025.",
                "Les voleurs de mots de passe ont été la nouvelle menace la plus courante sur Mac en 2025.",
            ),
            source: both("Objective-See, yearly review", "Objective-See, bilan annuel"),
            address: OBJECTIVE_SEE,
        },
        Fact {
            figure: both("45%", "45\u{A0}%"),
            text: both(
                "of what Bitdefender stops on Macs is a Trojan: a program that pretends to be something else.",
                "de ce que Bitdefender arrête sur Mac est un cheval de Troie\u{A0}: un programme qui se fait passer pour un autre.",
            ),
            source: both("Bitdefender, November 2026", "Bitdefender, novembre 2026"),
            address: BITDEFENDER,
        },
    ]
}

/// Seconds to read the same folder whole. Kept equal to `bench/results.json` by a test.
const RONDE_SECONDS: f64 = 1.6;
const CLAMAV_SECONDS: f64 = 43.8;
const FOLDER_MEGABYTES: u32 = 546;
const HIDDEN: u32 = 16;
const RONDE_FOUND: u32 = 16;
const CLAMAV_FOUND: u32 = 13;

/// A bar is never thinner than this, so that the smallest value stays visible.
const THINNEST: f64 = 1.5;

impl Page<'_> {
    /// Three figures anyone understands, each with the page it comes from.
    pub fn facts(self) -> Html {
        let lang = self.lang();
        html! {
            ul.figures {
                @for fact in facts() {
                    li {
                        strong { (fact.figure.get(lang)) }
                        p { (fact.text.get(lang)) }
                        a href=(fact.address) { (fact.source.get(lang)) }
                    }
                }
            }
        }
    }

    pub fn why(self) -> Html {
        html! {
            (self.head("why", self.say("Why Ronde", "Pourquoi Ronde"), self.say(
                "What threatens a Mac today, what Ronde adds, and what it does not do.",
                "Ce qui menace un Mac aujourd'hui, ce que Ronde ajoute, et ce qu'elle ne fait pas.",
            )))
            section.block {
                h2 { (self.say("Why a Mac needs protection", "Pourquoi un Mac a besoin d'une protection")) }
                (self.facts())
                p.note {
                    (self.say(
                        "Apple said it too. In court in 2021, its head of software spoke of ",
                        "Apple l'a dit aussi. Au tribunal, en 2021, son responsable des logiciels a jugé ",
                    ))
                    a href=(COURT) {
                        (self.say(
                            "“a level of malware on the Mac that we don't find acceptable”",
                            "le niveau de menaces sur Mac inacceptable",
                        ))
                    }
                    "."
                }
            }
            (self.beside_apple())
            (self.measured())
            section.block {
                h2 { (self.say("What it does not do", "Ce qu'elle ne fait pas")) }
                ul.plain {
                    li { (self.say(
                        "It does not promise to catch everything. No tool can, and no independent laboratory has tested Ronde yet.",
                        "Elle ne promet pas de tout attraper. Aucun outil ne le peut, et aucun laboratoire indépendant n'a encore testé Ronde.",
                    )) }
                    li { (self.say(
                        "It pauses a dangerous program just after it starts, not before: Apple keeps that right for approved companies.",
                        "Elle met un programme dangereux en pause juste après son lancement, pas avant\u{A0}: Apple réserve ce droit à des entreprises agréées.",
                    )) }
                    li { (self.say(
                        "It does not replace updates or a backup on a disk you unplug.",
                        "Elle ne remplace ni les mises à jour, ni une sauvegarde sur un disque que l'on débranche.",
                    )) }
                }
            }
        }
    }

    fn beside_apple(self) -> Html {
        let row = |name: &'static str, title: &'static str, text: &'static str| {
            html! { li.row { (tile(name)) span.row-text { strong { (title) } span { (text) } } } }
        };
        html! {
            section.block {
                h2 { (self.say("What Ronde adds to macOS", "Ce que Ronde ajoute à macOS")) }
                p.lead {
                    (self.say(
                        "macOS already checks an app the first time it opens, and when it changes. Keep it on: Ronde adds the rest of the day.",
                        "macOS vérifie déjà une app à sa première ouverture, et quand elle change. Gardez cette protection\u{A0}: Ronde ajoute le reste de la journée.",
                    ))
                }
                ul.group {
                    (row("files", self.say("Files as they arrive", "Les fichiers dès leur arrivée"),
                        self.say("Read as soon as they land, even inside archives.", "Lus aussitôt, même dans une archive.")))
                    (row("behaviour", self.say("What programs do", "Ce que font les programmes"),
                        self.say("A thief that no list knows yet can give itself away.", "Un voleur que personne ne connaît encore peut se trahir par ses gestes.")))
                    (row("copies", self.say("Safe copies of your documents", "Des copies saines de vos documents"),
                        self.say("To give them back after ransomware, once you turn them on.", "Pour vous les rendre après un rançongiciel, une fois l'option activée.")))
                    (row("network", self.say("What leaves your Mac", "Ce qui sort de votre Mac"),
                        self.say("The macOS firewall only looks at what comes in.", "Le coupe-feu de macOS ne regarde que ce qui entre.")))
                }
            }
        }
    }

    fn measured(self) -> Html {
        let seconds = |value: f64| {
            let text = format!("{value:.1}\u{A0}s");
            if self.lang() == crate::text::Lang::Fr { text.replace('.', ",") } else { text }
        };
        let folder = both(
            format!("Reading a {FOLDER_MEGABYTES} MB folder"),
            format!("Lire un dossier de {FOLDER_MEGABYTES}\u{A0}Mo"),
        );
        let hidden = both(
            format!("Finding a test virus hidden in {HIDDEN} ways"),
            format!("Trouver un virus de test caché de {HIDDEN} façons"),
        );
        let times = [("Ronde", RONDE_SECONDS), ("ClamAV", CLAMAV_SECONDS)];
        let found = [("Ronde", RONDE_FOUND), ("ClamAV", CLAMAV_FOUND)];
        html! {
            section.block {
                h2 { (self.say("What was measured", "Ce qui a été mesuré")) }
                div.measures {
                    (measure(folder.get(self.lang()), self.say("Shorter is better", "Le plus court est le mieux"),
                        &times.map(|(name, value)| (name, value / CLAMAV_SECONDS, seconds(value)))))
                    (measure(hidden.get(self.lang()), self.say("Longer is better", "Le plus long est le mieux"),
                        &found.map(|(name, value)| (name, f64::from(value) / f64::from(HIDDEN), format!("{value}/{HIDDEN}")))))
                }
                ul.plain {
                    li { (self.say(
                        "A test virus was in quarantine 0.6 second after it arrived.",
                        "Un virus de test était en quarantaine 0,6 seconde après son arrivée.",
                    )) }
                    li { (self.say(
                        "Simulated ransomware was paused after 5 to 58 documents out of 600, and the safe copies gave all of them back.",
                        "Un faux rançongiciel a été mis en pause après 5 à 58 documents sur 600, et les copies saines les ont tous rendus.",
                    )) }
                }
                p.note {
                    (self.say(
                        "24 and 25 December 2026, on one Mac (Apple M5 Pro, macOS 27.2.1), next to ClamAV 1.5.5 with its lists of 24 December. Ronde reads with every core, ClamAV's command with one. The files are harmless: this does not say how many real threats each one catches.",
                        "Les 24 et 25 décembre 2026, sur un seul Mac (Apple M5 Pro, macOS 27.2.1), à côté de ClamAV 1.5.5 avec ses listes du 24 décembre. Ronde lit avec tous les cœurs, la commande de ClamAV avec un seul. Les fichiers sont inoffensifs\u{A0}: cela ne dit pas combien de vraies menaces chacun attrape.",
                    ))
                }
            }
        }
    }
}

/// Two bars and their values. The first one is Ronde's.
fn measure(title: &str, better: &str, bars: &[(&str, f64, String); 2]) -> Html {
    html! {
        figure.measure {
            figcaption { strong { (title) } span { (better) } }
            dl {
                @for (name, part, value) in bars {
                    div {
                        dt { (name) }
                        dd {
                            svg.bar viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true" {
                                rect width=(format!("{:.1}", (part * 100.0).max(THINNEST))) height="10" {}
                            }
                            span { (value) }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_figures_shown_are_the_ones_measured() {
        let results: serde_json::Value = serde_json::from_str(include_str!("../../bench/results.json")).unwrap();
        let shown = |seconds: f64| (seconds * 10.0).round() / 10.0;
        assert_eq!(shown(results["seconds"]["ronde"].as_f64().unwrap()), RONDE_SECONDS);
        assert_eq!(shown(results["seconds"]["clamav"].as_f64().unwrap()), CLAMAV_SECONDS);
        assert_eq!(results["folder"]["megabytes"], FOLDER_MEGABYTES);
        assert_eq!(results["archives"]["made"], HIDDEN);
        assert_eq!(results["archives"]["found"]["ronde"], RONDE_FOUND);
        assert_eq!(results["archives"]["found"]["clamav"], CLAMAV_FOUND);
    }
}
