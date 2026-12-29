//! Who made Ronde, how it decides, the tools it stands on, and what anyone may do with it.
use super::{Page, icon, tile};
use maud::{Html, html};

const AUTHOR: &str = "https://github.com/taha-mesbahi";
const YARA: &str = "https://github.com/VirusTotal/yara-x";
const CLAMAV: &str = "https://www.clamav.net";
const XPROTECT: &str = "https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web";
const SITES: &str = "https://github.com/hagezi/dns-blocklists";
pub const LULU: &str = "https://objective-see.org/products/lulu.html";
const SOURCE: &str = "https://github.com/taha-mesbahi/ronde";
const LICENCE: &str = "https://www.gnu.org/licenses/gpl-3.0.html";

/// Pages the app may open in the browser, besides the links of the findings.
pub const LINKS: [&str; 8] = [AUTHOR, SOURCE, YARA, CLAMAV, SITES, XPROTECT, LULU, LICENCE];

/// The very icon of the app. The page only hides its background, to let the lamp light the whole panel.
const ICON: &str = include_str!("../../assets/icon.svg");

impl Page<'_> {
    pub fn about(self) -> Html {
        html! {
            header.night {
                div.night-text {
                    h1 { "Ronde" }
                    p.night-lead { (self.say("Your Mac's night watchman.", "Le veilleur de nuit de votre Mac.")) }
                    p {
                        (self.say(
                            "A “ronde” is the walk a watchman takes, lamp in hand, to check that every door is shut.",
                            "Une ronde, c'est le tour que fait un veilleur, lampe à la main, pour vérifier que chaque porte est fermée.",
                        ))
                    }
                    p.night-author {
                        span { (self.say("Made by ", "Fait par ")) strong { "Taha Mesbahi" } }
                        a.button.button-lamp href=(AUTHOR) { (self.say("See on GitHub", "Voir sur GitHub")) (icon("outside")) }
                        button.button.button-night type="button" data-do="welcome" { (self.say("See the welcome again", "Revoir l'accueil")) }
                    }
                }
                div.night-art aria-hidden="true" { (Html::from_already_escaped_const(ICON)) }
            }
            section.block {
                h2 { (self.say("Who decides", "Qui décide")) }
                ol.route {
                    (step("search", self.say("Engines find", "Des moteurs cherchent"),
                        self.say("They read files, programs and settings.", "Ils lisent les fichiers, les programmes et les réglages.")))
                    (step("check", self.say("Fixed rules decide", "Des règles fixes décident"),
                        self.say("The same evidence always gives the same verdict.", "Les mêmes preuves donnent toujours le même verdict.")))
                    (step("ai", self.say("Your own AI explains", "Votre propre IA explique"),
                        self.say("It can never remove an alert.", "Elle ne peut jamais retirer une alerte.")))
                }
            }
            section.block {
                h2 { (self.say("Find out more", "En savoir plus")) }
                ul.group {
                    (self.door("why", "why", self.words.why,
                        self.say("What threatens a Mac, what Ronde adds, and what it does not do.", "Ce qui menace un Mac, ce que Ronde ajoute, et ce qu'elle ne fait pas.")))
                    (self.door("engines", "engines", self.words.engines,
                        self.say("What the last round looked at, tool by tool.", "Ce que la dernière ronde a regardé, outil par outil.")))
                    (self.door("ai-test", "ai", self.words.ai_test,
                        self.say("How easily your own AI can be fooled.", "Votre propre IA se laisse-t-elle tromper\u{A0}?")))
                }
            }
            section.block {
                h2 { (self.say("The tools Ronde stands on", "Les outils sur lesquels Ronde s'appuie")) }
                ul.group {
                    (self.tool(YARA, "YARA-X", "VirusTotal · BSD-3-Clause",
                        self.say("Reads files and compares them with malware rules.", "Lit les fichiers et les compare aux règles de menaces.")))
                    (self.tool(LULU, "LuLu", "Objective-See · GPL-3.0",
                        self.say("Filters connections, once you turn it on.", "Filtre les connexions, une fois activé.")))
                    (self.tool(CLAMAV, "ClamAV", "Cisco Talos · GPL-2.0",
                        self.say("Its lists of threats, when it is installed on this Mac.", "Ses listes de menaces, quand il est installé sur ce Mac.")))
                    (self.tool(SITES, "Threat Intelligence Feeds", "HaGeZi · GPL-3.0",
                        self.say("The list of dangerous sites.", "La liste des sites dangereux.")))
                    (self.tool(XPROTECT, "XProtect", "Apple",
                        self.say("The malware rules that come with macOS.", "Les règles de menaces fournies avec macOS.")))
                }
            }
            section.block {
                h2 { "Licence" }
                ul.group {
                    (self.tool(SOURCE, self.say("Source code", "Code source"), "GitHub",
                        self.say(
                            "Everything Ronde does can be read here. The licences of its libraries are inside the app.",
                            "Tout ce que fait Ronde peut se lire ici. Les licences de ses bibliothèques sont dans l'app.",
                        )))
                    (self.tool(LICENCE, self.say("Free software", "Logiciel libre"), "GPL-3.0",
                        self.say(
                            "Use it, study it, change it, share it. Any version you pass on must stay just as free.",
                            "Utilisez-le, étudiez-le, modifiez-le, partagez-le. Toute version transmise doit rester aussi libre.",
                        )))
                }
            }
            p.note.block {
                (self.say(
                    "Written in Rust. Your files never leave your Mac: only lists of threats come from the internet. Ronde comes with no warranty.",
                    "Écrit en Rust. Vos fichiers ne quittent jamais votre Mac : seules des listes de menaces viennent d'internet. Ronde est fournie sans aucune garantie.",
                ))
                br;
                "Version " (env!("CARGO_PKG_VERSION")) " · © 2026 Taha Mesbahi"
            }
        }
    }

    fn door(self, place: &str, picture: &'static str, name: &str, text: &str) -> Html {
        html! {
            li {
                a.row href={ "#" (place) } {
                    (tile(picture))
                    span.row-text { strong { (name) } span { (text) } }
                    (icon("chevron"))
                }
            }
        }
    }

    fn tool(self, address: &str, name: &str, author: &str, text: &str) -> Html {
        html! {
            li {
                a.row href=(address) {
                    span.row-text { strong { (name) } span { (text) } }
                    span.when { (author) }
                    (icon("outside"))
                }
            }
        }
    }
}

fn step(picture: &'static str, title: &str, text: &str) -> Html {
    html! {
        li.stop.stop-step { div { span.stop-mark { (icon(picture)) } strong { (title) } span.stop-detail { (text) } } }
    }
}
