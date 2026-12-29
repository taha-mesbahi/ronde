//! What the app shows besides the last round: the live watch, connections, quarantine and settings.
//!
//! Every button carries a word and a number. The app looks the number up in its own lists: the page
//! can never name a file or a program by itself.
use super::about::LULU;
use super::{Page, icon, outside, tile};
use crate::checks::shown;
use crate::filter::Filter;
use crate::incident::Incident;
use crate::lists::Update;
use crate::quarantine::Isolated;
use crate::round::{Action, Finding, Pane};
use crate::text::{Both, both};
use crate::version;
use jiff::Timestamp;
use maud::{Html, html};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Watch {
    #[default]
    Off,
    /// Reading what was already there.
    Starting,
    On,
    Trouble,
}

/// How well a program that uses the network is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    Unknown,
    Known,
    Apple,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    pub id: String,
    pub program: PathBuf,
    pub name: String,
    /// Its folder, when another program of the list has the same name.
    pub place: Option<PathBuf>,
    pub author: Both,
    pub trust: Trust,
    pub remotes: Vec<String>,
    pub is_active: bool,
    pub is_blocked: bool,
    pub last: Option<Timestamp>,
}

/// Choices of the owner. Each one is a switch in the settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    pub watch: bool,
    pub login: bool,
    pub pause: bool,
    pub isolate: bool,
    pub copies: bool,
    pub lists: bool,
    pub sites: bool,
    pub updates: bool,
    pub traps: bool,
}

#[derive(Clone, Debug)]
pub struct Desk {
    pub watch: Watch,
    /// Checks of the running round that are finished.
    pub progress: Option<Vec<&'static str>>,
    pub judged: usize,
    pub signatures: usize,
    /// Folders macOS does not let Ronde read.
    pub refused: Vec<PathBuf>,
    pub contacts: Vec<Contact>,
    pub isolated: Vec<Isolated>,
    pub journal: Vec<Incident>,
    pub switches: Switches,
    /// The last search for new malware lists. `None` without ClamAV.
    pub lists: Option<Update>,
    /// The same for the list of dangerous sites, and how many it holds.
    pub sites: Update,
    pub known_sites: usize,
    /// The last search for a newer Ronde, and its number if there is one.
    pub search: Update,
    pub newer: Option<String>,
    /// Traps that are set now.
    pub traps: usize,
    pub filter: Filter,
    /// The first opening: the welcome is shown, and nothing runs until it ends.
    pub is_new: bool,
    /// macOS only looks after apps that sit in an Applications folder.
    pub is_in_place: bool,
    pub home: PathBuf,
    /// Changes with each round, so that a button of an older page does nothing.
    pub edition: u64,
}

impl<'a> Page<'a> {
    pub(super) fn say(self, en: &'static str, fr: &'static str) -> &'static str {
        match self.lang() {
            crate::text::Lang::En => en,
            crate::text::Lang::Fr => fr,
        }
    }

    fn home(self) -> &'a Path {
        self.desk.map_or(Path::new("/"), |desk| &desk.home)
    }

    fn number(self, n: usize) -> String {
        let both = crate::checks::counted(n, ("", ""), ("", ""));
        both.get(self.lang()).trim().to_owned()
    }

    pub(super) fn ago(self, time: Timestamp) -> String {
        let minutes = (Timestamp::now().as_second() - time.as_second()).max(0) / 60;
        let (en, fr) = match minutes {
            0 => ("just now".to_owned(), "à l'instant".to_owned()),
            1..60 => (format!("{minutes} min ago"), format!("il y a {minutes} min")),
            60..1440 => (format!("{} h ago", minutes / 60), format!("il y a {} h", minutes / 60)),
            _ => (self.words.day(time), format!("le {}", self.words.day(time))),
        };
        both(en, fr).get(self.lang()).to_owned()
    }

    pub(super) fn switch_button(self, name: &str, label: &str, on: bool) -> Html {
        html! {
            button.switch type="button" role="switch" aria-checked=(on) aria-label=(label)
                data-do="set" data-id=(name) data-on=(!on) { span {} }
        }
    }

    /// The live watch in one line: is it on, what did it do, and what needs its owner.
    pub fn live(self) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let (state, title, text) = match desk.watch {
            Watch::On => (
                "on",
                self.say("Live watch is on", "Surveillance en direct active"),
                self.say(
                    "Each program is judged as soon as it starts.",
                    "Chaque programme est jugé dès son lancement.",
                ),
            ),
            Watch::Starting => (
                "starting",
                self.say("Live watch is on", "Surveillance en direct active"),
                self.say(
                    "It is reading the files that arrived while it was off.",
                    "Elle relit les fichiers arrivés pendant son absence.",
                ),
            ),
            Watch::Off => (
                "off",
                self.say("Live watch is off", "Surveillance en direct arrêtée"),
                self.say(
                    "Nothing would stop ransomware or a thief.",
                    "Rien n'arrêterait un rançongiciel ou un voleur.",
                ),
            ),
            Watch::Trouble => (
                "off",
                self.say("The live watch had a problem", "La surveillance a eu un problème"),
                self.say("It starts again by itself in a moment.", "Elle repart toute seule dans un instant."),
            ),
        };
        let active = desk.contacts.iter().filter(|contact| contact.is_active).count();
        html! {
            div class={ "live live-" (state) } {
                span.pulse aria-hidden="true" {}
                div.live-text { strong { (title) } span { (text) } }
                (self.switch_button("watch", self.say("Live watch", "Surveillance en direct"), desk.switches.watch))
            }
            @if !desk.refused.is_empty() {
                div.live-need {
                    span.severity.severity-review { (icon("missed")) }
                    p {
                        (self.say("macOS does not let Ronde read: ", "macOS empêche Ronde de lire\u{A0}: "))
                        (outside(&desk.refused.iter().map(|path| shown(path, &desk.home)).collect::<Vec<_>>().join(", ")))
                    }
                    button.button type="button" data-do="pane" data-id="access" { (self.say("Allow…", "Autoriser…")) }
                }
            }
            ul.facts {
                li { strong { (self.number(desk.judged)) } span { (self.say("programs judged", "programmes jugés")) } }
                li { a href="#network" { strong { (self.number(active)) } span { (self.say("programs online now", "programmes en ligne")) } } }
                li { a href="#journal" { strong { (self.number(desk.isolated.len())) } span { (self.say("files in quarantine", "fichiers en quarantaine")) } } }
                @if desk.signatures > 0 {
                    li { strong { (self.number(desk.signatures)) } span { (self.say("malware descriptions", "menaces connues")) } }
                }
            }
        }
    }

    pub fn round_button(self) -> Html {
        let is_running = self.desk.is_some_and(|desk| desk.progress.is_some());
        html! {
            button.button.button-main type="button" data-do="round" disabled[is_running] {
                (icon("round"))
                (if is_running { self.say("Round in progress", "Ronde en cours") } else { self.say("Run a round", "Lancer une ronde") })
            }
        }
    }

    /// Buttons for what Ronde can do about a finding. Only the app has them.
    pub fn finding_actions(self, place: usize, finding: &Finding) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let label = |action: &Action| match action {
            Action::Trust(_) => ("", self.say("Trust it", "Faire confiance")),
            Action::Open(_) => ("button-main", self.say("Open settings", "Ouvrir les réglages")),
            Action::StartWatch => ("button-main", self.say("Turn the watch on", "Activer la surveillance")),
            Action::Release(_) => ("", self.say("Let it continue", "Laisser continuer")),
            Action::End(_) => ("button-danger", self.say("End it for good…", "Arrêter pour de bon…")),
            Action::Settle(_) => ("", self.say("Dealt with", "C'est réglé")),
            Action::Isolate(..) => ("button-danger", self.say("Put in quarantine", "Mettre en quarantaine")),
            Action::Block(_) => ("button-danger", self.say("Block…", "Bloquer…")),
            Action::ShowQuarantine => ("button-main", self.say("See the quarantine", "Voir la quarantaine")),
            Action::ShowHelp => ("", self.say("What should I do?", "Que dois-je faire ?")),
        };
        html! {
            @if !finding.actions.is_empty() {
                p.actions {
                    @for (index, action) in finding.actions.iter().enumerate() {
                        button class={ "button " (label(action).0) } type="button" data-do="act"
                            data-id={ (desk.edition) "." (place) "." (index) } { (label(action).1) }
                    }
                }
            }
        }
    }

    pub fn network(self) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let of = |wanted: fn(&&Contact) -> bool| desk.contacts.iter().filter(wanted).collect::<Vec<_>>();
        let blocked = of(|contact| contact.is_blocked);
        let unknown = of(|contact| !contact.is_blocked && contact.trust == Trust::Unknown);
        let known = of(|contact| !contact.is_blocked && contact.trust == Trust::Known);
        let apple = of(|contact| !contact.is_blocked && contact.trust == Trust::Apple);
        html! {
            (self.head("network", self.words.network, self.words.network_question))
            p.lead {
                (self.say(
                    "Every program that sends data out, and the addresses it writes to. Ronde never reads what is sent.",
                    "Chaque programme qui envoie des données, et les adresses qu'il contacte. Ronde ne lit jamais ce qui est envoyé.",
                ))
            }
            (self.filter(desk.filter))
            @if desk.contacts.is_empty() {
                div.empty {
                    (icon("network"))
                    h2 { (self.say("Nothing seen yet", "Rien vu pour l'instant")) }
                    p { (self.say("Turn the live watch on to follow connections.", "Activez la surveillance en direct pour suivre les connexions.")) }
                }
            }
            (self.contacts(self.say("Blocked by you", "Bloqués par vous"), &blocked))
            (self.contacts(self.say("Without a known author", "Sans auteur connu"), &unknown))
            (self.contacts(self.say("Known developers", "Développeurs connus"), &known))
            @if !apple.is_empty() {
                details.fold {
                    summary { (icon("chevron")) (self.say("Programs of macOS", "Programmes de macOS")) span.nav-count { (apple.len()) } }
                    (self.contacts("", &apple))
                }
            }
            aside.about {
                (icon("info"))
                p {
                    (self.say(
                        "“Block” pauses the whole program each time it starts. The filter can refuse a single connection instead.",
                        "« Bloquer » met en pause tout le programme à chaque démarrage. Le filtre, lui, peut refuser une seule connexion.",
                    ))
                }
            }
        }
    }

    /// The filter that comes inside Ronde.app. Only its owner can turn it on, with the agreement of macOS.
    fn filter(self, filter: Filter) -> Html {
        let (look, title, text, button) = match filter {
            Filter::Missing => return html! {},
            Filter::Off => (
                "idle",
                self.say("The connection filter is off", "Filtre de connexions désactivé"),
                self.say(
                    "Turned on, it asks you before a new program uses the internet.",
                    "Activé, il vous demande avant qu'un nouveau programme utilise internet.",
                ),
                Some(("button button-main", "filter", "open", self.say("Turn on…", "Activer…"))),
            ),
            Filter::Waiting => (
                "starting",
                self.say("The filter waits for your agreement", "Le filtre attend votre accord"),
                self.say(
                    "In System Settings, under Endpoint Security Extensions, turn on LuLu. Then click Allow.",
                    "Dans Réglages Système, sous Extensions de sécurité de point de terminaison, activez LuLu. Cliquez ensuite sur Autoriser.",
                ),
                Some(("button button-main", "pane", "filters", self.say("Settings…", "Réglages…"))),
            ),
            Filter::Unfinished => (
                "starting",
                self.say("The filter lets everything through", "Le filtre laisse tout passer"),
                self.say(
                    "One step left: go through LuLu's first window, down to “Done”.",
                    "Dernière étape\u{A0}: suivez la fenêtre d'accueil de LuLu jusqu'au bout.",
                ),
                Some(("button button-main", "filter", "open", self.say("Finish…", "Terminer…"))),
            ),
            Filter::Paused => (
                "idle",
                self.say("The connection filter is paused", "Filtre de connexions en pause"),
                self.say(
                    "It lets everything through. Turn it on again from LuLu's menu, at the top of the screen.",
                    "Il laisse tout passer. Réactivez-le depuis le menu de LuLu, en haut de l'écran.",
                ),
                Some(("button", "filter", "open", self.say("Open LuLu…", "Ouvrir LuLu…"))),
            ),
            Filter::On => (
                "on",
                self.say("The connection filter is on", "Filtre de connexions actif"),
                self.say(
                    "It asks you before a new program uses the internet.",
                    "Il vous demande avant qu'un nouveau programme utilise internet.",
                ),
                Some(("button", "filter", "open", self.say("Rules…", "Règles…"))),
            ),
            Filter::Other => (
                "on",
                self.say("Another filter is on", "Un autre filtre est actif"),
                self.say("Ronde leaves it alone.", "Ronde ne le remplace pas."),
                None,
            ),
        };
        html! {
            section.watch-panel {
                div class={ "live live-" (look) } {
                    span.pulse aria-hidden="true" {}
                    div.live-text {
                        strong { (title) }
                        span { (text) }
                        @if button.is_some() {
                            small {
                                (self.say("Engine: ", "Moteur\u{A0}: "))
                                a href=(LULU) { "LuLu" }
                                (self.say(" by Objective-See, free and open source", ", d'Objective-See, libre et gratuit"))
                            }
                        }
                    }
                    @if let Some((class, order, id, label)) = button {
                        button class=(class) type="button" data-do=(order) data-id=(id) { (label) }
                    }
                }
            }
        }
    }

    fn contacts(self, title: &str, contacts: &[&Contact]) -> Html {
        html! {
            @if !contacts.is_empty() {
                section.block data-keep=(title) {
                    @if !title.is_empty() { h2 { (title) } }
                    ul.group {
                        @for contact in contacts { li data-keep=(contact.id) { (self.contact(contact)) } }
                    }
                }
            }
        }
    }

    fn contact(self, contact: &Contact) -> Html {
        let state = match (contact.is_blocked, contact.is_active, contact.last) {
            (true, ..) => self.say("Blocked", "Bloqué").to_owned(),
            (_, true, _) => self.say("Online", "En ligne").to_owned(),
            (_, _, Some(last)) => self.ago(last),
            _ => String::new(),
        };
        html! {
            details.contact name="contact" {
                summary.row {
                    img.app-icon src={ "ronde://localhost/icon/" (contact.id) } alt="" width="32" height="32";
                    span.row-text {
                        strong { (outside(&contact.name)) }
                        span {
                            (outside(contact.author.get(self.lang())))
                            @if let Some(place) = &contact.place { " · " (outside(&shown(place, self.home()))) }
                        }
                    }
                    span class={ "when" @if contact.is_active && !contact.is_blocked { " is-online" } } { (state) }
                    (icon("chevron"))
                }
                div.contact-more {
                    p { code { (outside(&shown(&contact.program, self.home()))) } }
                    @if !contact.remotes.is_empty() {
                        ul.remotes { @for remote in &contact.remotes { li { code { (remote) } } } }
                    }
                    p.actions {
                        @if contact.is_blocked {
                            button.button type="button" data-do="unblock" data-id=(contact.id) { (self.say("Unblock", "Débloquer")) }
                        } @else if contact.trust != Trust::Apple {
                            button.button.button-danger type="button" data-do="block" data-id=(contact.id) { (self.say("Block…", "Bloquer…")) }
                        }
                    }
                }
            }
        }
    }

    pub fn settings(self) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let on = desk.switches;
        let row = |icon: &'static str, name: &str, label: &'static str, text: &str, value: bool| {
            html! {
                li.row {
                    (tile(icon))
                    span.row-text { strong { (label) } span { (text) } }
                    (self.switch_button(name, label, value))
                }
            }
        };
        html! {
            (self.head("settings", self.words.settings, ""))
            section.block {
                h2 { (self.say("Protection", "Protection")) }
                ul.group {
                    (row("watchman", "watch", self.say("Live watch", "Surveillance en direct"),
                        self.say("Judges programs, files and connections all day.", "Juge les programmes, les fichiers et les connexions toute la journée."), on.watch))
                    (row("pause", "pause", self.say("Pause dangerous programs", "Mettre en pause les programmes dangereux"),
                        self.say("Otherwise Ronde only warns you.", "Sinon, Ronde vous prévient seulement."), on.pause))
                    (row("quarantine", "isolate", self.say("Put dangerous files in quarantine", "Mettre les fichiers dangereux en quarantaine"),
                        self.say("Malware and adware are moved as soon as they arrive. You can take them back.", "Les logiciels malveillants et publiciels sont écartés dès leur arrivée. Vous pouvez les reprendre."), on.isolate))
                    (row("traps", "traps", self.say("Set traps for thieves and ransomware", "Poser des pièges à voleurs et à rançongiciels"),
                        &self.traps_text(), on.traps))
                    (row("copies", "copies", self.say("Keep safe copies of documents", "Garder des copies saines des documents"),
                        self.say("Gives them back after ransomware. Uses disk space as documents change.", "Les rend après un rançongiciel. Utilise de l'espace disque quand les documents changent."), on.copies))
                }
            }
            section.block {
                h2 { (self.say("Malware lists", "Listes de menaces")) }
                ul.group {
                    li.row {
                        (tile("engines"))
                        span.row-text {
                            strong { (self.say("Apple's rules", "Les règles d'Apple")) }
                            span { (self.say("macOS updates them by itself, unless its security updates are turned off.", "macOS les met à jour tout seul, sauf si ses mises à jour de sécurité sont coupées.")) }
                        }
                    }
                    (self.clamav(desk))
                    (self.sites(desk))
                }
            }
            section.block {
                h2 { (self.say("On this Mac", "Sur ce Mac")) }
                ul.group {
                    (row("login", "login", self.say("Open with your Mac", "Ouvrir avec votre Mac"),
                        self.say("In the menu bar, without a window. macOS starts it again after a crash.", "Dans la barre des menus, sans fenêtre. macOS la relance après un plantage."), on.login))
                    (self.updates(desk))
                    li.row {
                        (tile("access"))
                        span.row-text {
                            strong { (self.say("Full disk access", "Accès complet au disque")) }
                            span { (self.say("Lets Ronde read every folder it has to check.", "Permet à Ronde de lire tous les dossiers à vérifier.")) }
                        }
                        button.button type="button" data-do="pane" data-id="access" { (self.say("Open…", "Ouvrir…")) }
                    }
                }
            }
        }
    }

    /// The welcome describes the traps before any is set.
    pub(super) fn traps_text(self) -> String {
        let text = self.say(
            "Empty drawers, under the name of wallets and browsers you do not have, and small hidden documents among yours. Whatever opens a drawer is paused at once, and the alarm goes off when one of these documents gets encrypted.",
            "Des tiroirs vides, au nom de portefeuilles et de navigateurs que vous n'avez pas, et de petits documents cachés parmi les vôtres. Le programme qui ouvre un tiroir est aussitôt mis en pause, et l'alerte part dès que l'un de ces documents est chiffré.",
        );
        match self.desk.map_or(0, |desk| desk.traps) {
            0 => text.to_owned(),
            set => format!(
                "{text} {}",
                both(format!("{set} drawers set now."), format!("{set} tiroirs posés en ce moment.")).get(self.lang())
            ),
        }
    }

    /// One list that comes from the internet, and when it last did.
    fn list(
        self,
        (name, picture): (&str, &'static str),
        on: bool,
        update: &Update,
        title: &'static str,
        text: &Both,
    ) -> Html {
        let last = update.done.map(|done| self.ago(done));
        let state = match (on, &update.problem, last) {
            (false, ..) => {
                self.say("Turned off: Ronde no longer looks.", "Éteint\u{A0}: Ronde ne cherche plus.").to_owned()
            }
            (_, Some(_), _) => self
                .say(
                    "The last try failed. Ronde tries again every half hour.",
                    "Le dernier essai a échoué. Ronde réessaie toutes les demi-heures.",
                )
                .to_owned(),
            (_, None, Some(last)) => both(format!("Up to date, checked {last}."), format!("À jour, vérifié {last}."))
                .get(self.lang())
                .to_owned(),
            (_, None, None) => {
                self.say("The first search is about to start.", "La première recherche va commencer.").to_owned()
            }
        };
        html! {
            li.row {
                (tile(picture))
                span.row-text {
                    strong { (title) }
                    span { (text.get(self.lang())) " " (state) }
                    @if let (true, Some(problem)) = (on, &update.problem) { span { code { (outside(problem)) } } }
                }
                (self.switch_button(name, title, on))
            }
        }
    }

    /// The public list of dangerous sites. It comes whole, so nobody learns what this Mac looks for in it.
    fn sites(self, desk: &Desk) -> Html {
        let title = self.say("Recognise dangerous sites", "Reconnaître les sites dangereux");
        let count = |words: &str| match desk.known_sites {
            0 => String::new(),
            known => format!(" {} {words}.", self.number(known)),
        };
        let text = both(
            format!(
                "Compares where your downloads come from with HaGeZi's free list, on this Mac.{}",
                count("sites and servers known")
            ),
            format!(
                "Compare l'origine de vos téléchargements avec la liste libre de HaGeZi, sur ce Mac.{}",
                count("sites et serveurs connus")
            ),
        );
        self.list(("sites", "sites"), desk.switches.sites, &desk.sites, title, &text)
    }

    /// Ronde only reads the number of its newest version. Its owner downloads it.
    fn updates(self, desk: &Desk) -> Html {
        let title = self.say("Tell me about new versions", "Me prévenir des nouvelles versions");
        let text = both(
            "Once a day, Ronde reads its latest version number at GitHub. It downloads nothing by itself.",
            "Une fois par jour, Ronde lit son dernier numéro de version chez GitHub. Elle ne télécharge rien toute seule.",
        );
        self.list(("updates", "download"), desk.switches.updates, &desk.search, title, &text)
    }

    /// A newer Ronde, for whoever opens the app.
    pub fn newer(self) -> Html {
        let Some(newer) = self.desk.and_then(|desk| desk.newer.as_deref()) else { return html! {} };
        let title = both(format!("Ronde {newer} is available"), format!("Ronde {newer} est disponible"));
        html! {
            div.group.newer {
                div.row {
                    (tile("download"))
                    span.row-text {
                        strong { (title.get(self.lang())) }
                        span { (self.say("Download it and drag it to Applications. Your settings and your journal stay.",
                            "Téléchargez-la et glissez-la dans Applications. Vos réglages et votre journal restent.")) }
                    }
                    a.button.button-main href=(version::PAGE) { (self.say("Download", "Télécharger")) (icon("outside")) }
                }
            }
        }
    }

    /// Are ClamAV's lists here, and are they the newest ones?
    fn clamav(self, desk: &Desk) -> Html {
        let title = self.say("Keep ClamAV's lists up to date", "Tenir à jour les listes de ClamAV");
        let Some(update) = &desk.lists else {
            return html! {
                li.row {
                    (tile("search"))
                    span.row-text {
                        strong { (self.say("Add ClamAV's free lists", "Ajouter les listes gratuites de ClamAV")) }
                        span {
                            (self.say(
                                "Hundreds of thousands more malware descriptions. With Homebrew, type this in the Terminal, and Ronde does the rest: ",
                                "Des centaines de milliers de menaces connues en plus. Avec Homebrew, tapez ceci dans le Terminal, et Ronde fait le reste\u{A0}: ",
                            ))
                            code { "brew install clamav" }
                        }
                    }
                }
            };
        };
        let text = both(
            "Every four hours, ClamAV's own updater asks its servers.",
            "Toutes les quatre heures, l'outil de ClamAV interroge ses serveurs.",
        );
        self.list(("lists", "search"), desk.switches.lists, update, title, &text)
    }

    pub fn pane_button(self, pane: Option<Pane>) -> Html {
        html! {
            @if let (Some(pane), Some(_)) = (pane, self.desk) {
                button.button.button-small type="button" data-do="pane" data-id=(pane.name()) { (self.say("Open…", "Ouvrir…")) }
            }
        }
    }
}
