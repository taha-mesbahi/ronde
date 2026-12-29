//! The first opening: four short steps, and the watchman's lamp walks along with the reader.
//!
//! Nothing starts before the last button. macOS then asks for access to folders, and the reader knows why.
use super::emblem::emblem;
use super::icons::tile;
use super::{Page, icon};
use crate::round::Area;
use maud::{Html, html};

const STEPS: usize = 4;

impl Page<'_> {
    pub fn welcome(self) -> Html {
        html! {
            div.welcome-round aria-hidden="true" { (emblem("busy", "keyhole", 0.0)) }
            (self.step(1, self.say("Hello. Ronde watches over your Mac.", "Bonjour. Ronde veille sur votre Mac."), html! {
                p.welcome-lead {
                    (self.say(
                        "A “ronde” is the walk a night watchman takes, lamp in hand, to check that every door is shut. This one does it for your Mac.",
                        "Une ronde, c'est le tour que fait un veilleur de nuit, lampe à la main, pour vérifier que chaque porte est fermée. Celle-ci la fait pour votre Mac.",
                    ))
                }
                ul.promises {
                    li { (icon("check")) (self.say("Your files never leave your Mac.", "Vos fichiers ne quittent jamais votre Mac.")) }
                    li { (icon("check")) (self.say("Nothing is deleted without your agreement.", "Rien n'est supprimé sans votre accord.")) }
                    li { (icon("check")) (self.say("It is free, and its code is open to all.", "C'est gratuit, et son code est ouvert à tous.")) }
                }
            }))
            (self.step(2, self.say("A Mac needs protection too", "Un Mac aussi a besoin de protection"), self.facts()))
            (self.step(3, self.say("What Ronde looks at", "Ce que Ronde surveille"), self.watched()))
            (self.step(4, self.say("Your choices", "Vos choix"), html! { div id="part-choices" { (self.choices()) } }))
        }
    }

    fn step(self, number: usize, title: &str, content: Html) -> Html {
        let place = |number: usize| format!("#welcome/{number}");
        html! {
            section.step data-step=(number) hidden[number > 1] aria-labelledby={ "welcome-" (number) } {
                h1 id={ "welcome-" (number) } tabindex="-1" { (title) }
                (content)
                footer.step-end {
                    span.step-count { (number) (self.say(" of ", " sur ")) (STEPS) }
                    @if number > 1 { a.button href=(place(number - 1)) { (self.say("Back", "Retour")) } }
                    @if number < STEPS {
                        a.button.button-lamp href=(place(number + 1)) { (self.say("Continue", "Continuer")) }
                    } @else {
                        button.button.button-lamp type="button" data-do="start" { (self.say("Start the first round", "Lancer la première ronde")) }
                    }
                }
            }
        }
    }

    /// The same names, icons and questions as everywhere else in the app.
    fn watched(self) -> Html {
        let words = self.words;
        let item = |name: &'static str, title: &str, text: &str| {
            html! { li { (tile(name)) div { strong { (title) } span { (text) } } } }
        };
        html! {
            ul.watched {
                @for area in Area::ALL { (item(area.id(), words.area(area), words.question(area))) }
                (item("network", words.network, words.network_question))
                (item("watchman", self.say("Live watch", "Surveillance en direct"),
                    self.say("And between two rounds, who keeps an eye open?", "Et entre deux rondes, qui garde un œil ouvert\u{A0}?")))
            }
        }
    }

    pub fn choices(self) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let choice = |icon: &'static str, name: &str, label: &'static str, text: &str, on: bool| {
            html! {
                li {
                    (tile(icon)) div { strong { (label) } span { (text) } }
                    (self.switch_button(name, label, on))
                }
            }
        };
        html! {
            ul.watched.choices {
                (choice("login", "login", self.say("Open with your Mac", "Ouvrir avec votre Mac"),
                    self.say("In the menu bar, without a window. A watchman who is absent protects nothing.",
                        "Dans la barre des menus, sans fenêtre. Un veilleur absent ne protège rien."), desk.switches.login))
                (choice("copies", "copies", self.say("Keep safe copies of documents", "Garder des copies saines des documents"),
                    self.say("Gives them back after ransomware. Uses disk space as documents change.",
                        "Les rend après un rançongiciel. Utilise de l'espace disque quand les documents changent."), desk.switches.copies))
                (choice("traps", "traps", self.say("Set traps for thieves and ransomware", "Poser des pièges à voleurs et à rançongiciels"),
                    &self.traps_text(), desk.switches.traps))
            }
            @if !desk.is_in_place {
                p.welcome-note {
                    (icon("review"))
                    (self.say(
                        "Ronde is not in your Applications folder yet. Quit, drag it there, and open it again.",
                        "Ronde n'est pas encore dans votre dossier Applications. Quittez-la, glissez-la dedans, puis rouvrez-la.",
                    ))
                }
            }
            p.welcome-note {
                (icon("access"))
                (self.say(
                    "macOS will now ask whether Ronde may read your folders. Answer “Allow”: it cannot check a folder it is not allowed to open.",
                    "macOS va demander si Ronde peut lire vos dossiers. Répondez «\u{A0}Autoriser\u{A0}»\u{A0}: elle ne peut pas vérifier un dossier fermé.",
                ))
            }
        }
    }
}
