//! The report: one HTML file that loads nothing and sends nothing.
//!
//! `maud` escapes every value placed in a page. `outside` also reveals invisible characters, and is
//! used for every text that may come from a file, a program or an AI.
pub mod about;
mod checks;
pub mod desk;
mod emblem;
mod findings;
pub mod help;
mod icons;
mod journal;
mod overview;
mod welcome;
pub mod why;
mod words;

pub use words::words;

use crate::round::{Area, Round, Verdict};
use crate::text::{Lang, Piece, pieces};
use base64::Engine;
use desk::Desk;
use emblem::emblem;
use icons::{icon, tile};
use maud::{DOCTYPE, Html, html};
use sha2::{Digest, Sha256};
use words::Words;

const STYLE: &str = include_str!("style.css");
const SCRIPT: &str = include_str!("client.js");

/// What every screen needs: the round, and the reader's language.
#[derive(Clone, Copy)]
struct Page<'a> {
    round: &'a Round,
    words: &'static Words,
    /// Only inside the app: a report is a page that does nothing.
    desk: Option<&'a Desk>,
}

/// Only this exact style and script may run. Nothing can be loaded, sent or embedded.
/// The app also shows the icons of your programs, which it draws itself.
fn policy(in_app: bool) -> String {
    let hash = |text: &str| base64::engine::general_purpose::STANDARD.encode(Sha256::digest(text));
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; base-uri 'none'; form-action 'none'{}",
        hash(STYLE),
        hash(SCRIPT),
        if in_app { "; img-src ronde:" } else { "" }
    )
}

/// The whole report. Both languages are inside; `first` is the one shown before the script runs.
pub fn render(round: &Round, first: Lang) -> String {
    let pages = Lang::ALL.map(|lang| (Page { round, words: words(lang), desk: None }, lang == first));
    document(&pages, first, None)
}

/// The page of the app, in one language, with its appearance: `auto`, `light` or `dark`.
pub fn render_app(round: &Round, desk: &Desk, lang: Lang, theme: &str) -> String {
    document(&[(Page { round, words: words(lang), desk: Some(desk) }, true)], lang, Some(theme))
}

/// The parts of the app's page that change while it is open, by the name of their place.
pub fn parts(round: &Round, desk: &Desk, lang: Lang) -> Vec<(&'static str, String)> {
    let page = Page { round, words: words(lang), desk: Some(desk) };
    page.parts().map(|(name, content)| (name, content.into_string())).to_vec()
}

fn document(pages: &[(Page, bool)], first: Lang, theme: Option<&str>) -> String {
    let markup = html! {
        (DOCTYPE)
        html lang=(first.code()) data-app[theme.is_some()] data-saved-theme=[theme] data-saved-lang=[theme.map(|_| first.code())] data-theme=[theme.filter(|theme| *theme != "auto")] {
            head {
                meta charset="utf-8";
                meta http-equiv="Content-Security-Policy" content=(policy(theme.is_some()));
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="referrer" content="no-referrer";
                meta name="color-scheme" content="light dark";
                title { (words(first).page_title) }
                style { (Html::from_already_escaped_const(STYLE)) }
            }
            body {
                (icons::sprite())
                @for (page, shown) in pages { (page.shell(*shown)) }
                script { (Html::from_already_escaped_const(SCRIPT)) }
            }
        }
    };
    markup.into_string()
}

/// Text that came from outside, with hidden characters made visible.
fn outside(text: &str) -> Html {
    html! {
        bdi {
            @for piece in pieces(text) {
                @match piece {
                    Piece::Plain(plain) => (plain),
                    Piece::Hidden(name) => span.hidden-char { (name) },
                }
            }
        }
    }
}

fn verdict_id(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Clear => "clear",
        Verdict::NotChecked => "not-checked",
        Verdict::Alert => "alert",
    }
}

fn verdict_sign(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Clear => "check",
        Verdict::NotChecked => "minus",
        Verdict::Alert => "alert",
    }
}

impl Page<'_> {
    fn parts(self) -> [(&'static str, Html); 11] {
        [
            ("round-button", self.round_button()),
            ("verdict", self.verdict()),
            ("live", self.live()),
            ("route", self.route()),
            ("newer", self.newer()),
            ("latest", self.latest()),
            ("journal", self.journal()),
            ("help", self.help()),
            ("network", self.network()),
            ("settings", self.settings()),
            ("choices", self.choices()),
        ]
    }

    /// Names a part the app draws again on its own. A report never changes, and holds each part twice.
    fn part(self, name: &'static str) -> Option<&'static str> {
        self.desk.map(|_| name)
    }

    /// Nothing is known yet: the app has just been opened.
    fn is_first(self) -> bool {
        self.desk.is_some() && self.round.checks.is_empty() && self.round.findings.is_empty()
    }

    /// Colours the page after the verdict.
    fn look(self) -> &'static str {
        if self.is_first() { "busy" } else { verdict_id(self.round.verdict()) }
    }

    /// Lets the page greet each finished round once, and stay still when it is only drawn again.
    fn round_mark(self) -> Option<i64> {
        (!self.round.checks.is_empty()).then(|| self.round.started_at.as_millisecond())
    }

    fn lang(self) -> Lang {
        self.words.lang
    }

    /// The top of a screen: the same icon as in the sidebar, its name, and what it answers.
    fn head(self, name: &'static str, title: &str, lead: &str) -> Html {
        html! {
            header.head {
                (tile(name))
                div { h1 { (title) } @if !lead.is_empty() { p.lead { (outside(lead)) } } }
            }
        }
    }

    /// Back to the screen that led here.
    fn up(self) -> Html {
        html! { @if self.desk.is_some() { a.up href="#about" { (icon("back")) (self.words.about) } } }
    }

    fn shell(self, shown: bool) -> Html {
        let (words, code) = (self.words, self.lang().code());
        // In the app, these screens are reached from “About Ronde”. A report has them in its sidebar.
        let within_about = self.part("about");
        html! {
            div.app lang=(code) data-lang=(code) data-title=(words.page_title)
                data-verdict=(self.look()) data-round=[self.round_mark()] hidden[!shown] {
                a.skip href="#overview" data-action="skip" { (words.skip) }
                (self.sidebar())
                button.scrim type="button" data-action="close-menu" aria-label=(words.close_menu) tabindex="-1" {}
                div.main {
                    header.toolbar data-drag {
                        button.tool type="button" data-action="menu" aria-expanded="false"
                            aria-controls={ (code) "-sidebar" } aria-label=(words.open_menu) { (icon("sidebar")) }
                        @if self.round.sample { p.sample { (words.sample) } }
                        @if self.desk.is_some() { span id="part-round-button" { (self.round_button()) } }
                        button.tool.tool-text type="button" popovertarget={ (code) "-display" } {
                            (icon("display")) span { (words.display) }
                        }
                    }
                    main tabindex="-1" {
                        section.view.view-overview data-view="overview" { (self.overview()) }
                        section.view.view-findings data-view="findings" { (self.findings()) }
                        section.view.view-engines data-view="engines" data-within=[within_about] { (self.up()) (self.engines()) }
                        section.view.view-ai-test data-view="ai-test" data-within=[within_about] { (self.up()) (self.ai_test()) }
                        @if let Some(desk) = self.desk {
                            @if desk.is_new { section.view.view-welcome data-view="welcome" { (self.welcome()) } }
                            section.view.view-network data-view="network" id="part-network" { (self.network()) }
                            section.view.view-journal data-view="journal" id="part-journal" { (self.journal()) }
                            section.view.view-help data-view="help" id="part-help" { (self.help()) }
                            section.view.view-settings data-view="settings" id="part-settings" { (self.settings()) }
                            section.view.view-why data-view="why" data-within=[within_about] { (self.up()) (self.why()) }
                            section.view.view-about data-view="about" { (self.about()) }
                        }
                    }
                }
                (self.display_menu())
            }
        }
    }

    fn sidebar(self) -> Html {
        let (round, words) = (self.round, self.words);
        let link = |href: &str, name: &'static str, label: &str, count: usize, missed: bool| {
            html! {
                li {
                    a.nav-link href=(href) data-nav=(href) {
                        (icon(name)) span { (label) }
                        @if count > 0 { span.nav-count { (count) } }
                        @if missed { span.nav-missed { (icon("missed")) span.sr { (words.not_checked) } } }
                    }
                }
            }
        };
        let area_link = |area: Area| {
            let count = round.findings.iter().filter(|finding| finding.area == area).count();
            let missed = count == 0 && !round.checks.is_empty() && !round.was_checked(Some(area));
            link(&format!("#findings/{}", area.id()), area.id(), words.area(area), count, missed)
        };
        html! {
            aside.sidebar data-drag id={ (words.lang.code()) "-sidebar" } {
                div.brand {
                    @if self.is_first() {
                        (emblem("busy", "keyhole", 0.0))
                    } @else {
                        (emblem(self.look(), verdict_sign(round.verdict()), 1.0))
                    }
                    div { strong { "Ronde" } span { (round.system) } }
                }
                nav aria-label=(words.nav) {
                    ul { (link("#overview", "watchman", words.overview, 0, false)) }
                    h2 { (words.findings) }
                    ul {
                        (link("#findings", "all", words.all_findings, round.findings.len(), false))
                        @for area in Area::ALL { (area_link(area)) }
                    }
                    @if let Some(desk) = self.desk {
                        h2 { (words.protection) }
                        ul {
                            (link("#network", "network", words.network, 0, false))
                            (link("#journal", "journal", words.journal, desk.isolated.len(), false))
                            (link("#help", "help", words.help, 0, false))
                        }
                        h2 { "Ronde" }
                        ul {
                            (link("#settings", "settings", words.settings, 0, false))
                            (link("#about", "info", words.about, 0, false))
                        }
                    } @else {
                        h2 { (words.how) }
                        ul {
                            (link("#engines", "engines", words.engines, 0, false))
                            (link("#ai-test", "ai", words.ai_test, 0, false))
                        }
                    }
                }
                @if !round.checks.is_empty() {
                    p.round-time { (words.round_of(round.started_at)) br; (words.took(round.duration)) }
                }
            }
        }
    }

    fn display_menu(self) -> Html {
        let (words, code) = (self.words, self.lang().code());
        let choices = |group: &str, title: &str, options: [(&str, &str); 3]| {
            html! {
                fieldset {
                    legend { (title) }
                    @for (value, label) in options {
                        label.menu-item {
                            input type="radio" name={ (code) "-" (group) } value=(value) data-setting=(group) checked[value == "auto"];
                            (icon("check")) span { (label) }
                        }
                    }
                }
            }
        };
        html! {
            div.menu id={ (code) "-display" } popover {
                (choices("theme", words.appearance, [("auto", words.automatic), ("light", words.light), ("dark", words.dark)]))
                (choices("lang", words.language, [("auto", words.automatic), ("en", "English"), ("fr", "Français")]))
            }
        }
    }
}
