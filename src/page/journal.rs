//! What the live watch stopped, noticed or put away: files that wait for a decision, then each day.
use super::desk::Desk;
use super::overview::severity_icon;
use super::{Page, icon, outside};
use crate::checks::shown;
use crate::incident::Incident;
use crate::quarantine::Isolated;
use crate::round::{Finding, Severity};
use crate::text::{Both, both};
use jiff::Timestamp;
use maud::{Html, html};
use std::cmp::Reverse;

/// Lines on the overview. The journal has them all.
const LATEST: usize = 4;

/// One event, in two lines.
struct Entry {
    at: Timestamp,
    /// Keeps the line apart from the others when the page is drawn again.
    keep: String,
    severity: Severity,
    title: Both,
    summary: Both,
}

impl Entry {
    fn of_incident(incident: &Incident, finding: &Finding) -> Entry {
        Entry {
            at: incident.last(),
            keep: incident.at.to_string(),
            severity: finding.severity,
            title: finding.title.clone(),
            summary: finding.summary.clone(),
        }
    }

    fn of_file(file: &Isolated) -> Entry {
        Entry {
            at: file.at,
            keep: format!("file {}", file.id),
            severity: Severity::Urgent,
            title: both("A dangerous file was put in quarantine", "Un fichier dangereux a été mis en quarantaine"),
            summary: Both::same(name_of(file)),
        }
    }
}

fn name_of(file: &Isolated) -> String {
    file.original.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// Newest first.
fn incidents(desk: &Desk) -> Vec<(Entry, &Incident, Finding)> {
    let entries = desk.journal.iter().map(|incident| {
        let finding = incident.finding(&desk.home);
        (Entry::of_incident(incident, &finding), incident, finding)
    });
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|(entry, ..)| Reverse(entry.at));
    entries
}

impl Page<'_> {
    pub fn journal(self) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let incidents = incidents(desk);
        html! {
            (self.head("journal", self.words.journal, self.say(
                "What Ronde stopped, put away or noticed. This page never leaves your Mac.",
                "Ce que Ronde a arrêté, écarté ou remarqué. Cette page ne quitte jamais votre Mac.",
            )))
            @if !desk.isolated.is_empty() {
                section.block data-keep="quarantine" { (self.quarantine(desk)) }
            } @else if incidents.is_empty() {
                div.empty data-keep="empty" {
                    (icon("journal"))
                    h2 { (self.say("Nothing to tell", "Rien à raconter")) }
                    p { (self.say(
                        "The live watch had nothing to stop yet. That is good news. Dangerous files would wait here, unable to be opened.",
                        "La surveillance n'a encore rien eu à arrêter. C'est bon signe. Les fichiers dangereux attendraient ici, sans pouvoir être ouverts.",
                    )) }
                }
            }
            @for day in incidents.chunk_by(|(one, ..), (other, ..)| self.words.day(one.at) == self.words.day(other.at)) {
                @let date = self.words.day(day[0].0.at);
                section.block data-keep=(date) {
                    h2 { (date) }
                    ul.group {
                        @for (entry, incident, finding) in day {
                            li data-keep=(entry.keep) { (self.incident(entry, incident, finding)) }
                        }
                    }
                }
            }
        }
    }

    /// Files that can neither be opened nor started, until their owner decides.
    fn quarantine(self, desk: &Desk) -> Html {
        html! {
            h2 { (self.say("In quarantine", "En quarantaine")) }
            ul.group {
                @for file in desk.isolated.iter().rev() {
                    li.row.row-top data-keep=(file.id) {
                        span.severity.severity-urgent { (icon("urgent")) }
                        span.row-text {
                            strong { (outside(&name_of(file))) }
                            span { (outside(&file.threat)) " · " (self.ago(file.at)) }
                            span { code { (outside(&shown(&file.original, &desk.home))) } }
                        }
                        span.row-actions {
                            button.button type="button" data-do="restore" data-id=(file.id) { (self.say("Give back…", "Reprendre…")) }
                            button.button.button-danger type="button" data-do="delete" data-id=(file.id) { (self.say("Delete…", "Supprimer…")) }
                        }
                    }
                }
            }
            p.note {
                (self.say(
                    "They can neither be opened nor started here. Nothing is deleted unless you ask.",
                    "Ils ne peuvent être ni ouverts ni lancés ici. Rien n'est supprimé sans votre accord.",
                ))
            }
        }
    }

    /// The last lines, for the overview.
    pub fn latest(self) -> Html {
        let Some(desk) = self.desk else { return html! {} };
        let mut entries: Vec<Entry> = incidents(desk).into_iter().map(|(entry, ..)| entry).collect();
        entries.extend(desk.isolated.iter().map(Entry::of_file));
        entries.sort_by_key(|entry| Reverse(entry.at));
        html! {
            section.block {
                h2.title-link {
                    (self.say("Recent activity", "Activité récente"))
                    @if entries.len() > LATEST { a href="#journal" { (self.say("See all", "Tout voir")) } }
                }
                @if entries.is_empty() {
                    p.quiet { (self.say("The live watch had nothing to stop yet.", "La surveillance n'a encore rien eu à arrêter.")) }
                } @else {
                    ul.group {
                        @for entry in entries.iter().take(LATEST) {
                            li data-keep=(entry.keep) {
                                a.row href="#journal" { (self.line(entry)) span.when { (self.ago(entry.at)) } }
                            }
                        }
                    }
                }
            }
        }
    }

    fn line(self, entry: &Entry) -> Html {
        let sign = severity_icon(entry.severity);
        html! {
            span class={ "severity severity-" (sign) } {
                (icon(sign)) span.sr { (self.words.severity(entry.severity)) }
            }
            span.row-text {
                strong { (outside(entry.title.get(self.lang()))) }
                span { (outside(entry.summary.get(self.lang()))) }
            }
        }
    }

    fn incident(self, entry: &Entry, incident: &Incident, finding: &Finding) -> Html {
        let lang = self.lang();
        let (look, sign, outcome) = match (incident.still_paused().is_empty(), incident.settled) {
            (false, _) => ("off", "review", self.say("Paused, your choice", "En pause, à vous")),
            (true, true) => ("on", "done", self.say("Dealt with", "Réglé")),
            (true, false) => ("unknown", "info", self.say("Noticed", "Remarqué")),
        };
        html! {
            details.contact name="journal" {
                summary.row {
                    (self.line(entry))
                    span class={ "state state-" (look) } { (icon(sign)) (outcome) }
                    span.when { (self.words.hour(entry.at)) }
                    (icon("chevron"))
                }
                div.contact-more.story {
                    p { (finding.meaning.get(lang)) }
                    dl {
                        @for item in &finding.evidence {
                            div { dt { (item.label.get(lang)) } dd { code { (outside(item.value.get(lang))) } } }
                        }
                    }
                }
            }
        }
    }
}
