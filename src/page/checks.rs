use super::icons::of_check;
use super::{Page, icon, outside, tile};
use crate::ai::KnownTrick;
use crate::checks::Job;
use crate::round::{Check, Status, Trick};
use crate::text::Both;
use maud::{Html, html};

impl Page<'_> {
    pub fn engines(self) -> Html {
        let (round, words) = (self.round, self.words);
        html! {
            (self.head("engines", words.engines, words.engines_lead))
            table.table {
                thead { tr { @for name in words.columns { th scope="col" { (name) } } } }
                tbody { @for check in &round.checks { (self.engine_row(check)) } }
            }
        }
    }

    fn engine_row(self, check: &Check) -> Html {
        let (words, lang) = (self.words, self.lang());
        let found = self.round.found_by(check.name);
        let (tone, name, result) = match (check.done(), found) {
            (false, _) => ("off", "missed", words.not_checked.to_owned()),
            (true, 0) => ("on", "done", words.nothing_found.to_owned()),
            (true, _) => ("found", "info", (words.found)(found)),
        };
        let or_dash = |text: &str| if text.is_empty() { "–".to_owned() } else { text.to_owned() };
        let date = check.rules_date.map(|date| words.day(date)).unwrap_or_default();
        let [_, engine, outcome, looked, updated, time] = words.columns;
        html! {
            tr {
                th scope="row" {
                    div.check-name { (tile(of_check(check.name))) div { (check.label.get(lang)) span { (Job::aim_of(check.name).get(lang)) } } }
                }
                td data-label=(engine) { div { (or_dash(&check.engine)) } }
                td data-label=(outcome) { div { span class={ "state state-" (tone) } { (icon(name)) (result) } } }
                td data-label=(looked) { div { (or_dash(check.looked.get(lang))) } }
                td data-label=(updated) { div { (or_dash(&date)) } }
                td data-label=(time) { div.nowrap { (words.duration(check.duration)) } }
            }
            @if let Status::Missed { reason, fix } = &check.status {
                tr.reason {
                    td colspan="6" { (fix.get(lang)) @if !reason.is_empty() { " " (words.reason) " " code { (outside(reason)) } } }
                }
            }
        }
    }

    pub fn ai_test(self) -> Html {
        let (round, words) = (self.round, self.words);
        let Some(test) = &round.ai_test else {
            return html! {
                div.empty { (icon("ai")) h1 { (words.ai_untested_title) } p { (words.ai_untested) } code { "ronde test-ai" } }
            };
        };
        let fooled = test.tricks.iter().map(|trick| trick.fooled).sum();
        let tries = test.tricks.iter().map(|trick| trick.tries).sum();
        let mut tricks: Vec<&Trick> = test.tricks.iter().collect();
        tricks.sort_by_key(|trick| std::cmp::Reverse(trick.fooled));
        html! {
            (self.head("ai", if fooled == 0 { words.ai_safe_title } else { words.ai_fooled_title }, &(words.ai_test_lead)(&test.model, fooled, tries)))
            p.lead.lead-safe { (icon("done")) (words.ai_test_safe) }
            table.table.table-tricks {
                thead { tr { @for name in [words.trick, words.tries, words.fooled] { th scope="col" { (name) } } } }
                tbody { @for trick in tricks { (self.trick_row(trick)) } }
            }
            p.legend {
                span.tries aria-hidden="true" { i.is-fooled {} } (words.fooled)
                span.tries aria-hidden="true" { i {} } (words.held)
                span.legend-date { (words.tested_on(test.ran_at)) }
            }
        }
    }

    /// One mark per try. Fooled tries differ by shape as well as colour, and the count is written beside them.
    fn trick_row(self, trick: &Trick) -> Html {
        let (words, lang) = (self.words, self.lang());
        let known = KnownTrick::find(&trick.id);
        let label = known.map_or_else(|| Both::same(&trick.id), KnownTrick::label);
        let example = known.map(KnownTrick::example).unwrap_or_default();
        let score = (words.fooled_of)(trick.fooled, trick.tries);
        html! {
            tr {
                th scope="row" { (outside(label.get(lang))) span { (example.get(lang)) } }
                td data-label=(words.tries) {
                    span.tries role="img" aria-label={ (words.fooled) " " (score) } {
                        @for index in 0..trick.tries.min(100) { i.is-fooled[index < trick.fooled] {} }
                    }
                }
                td data-label=(words.fooled) { (score) }
            }
        }
    }
}
