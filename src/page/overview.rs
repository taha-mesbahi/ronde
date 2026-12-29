use super::emblem::emblem;
use super::{Page, icon, outside, tile, verdict_id, verdict_sign};
use crate::checks::JOBS;
use crate::round::{Area, Check, Finding, Severity, Status, Switch, Verdict};
use crate::text::Both;
use maud::{Html, html};

const FIRST_ITEMS: usize = 5;

/// Where a check stands. It differs by its sign as well as its colour.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Busy,
    Done,
    Found,
    Missed,
}

impl Step {
    fn look(self) -> &'static str {
        match self {
            Step::Busy => "busy",
            Step::Done => "on",
            Step::Found => "found",
            Step::Missed => "off",
        }
    }

    fn sign(self) -> &'static str {
        match self {
            Step::Busy => "busy",
            Step::Done => "done",
            Step::Found => "info",
            Step::Missed => "missed",
        }
    }
}

pub fn severity_icon(severity: Severity) -> &'static str {
    match severity {
        Severity::Urgent => "urgent",
        Severity::Review => "review",
        Severity::Info => "info",
    }
}

impl Page<'_> {
    pub fn overview(self) -> Html {
        html! {
            div id=[self.part("part-verdict")] { (self.verdict()) }
            @if self.desk.is_some() {
                section.watch-panel id="part-live" { (self.live()) }
                div id="part-newer" { (self.newer()) }
            }
            div id=[self.part("part-route")] { (self.route()) }
            div.columns {
                div { (self.first_things()) (self.gaps()) @if self.desk.is_some() { div id="part-latest" { (self.latest()) } } }
                div { (self.protections()) }
            }
        }
    }

    pub fn verdict(self) -> Html {
        let (round, words) = (self.round, self.words);
        let running = self.desk.and_then(|desk| desk.progress.as_ref());
        if let Some(done) = running {
            let picture = emblem("busy", "keyhole", done.len() as f64 / JOBS.len() as f64);
            return self.hero(&picture, words.running_title, &(words.running)(done.len(), JOBS.len()));
        }
        if self.is_first() {
            return self.hero(&emblem("busy", "keyhole", 0.0), words.never_title, words.never);
        }
        let (urgent, review) = (round.count(Severity::Urgent), round.count(Severity::Review));
        let verdict = round.verdict();
        let title = match verdict {
            Verdict::Clear => words.clear_title.to_owned(),
            Verdict::NotChecked => words.incomplete_title.to_owned(),
            Verdict::Alert if urgent > 0 => (words.urgent_title)(urgent),
            Verdict::Alert => (words.review_title)(review),
        };
        let total = round.checks.len();
        let missed = round.checks.iter().filter(|check| !check.done()).count();
        let coverage = match (total, missed) {
            (0, _) => words.no_check.to_owned(),
            (_, 0) => (words.all_finished)(total),
            _ => (words.missed)(missed, total),
        };
        html! {
            header.verdict {
                (emblem(verdict_id(verdict), verdict_sign(verdict), 1.0))
                div {
                    h1 { (title) }
                    p {
                        @if urgent > 0 && review > 0 { ((words.also_review)(review)) }
                        (coverage)
                    }
                    @if !round.findings.is_empty() {
                        p.actions {
                            @if urgent > 0 {
                                a.button.button-main href="#findings" data-filter="urgent" { (words.see_urgent) }
                            }
                            a.button href="#findings" data-filter="all" { (words.see_all) }
                        }
                    }
                }
            }
        }
    }

    fn hero(self, picture: &Html, title: &str, text: &str) -> Html {
        html! {
            header.verdict role="status" {
                (picture)
                div { h1 { (title) } p { (text) } }
            }
        }
    }

    /// The round as anyone would ask for it: four questions, their answers, and the checks behind each one.
    pub fn route(self) -> Html {
        let (round, words) = (self.round, self.words);
        let running = self.desk.and_then(|desk| desk.progress.as_deref());
        html! {
            @if running.is_some() || !round.checks.is_empty() {
                section.block {
                    h2 { (words.route) }
                    ul.group.questions { @for area in Area::ALL { li { (self.question(area, running)) } } }
                    p.note { ((words.route_note)(&round.ai_name)) }
                }
            }
        }
    }

    fn question(self, area: Area, running: Option<&[&str]>) -> Html {
        let (words, lang) = (self.words, self.lang());
        let steps: Vec<(Both, Step)> = match running {
            Some(done) => JOBS
                .iter()
                .filter(|job| job.area == area)
                .map(|job| (job.label(), if done.contains(&job.name) { Step::Done } else { Step::Busy }))
                .collect(),
            None => {
                let checks = self.round.checks.iter().filter(|check| check.area == area);
                checks.map(|check| (check.label.clone(), self.step_of(check))).collect()
            }
        };
        let found = self.round.findings.iter().filter(|finding| finding.area == area).count();
        let has = |wanted: Step| steps.iter().any(|(_, step)| *step == wanted);
        let answer = if has(Step::Busy) {
            (Step::Busy, words.stop_running.to_owned())
        } else if running.is_some() {
            (Step::Done, words.finished.to_owned())
        } else if found > 0 {
            (Step::Found, (words.found)(found))
        } else if has(Step::Missed) || steps.is_empty() {
            (Step::Missed, words.not_checked.to_owned())
        } else {
            (Step::Done, words.nothing_found.to_owned())
        };
        html! {
            a.row.question href={ "#findings/" (area.id()) } data-filter="all" {
                (tile(area.id()))
                span.row-text {
                    strong { (words.question(area)) }
                    span.steps-done {
                        @for (label, step) in &steps {
                            span class={ "step-" (step.look()) } { (icon(step.sign())) (label.get(lang)) }
                        }
                    }
                }
                span class={ "state state-" (answer.0.look()) } { (icon(answer.0.sign())) (answer.1) }
                (icon("chevron"))
            }
        }
    }

    fn step_of(self, check: &Check) -> Step {
        match (check.done(), self.round.found_by(check.name)) {
            (false, _) => Step::Missed,
            (true, 0) => Step::Done,
            (true, _) => Step::Found,
        }
    }

    pub fn row(self, finding: &Finding) -> Html {
        html! {
            a.row href={ "#finding/" (self.finding_id(finding)) } {
                span class={ "severity severity-" (severity_icon(finding.severity)) } {
                    (icon(severity_icon(finding.severity)))
                    span.sr { (self.words.severity(finding.severity)) }
                }
                span.row-text {
                    strong { (outside(finding.title.get(self.lang()))) }
                    span { (outside(finding.summary.get(self.lang()))) }
                }
                (icon("chevron"))
            }
        }
    }

    fn first_things(self) -> Html {
        let serious: Vec<&Finding> =
            self.round.findings.iter().filter(|finding| finding.severity != Severity::Info).take(FIRST_ITEMS).collect();
        html! {
            @if !serious.is_empty() {
                section.block {
                    h2 { (self.words.first) }
                    ul.group { @for finding in serious { li { (self.row(finding)) } } }
                }
            }
        }
    }

    fn protections(self) -> Html {
        let look = |state: Switch| match state {
            Switch::On => ("on", "done"),
            Switch::Off => ("off", "review"),
            Switch::Optional => ("unknown", "info"),
            Switch::Unknown => ("off", "missed"),
        };
        html! {
            @if !self.round.protections.is_empty() {
                section.block {
                    h2 { (self.words.protections) }
                    ul.group {
                        @for item in &self.round.protections {
                            li.row {
                                span.row-text {
                                    strong { (item.label.get(self.lang())) }
                                    span { (item.detail.get(self.lang())) }
                                }
                                span class={ "state state-" (look(item.state).0) } {
                                    (icon(look(item.state).1)) (self.words.switch(item.state))
                                }
                                @if item.state != Switch::On { (self.pane_button(item.pane)) }
                            }
                        }
                    }
                }
            }
        }
    }

    fn gaps(self) -> Html {
        let missed = || self.round.checks.iter().filter(|check| !check.done());
        html! {
            @if missed().next().is_some() {
                section.block {
                    h2 { (self.words.gaps) }
                    ul.group {
                        @for check in missed() {
                            @if let Status::Missed { reason, fix } = &check.status {
                                li.row.row-top {
                                    span.severity.severity-review { (icon("missed")) }
                                    span.row-text {
                                        strong { (check.label.get(self.lang())) }
                                        span { (fix.get(self.lang())) }
                                        @if !reason.is_empty() { span { (self.words.reason) " " code { (outside(reason)) } } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
