use super::overview::severity_icon;
use super::{Page, icon, outside};
use crate::round::{AiAnswer, Area, Finding, Severity};
use crate::text::is_invisible;
use maud::{Html, html};

impl Page<'_> {
    fn place(self, finding: &Finding) -> usize {
        self.round.findings.iter().position(|other| std::ptr::eq(other, finding)).unwrap_or_default()
    }

    /// A finding's address in the page: its place in the round.
    pub fn finding_id(self, finding: &Finding) -> String {
        format!("f{}", self.place(finding) + 1)
    }

    pub fn findings(self) -> Html {
        let (round, words) = (self.round, self.words);
        html! {
            div.list-pane {
                div data-head="all" { (self.head("all", words.findings, words.findings_lead)) }
                @for area in Area::ALL {
                    div data-head=(area.id()) hidden { (self.head(area.id(), words.area(area), words.question(area))) }
                }
                (self.filters())
                ul.list {
                    @for finding in &round.findings {
                        li data-item=(self.finding_id(finding)) data-area=(finding.area.id())
                            data-severity=(severity_icon(finding.severity)) { (self.row(finding)) }
                    }
                }
            }
            div.detail-pane {
                @for finding in &round.findings { (self.detail(finding)) }
                (self.empty("all", None))
                @for area in Area::ALL { (self.empty(area.id(), Some(area))) }
                div.empty data-empty="filtered" hidden {
                    (icon("search")) h2 { (words.no_match_title) } p { (words.no_match) }
                    button.button type="button" data-action="clear" { (words.clear_filters) }
                }
            }
        }
    }

    fn filters(self) -> Html {
        let words = self.words;
        let present = [Severity::Urgent, Severity::Review, Severity::Info]
            .into_iter()
            .filter(|level| self.round.count(*level) > 0);
        let choice = |value: &str, label: &str| {
            html! {
                label {
                    input type="radio" name={ (words.lang.code()) "-severity" } value=(value) data-severity-filter checked[value == "all"];
                    span { (label) }
                }
            }
        };
        html! {
            div.filters {
                label.search {
                    (icon("search")) span.sr { (words.search) }
                    input type="search" placeholder=(words.search) data-search autocomplete="off" spellcheck="false";
                }
                fieldset.segments {
                    legend.sr { (words.filter) }
                    (choice("all", words.all))
                    @for level in present { (choice(severity_icon(level), words.severity(level))) }
                }
                p.sr role="status" { (words.shown) " " span data-shown {} }
            }
        }
    }

    fn detail(self, finding: &Finding) -> Html {
        let (words, lang, id) = (self.words, self.lang(), self.finding_id(finding));
        let title_id = format!("{}-{id}", lang.code());
        html! {
            article.detail data-detail=(id) tabindex="-1" aria-labelledby=(title_id) {
                a.back href="#findings" data-action="back" { (icon("back")) (words.findings) }
                p class={ "badge severity-" (severity_icon(finding.severity)) } {
                    (icon(severity_icon(finding.severity))) (words.severity(finding.severity))
                }
                h2 id=(title_id) { (outside(finding.title.get(lang))) }
                p.note { (outside(finding.summary.get(lang))) }
                (self.finding_actions(self.place(finding), finding))
                h3 { (words.meaning) }
                p { (outside(finding.meaning.get(lang))) }
                @if !finding.steps.is_empty() {
                    h3 { (words.steps) }
                    ol.steps { @for step in &finding.steps { li { (outside(step.get(lang))) } } }
                }
                (self.ai_answer(&finding.ai))
                (self.evidence(finding))
                @if !finding.links.is_empty() {
                    p.links {
                        (words.read_more)
                        @for link in &finding.links {
                            a href=(link.url) target="_blank" rel="noopener noreferrer" {
                                (link.label) span.sr { " (" (words.new_window) ")" }
                            }
                        }
                    }
                }
            }
        }
    }

    fn ai_answer(self, answer: &AiAnswer) -> Html {
        let (words, ai) = (self.words, self.round.ai_name.as_str());
        let block = |state: &str, name: &'static str, title: String, body: Html| {
            html! { section class={ "ai ai-" (state) } { (icon(name)) div { h3 { (outside(&title)) } (body) } } }
        };
        match answer {
            AiAnswer::None => html! {},
            AiAnswer::Shown(text) => {
                let body = html! { p { (outside(text.get(self.lang()))) } p.note { (words.ai_shown) } };
                block("shown", "ai", (words.ai_says)(ai), body)
            }
            AiAnswer::Withheld => {
                block("withheld", "withheld", (words.ai_withheld_title)(ai), html! { p { (words.ai_withheld) } })
            }
            AiAnswer::Refused => {
                block("refused", "ai", (words.ai_refused_title)(ai), html! { p { (words.ai_refused) } })
            }
        }
    }

    fn evidence(self, finding: &Finding) -> Html {
        let (words, lang) = (self.words, self.lang());
        let hides_something = finding.evidence.iter().any(|item| item.value.get(lang).contains(is_invisible));
        html! {
            @if !finding.evidence.is_empty() {
                details.evidence {
                    summary { (icon("chevron")) (words.evidence) }
                    p.note { (words.evidence_note) @if hides_something { " " (words.hidden_note) } }
                    dl {
                        @for item in &finding.evidence {
                            div { dt { (outside(item.label.get(lang))) } dd { code { (outside(item.value.get(lang))) } } }
                        }
                    }
                }
            }
        }
    }

    /// Says why an area is empty: "nothing found" and "nobody looked" are different answers.
    fn empty(self, id: &str, area: Option<Area>) -> Html {
        let words = self.words;
        let (name, title, text) = if self.round.was_checked(area) {
            ("done", words.nothing_found, words.empty_area)
        } else {
            ("missed", words.not_checked, words.empty_area_missed)
        };
        html! { div.empty data-empty=(id) hidden { (icon(name)) h2 { (title) } p { (text) } } }
    }
}
