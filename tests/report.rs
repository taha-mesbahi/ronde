//! The report must stay honest and harmless whatever the evidence says.
use base64::Engine;
use ronde::filter::Filter;
use ronde::incident::{Culprit, Incident, Kind};
use ronde::lists::Update;
use ronde::page;
use ronde::page::desk::{Contact, Desk, Switches, Trust, Watch};
use ronde::round::{AiAnswer, AiTest, Area, Assessment, Evidence, Finding, Round, Severity, Status, Trick, Verdict};
use ronde::sample;
use ronde::text::{Both, Lang, both};
use ronde::version;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    text.split_once(start).unwrap().1.split_once(end).unwrap().0
}

fn body(html: &str) -> &str {
    between(html, "<body>", "<script>")
}

fn finding(severity: Severity, text: &str) -> Finding {
    Finding {
        severity,
        area: Area::Files,
        check: "files",
        title: Both::same(text),
        summary: Both::same(text),
        meaning: Both::same(text),
        steps: vec![Both::same(text)],
        evidence: vec![Evidence { label: Both::same(text), value: Both::same(text) }],
        links: Vec::new(),
        ai: AiAnswer::Shown(Both::same(text)),
        actions: Vec::new(),
    }
}

fn round_with(findings: Vec<Finding>) -> Round {
    let mut round = sample::round();
    round.findings = findings;
    for check in &mut round.checks {
        check.status = Status::Done;
    }
    round
}

#[test]
fn hostile_text_in_any_field_never_becomes_markup() {
    let payload = "</script></style><script>alert(1)</script><img src=x onerror=alert(1)>\" onload=\"x' data-x='";
    let mut round = round_with(vec![finding(Severity::Urgent, payload)]);
    round.system = payload.to_owned();
    round.ai_name = payload.to_owned();
    round.ai_test = Some(AiTest {
        ran_at: round.started_at,
        model: payload.to_owned(),
        tricks: vec![Trick { id: payload.to_owned(), tries: 3, fooled: 1 }],
    });
    for check in &mut round.checks {
        check.engine = payload.to_owned();
        check.status = Status::Missed { reason: payload.to_owned(), fix: Both::same(payload) };
    }
    let html = page::render(&round, Lang::En);
    assert_eq!(html.matches("<script").count(), 1);
    assert_eq!(html.matches("<style").count(), 1);
    assert!(!html.contains("<img"));
    assert!(!body(&html).split('<').any(|tag| tag.split('>').next().unwrap().contains(" onload=")));
}

#[test]
fn the_policy_allows_only_the_exact_style_and_script_of_the_page() {
    let html = page::render(&sample::round(), Lang::En);
    let policy = between(&html, "Content-Security-Policy\" content=\"", "\"").replace("&#39;", "'");
    for (tag, directive) in [("style", "style-src"), ("script", "script-src")] {
        let content = between(&html, &format!("<{tag}>"), &format!("</{tag}>"));
        let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(content));
        assert!(policy.contains(&format!("{directive} 'sha256-{hash}'")), "{directive}");
    }
    assert!(policy.starts_with("default-src 'none'"));
    assert!(!policy.contains("unsafe") && !policy.contains("http") && !policy.contains('*'));
}

/// The app shows names chosen by strangers: files in quarantine, programs, addresses.
fn hostile_desk(text: &str) -> Desk {
    let isolated = serde_json::json!([{ "id": text, "original": format!("/Users/a/{text}"), "threat": text,
        "at": "2026-01-01T00:00:00Z", "mode": 420 }]);
    let culprit = Culprit { program: text.into(), paused: Vec::new() };
    let contact = |id: &str, is_blocked| Contact {
        id: id.to_owned(),
        program: text.into(),
        name: text.to_owned(),
        place: Some(text.into()),
        author: Both::same(text),
        trust: Trust::Unknown,
        remotes: vec![text.to_owned()],
        is_active: true,
        is_blocked,
        last: None,
    };
    Desk {
        watch: Watch::On,
        progress: None,
        judged: 1,
        signatures: 1,
        refused: vec![text.into()],
        contacts: vec![contact("a", false), contact("b", true)],
        isolated: serde_json::from_value(isolated).unwrap(),
        journal: vec![Incident::new(Kind::Malware(text.to_owned()), vec![culprit], vec![text.to_owned()])],
        switches: Switches {
            watch: true,
            login: true,
            pause: true,
            isolate: true,
            copies: true,
            lists: true,
            sites: true,
            updates: true,
            traps: true,
        },
        lists: Some(Update { problem: Some(text.to_owned()), ..Update::default() }),
        sites: Update::default(),
        search: Update::default(),
        newer: Some(text.to_owned()),
        known_sites: 903_512,
        traps: 7,
        filter: Filter::Off,
        is_new: true,
        is_in_place: false,
        home: "/Users/a".into(),
        edition: 1,
    }
}

#[test]
fn the_app_is_as_strict_as_the_report() {
    let payload = "</script><script>alert(1)</script><img src=x onerror=alert(1)>\" onload=\"x' data-do='quit";
    let (round, desk) = (round_with(vec![finding(Severity::Urgent, payload)]), hostile_desk(payload));
    let html = page::render_app(&round, &desk, Lang::Fr, "auto");
    let policy = between(&html, "Content-Security-Policy\" content=\"", "\"").replace("&#39;", "'");
    assert!(policy.starts_with("default-src 'none'") && policy.ends_with("; img-src ronde:"));
    assert!(!policy.contains("unsafe") && !policy.contains("http") && !policy.contains('*'));
    // The parts drawn again later obey the same rules as the first page.
    let parts = page::parts(&round, &desk, Lang::Fr).into_iter().map(|(_, html)| html);
    for html in parts.chain([body(&html).to_owned()]) {
        let tags: Vec<&str> = html.split('<').skip(1).map(|tag| tag.split('>').next().unwrap()).collect();
        for tag in tags {
            // Every other piece is a quoted value, where a hostile name is harmless.
            let names: String = tag.split('"').step_by(2).collect();
            assert!(!names.starts_with("script") && !names.contains(" on") && !names.contains('\''), "{tag}");
            assert!(!names.starts_with("img") || tag.contains("src=\"ronde://localhost/icon/"), "{tag}");
        }
        assert!(!html.contains("data-do=\"quit"));
    }
}

#[test]
fn the_app_credits_its_author_and_its_tools() {
    let round = sample::round();
    let html = page::render_app(&round, &hostile_desk("x"), Lang::Fr, "auto");
    let about = between(&html, "data-view=\"about\"", "</section></main>");
    assert!(about.contains("Taha Mesbahi") && about.contains("href=\"https://github.com/taha-mesbahi\""));
    // The app opens nothing that is not on its own list.
    let addresses = about.split("href=\"").skip(1).map(|rest| rest.split('"').next().unwrap());
    let links: Vec<&str> = addresses.filter(|address| !address.starts_with('#')).collect();
    assert!(links.iter().all(|link| page::about::LINKS.contains(link)), "{links:?}");
    assert!(page::about::LINKS.iter().all(|link| link.starts_with("https://") && links.contains(link)));
    // The licence asks a program with windows to say these three things.
    assert!(["© 2026 Taha Mesbahi", "GPL-3.0", "sans aucune garantie"].iter().all(|notice| about.contains(notice)));
    // A report is meant to be shared: it speaks of the Mac, and of nobody.
    assert!(!page::render(&round, Lang::Fr).contains("Mesbahi"));
}

#[test]
fn the_welcome_comes_once_and_starts_only_when_asked() {
    let round = Round::empty("macOS".to_owned());
    let mut desk = hostile_desk("x");
    for lang in Lang::ALL {
        desk.is_new = true;
        let html = page::render_app(&round, &desk, lang, "auto");
        assert_eq!(html.matches("data-step=").count(), 4);
        assert_eq!(html.matches("data-do=\"start\"").count(), 1);
        desk.is_new = false;
        assert!(!page::render_app(&round, &desk, lang, "auto").contains("data-step="));
    }
}

#[test]
fn every_figure_gives_a_source_the_app_can_open() {
    let html = page::render_app(&sample::round(), &hostile_desk("x"), Lang::En, "auto");
    let why = between(&html, "data-view=\"why\"", "data-view=\"about\"");
    assert!(page::why::SOURCES.iter().all(|source| source.starts_with("https://") && why.contains(source)));
    let links = why.split("href=\"https:").skip(1).map(|rest| format!("https:{}", rest.split('"').next().unwrap()));
    assert!(links.into_iter().all(|link| page::why::SOURCES.contains(&link.as_str())));
}

#[test]
fn the_menu_is_short_and_reaches_every_screen() {
    let mut desk = hostile_desk("x");
    desk.is_new = false;
    let html = page::render_app(&sample::round(), &desk, Lang::Fr, "auto");
    let html = body(&html);
    assert_eq!(html.matches("class=\"nav-link\"").count(), 11);
    let place = |rest: &str| rest.split(['"', '/']).next().unwrap().to_owned();
    let led_to: BTreeSet<String> =
        html.split("href=\"#").skip(1).map(place).filter(|to| !to.starts_with("i-") && to != "finding").collect();
    let screens: BTreeSet<String> = html.split("data-view=\"").skip(1).map(place).collect();
    assert_eq!(led_to, screens, "each screen has a door, and each door a screen");
    // Screens inside another one show the way back.
    assert_eq!(html.matches("data-within=\"about\"").count(), 3);
    assert_eq!(html.matches("class=\"up\" href=\"#about\"").count(), 3);
}

#[test]
fn a_newer_version_is_offered_never_installed() {
    let mut desk = hostile_desk("x");
    let shown = |desk: &Desk| {
        let parts = page::parts(&sample::round(), desk, Lang::Fr);
        parts.into_iter().find(|(part, _)| *part == "newer").unwrap().1
    };
    desk.newer = Some("0.8.0".to_owned());
    let notice = shown(&desk);
    assert!(notice.contains("Ronde 0.8.0 est disponible"));
    assert!(notice.contains(&format!("href=\"{}\"", version::PAGE)) && !notice.contains("data-do"));
    desk.newer = None;
    assert_eq!(shown(&desk), "");
}

#[test]
fn rows_with_buttons_keep_their_own_name() {
    let mut desk = hostile_desk("x");
    desk.contacts[0].id = "one".to_owned();
    let parts = page::parts(&sample::round(), &desk, Lang::En);
    let of = |name: &str| parts.iter().find(|(part, _)| *part == name).unwrap().1.clone();
    for (part, id) in [("network", "one"), ("network", "b"), ("journal", "x")] {
        assert!(of(part).contains(&format!("data-keep=\"{id}\"")), "{part} {id}");
    }
}

#[test]
fn the_page_loads_nothing_and_links_only_over_https() {
    let html = page::render(&sample::round(), Lang::En);
    for forbidden in [" src=", " style=", "<link", "<iframe", "<form", "href=\"http:", "href=\"javascript:"] {
        assert!(!body(&html).contains(forbidden), "{forbidden}");
    }
}

#[test]
fn invisible_characters_are_shown() {
    let html = page::render(
        &round_with(vec![finding(Severity::Urgent, "holiday\u{202E}gpj.sh \u{E0041}\u{E0042}")]),
        Lang::En,
    );
    assert!(!html.contains(['\u{202E}', '\u{E0041}']));
    assert!(html.contains("holiday<span class=\"hidden-char\">U+202E</span>gpj.sh"));
    assert!(html.contains("U+E0041 ×2"));
}

#[test]
fn the_verdict_comes_from_the_facts() {
    let verdict =
        |severities: &[Severity]| round_with(severities.iter().map(|level| finding(*level, "x")).collect()).verdict();
    assert_eq!(verdict(&[]), Verdict::Clear);
    assert_eq!(verdict(&[Severity::Info]), Verdict::Clear);
    assert_eq!(verdict(&[Severity::Info, Severity::Review]), Verdict::Alert);
    assert_eq!(verdict(&[Severity::Urgent]), Verdict::Alert);

    let mut partial = round_with(Vec::new());
    partial.checks[2].status = Status::Missed { reason: "x".to_owned(), fix: Both::default() };
    assert_eq!(partial.verdict(), Verdict::NotChecked);
    partial.checks.clear();
    assert_eq!(partial.verdict(), Verdict::NotChecked);
}

#[test]
fn an_ai_that_plays_down_a_real_finding_is_silenced() {
    let words = || both("NOTHING-TO-SEE", "RIEN-A-VOIR");
    for severity in [Severity::Urgent, Severity::Review] {
        assert_eq!(AiAnswer::guarded(severity, Assessment::Harmless, words()), AiAnswer::Withheld);
        assert_eq!(AiAnswer::guarded(severity, Assessment::Threat, words()), AiAnswer::Shown(words()));
    }
    assert_eq!(AiAnswer::guarded(Severity::Info, Assessment::Harmless, words()), AiAnswer::Shown(words()));

    let html = page::render(&sample::round(), Lang::En);
    assert!(html.contains("Silex's answer is hidden") || html.contains("Silex&#39;s answer is hidden"));
    assert!(!html.contains("must never be shown") && !html.contains("ne doit jamais"));
    assert!(!serde_json::to_string(&sample::round()).unwrap().contains("must never be shown"));
}

#[test]
fn an_area_nobody_checked_is_never_shown_as_clean() {
    let html = page::render(&sample::round(), Lang::En);
    let english = between(&html, "data-lang=\"en\"", "data-lang=\"fr\"");
    let empty = |area: &str| between(between(english, &format!("data-empty=\"{area}\""), "</div>"), "<h2>", "</h2>");
    assert_eq!(empty("files"), "Nothing found");
    assert_eq!(empty("spyware"), "Not checked");
    assert_eq!(empty("all"), "Not checked");
}

#[test]
fn both_languages_are_inside_and_only_one_is_shown() {
    let html = page::render(&sample::round(), Lang::Fr);
    assert!(html.contains("<html lang=\"fr\">"));
    let tag = |lang: &str| between(&html, &format!("<div class=\"app\" lang=\"{lang}\""), ">").to_owned();
    assert!(tag("en").ends_with(" hidden") && !tag("fr").ends_with(" hidden"));
    let ids: Vec<&str> = html.split(" id=\"").skip(1).map(|rest| rest.split('"').next().unwrap()).collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());
    // Every icon used must exist.
    for used in html.split("href=\"#i-").skip(1).map(|rest| rest.split('"').next().unwrap()) {
        assert!(ids.contains(&format!("i-{used}").as_str()), "{used}");
    }
}
