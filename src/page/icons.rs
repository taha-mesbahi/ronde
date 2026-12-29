//! One icon family: 24-unit grid, one stroke weight, round ends.
//!
//! Signs say how things are, in one colour. Modules say what is looked at: an everyday object, with one part
//! lit by the watchman's lamp (`lit`).
use maud::{Html, html};

const SIGNS: [(&str, &str); 17] = [
    (
        "keyhole",
        r#"<path d="M12 6.6a3.1 3.1 0 0 1 1.55 5.780l1.15 3.85a.9.9 0 0 1-.86 1.17h-3.68a.9.9 0 0 1-.86-1.17l1.15-3.85A3.1 3.1 0 0 1 12 6.6z" fill="currentColor" stroke="none"/>"#,
    ),
    ("alert", r#"<path d="M12 6v7.2M12 17.5v.01"/>"#),
    ("outside", r#"<path d="M8 16l8.5-8.5M9.5 7h7.5v7.5"/>"#),
    ("urgent", r#"<circle cx="12" cy="12" r="8.5"/><path d="M12 7.8v4.8M12 16v.01"/>"#),
    ("review", r#"<path d="M12 4.2l8.7 15H3.3L12 4.2zM12 10v4M12 16.6v.01"/>"#),
    ("info", r#"<circle cx="12" cy="12" r="8.5"/><path d="M12 11.3v4.7M12 8v.01"/>"#),
    ("done", r#"<circle cx="12" cy="12" r="8.5"/><path d="M8.3 12.2l2.5 2.5 4.9-5.3"/>"#),
    ("missed", r#"<circle cx="12" cy="12" r="8.5"/><path d="M8.5 12h7"/>"#),
    ("check", r#"<path d="M6 12.5l4 4 8-9"/>"#),
    ("round", r#"<path d="M19.5 12a7.5 7.5 0 1 1-2.3-5.4M19.5 3.8v3.9h-3.9"/>"#),
    ("busy", r#"<path d="M12 3.5a8.5 8.5 0 1 1-8.5 8.5"/>"#),
    ("minus", r#"<path d="M7 12h10"/>"#),
    ("chevron", r#"<path d="M9.5 6l6 6-6 6"/>"#),
    ("back", r#"<path d="M14.5 6l-6 6 6 6"/>"#),
    ("search", r#"<circle cx="11" cy="11" r="6.2"/><path d="M15.6 15.6L20 20"/>"#),
    ("sidebar", r#"<rect x="3" y="5" width="18" height="14" rx="3"/><path d="M9.2 5v14"/>"#),
    (
        "withheld",
        r#"<path d="M4 4l16 16M9.9 6.2A9.6 9.6 0 0 1 12 6c5 0 8.2 4 9 6a12 12 0 0 1-2.7 3.7M6.3 7.8A12.5 12.5 0 0 0 3 12c.8 2 4 6 9 6a9.5 9.5 0 0 0 4-.9M10 10.2a2.8 2.8 0 0 0 3.9 3.9"/>"#,
    ),
];

const MODULES: [(&str, &str); 27] = [
    (
        "watchman",
        r#"<path d="M19 9.9A7.6 7.6 0 1 1 14.1 5"/><circle class="lit" cx="18.3" cy="5.7" r="2.7" stroke="none"/>"#,
    ),
    (
        "all",
        r#"<path d="M9 6.5h11M9 12h11M9 17.5h11"/><g class="lit" stroke="none"><circle cx="4.7" cy="6.5" r="1.9"/><circle cx="4.7" cy="12" r="1.9"/><circle cx="4.7" cy="17.5" r="1.9"/></g>"#,
    ),
    (
        "files",
        r#"<path d="M18.5 9.6V8.2L13.3 3H7.5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h3.2M13.3 3v5.2h5.2"/><circle class="lit" cx="15.7" cy="15.6" r="3.7"/><path d="M18.5 18.4L21 20.9"/>"#,
    ),
    (
        "programs",
        r#"<rect x="3.8" y="3.8" width="7" height="7" rx="2"/><rect x="13.2" y="3.8" width="7" height="7" rx="2"/><rect x="3.8" y="13.2" width="7" height="7" rx="2"/><rect class="lit" x="13.2" y="13.2" width="7" height="7" rx="2"/>"#,
    ),
    (
        "system",
        r#"<rect class="lit" x="4.7" y="4.5" width="14.6" height="10.5" rx="2"/><path d="M2.5 18.8h19M9.2 9.9l2 2 3.7-4"/>"#,
    ),
    (
        "spyware",
        r#"<path d="M2.5 12c1.7-3.7 5.2-6.2 9.5-6.2s7.8 2.5 9.5 6.2c-1.7 3.7-5.2 6.2-9.5 6.2S4.2 15.7 2.5 12z"/><circle class="lit" cx="12" cy="12" r="3.1"/>"#,
    ),
    (
        "ransomware",
        r#"<path d="M10.5 19H5a2 2 0 0 1-2-2V6.5a2 2 0 0 1 2-2h3.7l2.1 2.5H18a2 2 0 0 1 2 2v1"/><rect class="lit" x="13" y="15" width="8.2" height="6" rx="1.5"/><path d="M14.9 15v-1.4a2.2 2.2 0 0 1 4.4 0V15"/>"#,
    ),
    (
        "behaviour",
        r#"<path d="M2.8 12.6h3.7L9.2 6l4.3 12.2 2.2-5.6h.9"/><circle class="lit" cx="19.2" cy="12.6" r="2.3"/>"#,
    ),
    (
        "adware",
        r#"<path d="M9 16.5H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h11a2 2 0 0 1 2 2v2.5M3 8.2h7"/><rect class="lit" x="11" y="11.2" width="10.3" height="9" rx="2"/><path d="M14.7 14.2l2.9 2.9M17.6 14.2l-2.9 2.9"/>"#,
    ),
    (
        "ports",
        r#"<path class="lit" d="M12.6 3.5h4.4a1.7 1.7 0 0 1 1.7 1.7v15.3h-6.1z" /><path d="M5.3 20.5V4.9a1 1 0 0 1 1.3-1l6 2v14.6M2.8 20.5h18.4M9.7 12.7v.01"/>"#,
    ),
    (
        "traces",
        r#"<ellipse cx="7.6" cy="10" rx="2.7" ry="4.2"/><ellipse cx="8" cy="18.3" rx="1.9" ry="1.7"/><ellipse class="lit" cx="16.3" cy="7.2" rx="2.7" ry="4.2"/><ellipse class="lit" cx="15.9" cy="15.5" rx="1.9" ry="1.7"/>"#,
    ),
    (
        "network",
        r#"<circle cx="12" cy="12" r="8.7"/><path class="lit" d="M12 3.3c2.4 2.5 3.6 5.3 3.6 8.7s-1.2 6.2-3.6 8.7c-2.4-2.5-3.6-5.3-3.6-8.7S9.6 5.8 12 3.3z"/><path d="M3.3 12h17.4"/>"#,
    ),
    (
        "quarantine",
        r#"<circle class="lit" cx="12" cy="12" r="4.3" stroke="none"/><rect x="3.8" y="3.8" width="16.4" height="16.4" rx="3.2"/><path d="M7.9 3.8v16.4M12 3.8v16.4M16.1 3.8v16.4"/>"#,
    ),
    (
        "settings",
        r#"<path d="M10.16 5.35L10.44 2.93L13.56 2.93L13.84 5.35L15.4 6L17.31 4.49L19.51 6.69L18 8.6L18.65 10.16L21.07 10.44L21.07 13.56L18.65 13.84L18 15.4L19.51 17.31L17.31 19.51L15.4 18L13.84 18.65L13.56 21.07L10.44 21.07L10.16 18.65L8.6 18L6.69 19.51L4.49 17.31L6 15.4L5.35 13.84L2.93 13.56L2.93 10.44L5.35 10.16L6 8.6L4.49 6.69L6.69 4.49L8.6 6z"/><circle class="lit" cx="12" cy="12" r="2.9"/>"#,
    ),
    (
        "display",
        r#"<path class="lit" d="M12 3.8a8.2 8.2 0 0 1 0 16.4z" stroke="none"/><circle cx="12" cy="12" r="8.2"/>"#,
    ),
    (
        "engines",
        r#"<path d="M8.5 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-1.5M8.7 14.2l2.3 2.3 4.4-4.8"/><rect class="lit" x="8.5" y="3" width="7" height="4.2" rx="1.5"/>"#,
    ),
    (
        "ai",
        r#"<path d="M5.5 3.8h13A2.5 2.5 0 0 1 21 6.3v8.4a2.5 2.5 0 0 1-2.5 2.5H13l-4.5 3.8v-3.8h-3A2.5 2.5 0 0 1 3 14.7V6.3a2.5 2.5 0 0 1 2.5-2.5z"/><path class="lit" d="M12 6.3c.6 2.9 1.5 3.8 4.3 4.3-2.8.5-3.7 1.4-4.3 4.3-.6-2.9-1.5-3.8-4.3-4.3 2.8-.5 3.7-1.4 4.3-4.3z" stroke-width="1.2"/>"#,
    ),
    (
        "why",
        r#"<rect x="4" y="12.5" width="4" height="7.5" rx="1.2"/><rect x="10" y="8.5" width="4" height="11.5" rx="1.2"/><rect class="lit" x="16" y="4" width="4" height="16" rx="1.2"/>"#,
    ),
    (
        "copies",
        r#"<path d="M15.5 7V5a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v9.5a2 2 0 0 0 2 2h2"/><rect class="lit" x="8" y="7" width="12" height="14" rx="2.2"/><path d="M11.3 14.2l2 2 3.6-3.9"/>"#,
    ),
    (
        "pause",
        r#"<circle cx="12" cy="12" r="8.7"/><g class="lit"><rect x="8.3" y="8.3" width="2.5" height="7.4" rx=".9" stroke-width="1.2"/><rect x="13.2" y="8.3" width="2.5" height="7.4" rx=".9" stroke-width="1.2"/></g>"#,
    ),
    (
        "login",
        r#"<path d="M7.3 6.7a7.7 7.7 0 1 0 9.4 0"/><path d="M12 3.2v7.3"/><circle class="lit" cx="12" cy="13.7" r="2.2" stroke="none"/>"#,
    ),
    (
        "journal",
        r#"<path d="M7 3.5h10a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z"/><path d="M3.2 8.2h3.4M3.2 12h3.4M3.2 15.8h3.4"/><path class="lit" d="M10.8 3.5h4.7v7.4l-2.35-2-2.35 2z"/>"#,
    ),
    (
        "help",
        r#"<path d="M5.85 5.85l3.7 3.7M14.45 14.45l3.7 3.7M18.15 5.85l-3.7 3.7M9.55 14.45l-3.7 3.7"/><circle cx="12" cy="12" r="8.7"/><circle class="lit" cx="12" cy="12" r="3.5"/>"#,
    ),
    (
        "traps",
        r#"<path d="M4.5 11.5v-5.5a2.2 2.2 0 0 1 2.2-2.2h10.6a2.2 2.2 0 0 1 2.2 2.2v5.5M10.5 7.7h3"/><rect class="lit" x="3" y="11.5" width="18" height="8.7" rx="2.2"/><path d="M10.2 15.8h3.6"/>"#,
    ),
    (
        "sites",
        r#"<rect x="3" y="4.2" width="18" height="15.6" rx="2.4"/><path d="M3 8.6h18M6 6.4v.01M8.3 6.4v.01"/><path class="lit" d="M12 10.8l3.7 6.2H8.3z"/>"#,
    ),
    (
        "download",
        r#"<path d="M12 3.6v10.2M7.9 9.9l4.1 4.1 4.1-4.1"/><rect class="lit" x="3.6" y="16.6" width="16.8" height="3.9" rx="1.95"/>"#,
    ),
    ("access", r#"<circle class="lit" cx="7.8" cy="12" r="4.3"/><path d="M12.1 12h9.1v3.2M17.3 12v2.7M7.8 12v.01"/>"#),
];

fn all() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    SIGNS.iter().chain(&MODULES)
}

/// Every icon once, at the top of the page.
pub fn sprite() -> Html {
    html! {
        svg.sprite aria-hidden="true" {
            @for (name, path) in all() {
                symbol id={ "i-" (name) } viewBox="0 0 24 24" { (Html::from_already_escaped_const(path)) }
            }
        }
    }
}

pub fn icon(name: &'static str) -> Html {
    debug_assert!(all().any(|(known, _)| *known == name), "unknown icon: {name}");
    html! { svg class={ "icon icon-" (name) } aria-hidden="true" { use href={ "#i-" (name) } {} } }
}

/// A module's icon on its own small ground, beside a title or at the start of a row.
pub fn tile(name: &'static str) -> Html {
    html! { span.tile { (icon(name)) } }
}

/// The module that a check belongs to on screen.
pub fn of_check(name: &'static str) -> &'static str {
    if name == crate::checks::settings::NAME { "system" } else { name }
}
