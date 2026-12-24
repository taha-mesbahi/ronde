//! Ronde's emblem: a watchman's round, his lamp on the way, and a sign in the middle.
//!
//! It is the app's icon, and also a gauge: the lamp stands where the round has come to.
use super::icons::icon;
use maud::{Html, html};

/// `look` gives the colour: `busy`, `alert`, `not-checked` or `clear`. `walked` goes from 0 to 1.
pub fn emblem(look: &str, sign: &'static str, walked: f64) -> Html {
    let percent = (walked.clamp(0.0, 1.0) * 100.0).round();
    // At the very end of a line, a point is not drawn.
    let lamp = percent.min(99.9);
    let line = |class: &str, dashes: String, start: String| {
        html! {
            circle class=(class) cx="50" cy="50" r="38" pathLength="100" stroke-dasharray=(dashes) stroke-dashoffset=(start) {}
        }
    };
    html! {
        span class={ "emblem emblem-" (look) } aria-hidden="true" {
            svg viewBox="0 0 100 100" {
                circle.emblem-track cx="50" cy="50" r="38" {}
                g transform="rotate(-45 50 50)" {
                    (line("emblem-trail", format!("{percent} 100"), "0".to_owned()))
                    (line("emblem-lamp", "0.1 100".to_owned(), format!("-{lamp}")))
                }
            }
            (icon(sign))
        }
    }
}
