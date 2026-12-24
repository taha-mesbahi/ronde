//! Text in the languages Ronde speaks, and text that came from outside.
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Fr,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::En, Lang::Fr];

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Fr => "fr",
        }
    }

    /// Reads a tag such as `fr-FR`. English is the fallback.
    pub fn from_tag(tag: &str) -> Lang {
        if tag.to_ascii_lowercase().starts_with("fr") { Lang::Fr } else { Lang::En }
    }
}

/// One sentence in every language. The compiler refuses a missing translation.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Both {
    pub en: String,
    pub fr: String,
}

impl Both {
    /// The same text in both languages, for names and AI answers.
    pub fn same(text: impl Into<String>) -> Self {
        let en = text.into();
        Both { fr: en.clone(), en }
    }

    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::En => &self.en,
            Lang::Fr => &self.fr,
        }
    }
}

pub fn both(en: impl Into<String>, fr: impl Into<String>) -> Both {
    Both { en: en.into(), fr: fr.into() }
}

/// Characters nobody can see but that change what a reader, or an AI, understands:
/// control codes, text-direction overrides, zero-width characters, variation selectors, Unicode tags.
/// Tab and newline are kept.
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{8}' | '\u{B}'..='\u{1F}' | '\u{7F}'..='\u{9F}' | '\u{AD}' | '\u{34F}' | '\u{61C}'
        | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E0FFF}')
}

/// A piece of outside text: plain, or a run of characters that had to be made visible.
#[derive(Debug, PartialEq)]
pub enum Piece<'a> {
    Plain(&'a str),
    Hidden(String),
}

pub fn pieces(text: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(is_invisible) {
        let (plain, tail) = rest.split_at(start);
        let end = tail.find(|c| !is_invisible(c)).unwrap_or(tail.len());
        let (run, after) = tail.split_at(end);
        if !plain.is_empty() {
            out.push(Piece::Plain(plain));
        }
        let first = run.chars().next().map_or(0, u32::from);
        let count = run.chars().count();
        out.push(Piece::Hidden(if count == 1 { format!("U+{first:04X}") } else { format!("U+{first:04X} ×{count}") }));
        rest = after;
    }
    if !rest.is_empty() {
        out.push(Piece::Plain(rest));
    }
    out
}

/// Outside text made safe for a terminal: no escape sequence, no reversed text, one line.
pub fn printable(text: &str) -> String {
    pieces(text)
        .into_iter()
        .map(|piece| match piece {
            Piece::Plain(plain) => plain.replace(['\n', '\t'], " "),
            Piece::Hidden(name) => format!("[{name}]"),
        })
        .collect()
}

/// Cuts long outside text without splitting a character.
pub fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}
