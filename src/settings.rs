//! The owner's choices, kept from one start to the next.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The owner went through the welcome, or already used Ronde before there was one.
    pub welcomed: bool,
    pub watch: bool,
    pub pause: bool,
    pub isolate: bool,
    pub copies: bool,
    /// Let ClamAV's updater look for new malware lists.
    pub lists: bool,
    /// Keep a list of dangerous sites, and get the new one each day.
    pub sites: bool,
    /// Look once a day whether there is a newer Ronde.
    pub updates: bool,
    /// The last version the owner was told about.
    pub announced: String,
    /// Set traps where thieves look for passwords, and lookouts among the documents.
    pub traps: bool,
    /// `auto`, `light` or `dark`.
    pub theme: String,
    /// `auto`, `en` or `fr`.
    pub lang: String,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            welcomed: false,
            watch: true,
            pause: true,
            isolate: true,
            // They cost nothing until a document changes, and always leave 20 GB free.
            copies: true,
            lists: true,
            sites: true,
            updates: true,
            announced: String::new(),
            traps: true,
            theme: "auto".to_owned(),
            lang: "auto".to_owned(),
        }
    }
}
