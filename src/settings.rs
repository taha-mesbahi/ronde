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
            copies: false,
            lists: true,
            theme: "auto".to_owned(),
            lang: "auto".to_owned(),
        }
    }
}
