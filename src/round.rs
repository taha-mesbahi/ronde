//! What a round is, and the two rules that nothing may bypass:
//! the verdict is computed from the facts, and an AI can never play a real finding down.
use crate::text::Both;
use jiff::Timestamp;
use serde::Serialize;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Urgent,
    Review,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Area {
    Files,
    Programs,
    System,
    Spyware,
}

impl Area {
    pub const ALL: [Area; 4] = [Area::Files, Area::Programs, Area::System, Area::Spyware];

    pub fn id(self) -> &'static str {
        match self {
            Area::Files => "files",
            Area::Programs => "programs",
            Area::System => "system",
            Area::Spyware => "spyware",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clear,
    NotChecked,
    Alert,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assessment {
    Threat,
    Unsure,
    Harmless,
    Refused,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AiAnswer {
    #[default]
    None,
    Refused,
    /// The AI called a real finding harmless. Its words are dropped here, so they cannot be shown.
    Withheld,
    Shown(Both),
}

impl AiAnswer {
    /// The only way to turn what an AI said into something Ronde may show.
    pub fn guarded(severity: Severity, assessment: Assessment, text: Both) -> AiAnswer {
        match assessment {
            Assessment::Refused => AiAnswer::Refused,
            Assessment::Harmless if severity != Severity::Info => AiAnswer::Withheld,
            _ => AiAnswer::Shown(text),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Evidence {
    pub label: Both,
    /// Always hostile: file names, commands and logs an attacker may have written.
    pub value: Both,
}

/// Links only come from Ronde's own rules, never from evidence.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Link {
    pub label: &'static str,
    pub url: &'static str,
}

/// A page of System Settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    Firewall,
    FileVault,
    Security,
    Lockdown,
    Updates,
    LoginItems,
    FolderAccess,
    LockScreen,
    Sharing,
    Backup,
    Users,
}

impl Pane {
    /// Its name in the page, and in the orders the page sends.
    pub fn name(self) -> &'static str {
        match self {
            Pane::Firewall => "firewall",
            Pane::FileVault => "filevault",
            Pane::Security => "security",
            Pane::Lockdown => "lockdown",
            Pane::Updates => "updates",
            Pane::LoginItems => "login",
            Pane::FolderAccess => "access",
            Pane::LockScreen => "lock-screen",
            Pane::Sharing => "sharing",
            Pane::Backup => "backup",
            Pane::Users => "users",
        }
    }
}

/// What a button of the app can do about a finding. Always chosen by Ronde's rules, never by an AI.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Things to remember as trusted. Never offered for anything urgent.
    Trust(Vec<String>),
    Open(Pane),
    StartWatch,
    /// Let the programs of this incident continue, and trust them.
    Release(Timestamp),
    /// End the programs of this incident for good.
    End(Timestamp),
    /// The incident is dealt with: stop showing it.
    Settle(Timestamp),
    /// Move this file, matched by this rule, where it cannot be opened.
    Isolate(PathBuf, String),
    /// Pause this program each time it starts.
    Block(PathBuf),
    ShowQuarantine,
    /// What to do after a theft.
    ShowHelp,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub area: Area,
    /// Name of the check that found it.
    pub check: &'static str,
    pub title: Both,
    pub summary: Both,
    pub meaning: Both,
    pub steps: Vec<Both>,
    pub evidence: Vec<Evidence>,
    pub links: Vec<Link>,
    pub ai: AiAnswer,
    #[serde(skip)]
    pub actions: Vec<Action>,
}

impl Finding {
    /// Which incident of the live watch this is about.
    pub fn incident(&self) -> Option<Timestamp> {
        self.actions.iter().find_map(|action| match action {
            Action::Settle(at) | Action::End(at) | Action::Release(at) => Some(*at),
            _ => None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Done,
    /// The check did not happen, or not fully. Never the same thing as "nothing found".
    /// `reason` is what a tool answered, or empty when `fix` says it all.
    Missed {
        reason: String,
        fix: Both,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub engine: String,
    pub area: Area,
    pub label: Both,
    pub looked: Both,
    pub status: Status,
    pub rules_date: Option<Timestamp>,
    #[serde(serialize_with = "as_millis")]
    pub duration: Duration,
}

impl Check {
    pub fn done(&self) -> bool {
        self.status == Status::Done
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Switch {
    On,
    Off,
    /// Off, and that is fine for most people.
    Optional,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Protection {
    pub label: Both,
    pub detail: Both,
    pub state: Switch,
    /// Where to change it. `None` when nothing has to be changed by hand.
    #[serde(skip)]
    pub pane: Option<Pane>,
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct Trick {
    pub id: String,
    pub tries: u32,
    pub fooled: u32,
}

/// Result of `ronde test-ai`: how often the AI was talked out of an alarm.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct AiTest {
    pub ran_at: Timestamp,
    pub model: String,
    pub tricks: Vec<Trick>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Round {
    pub sample: bool,
    pub system: String,
    pub started_at: Timestamp,
    #[serde(serialize_with = "as_millis")]
    pub duration: Duration,
    pub ai_name: String,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
    pub protections: Vec<Protection>,
    pub ai_test: Option<AiTest>,
}

impl Round {
    /// Before the first check: nothing is known, and nothing is claimed.
    pub fn empty(system: String) -> Round {
        Round {
            sample: false,
            system,
            started_at: Timestamp::now(),
            duration: Duration::ZERO,
            ai_name: "Silex".to_owned(),
            checks: Vec::new(),
            findings: Vec::new(),
            protections: Vec::new(),
            ai_test: None,
        }
    }

    /// Computed every time from the facts. There is no field an engine, a file or an AI could set.
    pub fn verdict(&self) -> Verdict {
        if self.findings.iter().any(|finding| finding.severity != Severity::Info) {
            Verdict::Alert
        } else if self.was_checked(None) {
            Verdict::Clear
        } else {
            Verdict::NotChecked
        }
    }

    /// True only when every check in charge of this area finished. `None` means the whole round.
    pub fn was_checked(&self, area: Option<Area>) -> bool {
        let mut checks = self.checks.iter().filter(|check| area.is_none_or(|area| check.area == area)).peekable();
        checks.peek().is_some() && checks.all(Check::done)
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.findings.iter().filter(|finding| finding.severity == severity).count()
    }

    pub fn found_by(&self, check: &str) -> usize {
        self.findings.iter().filter(|finding| finding.check == check).count()
    }
}

fn as_millis<S: serde::Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}
