//! Programs that macOS starts by itself, outside the system volume.
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StartupItem {
    pub file: PathBuf,
    pub label: String,
    /// The program and its arguments, as macOS runs them.
    pub command: Vec<String>,
    /// Environment the program is given.
    pub environment: Vec<(String, String)>,
}

impl StartupItem {
    pub fn program(&self) -> Option<&Path> {
        self.command.first().map(Path::new)
    }

    /// Started by macOS with full administrator rights.
    pub fn is_administrator(&self) -> bool {
        self.file.starts_with("/Library/LaunchDaemons")
    }

    /// Same file and same command: the same item. If either changes, it counts as new.
    pub fn id(&self) -> String {
        format!("{} → {}", self.file.display(), self.command.join(" "))
    }

    fn read(file: PathBuf) -> Option<StartupItem> {
        let info = super::read_plist(&file)?;
        let text = |key: &str| info.get(key).and_then(|value| value.as_string()).map(str::to_owned);
        let mut command: Vec<String> = info
            .get("ProgramArguments")
            .and_then(|value| value.as_array())
            .map(|parts| parts.iter().filter_map(|part| part.as_string()).map(str::to_owned).collect())
            .unwrap_or_default();
        // `Program` wins over the first argument, which is then only a display name.
        if let Some(program) = text("Program").or_else(|| text("BundleProgram")) {
            if command.is_empty() {
                command.push(program);
            } else {
                command[0] = program;
            }
        }
        let environment = info
            .get("EnvironmentVariables")
            .and_then(|value| value.as_dictionary())
            .map(|variables| {
                let entry = |(key, value): (&String, &plist::Value)| Some((key.clone(), value.as_string()?.to_owned()));
                variables.iter().filter_map(entry).collect()
            })
            .unwrap_or_default();
        Some(StartupItem { label: text("Label").unwrap_or_default(), file, command, environment })
    }
}

pub fn startup_folders() -> [PathBuf; 3] {
    ["/Library/LaunchAgents".into(), "/Library/LaunchDaemons".into(), super::home().join("Library/LaunchAgents")]
}

/// Every readable item, and the files that could not be read.
pub fn startup_items(folders: &[PathBuf]) -> (Vec<StartupItem>, Vec<PathBuf>) {
    let mut items = Vec::new();
    let mut unreadable = Vec::new();
    for folder in folders {
        let entries = match folder.read_dir() {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unreadable.push(folder.clone());
                continue;
            }
        };
        for file in entries.flatten().map(|entry| entry.path()) {
            if file.extension().is_some_and(|extension| extension == "plist") {
                match StartupItem::read(file.clone()) {
                    Some(item) => items.push(item),
                    None => unreadable.push(file),
                }
            }
        }
    }
    items.sort_by(|a, b| a.file.cmp(&b.file));
    (items, unreadable)
}
