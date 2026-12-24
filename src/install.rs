//! Starts the app at login and again after a crash, through macOS itself (`launchd`).
use crate::mac;
use crate::store::{Store, write_private};
use plist::{Dictionary, Value};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const LABEL: &str = "local.ronde.watch";
const APP: &str = "local.ronde.app";
const LAUNCHCTL: &str = "/bin/launchctl";
/// Seconds macOS waits before it starts Ronde again, so that a repeated crash cannot slow the Mac.
const WAIT: i64 = 10;
const LONGEST_REFUSAL: Duration = Duration::from_secs(8);
/// How macOS starts the app at login.
pub const AT_LOGIN: [&str; 2] = ["app", "--at-login"];

fn startup_file(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents").join(format!("{LABEL}.plist"))
}

/// True when the app sits in an Applications folder. Elsewhere, macOS may run it from a temporary copy
/// (it does so for an app opened straight from Downloads), and refuses its connection filter.
pub fn is_in_place() -> bool {
    let folders = [PathBuf::from("/Applications"), mac::home().join("Applications")];
    app_program().is_none_or(|program| folders.iter().any(|folder| program.starts_with(folder)))
}

/// The program inside the app. `None` when Ronde runs outside of it, as a plain command.
pub fn app_program() -> Option<PathBuf> {
    let program = std::env::current_exe().ok()?.canonicalize().ok()?;
    program.parent()?.ends_with("Contents/MacOS").then_some(program)
}

fn description(program: &Path, log: &Path) -> Dictionary {
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let command = [text(program)].into_iter().chain(AT_LOGIN.map(str::to_owned)).map(Value::from).collect();
    // Started again after a crash, but not after its owner chose Quit.
    let after_crash = Dictionary::from_iter([("SuccessfulExit".to_owned(), Value::from(false))]);
    let entries: [(&str, Value); 9] = [
        ("Label", LABEL.into()),
        // Shows Ronde's name and icon in System Settings.
        ("AssociatedBundleIdentifiers", APP.into()),
        ("ProgramArguments", Value::Array(command)),
        ("RunAtLoad", true.into()),
        ("KeepAlive", after_crash.into()),
        ("ThrottleInterval", WAIT.into()),
        ("LimitLoadToSessionType", "Aqua".into()),
        ("ProcessType", "Interactive".into()),
        ("StandardErrorPath", text(log).into()),
    ];
    entries.into_iter().map(|(key, value)| (key.to_owned(), value)).collect()
}

fn domain(home: &Path) -> io::Result<String> {
    Ok(format!("gui/{}", fs::metadata(home)?.uid()))
}

/// Writes the startup file. macOS reads it at the next login.
pub fn write(store: &Store) -> Result<PathBuf, String> {
    let program = app_program().ok_or("Open Ronde.app and turn on “Open with your Mac” there.")?;
    if program.components().any(|part| part.as_os_str() == "AppTranslocation") {
        return Err("Move Ronde to the Applications folder, then open it again.".to_owned());
    }
    let file = startup_file(&mac::home());
    let text = |error: io::Error| error.to_string();
    let mut content = Vec::new();
    let description = Value::Dictionary(description(&program, &store.path("ronde.log")));
    description.to_writer_xml(&mut content).map_err(|error| error.to_string())?;
    fs::create_dir_all(file.parent().ok_or("no folder")?).map_err(text)?;
    write_private(&file, &content).map_err(text)?;
    Ok(file)
}

/// Writes the startup file and starts the app now, under the care of macOS.
pub fn install(store: &Store) -> Result<PathBuf, String> {
    let file = write(store)?;
    let domain = domain(&mac::home()).map_err(|error| error.to_string())?;
    // Fails when nothing was installed yet, which is fine.
    let _ = mac::run(LAUNCHCTL, &["bootout", &format!("{domain}/{LABEL}")]);
    entrust(&domain, &file)?;
    // An earlier Ronde without a window kept a copy of itself here.
    remove(&store.path("ronde"))?;
    Ok(file)
}

/// Asks macOS to look after the app. It refuses for a moment, until the earlier Ronde is really gone.
fn entrust(domain: &str, file: &Path) -> Result<(), String> {
    let end = Instant::now() + LONGEST_REFUSAL;
    loop {
        let answer = mac::run(LAUNCHCTL, &["bootstrap", domain, &file.to_string_lossy()])?;
        if answer.trim().is_empty() {
            return Ok(());
        }
        if Instant::now() > end {
            return Err(answer.trim().to_owned());
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// Asks macOS to start the copy it looks after.
pub fn restart() -> Result<(), String> {
    let home = mac::home();
    let domain = domain(&home).map_err(|error| error.to_string())?;
    let answer = mac::run(LAUNCHCTL, &["kickstart", &format!("{domain}/{LABEL}")])?;
    // macOS only knows it after a login, or once it was asked.
    if answer.trim().is_empty() { Ok(()) } else { entrust(&domain, &startup_file(&home)) }
}

fn remove(file: &Path) -> Result<(), String> {
    match fs::remove_file(file) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(format!("{}: {error}", file.display())),
        _ => Ok(()),
    }
}

/// Ronde no longer opens at login. The one that runs now goes on.
pub fn forget() -> Result<(), String> {
    remove(&startup_file(&mac::home()))
}

/// Stops the app started by macOS and forgets it. What Ronde remembers about this Mac stays.
pub fn uninstall(store: &Store) -> Result<(), String> {
    let domain = domain(&mac::home()).map_err(|error| error.to_string())?;
    let _ = mac::run(LAUNCHCTL, &["bootout", &format!("{domain}/{LABEL}")]);
    remove(&store.path("ronde"))?;
    forget()
}

fn started_program(file: &Path) -> Option<Vec<String>> {
    let command = mac::read_plist(file)?.get("ProgramArguments")?.as_array()?.clone();
    command.into_iter().map(Value::into_string).collect()
}

/// True when macOS opens this very app at login.
pub fn is_installed() -> bool {
    let command = started_program(&startup_file(&mac::home())).unwrap_or_default();
    let program = app_program().map(|program| program.to_string_lossy().into_owned());
    program.is_some_and(|program| command.first() == Some(&program) && command[1..] == AT_LOGIN)
}

/// True when macOS starts an older Ronde, or one that is somewhere else.
pub fn is_outdated() -> bool {
    app_program().is_some() && startup_file(&mac::home()).exists() && !is_installed()
}

/// True only for this version of Ronde itself. A changed copy is judged like any other program.
pub fn is_this_program(program: &Path) -> bool {
    let Ok(mine) = std::env::current_exe() else { return false };
    if mine == program {
        return true;
    }
    let is_same_size = fs::metadata(&mine).and_then(|mine| Ok(mine.len() == fs::metadata(program)?.len()));
    is_same_size.unwrap_or(false)
        && fs::read(&mine).is_ok_and(|mine| fs::read(program).is_ok_and(|other| mine == other))
}

/// True only for Ronde's own startup file, starting exactly this version of Ronde.
pub fn is_ours(file: &Path, program: Option<&Path>) -> bool {
    file == startup_file(&mac::home()) && program.is_some_and(is_this_program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_starts_it_again_after_a_crash_but_not_after_quit() {
        let described = description(Path::new("/Applications/Ronde.app/Contents/MacOS/Ronde"), Path::new("/a/log"));
        let command = described["ProgramArguments"].as_array().unwrap();
        assert_eq!(command[1..].iter().filter_map(Value::as_string).collect::<Vec<_>>(), AT_LOGIN);
        assert_eq!(described["RunAtLoad"].as_boolean(), Some(true));
        let again = described["KeepAlive"].as_dictionary().unwrap();
        assert_eq!(again["SuccessfulExit"].as_boolean(), Some(false));
    }

    #[test]
    fn another_startup_file_is_never_ours() {
        let me = std::env::current_exe().unwrap();
        assert!(!is_ours(Path::new("/tmp/local.ronde.watch.plist"), Some(&me)));
        assert!(!is_ours(&startup_file(&mac::home()), Some(Path::new("/bin/ls"))));
        assert!(is_ours(&startup_file(&mac::home()), Some(&me)));
    }
}
