//! Everything Ronde asks macOS. Reading only, except pausing, resuming and ending a program.
mod command;
#[allow(unsafe_code)]
mod compression;
#[allow(unsafe_code)]
mod download;
#[allow(unsafe_code)]
mod icons;
#[allow(unsafe_code)]
mod kernel;
#[allow(unsafe_code)]
pub mod notification;
mod signature;
mod startup;

pub use command::{Child, run};
pub use compression::unpack_lzfse;
pub use download::download;
pub use icons::icon_of;
pub use kernel::{
    Births, Ends, Listener, News, Process, Remote, Run, attribute, before_leaving, bytes_written, command_line,
    confine, confine_reader, confine_updater, connections, files_being_written, files_named, files_open,
    forced_libraries, free_space, give_way, hide, is_writable_disk, listeners, make_pipe, path_of, pids, pipe_ends,
    release_memory, running,
};
pub use signature::{Signature, Signatures, is_made_by};
pub use startup::{StartupItem, startup_folders, startup_items};

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("/var/empty"))
}

/// Programs that ship with macOS live on a volume macOS itself seals and verifies at startup.
pub fn is_sealed(path: &Path) -> bool {
    const SEALED: [&str; 6] = ["/System", "/usr/bin", "/usr/libexec", "/usr/sbin", "/bin", "/sbin"];
    // The Data volume is mounted under /System but anybody can write there.
    !path.starts_with("/System/Volumes") && SEALED.iter().any(|root| path.starts_with(root))
}

/// True when a program of an ordinary user could swap this file for another.
pub fn is_replaceable(path: &Path) -> bool {
    let open_to_all = |path: &Path| {
        path.metadata().is_ok_and(|info| {
            let shared = info.mode() & 0o002 != 0 && info.mode() & 0o1000 == 0;
            info.uid() != 0 || shared
        })
    };
    !is_sealed(path) && (open_to_all(path) || path.parent().is_some_and(open_to_all))
}

pub fn read_plist(path: impl AsRef<Path>) -> Option<plist::Dictionary> {
    plist::Value::from_file(path).ok()?.into_dictionary()
}

pub fn system_name() -> String {
    let version = read_plist("/System/Library/CoreServices/SystemVersion.plist");
    let version = version.as_ref().and_then(|info| info.get("ProductVersion")?.as_string());
    version.map_or_else(|| "macOS".to_owned(), |version| format!("macOS {version}"))
}

/// The first language set in System Settings, such as `fr-FR`.
pub fn language() -> Option<String> {
    let settings = read_plist(home().join("Library/Preferences/.GlobalPreferences.plist"))?;
    Some(settings.get("AppleLanguages")?.as_array()?.first()?.as_string()?.to_owned())
}
