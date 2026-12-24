//! Turns what the kernel says about connections into a list people can read: one line per app.
use crate::checks::programs::{author, owner};
use crate::mac::Signature;
use crate::page::desk::{Contact, Trust};
use crate::sentinel::Live;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

/// A short name for a program, that the page can hold without knowing where it is.
fn id(program: &Path) -> String {
    Sha256::digest(program.as_os_str().as_encoded_bytes()).iter().take(10).map(|byte| format!("{byte:02x}")).collect()
}

fn name(program: &Path) -> String {
    let is_app = program.extension().is_some_and(|extension| extension == "app");
    let name = if is_app { program.file_stem() } else { program.file_name() };
    name.unwrap_or_default().to_string_lossy().into_owned()
}

fn trust(signature: Signature) -> Trust {
    match signature {
        Signature::Apple => Trust::Apple,
        signature if signature.has_author() => Trust::Known,
        _ => Trust::Unknown,
    }
}

pub fn list(live: Option<&Live>, blocked: &BTreeSet<PathBuf>) -> Vec<Contact> {
    let mut contacts: BTreeMap<PathBuf, Contact> = BTreeMap::new();
    if let Some(live) = live {
        let network = live.network.lock().unwrap_or_else(PoisonError::into_inner);
        for (program, talker) in &network.talkers {
            let app = owner(program).to_path_buf();
            let contact = contacts.entry(app.clone()).or_insert_with(|| Contact {
                id: id(&app),
                name: name(&app),
                place: None,
                author: author(talker.signature, Some(program)),
                trust: trust(talker.signature),
                remotes: Vec::new(),
                is_active: false,
                is_blocked: blocked.contains(&app),
                last: None,
                program: app,
            });
            // An app is only as well known as its least known part.
            if trust(talker.signature) < contact.trust {
                contact.trust = trust(talker.signature);
                contact.author = author(talker.signature, Some(program));
            }
            contact.is_active |= talker.is_active;
            contact.last = contact.last.max(Some(talker.last));
            contact.remotes.extend(talker.remotes.iter().map(|remote| match remote.address {
                std::net::IpAddr::V4(address) => format!("{address}:{}", remote.port),
                std::net::IpAddr::V6(address) => format!("[{address}]:{}", remote.port),
            }));
        }
    }
    for program in blocked {
        contacts.entry(program.clone()).or_insert_with(|| Contact {
            id: id(program),
            name: name(program),
            place: None,
            author: author(Signature::of(program), Some(program)),
            trust: Trust::Unknown,
            remotes: Vec::new(),
            is_active: false,
            is_blocked: true,
            last: None,
            program: program.clone(),
        });
    }
    let mut contacts: Vec<Contact> = contacts.into_values().collect();
    for contact in &mut contacts {
        contact.remotes.sort();
        contact.remotes.dedup();
    }
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    contacts.iter().for_each(|contact| *names.entry(contact.name.to_lowercase()).or_default() += 1);
    for contact in &mut contacts {
        if names[&contact.name.to_lowercase()] > 1 {
            contact.place = contact.program.parent().map(Path::to_path_buf);
        }
    }
    contacts.sort_by_key(|contact| (!contact.is_active, contact.name.to_lowercase()));
    contacts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::Remote;
    use std::collections::HashMap;

    #[test]
    fn one_line_per_app_as_known_as_its_least_known_part() {
        let live = Live::default();
        let app = "/Applications/Mail Pro.app";
        let remote = |port| BTreeSet::from([Remote { address: "93.184.216.34".parse().unwrap(), port }]);
        let now = HashMap::from([
            (PathBuf::from(format!("{app}/Contents/MacOS/Mail Pro")), remote(443)),
            (PathBuf::from(format!("{app}/Contents/Helper.app/Contents/MacOS/Helper")), remote(80)),
        ]);
        live.network
            .lock()
            .unwrap()
            .update(now, |path| if path.ends_with("Helper") { Signature::Unsigned } else { Signature::Identified });
        let blocked = BTreeSet::from([PathBuf::from("/tmp/other")]);
        let list = list(Some(&live), &blocked);
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].name.as_str(), list[0].trust, list[0].is_active), ("Mail Pro", Trust::Unknown, true));
        assert_eq!(list[0].remotes, ["93.184.216.34:443", "93.184.216.34:80"]);
        assert!(list[1].is_blocked && list[0].id != list[1].id);
    }
}
