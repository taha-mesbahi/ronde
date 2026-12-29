//! Who made a program, according to its code signature.
use crate::checks::clean::{Key, key};
use core_foundation::url::CFURL;
use security_framework::os::macos::code_signing::{Flags, SecRequirement, SecStaticCode};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signature {
    /// Made by Apple.
    Apple,
    /// Made by a developer whose identity Apple checked.
    Identified,
    /// Signed with a certificate somebody made alone: a developer at home, or whoever modified an app.
    SelfMade,
    /// Valid, but names nobody: built on this Mac, Homebrew, or anybody.
    Anonymous,
    Unsigned,
    /// Changed after it was signed.
    Broken,
    /// Apple cancelled this developer's certificate, which it does for malware.
    Revoked,
    /// Missing or not readable.
    Unknown,
}

// Codes from Apple's <Security/CSCommon.h> and <Security/cssmapple.h>.
const REQUIREMENT_FAILED: i32 = -67050;
const UNSIGNED: i32 = -67062;
const SIGNATURE_FAILED: i32 = -67061;
const RESOURCES_CHANGED: i32 = -67054;
const CERTIFICATE_REVOKED: i32 = -2_147_409_652;
const NOTARIZATION_REVOKED: i32 = -66992;

// Written in Apple's code requirement language.
const KNOWN_TO_APPLE: &str = "anchor apple generic";
const MADE_BY_APPLE: &str = "anchor apple";
const HAS_CERTIFICATE: &str = "certificate leaf[subject.CN] exists";

/// True when this app is whole, down to its last file, and meets a requirement on its author.
pub fn is_made_by(app: &Path, requirement: &str) -> bool {
    let flags = Flags::STRICT_VALIDATE | Flags::CHECK_NESTED_CODE | Flags::NO_NETWORK_ACCESS;
    CFURL::from_path(app, true)
        .and_then(|url| SecStaticCode::from_path(&url, Flags::NONE).ok())
        .zip(requirement.parse::<SecRequirement>().ok())
        .is_some_and(|(code, requirement)| code.check_validity(flags, &requirement).is_ok())
}

impl Signature {
    /// Checks the program's own code. Never goes online: revocation is only known if macOS already saw it.
    pub fn of(path: &Path) -> Signature {
        if super::is_sealed(path) {
            return Signature::Apple;
        }
        let Some(url) = path.is_file().then(|| CFURL::from_path(path, false)).flatten() else {
            return Signature::Unknown;
        };
        let Ok(code) = SecStaticCode::from_path(&url, Flags::NONE) else { return Signature::Unknown };
        let verify = |flags: Flags, requirement: &str| -> Result<(), i32> {
            let requirement = requirement.parse::<SecRequirement>().map_err(|error| error.code())?;
            code.check_validity(flags | Flags::NO_NETWORK_ACCESS, &requirement).map_err(|error| error.code())
        };
        match verify(Flags::DO_NOT_VALIDATE_RESOURCES, KNOWN_TO_APPLE) {
            Ok(()) if verify(Flags::BASIC_VALIDATE_ONLY, MADE_BY_APPLE).is_ok() => Signature::Apple,
            Ok(()) => Signature::Identified,
            Err(REQUIREMENT_FAILED) if verify(Flags::BASIC_VALIDATE_ONLY, HAS_CERTIFICATE).is_ok() => {
                Signature::SelfMade
            }
            Err(REQUIREMENT_FAILED) => Signature::Anonymous,
            Err(UNSIGNED) => Signature::Unsigned,
            Err(SIGNATURE_FAILED | RESOURCES_CHANGED) => Signature::Broken,
            Err(CERTIFICATE_REVOKED | NOTARIZATION_REVOKED) => Signature::Revoked,
            Err(_) => Signature::Unknown,
        }
    }

    /// The name written in the certificate. Anybody can write any name in a self-made one.
    pub fn signer(path: &Path) -> Option<String> {
        let details = super::run("/usr/bin/codesign", &["-d", "--verbose=2", path.to_str()?]).ok()?;
        let name = details.lines().find_map(|line| line.strip_prefix("Authority="))?;
        Some(crate::text::clip(name, 100))
    }

    /// True when somebody answers for this program.
    pub fn has_author(self) -> bool {
        matches!(self, Signature::Apple | Signature::Identified)
    }
}

/// Signatures already read. A file that changed is read again.
#[derive(Default)]
pub struct Signatures(HashMap<PathBuf, (Option<Key>, Signature)>);

impl Signatures {
    pub fn of(&mut self, path: &Path) -> Signature {
        let now = fs::metadata(path).ok().map(|info| key(&info));
        match self.0.get(path) {
            Some((known, signature)) if *known == now => *signature,
            _ => {
                let signature = Signature::of(path);
                self.0.insert(path.to_path_buf(), (now, signature));
                signature
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_understands_every_requirement() {
        for requirement in [KNOWN_TO_APPLE, MADE_BY_APPLE, HAS_CERTIFICATE] {
            assert!(requirement.parse::<SecRequirement>().is_ok(), "{requirement}");
        }
        assert!(Signature::signer(Path::new("/bin/ls")).is_some_and(|name| !name.is_empty()));
    }

    #[test]
    fn tells_apple_local_unsigned_and_modified_programs_apart() {
        assert_eq!(Signature::of(Path::new("/bin/ls")), Signature::Apple);
        assert_eq!(Signature::of(Path::new("/nowhere/at/all")), Signature::Unknown);

        let me = std::env::current_exe().unwrap();
        assert_eq!(Signature::of(&me), Signature::Anonymous);

        let folder = std::env::temp_dir().join(format!("ronde-signature-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let script = folder.join("script.sh");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        assert_eq!(Signature::of(&script), Signature::Unsigned);

        // A copy of an Apple tool outside the sealed volume keeps Apple's signature until one byte changes.
        let copy = folder.join("ls");
        let mut bytes = fs::read("/bin/ls").unwrap();
        fs::write(&copy, &bytes).unwrap();
        assert_eq!(Signature::of(&copy), Signature::Apple);
        fs::remove_file(&copy).unwrap();
        let text = bytes.windows(5).rposition(|window| window == b"usage").unwrap();
        bytes[text] = b'U';
        fs::write(&copy, &bytes).unwrap();
        assert_eq!(Signature::of(&copy), Signature::Broken);
        fs::remove_dir_all(&folder).unwrap();
    }
}
