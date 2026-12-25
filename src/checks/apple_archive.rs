//! Opens the two formats in which Mac programs, and Mac malware, are delivered: disk images (`.dmg`)
//! and installers (`.pkg`). Everything is read in memory: nothing is mounted, installed or run.
//!
//! Files of a disk image are found by how they start, not through its file system. Two limits follow:
//! archives other than installers are not opened there, and a program split in pieces is seen with
//! its code but not byte for byte.
use super::archive::{Budget, read_xz};
use crate::mac;
use bzip2::read::BzDecoder;
use flate2::read::ZlibDecoder;
use std::io::{Cursor, Read};

const SECTOR: usize = 512;
/// Files start on such a boundary on a Mac disk.
pub const BLOCK: usize = 4096;
/// The end of a disk image, which says where everything is.
const TRAILER: usize = 512;
/// When a program does not say how long it is.
const UNKNOWN_SIZE: usize = 4 * 1024 * 1024;
const LARGEST_TEXT: usize = 1024 * 1024;

fn number<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(number(bytes, at)?)).ok()
}

fn u64_at(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64::from_be_bytes(number(bytes, at)?)).ok()
}

fn part(bytes: &[u8], start: usize, size: usize) -> Option<&[u8]> {
    bytes.get(start..start.checked_add(size)?)
}

// Disk images

pub fn is_disk_image(content: &[u8]) -> bool {
    trailer(content).is_some() || content.starts_with(b"encrcdsa")
}

fn trailer(content: &[u8]) -> Option<&[u8]> {
    content.get(content.len().checked_sub(TRAILER)?..).filter(|end| end.starts_with(b"koly"))
}

/// The unpacked content of each volume.
pub fn volumes(content: &[u8], budget: &mut Budget) -> Option<Vec<Vec<u8>>> {
    // An image locked with a password has no readable trailer.
    let Some(tables) = trailer(content).and_then(|trailer| tables(content, trailer)) else { return budget.give_up() };
    Some(tables.iter().map(|(start, table)| volume(content.get(*start..).unwrap_or_default(), table, budget)).collect())
}

/// Where the data starts, and the table of pieces of each volume.
fn tables(content: &[u8], trailer: &[u8]) -> Option<Vec<(usize, Vec<u8>)>> {
    let start = u64_at(trailer, 24)?;
    let description = part(content, u64_at(trailer, 216)?, u64_at(trailer, 224)?)?;
    let description = plist::Value::from_reader_xml(Cursor::new(description)).ok()?;
    let volumes = description.as_dictionary()?.get("resource-fork")?.as_dictionary()?.get("blkx")?.as_array()?;
    let table = |volume: &plist::Value| Some((start, volume.as_dictionary()?.get("Data")?.as_data()?.to_vec()));
    Some(volumes.iter().filter_map(table).filter(|(_, table)| table.starts_with(b"mish")).collect())
}

/// What could be unpacked. The budget says whether something is missing.
fn volume(data: &[u8], table: &[u8], budget: &mut Budget) -> Vec<u8> {
    const HEADER: usize = 204;
    const PIECE: usize = 40;
    const LARGEST_GAP: usize = 1024 * 1024;
    const RAW: usize = 1;
    const ZLIB: usize = 0x8000_0005;
    const BZIP2: usize = 0x8000_0006;
    const LZFSE: usize = 0x8000_0007;
    const LZMA: usize = 0x8000_0008;
    const NOTHING: [usize; 4] = [0, 2, 0x7fff_fffe, 0xffff_ffff];

    let mut out = Vec::new();
    for piece in table.get(HEADER..).unwrap_or_default().as_chunks::<PIECE>().0 {
        let unpack = |budget: &mut Budget| -> Option<Vec<u8>> {
            let kind = u32_at(piece, 0)?;
            let size = u64_at(piece, 16)?.checked_mul(SECTOR)?;
            if NOTHING.contains(&kind) {
                // A short gap can be inside a file, so it keeps its size. The empty space of the disk
                // can be huge: one empty block is enough to separate files.
                let size = if size <= LARGEST_GAP { size } else { BLOCK + size % BLOCK };
                budget.spend(size)?;
                return Some(vec![0; size]);
            }
            let packed = part(data, u64_at(piece, 24)?, u64_at(piece, 32)?)?;
            budget.spend(size)?;
            let mut unpacked = Vec::with_capacity(size);
            let limit = size as u64;
            match kind {
                RAW => unpacked.extend_from_slice(packed.get(..size)?),
                ZLIB => drop(ZlibDecoder::new(packed).take(limit).read_to_end(&mut unpacked).ok()?),
                BZIP2 => drop(BzDecoder::new(packed).take(limit).read_to_end(&mut unpacked).ok()?),
                LZFSE => unpacked = mac::unpack_lzfse(packed, size),
                LZMA => unpacked = read_xz(packed, budget)?,
                _ => return None,
            }
            // Keeps the files that follow on their boundary, even after a damaged piece.
            unpacked.resize(size, 0);
            Some(unpacked)
        };
        match unpack(budget) {
            Some(unpacked) => out.extend_from_slice(&unpacked),
            None => budget.incomplete = true,
        }
    }
    out
}

/// True when macOS compressed some files of this volume. Ronde cannot read those, so the image must
/// not be called clean.
pub fn has_hidden_files(volume: &[u8]) -> bool {
    const KINDS: std::ops::RangeInclusive<u32> = 3..=14;
    // The end of a disk image: version 4, 512 bytes. One inside another is not opened.
    const IMAGE: &[u8] = b"koly\0\0\0\x04\0\0\x02\0";
    if memchr::memmem::find(volume, IMAGE).is_some() {
        return true;
    }
    memchr::memmem::find_iter(volume, b"fpmc")
        .any(|at| number(volume, at + 4).is_some_and(|kind| KINDS.contains(&u32::from_le_bytes(kind))))
}

/// Programs, scripts, short texts and installers found in a volume, without reading its file system.
pub fn files_in<'a>(volume: &'a [u8], budget: &mut Budget) -> Vec<&'a [u8]> {
    let mut file = |rest: &'a [u8]| {
        let size = if is_program(rest) {
            program_size(rest).unwrap_or(UNKNOWN_SIZE)
        } else if rest.starts_with(b"xar!") {
            installer_size(rest, budget)?
        } else if rest.get(..32)?.iter().all(|byte| matches!(byte, b'\t' | b'\n' | b'\r' | b' '..=b'~')) {
            let limit = rest.len().min(LARGEST_TEXT);
            rest.iter().take(limit).position(|byte| *byte == 0).unwrap_or(limit)
        } else {
            return None;
        };
        rest.get(..size.min(rest.len()))
    };
    (0..volume.len()).step_by(BLOCK).filter_map(|start| file(volume.get(start..)?)).collect()
}

fn is_program(bytes: &[u8]) -> bool {
    [b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"].iter().any(|magic| bytes.starts_with(*magic))
}

/// The exact size, so that the fingerprint of the file can be compared too.
fn program_size(bytes: &[u8]) -> Option<usize> {
    const MOST_PARTS: usize = 32;
    const MOST_COMMANDS: usize = 4096;
    const SEGMENT_64: usize = 0x19;
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        let count = u32_at(bytes, 4).filter(|count| (1..=MOST_PARTS).contains(count))?;
        let end = |index: usize| u32_at(bytes, 16 + 20 * index)?.checked_add(u32_at(bytes, 20 + 20 * index)?);
        return (0..count).map(end).collect::<Option<Vec<usize>>>()?.into_iter().max();
    }
    let little = |at: usize| usize::try_from(u32::from_le_bytes(number(bytes, at)?)).ok();
    let little_64 = |at: usize| usize::try_from(u64::from_le_bytes(number(bytes, at)?)).ok();
    if !bytes.starts_with(b"\xcf\xfa\xed\xfe") {
        return None;
    }
    let count = little(16).filter(|count| (1..=MOST_COMMANDS).contains(count))?;
    let (mut at, mut size) = (32, 0);
    for _ in 0..count {
        if little(at)? == SEGMENT_64 {
            size = size.max(little_64(at + 40)?.checked_add(little_64(at + 48)?)?);
        }
        at = at.checked_add(little(at + 4)?.max(8))?;
    }
    (size > 0).then_some(size)
}

// Installers

/// The list of files, as XML, and where their contents start.
fn contents_list(content: &[u8], budget: &mut Budget) -> Option<(String, usize)> {
    let header = usize::from(u16::from_be_bytes(number(content, 4)?));
    let packed = u64_at(content, 8)?;
    let list = budget.read(ZlibDecoder::new(part(content, header, packed)?))?;
    Some((String::from_utf8(list).ok()?, header.checked_add(packed)?))
}

/// Offset, size and packing of each content.
fn entries(list: &str) -> impl Iterator<Item = (usize, usize, bool)> {
    let text = |entry: &str, name: &str| {
        let after = entry.split_once(&format!("<{name}>"))?.1;
        after.split_once('<')?.0.trim().parse::<usize>().ok()
    };
    list.split("<data>").skip(1).filter_map(move |entry| {
        let entry = entry.split("</data>").next()?;
        Some((text(entry, "offset")?, text(entry, "length")?, entry.contains("application/x-gzip")))
    })
}

fn installer_size(content: &[u8], budget: &mut Budget) -> Option<usize> {
    let (list, start) = contents_list(content, budget)?;
    entries(&list).map(|(offset, length, _)| start.checked_add(offset)?.checked_add(length)).max().flatten()
}

pub fn installer_files(content: &[u8], budget: &mut Budget) -> Option<Vec<Vec<u8>>> {
    let Some((list, start)) = contents_list(content, budget) else { return budget.give_up() };
    let mut files = Vec::new();
    for (offset, length, is_packed) in entries(&list) {
        let packed = start.checked_add(offset).and_then(|start| part(content, start, length));
        let file = match packed {
            Some(packed) if is_packed => budget.read(ZlibDecoder::new(packed)),
            Some(packed) => budget.read(packed),
            None => budget.give_up(),
        };
        files.extend(file);
    }
    Some(files)
}

/// Pieces of XZ data, one after the other.
pub fn payload(content: &[u8], budget: &mut Budget) -> Option<Vec<u8>> {
    let mut rest = content.get(12..)?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let piece = u64_at(rest, 8).and_then(|size| part(rest, 16, size));
        let Some(piece) = piece else { return budget.give_up() };
        rest = &rest[16 + piece.len()..];
        // A piece that would not get smaller is stored as it is.
        out.extend(if piece.starts_with(b"\xfd7zXZ\0") { read_xz(piece, budget)? } else { budget.read(piece)? });
    }
    Some(out)
}

/// Content of each file in a `cpio` archive, the format of installer payloads.
pub fn cpio_members(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    const HEADER: usize = 76;
    std::iter::from_fn(move || {
        let header = rest.get(..HEADER).filter(|header| header.starts_with(b"070707"))?;
        let octal = |range: std::ops::Range<usize>| {
            usize::from_str_radix(std::str::from_utf8(header.get(range)?).ok()?, 8).ok()
        };
        let start = HEADER.checked_add(octal(59..65)?)?;
        let content = part(rest, start, octal(65..76)?)?;
        rest = rest.get(start + content.len()..)?;
        Some(content)
    })
}

#[cfg(test)]
mod tests {
    use super::super::archive::search;
    use super::super::archive::tests::{gzip, zip};
    use super::*;
    use rayon::prelude::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    const NEEDLE: &[u8] = b"needle: a short text file that must be found\n";

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let folder = std::env::temp_dir().join(format!("ronde-apple-{name}-{}", std::process::id()));
            fs::create_dir_all(folder.join("root/tool")).unwrap();
            fs::write(folder.join("root/tool/readme.txt"), NEEDLE).unwrap();
            // Written again, because a plain copy keeps the file compression of macOS.
            fs::write(folder.join("root/tool/program"), fs::read("/usr/bin/true").unwrap()).unwrap();
            Folder(folder)
        }

        /// Runs one of Apple's tools on the folder `root`, and returns the file it made.
        fn make(&self, tool: &str, args: &[&str], name: &str) -> Vec<u8> {
            let mut command = Command::new(tool);
            command.args(args).arg(name).current_dir(&self.0).stdin(Stdio::null());
            assert!(command.output().unwrap().status.success(), "{command:?}");
            fs::read(self.0.join(name)).unwrap()
        }

        /// When several images are made at once, macOS sometimes leaves one attached for good.
        fn detach_images(&self) {
            let hdiutil = |args: &[&str]| Command::new("/usr/bin/hdiutil").args(args).output();
            let (Ok(folder), Ok(info)) = (fs::canonicalize(&self.0), hdiutil(&["info"])) else { return };
            let mut ours = false;
            for line in String::from_utf8_lossy(&info.stdout).lines() {
                if let Some((_, image)) = line.split_once("image-path").and_then(|(_, rest)| rest.split_once(": ")) {
                    ours = Path::new(image).starts_with(&folder);
                } else if ours
                    && let Some(disk) = line.split_whitespace().next().filter(|disk| disk.starts_with("/dev/"))
                {
                    let _ = hdiutil(&["detach", "-quiet", "-force", disk]);
                    ours = false;
                }
            }
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            self.detach_images();
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Finds both files. APFS leaves out the empty blocks of a program, and may put other data in
    /// their place: there, its size and its first block are compared.
    fn assert_opens(name: &str, content: &[u8], byte_for_byte: bool) {
        for wanted in [NEEDLE, &fs::read(Path::new("/usr/bin/true")).unwrap()] {
            let mut budget = Budget::default();
            let compared = if byte_for_byte { wanted.len() } else { wanted.len().min(BLOCK) };
            let same = |file: &[u8]| file.len() == wanted.len() && file[..compared] == wanted[..compared];
            let found = search(content, &mut budget, &mut |file| same(file).then_some(()));
            assert!(found.is_some(), "{name}: a file of {} bytes was not found", wanted.len());
        }
        let mut budget = Budget::default();
        assert!(search(content, &mut budget, &mut |_| None::<()>).is_none());
        assert!(!budget.incomplete, "{name}: not read to the end");
        // Damaged at any place: never a crash, whatever is found.
        for cut in [1, 40, content.len() / 3, content.len() / 2, content.len() - 600] {
            let mut damaged = content.to_vec();
            damaged[cut] ^= 0xff;
            search(&damaged, &mut Budget::default(), &mut |_| None::<()>);
            search(&content[..cut], &mut Budget::default(), &mut |_| None::<()>);
        }
    }

    #[test]
    fn opens_every_kind_of_disk_image() {
        let folder = Folder::new("dmg");
        let kinds = [
            ("UDZO", "APFS"),
            ("UDBZ", "APFS"),
            ("ULFO", "APFS"),
            ("ULMO", "APFS"),
            ("UDRO", "APFS"),
            ("UDZO", "HFS+"),
        ];
        kinds.par_iter().for_each(|&(format, system)| {
            let args = ["create", "-quiet", "-srcfolder", "root", "-fs", system, "-format", format];
            let name = format!("{format}-{}.dmg", system.trim_end_matches('+'));
            assert_opens(&name, &folder.make("/usr/bin/hdiutil", &args, &name), system == "HFS+");
        });
    }

    #[test]
    fn opens_archives_inside_a_disk_image() {
        let folder = Folder::new("nested");
        fs::create_dir_all(folder.0.join("full")).unwrap();
        let wanted = |kind: &str| format!("only in the {kind}\n").repeat(400);
        let kinds = [("zip", ""), ("gz", ""), ("tar", "-cf"), ("tgz", "-czf"), ("tbz", "-cjf"), ("txz", "-cJf")];
        for (kind, how) in kinds {
            let (name, packed) = (format!("{kind}.txt"), format!("full/packed.{kind}"));
            fs::write(folder.0.join(&name), wanted(kind)).unwrap();
            match kind {
                "zip" => fs::write(folder.0.join(&packed), zip(&[(&name, wanted(kind).as_bytes())])).unwrap(),
                "gz" => fs::write(folder.0.join(&packed), gzip(wanted(kind).as_bytes())).unwrap(),
                _ => {
                    let mut tar = Command::new("/usr/bin/tar");
                    assert!(tar.args([how, &packed, &name]).current_dir(&folder.0).status().unwrap().success());
                }
            }
        }
        ["APFS", "HFS+"].par_iter().for_each(|system| {
            let name = format!("full-{}.dmg", system.trim_end_matches('+'));
            let args = ["create", "-quiet", "-srcfolder", "full", "-fs", system, "-format", "UDZO"];
            let image = folder.make("/usr/bin/hdiutil", &args, &name);
            for (kind, _) in kinds {
                let same = |file: &[u8]| (file == wanted(kind).as_bytes()).then_some(());
                assert!(search(&image, &mut Budget::default(), &mut { same }).is_some(), "{kind} in {system}");
            }
            let mut budget = Budget::default();
            assert!(search(&image, &mut budget, &mut |_| None::<()>).is_none());
            assert!(!budget.incomplete, "{system}: not read to the end");
        });
        // One image inside another is not opened, so it is never called clean.
        fs::create_dir_all(folder.0.join("twice")).unwrap();
        fs::rename(folder.0.join("full-HFS.dmg"), folder.0.join("twice/inside.dmg")).unwrap();
        let args = ["create", "-quiet", "-srcfolder", "twice", "-format", "UDZO"];
        let mut budget = Budget::default();
        search(&folder.make("/usr/bin/hdiutil", &args, "twice.dmg"), &mut budget, &mut |_| None::<()>);
        assert!(budget.incomplete);
    }

    /// Each block claims to start a program, an archive or both, and none of them ever ends.
    #[test]
    fn a_hostile_disk_image_cannot_keep_ronde_busy() {
        let folder = Folder::new("hostile");
        let starts: [&[u8]; 4] = [b"\xcf\xfa\xed\xfe", b"PK\x03\x04", b"\x1f\x8b\x08", b"\xfd7zXZ\0"];
        starts.par_iter().enumerate().for_each(|(number, start)| {
            let mut block = start.to_vec();
            block.resize(BLOCK, 7);
            let root = folder.0.join(format!("{number}"));
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("many"), block.repeat(48 << 20 >> 12)).unwrap();
            let args = ["create", "-quiet", "-srcfolder", &number.to_string(), "-format", "UDZO"];
            let image = folder.make("/usr/bin/hdiutil", &args, &format!("{number}.dmg"));
            let mut looked = 0;
            let mut budget = Budget::default();
            let began = std::time::Instant::now();
            search(&image, &mut budget, &mut |content| {
                looked += content.len();
                None::<()>
            });
            println!("{start:?}: {} MB looked at in {:?}", looked >> 20, began.elapsed());
            assert!(budget.incomplete && looked <= 768 << 20);
            assert!(began.elapsed().as_secs() < 20);
        });
    }

    #[test]
    fn opens_every_kind_of_installer() {
        let folder = Folder::new("pkg");
        let base = ["--quiet", "--root", "root", "--identifier", "ronde.test", "--version", "1"];
        assert_opens("old", &folder.make("/usr/bin/pkgbuild", &base, "old.pkg"), true);
        let recent = [&base[..], &["--compression", "latest", "--min-os-version", "12.0"]].concat();
        assert_opens("recent", &folder.make("/usr/bin/pkgbuild", &recent, "recent.pkg"), true);
        let product = ["--quiet", "--package", "old.pkg"];
        assert_opens("product", &folder.make("/usr/bin/productbuild", &product, "product.pkg"), true);
    }

    #[test]
    fn files_compressed_by_macos_are_never_called_clean() {
        let folder = Folder::new("hidden");
        fs::copy("/usr/bin/true", folder.0.join("root/tool/hidden")).unwrap();
        let args = ["create", "-quiet", "-srcfolder", "root", "-fs", "APFS", "-format", "UDZO"];
        let image = folder.make("/usr/bin/hdiutil", &args, "hidden.dmg");
        let mut budget = Budget::default();
        assert!(search(&image, &mut budget, &mut |_| None::<()>).is_none());
        assert!(budget.incomplete);
    }

    #[test]
    fn a_locked_image_is_never_called_clean() {
        let mut budget = Budget::default();
        let locked = [b"encrcdsa".as_slice(), &[7; 4096]].concat();
        assert!(search(&locked, &mut budget, &mut |_| None::<()>).is_none());
        assert!(budget.incomplete);
    }
}
