//! Looks inside archives, installers and disk images, with firm limits: an archive can be built to
//! exhaust memory.
use super::apple_archive;
use crate::share::{Part, Share};
use bzip2::bufread::BzDecoder;
use flate2::bufread::GzDecoder;
use lzma_rust2::XzReader;
use std::collections::HashMap;
use std::io::{Cursor, Read};

/// Total size unpacked from one file, all levels included.
const LARGEST_CONTENT: u64 = 256 * 1024 * 1024;
/// An archive that unpacks to more than this waits for its turn, and few have one at the same time.
/// Without this, a handful of small hostile archives would take gigabytes.
const SMALL_CONTENT: u64 = 8 * 1024 * 1024;
static LARGE_ARCHIVES: Share = Share::new(3);
const MOST_MEMBERS: usize = 20_000;
/// Total size looked at for one file. The same bytes can count several times: a volume, then its files.
/// Without this, a hostile disk image could have the same megabytes read thousands of times.
const MOST_WORK: u64 = 3 * LARGEST_CONTENT;
const ZIP: &[u8] = b"PK\x03\x04";
const GZIP: &[u8] = b"\x1f\x8b\x08";
const BZIP2: &[u8] = b"BZh";
const XZ: &[u8] = b"\xfd7zXZ\0";
/// Working memory an XZ file may ask for, in kB. The strongest usual setting needs 65 MB.
const MOST_XZ_MEMORY: u32 = 128 * 1024;
/// A disk image holds an installer, which holds a compressed archive, which holds the files.
const DEEPEST: u8 = 6;

/// What is left of the limits while one file is unpacked.
pub struct Budget {
    bytes: u64,
    members: usize,
    work: u64,
    /// Something was not looked at: too large, locked with a password, or damaged.
    pub incomplete: bool,
    /// Held while a large archive is read.
    turn: Option<Part>,
}

impl Default for Budget {
    fn default() -> Self {
        Budget { bytes: LARGEST_CONTENT, members: MOST_MEMBERS, work: MOST_WORK, incomplete: false, turn: None }
    }
}

impl Budget {
    pub fn read(&mut self, source: impl Read) -> Option<Vec<u8>> {
        self.members = self.members.checked_sub(1).or_else(|| self.give_up())?;
        let mut content = Vec::new();
        // One byte more than allowed tells "full" from "too large".
        let mut source = source.take(self.bytes + 1);
        let small = self.bytes.saturating_sub(LARGEST_CONTENT - SMALL_CONTENT);
        let mut read = source.by_ref().take(small).read_to_end(&mut content);
        if read.is_ok() && content.len() as u64 == small {
            self.wait_for_turn();
            read = source.read_to_end(&mut content);
        }
        if read.is_err() {
            return self.give_up();
        }
        self.spend(content.len())?;
        Some(content)
    }

    /// Takes this many bytes from what is left.
    pub fn spend(&mut self, size: usize) -> Option<()> {
        match self.bytes.checked_sub(size as u64) {
            Some(left) => {
                self.bytes = left;
                if left <= LARGEST_CONTENT - SMALL_CONTENT {
                    self.wait_for_turn();
                }
                Some(())
            }
            None => self.give_up(),
        }
    }

    fn wait_for_turn(&mut self) {
        self.turn.get_or_insert_with(|| LARGE_ARCHIVES.take(1));
    }

    pub fn give_up<T>(&mut self) -> Option<T> {
        self.incomplete = true;
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Zip,
    Gzip,
    Bzip2,
    Xz,
    Tar,
    Cpio,
    /// A `.pkg` file.
    Installer,
    /// The compressed files inside a recent `.pkg`.
    Payload,
    /// A `.dmg` file.
    DiskImage,
}

/// Recognised by content, never by name.
fn format(content: &[u8]) -> Option<Format> {
    const BZIP2_BLOCK: &[u8] = b"\x31\x41\x59\x26\x53\x59";
    // First, because a disk image starts with its first compressed piece, like a plain `.bz2` file.
    if apple_archive::is_disk_image(content) {
        Some(Format::DiskImage)
    } else if content.starts_with(ZIP) {
        Some(Format::Zip)
    } else if content.starts_with(GZIP) {
        Some(Format::Gzip)
    } else if content.starts_with(BZIP2) && content.get(4..10) == Some(BZIP2_BLOCK) {
        Some(Format::Bzip2)
    } else if content.starts_with(XZ) {
        Some(Format::Xz)
    } else if content.get(257..262) == Some(b"ustar") {
        Some(Format::Tar)
    } else if content.starts_with(b"070707") {
        Some(Format::Cpio)
    } else if content.starts_with(b"xar!") {
        Some(Format::Installer)
    } else if content.starts_with(b"pbzx") {
        Some(Format::Payload)
    } else {
        None
    }
}

pub fn is_archive(content: &[u8]) -> bool {
    format(content).is_some()
}

/// Shows every file of an archive to `look`, until it returns an answer.
pub fn search<T>(content: &[u8], budget: &mut Budget, look: &mut impl FnMut(&[u8]) -> Option<T>) -> Option<T> {
    let found = search_level(content, DEEPEST, budget, look);
    budget.turn = None;
    found
}

fn search_level<T>(
    content: &[u8],
    levels: u8,
    budget: &mut Budget,
    look: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    let format = format(content)?;
    if levels == 0 {
        return budget.give_up();
    }
    if format == Format::DiskImage {
        return search_image(content, levels, budget, look);
    }
    let mut member = |content: &[u8], budget: &mut Budget| search_member(content, levels, budget, look);
    let single = match format {
        Format::Gzip => read_pieces(content, GZIP, budget, |rest, budget| budget.read(GzDecoder::new(rest)))?,
        Format::Bzip2 => read_pieces(content, BZIP2, budget, |rest, budget| budget.read(BzDecoder::new(rest)))?,
        Format::Xz => read_xz(content, budget)?,
        Format::Payload => apple_archive::payload(content, budget)?,
        Format::Tar => return tar_members(content).find_map(|(_, content)| member(content, budget)),
        Format::Cpio => return apple_archive::cpio_members(content).find_map(|content| member(content, budget)),
        Format::Zip => return search_zip(content, budget, member),
        Format::Installer => {
            let files = apple_archive::installer_files(content, budget)?;
            return files.iter().find_map(|file| member(file, budget));
        }
        Format::DiskImage => return None,
    };
    member(&single, budget)
}

/// Looks at one file of an archive, then inside it.
fn search_member<T>(
    content: &[u8],
    levels: u8,
    budget: &mut Budget,
    look: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    budget.work = budget.work.checked_sub(content.len() as u64).or_else(|| budget.give_up())?;
    look(content).or_else(|| search_level(content, levels - 1, budget, look))
}

fn search_image<T>(
    content: &[u8],
    levels: u8,
    budget: &mut Budget,
    look: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    for volume in apple_archive::volumes(content, budget)? {
        budget.incomplete |= apple_archive::has_hidden_files(&volume);
        // First as a whole, then each file that starts on its own block.
        let found = search_member(&volume, levels, budget, look).or_else(|| {
            let files = apple_archive::files_in(&volume, budget);
            files.into_iter().find_map(|file| search_member(file, levels, budget, look))
        });
        // Their packed bytes were just looked at: only what they hold is new.
        let found = found.or_else(|| {
            let archives = archives_in(&volume, budget);
            archives.into_iter().find_map(|archive| search_level(archive, levels - 1, budget, look))
        });
        if found.is_some() {
            return found;
        }
    }
    // A file can be made to look like both.
    if content.starts_with(ZIP) {
        search_zip(content, budget, |content, budget| search_member(content, levels, budget, look))
    } else {
        None
    }
}

/// The archives that start on their own block of a volume, one after the other.
fn archives_in<'a>(volume: &'a [u8], budget: &mut Budget) -> Vec<&'a [u8]> {
    const BLOCK: usize = apple_archive::BLOCK;
    let zips = zips_in(volume);
    let mut archives = Vec::new();
    let mut at = 0;
    while let Some(rest) = volume.get(at..).filter(|rest| !rest.is_empty()) {
        let size = match format(rest) {
            // Without its end, it cannot be opened.
            Some(Format::Zip) => zips.get(&at).copied().or_else(|| budget.give_up()),
            Some(Format::Tar) => Some(extent(rest, tar_members(rest).map(|(_, content)| content))),
            Some(Format::Cpio) => Some(extent(rest, apple_archive::cpio_members(rest))),
            // These say where they end only once they are open.
            Some(Format::Gzip | Format::Bzip2 | Format::Xz) => {
                archives.push(rest);
                None
            }
            Some(Format::Installer | Format::Payload | Format::DiskImage) | None => None,
        };
        archives.extend(size.and_then(|size| rest.get(..size)));
        at += size.unwrap_or_default().max(1).next_multiple_of(BLOCK);
    }
    archives
}

/// Where each zip of a volume starts, and its size. Its end says where its start is.
fn zips_in(volume: &[u8]) -> HashMap<usize, usize> {
    const END: usize = 22;
    let read = |at: usize, size: usize| {
        let bytes = volume.get(at..at + size)?;
        Some(bytes.iter().rev().fold(0, |number, byte| number << 8 | usize::from(*byte)))
    };
    memchr::memmem::find_iter(volume, b"PK\x05\x06")
        .filter_map(|end| {
            let start = end.checked_sub(read(end + 12, 4)? + read(end + 16, 4)?)?;
            Some((start, end + END + read(end + 20, 2)? - start))
        })
        .collect()
}

/// Up to the end of the last of these members.
fn extent<'a>(archive: &'a [u8], members: impl Iterator<Item = &'a [u8]>) -> usize {
    members.last().map_or(0, |last| last.as_ptr() as usize - archive.as_ptr() as usize + last.len())
}

/// Compressed data can be made of several pieces, one after the other. What follows the last one is not read.
fn read_pieces(
    mut rest: &[u8],
    start: &[u8],
    budget: &mut Budget,
    read: impl Fn(&mut &[u8], &mut Budget) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while rest.starts_with(start) {
        let mut piece = read(&mut rest, budget)?;
        // Nearly always the only one, and it can be large: moved, not copied.
        if out.is_empty() {
            out = piece;
        } else {
            out.append(&mut piece);
        }
    }
    Some(out)
}

fn search_zip<T>(
    content: &[u8],
    budget: &mut Budget,
    mut member: impl FnMut(&[u8], &mut Budget) -> Option<T>,
) -> Option<T> {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(content)) else { return budget.give_up() };
    for index in 0..archive.len() {
        if budget.members == 0 || budget.bytes == 0 {
            return budget.give_up();
        }
        let unpacked = match archive.by_index(index) {
            Ok(file) if file.is_file() => budget.read(file),
            Ok(_) => None,
            Err(_) => budget.give_up(),
        };
        if let Some(found) = unpacked.and_then(|content| member(&content, budget)) {
            return Some(found);
        }
    }
    None
}

pub fn read_xz(content: &[u8], budget: &mut Budget) -> Option<Vec<u8>> {
    // Its working memory alone can be large.
    budget.wait_for_turn();
    read_pieces(content, XZ, budget, |rest, budget| {
        let piece = budget.read(XzReader::new_mem_limit(&mut *rest, false, MOST_XZ_MEMORY));
        // Empty space may separate two pieces.
        while let Some(after) = rest.strip_prefix(&[0; 4]) {
            *rest = after;
        }
        piece
    })
}

/// Name and content of each regular file in a tar. Stops at the first header that makes no sense.
pub fn tar_members(mut rest: &[u8]) -> impl Iterator<Item = (&str, &[u8])> {
    const BLOCK: usize = 512;
    std::iter::from_fn(move || {
        loop {
            let (header, after) = rest.split_at_checked(BLOCK)?;
            let size = std::str::from_utf8(header.get(124..136)?).ok()?;
            let size = usize::from_str_radix(size.trim_matches(['\0', ' ']), 8).ok()?;
            let content = after.get(..size)?;
            rest = after.get(size.checked_next_multiple_of(BLOCK)?..).unwrap_or_default();
            let name = std::str::from_utf8(header.get(..100)?).unwrap_or_default().trim_end_matches('\0');
            if matches!(header.get(156)?, b'0' | 0) {
                return Some((name, content));
            }
        }
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    pub fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in members {
            writer.start_file(*name, SimpleFileOptions::default()).unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    pub fn tar(name: &str, content: &[u8]) -> Vec<u8> {
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
        header[156] = b'0';
        header[257..262].copy_from_slice(b"ustar");
        let mut out = [&header[..], content].concat();
        out.resize(out.len().next_multiple_of(512) + 1024, 0);
        out
    }

    pub fn gzip(content: &[u8]) -> Vec<u8> {
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        writer.write_all(content).unwrap();
        writer.finish().unwrap()
    }

    fn finds(content: &[u8]) -> (bool, bool) {
        let mut budget = Budget::default();
        let found = search(content, &mut budget, &mut |content| (content == b"needle").then_some(())).is_some();
        (found, budget.incomplete)
    }

    #[test]
    fn finds_a_file_at_every_level_it_promises() {
        let zipped = zip(&[("a", b"hay"), ("b", b"needle")]);
        assert_eq!(finds(&zipped), (true, false));
        assert_eq!(finds(&gzip(&tar("x", b"needle"))), (true, false));
        assert_eq!(finds(&zip(&[("in.zip", &zip(&[("in.zip", &zipped)]))])), (true, false));
        // Too deep: not found, and it says so.
        let nested = |levels| (1..levels).fold(zipped.clone(), |inside, _| zip(&[("in.zip", &inside)]));
        assert_eq!(finds(&nested(DEEPEST)), (true, false));
        assert_eq!(finds(&nested(DEEPEST + 1)), (false, true));
    }

    #[test]
    fn many_large_archives_take_turns_and_are_all_read() {
        let large = gzip(&tar("x", &vec![0; 2 * SMALL_CONTENT as usize]));
        let both = zip(&[("large.tgz", &large), ("b", b"needle")]);
        std::thread::scope(|threads| {
            for _ in 0..12 {
                threads.spawn(|| assert_eq!((finds(&both), finds(&large)), ((true, false), (false, false))));
            }
        });
    }

    #[test]
    fn hostile_archives_end_quickly_and_say_they_were_not_read() {
        let bomb = zip(&[("zeros", &vec![0; 300 << 20])]);
        assert!(bomb.len() < 1 << 20);
        assert_eq!(finds(&bomb), (false, true));
        assert_eq!(finds(b"PK\x03\x04 not really a zip"), (false, true));
        assert_eq!(finds(b"\x1f\x8b\x08 not really a gzip"), (false, true));
        let mut endless = tar("x", b"hay");
        endless[124..135].copy_from_slice(b"77777777777");
        assert_eq!(finds(&endless), (false, false));
        assert_eq!(finds(b"plain"), (false, false));
        for start in [&b"\xfd7zXZ\0"[..], b"BZh9\x31\x41\x59\x26\x53\x59", b"xar!", b"pbzx\0\0\0\0\0\0\0\0"] {
            assert_eq!(finds(&[start, b" and nothing that makes sense"].concat()), (false, true), "{start:?}");
        }
    }
}
