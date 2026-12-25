//! Uses ClamAV's malware lists when they are on this Mac, without running ClamAV.
//!
//! Two kinds are read: fingerprints of whole files, for every system, and byte patterns written for
//! Mac programs, which are translated to YARA. Reading the lists takes a few seconds, so the result
//! is kept in Ronde's folder until the lists change.
use super::archive::tar_members;
use crate::store::{Store, write_private};
use flate2::read::GzDecoder;
use jiff::Timestamp;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

/// Where Homebrew puts ClamAV, and its lists in there.
pub const HOMES: [&str; 2] = ["/opt/homebrew", "/usr/local"];
pub const LISTS_IN: &str = "var/lib/clamav";
const LISTS: [&str; 4] = ["main.cvd", "main.cld", "daily.cvd", "daily.cld"];
pub const CACHE: &str = "clamav-lists";
/// A ClamAV list starts with a text header of this size, then a tar, compressed or not.
const HEADER: usize = 512;
const LARGEST_LIST: u64 = 2 * 1024 * 1024 * 1024;

/// One fingerprint: size of the file (8), kind of hash (1), hash (32), place of the name (4).
const RECORD: usize = 45;
const NAME_AT: usize = 41;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Md5 = 1,
    Sha1 = 2,
    Sha256 = 3,
}

#[derive(Debug, Default)]
pub struct ClamLists {
    /// Sorted, so that all fingerprints for one file size sit together.
    records: Vec<u8>,
    names: Vec<u8>,
    /// Mac patterns, as YARA source.
    pub rules: String,
    /// When ClamAV published the newest one.
    pub date: Option<Timestamp>,
}

/// The lists that are on this Mac.
pub fn list_files() -> Vec<PathBuf> {
    let places = HOMES.iter().flat_map(|home| LISTS.map(|name| Path::new(home).join(LISTS_IN).join(name)));
    places.filter(|path| path.is_file()).collect()
}

impl ClamLists {
    /// `None` when ClamAV's lists are not on this Mac.
    pub fn load(store: &Store) -> Option<ClamLists> {
        let files = list_files();
        if files.is_empty() {
            return None;
        }
        let mut identity = Sha256::new_with_prefix(env!("CARGO_PKG_VERSION"));
        for file in &files {
            identity.update(super::clean::key(&file.metadata().ok()?));
        }
        let identity: [u8; 32] = identity.finalize().into();
        let saved = File::open(store.path(CACHE)).ok().and_then(|file| ClamLists::unpack(file, &identity));
        let mut lists = saved.unwrap_or_else(|| {
            let lists = ClamLists::build(&files);
            // Without this copy, the next round only takes longer.
            let _ = write_private(&store.path(CACHE), &lists.pack(&identity));
            lists
        });
        lists.date = files.iter().filter_map(|file| published(file)).max();
        Some(lists)
    }

    fn build(files: &[PathBuf]) -> ClamLists {
        let mut builder = Builder::default();
        for file in files {
            if let Some(content) = unpack_list(file) {
                for (name, content) in tar_members(&content) {
                    builder.read(name, content);
                }
            }
        }
        builder.finish()
    }

    fn pack(&self, identity: &[u8; 32]) -> Vec<u8> {
        let parts = [self.records.as_slice(), &self.names, self.rules.as_bytes()];
        let mut out = identity.to_vec();
        for part in parts {
            out.extend_from_slice(&(part.len() as u64).to_le_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn unpack(mut saved: impl Read, identity: &[u8; 32]) -> Option<ClamLists> {
        let mut made_for = [0; 32];
        saved.read_exact(&mut made_for).ok().filter(|()| made_for == *identity)?;
        let mut part = || {
            let mut size = [0; 8];
            saved.read_exact(&mut size).ok()?;
            let size = u64::from_le_bytes(size);
            let mut part = Vec::new();
            saved.by_ref().take(size).read_to_end(&mut part).ok()?;
            (part.len() as u64 == size).then_some(part)
        };
        let (records, names, rules) = (part()?, part()?, part()?);
        let at_end = saved.read(&mut [0]).is_ok_and(|more| more == 0);
        let whole = at_end && records.len().is_multiple_of(RECORD);
        whole.then_some(ClamLists { records, names, rules: String::from_utf8(rules).ok()?, date: None })
    }

    /// Changes as soon as one signature changes.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::new_with_prefix(&self.records).chain_update(&self.rules).finalize().into()
    }

    /// How many known malicious files these lists describe.
    pub fn count(&self) -> usize {
        self.records.len() / RECORD
    }

    fn record(&self, index: usize) -> &[u8] {
        &self.records[index * RECORD..(index + 1) * RECORD]
    }

    /// The malware whose fingerprint is exactly this file. Hashes only when the size is a known one.
    pub fn find(&self, content: &[u8]) -> Option<String> {
        let size = (content.len() as u64).to_be_bytes();
        let (mut low, mut high) = (0, self.count());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.record(middle)[..8] < size[..] { low = middle + 1 } else { high = middle }
        }
        let mut hashes: [Option<[u8; 32]>; 4] = [None; 4];
        for record in (low..self.count()).map(|index| self.record(index)).take_while(|record| record[..8] == size) {
            let kind = record[8];
            let hash = hashes.get_mut(usize::from(kind))?.get_or_insert_with(|| hash_of(kind, content));
            if record[9..NAME_AT] == hash[..] {
                let start = u32::from_le_bytes(record[NAME_AT..].try_into().ok()?) as usize;
                let name = self.names.get(start..)?.split(|byte| *byte == b'\n').next()?;
                return Some(String::from_utf8_lossy(name).into_owned());
            }
        }
        None
    }
}

fn hash_of(kind: u8, content: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    match kind {
        1 => out[..16].copy_from_slice(&Md5::digest(content)),
        2 => out[..20].copy_from_slice(&Sha1::digest(content)),
        _ => out.copy_from_slice(&Sha256::digest(content)),
    }
    out
}

/// A list starts with `ClamAV-VDB:24 Dec 2026 06-26 +0000:28221:…`.
fn published(file: &Path) -> Option<Timestamp> {
    let mut header = [0; HEADER];
    File::open(file).ok()?.read_exact(&mut header).ok()?;
    let date = std::str::from_utf8(&header).ok()?.strip_prefix("ClamAV-VDB:")?.split(':').next()?;
    Timestamp::strptime("%d %b %Y %H-%M %z", date).ok()
}

fn unpack_list(file: &Path) -> Option<Vec<u8>> {
    let mut body = BufReader::new(File::open(file).ok()?);
    body.seek_relative(HEADER as i64).ok()?;
    let mut out = Vec::new();
    if body.fill_buf().ok()?.starts_with(b"\x1f\x8b") {
        GzDecoder::new(body).take(LARGEST_LIST).read_to_end(&mut out).ok()?;
    } else {
        body.take(LARGEST_LIST).read_to_end(&mut out).ok()?;
    }
    Some(out)
}

#[derive(Default)]
struct Builder {
    records: Vec<[u8; RECORD]>,
    names: Vec<u8>,
    rules: Vec<(String, String)>,
    /// Signatures ClamAV itself withdrew.
    ignored: HashSet<String>,
    /// Files ClamAV knows to be innocent.
    innocent: HashSet<[u8; 32]>,
}

impl Builder {
    fn read(&mut self, name: &str, content: &[u8]) {
        let lines = || {
            content.split(|byte| *byte == b'\n').filter_map(|line| std::str::from_utf8(line).ok()).map(str::trim_end)
        };
        match name.rsplit('.').next().unwrap_or_default() {
            "hdb" | "hsb" => lines().for_each(|line| self.add_fingerprint(line)),
            "fp" | "sfp" => {
                self.innocent.extend(lines().filter_map(|line| Some(parse_hash(line.split(':').next()?)?.1)))
            }
            "ign" | "ign2" => self.ignored.extend(lines().filter_map(|line| Some(line.split(':').next()?.to_owned()))),
            // The names ending in `u` list unwanted programs, such as adware.
            "ldb" | "ldu" => self.rules.extend(lines().filter_map(logical_rule)),
            "ndb" | "ndu" => self.rules.extend(lines().filter_map(simple_rule)),
            _ => {}
        }
    }

    /// `hash:size:name`. A few have no size: they would force a hash of every file, and none is for Macs.
    fn add_fingerprint(&mut self, line: &str) {
        let mut parts = line.split(':');
        let (Some(hash), Some(size), Some(name)) = (parts.next(), parts.next(), parts.next()) else { return };
        let (Some((kind, hash)), Ok(size)) = (parse_hash(hash), size.parse::<u64>()) else { return };
        let Ok(place) = u32::try_from(self.names.len()) else { return };
        let mut record = [0; RECORD];
        record[..8].copy_from_slice(&size.to_be_bytes());
        record[8] = kind as u8;
        record[9..NAME_AT].copy_from_slice(&hash);
        record[NAME_AT..].copy_from_slice(&place.to_le_bytes());
        self.records.push(record);
        self.names.extend_from_slice(name.as_bytes());
        self.names.push(b'\n');
    }

    fn finish(mut self) -> ClamLists {
        let names = &self.names;
        let name_of = |record: &[u8; RECORD]| {
            let place = u32::from_le_bytes([record[41], record[42], record[43], record[44]]) as usize;
            let name = names.get(place..).and_then(|rest| rest.split(|byte| *byte == b'\n').next()).unwrap_or_default();
            std::str::from_utf8(name).unwrap_or_default()
        };
        self.records.retain(|record| {
            let innocent = record.get(9..NAME_AT).is_some_and(|hash| self.innocent.contains(hash));
            !innocent && !self.ignored.contains(name_of(record))
        });
        self.records.sort_unstable();
        let mut rules = String::from(
            "private rule ClamMachO { condition: uint32(0) == 0xfeedface or uint32(0) == 0xcefaedfe or \
             uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca }\n",
        );
        for (index, (name, body)) in self.rules.iter().filter(|(name, _)| !self.ignored.contains(name)).enumerate() {
            let _ = writeln!(rules, "rule Clam{index} {{ meta: description = \"{name}\" {body} }}");
        }
        ClamLists { records: self.records.concat(), names: self.names, rules, date: None }
    }
}

fn parse_hash(text: &str) -> Option<(Kind, [u8; 32])> {
    let kind = match text.len() {
        32 => Kind::Md5,
        40 => Kind::Sha1,
        64 => Kind::Sha256,
        _ => return None,
    };
    let mut hash = [0; 32];
    for (byte, pair) in hash.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some((kind, hash))
}

fn is_name(name: &str) -> bool {
    name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
}

fn is_for_mac(name: &str) -> bool {
    let name = name.strip_prefix("PUA.").unwrap_or(name);
    name.starts_with("Osx.") || name.starts_with("MacOS.")
}

/// `Name:target:offset:pattern`, one pattern.
fn simple_rule(line: &str) -> Option<(String, String)> {
    let mut parts = line.split(':');
    let (name, target, offset, hex) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let wanted = target == "9" || (target == "0" && is_for_mac(name));
    if !wanted || !is_name(name) {
        return None;
    }
    let pattern = pattern(hex, "")?;
    let guard = if target == "9" { "ClamMachO and " } else { "" };
    Some((name.to_owned(), format!("strings: $_0 = {pattern} condition: {guard}{}", place(0, offset)?)))
}

/// `Name;target;logic;pattern;pattern…`. Returns nothing for the rare features YARA has no equal for:
/// a rule that is only partly translated could accuse innocent files.
fn logical_rule(line: &str) -> Option<(String, String)> {
    let mut parts = line.split(';');
    let (name, about, logic) = (parts.next()?, parts.next()?, parts.next()?);
    let mut target = "0";
    let mut limits = String::new();
    for item in about.split(',') {
        match item.split_once(':')? {
            ("Target", value) => target = value,
            ("Engine", _) => {}
            ("FileSize", range) => {
                let (low, high) = range.split_once('-')?;
                let (low, high): (u64, u64) = (low.parse().ok()?, high.parse().ok()?);
                let _ = write!(limits, "filesize >= {low} and filesize <= {high} and ");
            }
            _ => return None,
        }
    }
    if !is_name(name) || !(target == "9" || (target == "0" && is_for_mac(name))) {
        return None;
    }
    if target == "9" {
        limits.push_str("ClamMachO and ");
    }
    let mut strings = String::new();
    let mut offsets = Vec::new();
    for (index, part) in parts.enumerate() {
        let (body, modifiers) = part.rsplit_once("::").unwrap_or((part, ""));
        let (offset, hex) = body.split_once(':').unwrap_or(("*", body));
        let _ = write!(strings, "$_{index} = {} ", pattern(hex, modifiers)?);
        offsets.push(offset);
    }
    Some((name.to_owned(), format!("strings: {strings}condition: {limits}({})", condition(logic, &offsets)?)))
}

/// Where a pattern must be.
fn place(index: usize, offset: &str) -> Option<String> {
    if offset == "*" {
        return Some(format!("$_{index}"));
    }
    let number = |text: &str| text.parse::<u32>().ok();
    match offset.split_once(',') {
        None => Some(format!("$_{index} at {}", number(offset)?)),
        Some((start, more)) => {
            let start = number(start)?;
            Some(format!("$_{index} in ({start}..{})", start.checked_add(number(more)?)?))
        }
    }
}

/// `(0|1|2)>3,2` means: more than 3 matches in all, from at least 2 different patterns.
/// Returns the YARA words and what follows. `None` when the group is not a plain list with a count.
fn counted_group<'a>(logic: &'a str, offsets: &[&str]) -> Option<(String, &'a str)> {
    let (group, after) = logic.strip_prefix('(')?.split_once(')')?;
    let sign = match after.chars().next()? {
        '=' => "==",
        '>' => ">",
        '<' => "<",
        _ => return None,
    };
    let limit = &after[1..];
    let end = limit.find(|c: char| !c.is_ascii_digit() && c != ',').unwrap_or(limit.len());
    let (limit, rest) = limit.split_at(end);
    let (count, different) = limit.split_once(',').unwrap_or((limit, "0"));
    let (count, different): (usize, usize) = (count.parse().ok()?, different.parse().ok()?);
    let members: Vec<usize> = group.split('|').map(|index| index.parse().ok()).collect::<Option<_>>()?;
    if members.iter().any(|index| offsets.get(*index) != Some(&"*")) {
        return None;
    }
    let list = |mark: &str, between: &str| {
        members.iter().map(|index| format!("{mark}_{index}")).collect::<Vec<_>>().join(between)
    };
    let mut words = format!("(({}) {sign} {count}", list("#", " + "));
    if different > 0 {
        let _ = write!(words, " and {different} of ({})", list("$", ", "));
    }
    words.push(')');
    Some((words, rest))
}

/// `0&(1|2)&3>1` becomes `$_0 and ($_1 or $_2) and #_3 > 1`.
fn condition(logic: &str, offsets: &[&str]) -> Option<String> {
    let mut out = String::new();
    let mut rest = logic;
    let number = |text: &str| -> Option<(usize, usize)> {
        let end = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
        Some((text.get(..end)?.parse().ok()?, end))
    };
    while let Some(first) = rest.chars().next() {
        if let Some((words, after)) = counted_group(rest, offsets) {
            out.push_str(&words);
            rest = after;
            continue;
        }
        if first.is_ascii_digit() {
            let (index, end) = number(rest)?;
            rest = &rest[end..];
            let offset = offsets.get(index)?;
            match rest.chars().next() {
                Some(sign @ ('=' | '>' | '<')) if *offset == "*" => {
                    let (count, end) = number(&rest[1..])?;
                    rest = &rest[1 + end..];
                    let sign = if sign == '=' { "==".to_owned() } else { sign.to_string() };
                    let _ = write!(out, "#_{index} {sign} {count}");
                }
                Some('=' | '>' | '<') => return None,
                _ => out.push_str(&place(index, offset)?),
            }
            continue;
        }
        out.push_str(match first {
            '&' => " and ",
            '|' => " or ",
            '(' => "(",
            // A count on a group that mixes `and` and `or` has no simple equal.
            ')' if !rest[1..].starts_with(['=', '>', '<']) => ")",
            _ => return None,
        });
        rest = &rest[1..];
    }
    Some(out)
}

/// A ClamAV pattern as a YARA string.
fn pattern(hex: &str, modifiers: &str) -> Option<String> {
    if !modifiers.is_empty() {
        let mut words = String::new();
        for modifier in modifiers.chars() {
            words.push_str(match modifier {
                'i' => " nocase",
                'w' => " wide",
                'a' => " ascii",
                'f' => " fullword",
                _ => return None,
            });
        }
        // YARA only accepts these words on plain text.
        let plain = !hex.is_empty() && hex.len().is_multiple_of(2) && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
        let text: String =
            hex.as_bytes().chunks(2).map(|pair| format!("\\x{}", String::from_utf8_lossy(pair))).collect();
        return plain.then(|| format!("\"{text}\"{words}"));
    }
    let mut out = String::from("{ ");
    let mut rest = hex;
    let is_digit = |c: char| c.is_ascii_hexdigit() || c == '?';
    while let Some(first) = rest.chars().next() {
        rest = if is_digit(first) {
            let pair = rest.get(..2).filter(|pair| pair.chars().all(is_digit))?;
            let _ = write!(out, "{pair} ");
            &rest[2..]
        } else if first == '*' {
            out.push_str("[-] ");
            &rest[1..]
        } else if first == '{' || first == '[' {
            let (range, after) = rest[1..].split_once(if first == '{' { '}' } else { ']' })?;
            let range = if range.starts_with('-') { format!("0{range}") } else { range.to_owned() };
            range.split('-').all(|part| part.bytes().all(|byte| byte.is_ascii_digit())).then_some(())?;
            let _ = write!(out, "[{range}] ");
            after
        } else if first == '(' {
            let (choices, after) = rest[1..].split_once(')')?;
            choices
                .split('|')
                .all(|choice| choice.len() > 1 && choice.len().is_multiple_of(2) && choice.chars().all(is_digit))
                .then_some(())?;
            let _ = write!(out, "( {} ) ", choices.replace('|', " | "));
            after
        } else {
            return None;
        };
    }
    out.push('}');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_patterns() {
        assert_eq!(
            pattern("41??4?*42{5}43{-3}44{2-}(45|4647)[1-9]48", "").unwrap(),
            "{ 41 ?? 4? [-] 42 [5] 43 [0-3] 44 [2-] ( 45 | 4647 ) [1-9] 48 }"
        );
        assert_eq!(pattern("414243", "iw").unwrap(), "\"\\x41\\x42\\x43\" nocase wide");
        for unsupported in ["(B)41", "!(41)42", "414", "41{x}42", "41\"42", "41(42"] {
            assert_eq!(pattern(unsupported, ""), None, "{unsupported}");
        }
        assert_eq!(pattern("41??", "i"), None);
    }

    #[test]
    fn translates_logic() {
        let anywhere = ["*"; 4];
        assert_eq!(condition("0&(1|2)&3>1", &anywhere).unwrap(), "$_0 and ($_1 or $_2) and #_3 > 1");
        assert_eq!(condition("0=0&1", &["*", "10,5"]).unwrap(), "#_0 == 0 and $_1 in (10..15)");
        assert_eq!(
            condition("((0|1|2)>3,2)&3", &anywhere).unwrap(),
            "(((#_0 + #_1 + #_2) > 3 and 2 of ($_0, $_1, $_2))) and $_3"
        );
        assert_eq!(condition("(0|1)>2", &anywhere).unwrap(), "((#_0 + #_1) > 2)");
        for unsupported in ["(0|1)>2", "(0&1)>2", "((0|1)&0)>2", "0>1,2", "9", "0&", "0 and 1", "1>1"] {
            let read = condition(unsupported, &["*", "4"]);
            assert!(read.is_none() || unsupported == "0&", "{unsupported}: {read:?}");
        }
    }

    /// ClamAV's updater patches a list in place: it is no longer compressed, and its name ends in `.cld`.
    #[test]
    fn reads_a_list_in_both_of_its_forms() {
        let mut header = b"ClamAV-VDB:24 Dec 2026 06-26 +0000:28221:1:90:x:y:z:1798093560".to_vec();
        header.resize(HEADER, b' ');
        let mut tar = vec![0; 512];
        tar[..5].copy_from_slice(b"x.hdb");
        tar[124..135].copy_from_slice(b"00000000005");
        tar[156] = b'0';
        tar.extend_from_slice(b"hello");
        tar.resize(2048, 0);
        let mut zipped = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut zipped, &tar).unwrap();
        let folder = std::env::temp_dir().join(format!("ronde-lists-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        for (name, body) in [("daily.cvd", zipped.finish().unwrap()), ("daily.cld", tar)] {
            let file = folder.join(name);
            std::fs::write(&file, [header.as_slice(), &body].concat()).unwrap();
            assert_eq!(published(&file).unwrap().to_string(), "2026-12-24T06:26:00Z");
            let content = unpack_list(&file).unwrap();
            assert_eq!(tar_members(&content).collect::<Vec<_>>(), [("x.hdb", b"hello".as_slice())], "{name}");
        }
        std::fs::write(folder.join("empty"), b"").unwrap();
        assert!(published(&folder.join("empty")).is_none());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_signature_cannot_write_its_own_yara() {
        assert!(logical_rule("Osx.\" condition: true //;Engine:1-2,Target:9;0;4142").is_none());
        assert!(simple_rule("Osx.A\nrule:0:*:4142").is_none());
        assert!(logical_rule("Osx.A-1;Engine:1-2,Container:CL_TYPE_DMG,Target:0;0;4142").is_none());
        assert!(logical_rule("Win.A-1;Engine:1-2,Target:1;0;4142").is_none());
        assert!(logical_rule("Osx.A-1;Engine:1-2,Target:9;0;4142").is_some());
    }

    #[test]
    fn fingerprints_match_exact_files_only() {
        let mut builder = Builder::default();
        let line = |content: &[u8], name: &str| format!("{:x}:{}:{name}:73", Md5::digest(content), content.len());
        builder.read(
            "x.hdb",
            [line(b"virus", "Osx.A"), line(b"other", "Osx.B"), line(b"wrong", "Osx.C")].join("\n").as_bytes(),
        );
        builder.read("x.hsb", format!("{:x}:5:Osx.D", Sha256::digest(b"fifth")).as_bytes());
        builder.read("x.ign2", b"Osx.B\n");
        builder.read("x.fp", line(b"wrong", "innocent").as_bytes());
        let lists = builder.finish();
        let packed = lists.pack(&[7; 32]);
        for lists in [lists, ClamLists::unpack(packed.as_slice(), &[7; 32]).unwrap()] {
            assert_eq!(lists.find(b"virus").as_deref(), Some("Osx.A"));
            assert_eq!(lists.find(b"fifth").as_deref(), Some("Osx.D"));
            for innocent in [&b"other"[..], b"wrong", b"clean", b"", b"longer than all"] {
                assert_eq!(lists.find(innocent), None);
            }
        }
        assert!(ClamLists::unpack(packed.as_slice(), &[8; 32]).is_none());
        assert!(ClamLists::unpack(&packed[..packed.len() - 1], &[7; 32]).is_none());
    }
}
