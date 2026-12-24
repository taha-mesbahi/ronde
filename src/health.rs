//! Tells a healthy document from one whose content was scrambled, as ransomware does.
//!
//! Encrypted data looks like pure noise. Photos, videos and archives look almost the same, but they
//! start with a known signature that encryption destroys.
use crate::store::{Unread, open_untrusted};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Scrambled,
    /// Too short to tell.
    Unknown,
}

const SAMPLE: usize = 4096;
/// Below this, noise and text cannot be told apart safely.
const SMALLEST: usize = 128;

/// Personal files, with a content that is easy to recognise.
const DOCUMENTS: [&str; 62] = [
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "pdf", "rtf", "txt", "md", "csv", "json", "xml",
    "html", "sql", "pages", "numbers", "key", "epub", "jpg", "jpeg", "png", "gif", "heic", "webp", "tif", "tiff",
    "psd", "mp4", "mov", "m4a", "m4v", "mp3", "wav", "avi", "mkv", "zip", "7z", "gz", "rar", "eml", "sqlite", "rs",
    "py", "js", "java", "swift", "c", "cpp", "h", "go", "php", "css", "sh", "yml", "yaml", "toml", "ini", "ipynb",
];

/// How files of a known kind start.
const STARTS: [&[u8]; 29] = [
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\xd0\xcf\x11\xe0",
    b"\xff\xd8\xff",
    b"\x89PNG",
    b"GIF8",
    b"RIFF",
    b"II*\0",
    b"MM\0*",
    b"8BPS",
    b"ID3",
    b"\xff\xfb",
    b"\xff\xf3",
    b"\xff\xf2",
    b"\xff\xf1",
    b"\xff\xf9",
    b"\x1f\x8b\x08",
    b"BZh",
    b"\xfd7zXZ\0",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x28\xb5\x2f\xfd",
    b"SQLite format 3\0",
    b"bplist00",
    b"OggS",
    b"fLaC",
    b"\x1a\x45\xdf\xa3",
    b"\0GITCRYPT\0",
    b"{\\rtf",
];

pub fn is_document(path: &Path) -> bool {
    let extension = path.extension().map(|extension| extension.to_string_lossy().to_ascii_lowercase());
    extension.is_some_and(|extension| DOCUMENTS.contains(&extension.as_str()))
}

/// `report.docx.locked` was `report.docx`.
pub fn original_name(path: &Path) -> Option<PathBuf> {
    path.extension()?;
    let original = path.with_extension("");
    is_document(&original).then_some(original)
}

pub fn check(path: &Path) -> Result<Health, Unread> {
    let (file, _) = open_untrusted(path)?;
    let mut sample = Vec::with_capacity(SAMPLE);
    file.take(SAMPLE as u64).read_to_end(&mut sample).map_err(|_| Unread::Refused)?;
    Ok(judge(&sample))
}

fn judge(sample: &[u8]) -> Health {
    let is_movie = sample
        .get(4..8)
        .is_some_and(|kind| [&b"ftyp"[..], b"moov", b"mdat", b"wide", b"free", b"skip"].contains(&kind));
    // A PDF may have a few bytes before its signature.
    let is_pdf = sample[..sample.len().min(1024)].windows(5).any(|bytes| bytes == b"%PDF-");
    if is_movie || is_pdf || STARTS.iter().any(|start| sample.starts_with(start)) {
        Health::Healthy
    } else if sample.len() < SMALLEST {
        Health::Unknown
    } else if is_noise(sample) {
        Health::Scrambled
    } else {
        Health::Healthy
    }
}

/// Chi-square test: in noise, all 256 byte values appear about equally often. The result is then
/// close to 255, and above 400 less than once in a million. Text gives thousands.
fn is_noise(sample: &[u8]) -> bool {
    const LIMIT: f64 = 400.0;
    let mut counts = [0_u32; 256];
    sample.iter().for_each(|byte| counts[usize::from(*byte)] += 1);
    let expected = sample.len() as f64 / 256.0;
    let distance: f64 = counts.iter().map(|count| (f64::from(*count) - expected).powi(2) / expected).sum();
    distance < LIMIT
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Repeatable noise, as good as encrypted data.
    pub fn noise(seed: u64, size: usize) -> Vec<u8> {
        let blocks = (0_u64..).flat_map(|block| Sha256::digest([seed.to_le_bytes(), block.to_le_bytes()].concat()));
        blocks.take(size).collect()
    }

    #[test]
    fn noise_is_always_recognised() {
        for seed in 0..2_000 {
            for size in [128, 500, 4096] {
                let noise = noise(seed, size);
                // By chance, one in 13,000 starts with the two bytes of an MP3.
                assert!(judge(&noise) == Health::Scrambled || noise[0] == 0xff, "seed {seed}, size {size}");
            }
        }
        // `openssl enc` writes a short header before the noise.
        assert_eq!(judge(&[b"Salted__".as_slice(), &noise(1, 4088)].concat()), Health::Scrambled);
    }

    #[test]
    fn healthy_documents_are_not_accused() {
        let text = "Compte rendu de la réunion du 24 décembre, à relire avant l'envoi.\n".repeat(70);
        let base64 = noise(3, 4096).into_iter().map(|byte| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"[usize::from(byte % 32)]);
        for healthy in [
            text.as_bytes()[..130].to_vec(),
            text.as_bytes()[..4096].to_vec(),
            text.encode_utf16().flat_map(u16::to_le_bytes).take(4096).collect(),
            base64.collect(),
            [b"\xff\xd8\xff\xe0".as_slice(), &noise(1, 4092)].concat(),
            [b"PK\x03\x04".as_slice(), &noise(2, 4092)].concat(),
            [b"\0\0\0\x20ftypheic".as_slice(), &noise(4, 4084)].concat(),
            [b"\xef\xbb\xbf%PDF-1.7".as_slice(), &noise(5, 4084)].concat(),
            vec![0; 4096],
        ] {
            assert_eq!(judge(&healthy), Health::Healthy);
        }
        assert_eq!(judge(b""), Health::Unknown);
        assert_eq!(judge(&noise(6, 100)), Health::Unknown);
    }

    #[test]
    fn finds_the_name_a_document_had() {
        let original = |name: &str| original_name(Path::new(name)).map(|path| path.display().to_string());
        assert_eq!(original("/a/Report.DOCX.locked").as_deref(), Some("/a/Report.DOCX"));
        assert_eq!(original("/a/program.o"), None);
        assert_eq!(original("/a/README"), None);
        assert!(is_document(Path::new("/a/photo.JPG")) && !is_document(Path::new("/a/program.o")));
    }
}
