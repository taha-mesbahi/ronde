//! Reading many large files must not take the memory of the Mac.
mod common;

use common::Home;
use flate2::{Compression, write::GzEncoder};
use std::fs::{self, File};
use std::io::Write;
use std::process::Command;

#[test]
fn many_large_files_and_archives_are_read_in_little_memory() {
    const FILES: u64 = 20;
    const SIZE: u64 = 60 * 1024 * 1024;
    /// In bytes. On a Mac with 15 cores it takes 820 MB, and took 4.2 GB when nothing waited for its turn.
    const MOST: u64 = 1_200_000_000;
    let home = Home::new("memory");
    let folder = home.work();
    for number in 0..FILES {
        // Empty space: it takes no room on the disk, only in the memory of who reads it.
        File::create(folder.join(format!("{number}.bin"))).unwrap().set_len(SIZE).unwrap();
    }
    let mut packed = GzEncoder::new(Vec::new(), Compression::fast());
    packed.write_all(&vec![0; 2 * SIZE as usize]).unwrap();
    let packed = packed.finish().unwrap();
    for number in 0..FILES {
        fs::write(folder.join(format!("{number}.gz")), &packed).unwrap();
    }
    let scan = home.ronde(&["scan", folder.to_str().unwrap()]);
    let said = Command::new("/usr/bin/time").arg("-l").arg(scan.get_program()).args(scan.get_args()).output().unwrap();
    let report = String::from_utf8(said.stderr).unwrap();
    assert!(said.status.success(), "{report}");
    let line = report.lines().find(|line| line.contains("maximum resident set size")).unwrap();
    let most: u64 = line.split_whitespace().next().unwrap().parse().unwrap();
    println!("{} MB at most", most / 1_000_000);
    assert!(most < MOST, "{} MB", most / 1_000_000);
}
