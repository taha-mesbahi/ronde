//! An invented home folder, and programs that are always stopped at the end of a test.
#![allow(dead_code)] // Each test file uses its own part.
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

const RONDE: &str = env!("CARGO_BIN_EXE_ronde");
pub const DOCUMENTS: usize = 600;
/// Ronde reads the folders after everything else: a busy Mac makes it wait.
const LONG: Duration = Duration::from_secs(90);

pub struct Home(pub PathBuf, #[allow(dead_code)] File);

/// Ronde watches every program of the Mac, so also those of the other tests: one test at a time.
fn alone() -> File {
    let turn = File::create(std::env::temp_dir().join("ronde-live-tests.lock")).unwrap();
    turn.lock().unwrap();
    turn
}

impl Home {
    pub fn new(name: &str) -> Home {
        let turn = alone();
        let path =
            std::env::temp_dir().canonicalize().unwrap().join(format!("ronde-home-{name}-{}", std::process::id()));
        fs::create_dir_all(path.join("Documents/work")).unwrap();
        fs::create_dir_all(path.join("Desktop")).unwrap();
        for number in 0..DOCUMENTS {
            fs::write(path.join(format!("Documents/work/{number:04}.txt")), text(number)).unwrap();
        }
        Home(path, turn)
    }

    pub fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    pub fn work(&self) -> PathBuf {
        self.0.join("Documents/work")
    }

    pub fn ronde(&self, args: &[&str]) -> Command {
        let mut command = Command::new(RONDE);
        command.env("HOME", &self.0).args(args).args(["--lang", "en", "--data"]).arg(self.0.join("data"));
        command
    }

    pub fn healthy(&self) -> usize {
        (0..DOCUMENTS)
            .filter(|number| {
                fs::read(self.work().join(format!("{number:04}.txt"))).is_ok_and(|now| now == text(*number).as_bytes())
            })
            .count()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // Nothing on this Mac may stay paused because of a test.
        let _ = self.ronde(&["release"]).output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn text(number: usize) -> String {
    format!("Invoice {number}: thank you for your order, payment is due within thirty days.\n").repeat(260)
}

/// A program that is always stopped at the end, even when a test fails.
pub struct Running(pub Child, pub Receiver<String>);

impl Running {
    pub fn start(command: &mut Command) -> Running {
        let mut child =
            command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0).spawn().unwrap();
        let (sender, lines) = channel();
        let output = BufReader::new(child.stdout.take().unwrap());
        thread::spawn(move || output.lines().map_while(Result::ok).try_for_each(|line| sender.send(line)));
        Running(child, lines)
    }

    pub fn wait_for(&self, words: &str) -> String {
        self.hears(words, LONG).unwrap_or_else(|heard| panic!("never said “{words}”, but:\n{heard}"))
    }

    /// The line with these words, or all that was said instead.
    pub fn hears(&self, words: &str, time: Duration) -> Result<String, String> {
        let end = Instant::now() + time;
        let mut heard = String::new();
        while let Ok(line) = self.1.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if line.contains(words) {
                return Ok(line);
            }
            heard += &format!("{line}\n");
        }
        Err(heard)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // The whole group: a paused script may have tools of its own.
        let _ = Command::new("/bin/kill").args(["-KILL", "--", &format!("-{}", self.0.id())]).status();
        let _ = self.0.wait();
    }
}

pub fn state(pid: u32) -> String {
    let answer = Command::new("/bin/ps").args(["-o", "state=", "-p", &pid.to_string()]).output().unwrap();
    String::from_utf8_lossy(&answer.stdout).trim().to_owned()
}
