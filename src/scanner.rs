//! Reads files in a separate process, started when there is something to read and ended after it.
//!
//! Two reasons. The malware rules take much memory, and macOS gets all of it back when a process
//! ends. And hostile files are only ever opened in a closed room: that process can neither use the
//! network, start a program, nor write anywhere except in its own memory of clean files.
use crate::checks::clean::{self, CleanFiles, Key};
use crate::checks::files::{self, Detector, Match, Walk, walk};
use crate::mac;
use crate::share::{Part, Share};
use crate::store::{Store, Unread};
use jiff::Timestamp;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// The hidden command that starts the closed room.
pub const COMMAND: &str = "engine";
/// Makes it give way to everything else on the Mac.
pub const BACKGROUND: &str = "background";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Request {
    pub folders: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    /// Read again what was already found clean.
    pub full: bool,
    /// Keep only what this request saw in the memory of clean files, and save it.
    pub is_round: bool,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Ready(Rules),
    Failed(String),
    Threat(Match),
    Clean(Vec<Key>),
    Unread(PathBuf, Unread),
    Done { files: usize, refused: Vec<PathBuf> },
}

/// What the engine works with.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rules {
    pub signatures: usize,
    pub sources: String,
    pub date: Option<Timestamp>,
    pub lists_date: Option<Timestamp>,
    /// Extra rule files that could not be used.
    pub rejected: Vec<String>,
    pub fingerprint: [u8; 32],
}

#[derive(Default)]
pub struct Answer {
    pub threats: Vec<Match>,
    pub unread: Vec<(PathBuf, Unread)>,
    /// Only for the files asked by name.
    pub clean: Vec<Key>,
    pub files: usize,
    pub refused: Vec<PathBuf>,
}

/// The closed room itself: answers requests until its owner leaves.
pub fn serve(store: &Store, background: bool) -> Result<(), String> {
    if background {
        mac::give_way();
    }
    leave_with_owner();
    let writable = [files::CLAMAV_CACHE, clean::FILES].map(|name| store.path(name));
    if let Err(problem) = mac::confine(&writable) {
        eprintln!("The file scanner is not confined: {problem}");
    }
    let detector = match Detector::load(store) {
        Ok(detector) => detector,
        Err(problem) => return say(&Reply::Failed(problem)),
    };
    let mut memory = CleanFiles::load(store, clean::FILES, detector.fingerprint);
    say(&Reply::Ready(Rules {
        signatures: detector.signatures,
        sources: detector.sources(),
        date: detector.date,
        lists_date: detector.lists_date,
        rejected: detector.rejected.clone(),
        fingerprint: detector.fingerprint,
    }))?;
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        let request: Request = serde_json::from_str(&line).map_err(|error| error.to_string())?;
        answer(store, &detector, &mut memory, request)?;
    }
    Ok(())
}

/// A long scan must not go on for a Ronde that is gone.
fn leave_with_owner() {
    let owner = std::os::unix::process::parent_id();
    std::thread::spawn(move || {
        while std::os::unix::process::parent_id() == owner {
            std::thread::sleep(Duration::from_secs(1));
        }
        std::process::exit(0);
    });
}

fn answer(store: &Store, detector: &Detector, memory: &mut CleanFiles, request: Request) -> Result<(), String> {
    let by_name = request.folders.is_empty();
    let found = request.folders.par_iter().map(|folder| walk(folder)).reduce(Walk::default, Walk::join);
    let Walk { mut files, refused } = found;
    files.extend(request.files);
    files.par_sort_unstable();
    files.dedup();
    if request.full {
        *memory = CleanFiles::empty(detector.fingerprint);
    }
    let scan =
        if by_name { detector.scan(&files, memory) } else { files::scan_and_remember(detector, &files, memory, store) };
    for found in scan.matches {
        say(&Reply::Threat(found))?;
    }
    for (path, reason) in scan.unread {
        say(&Reply::Unread(path, reason))?;
    }
    if request.is_round {
        memory.replace(scan.clean);
    } else {
        memory.add(&scan.clean);
        if by_name {
            say(&Reply::Clean(scan.clean))?;
        }
    }
    if !by_name {
        // Without this memory the next scan is only slower.
        let _ = memory.save(store, clean::FILES);
    }
    say(&Reply::Done { files: files.len(), refused })
}

fn say(reply: &Reply) -> Result<(), String> {
    let mut line = serde_json::to_vec(reply).map_err(|error| error.to_string())?;
    line.push(b'\n');
    let mut output = std::io::stdout().lock();
    output.write_all(&line).and_then(|()| output.flush()).map_err(|error| error.to_string())
}

/// Long scans nobody is waiting for run one after the other. They read the same folders: the second one
/// finds in the memory of clean files what the first one has read.
static LONG_SCANS: Share = Share::new(1);

/// Talks to the closed room, and opens it when needed.
pub struct Scanner {
    data: PathBuf,
    background: bool,
    room: Option<Room>,
    /// After the room, so that it is closed before the next scan opens its own.
    turn: Option<Part>,
    rules: Option<Rules>,
    used: Instant,
}

struct Room {
    process: Child,
    requests: ChildStdin,
    replies: BufReader<ChildStdout>,
}

impl Drop for Room {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Scanner {
    pub fn new(store: &Store) -> Scanner {
        Scanner { data: store.path(""), background: false, turn: None, room: None, rules: None, used: Instant::now() }
    }

    /// For long scans nobody is waiting for.
    pub fn in_background(store: &Store) -> Scanner {
        Scanner { background: true, ..Scanner::new(store) }
    }

    /// What the engine works with. Known even while the engine rests.
    pub fn rules(&mut self) -> Result<Rules, String> {
        match &self.rules {
            Some(rules) => Ok(rules.clone()),
            None => {
                self.open()?;
                self.rules.clone().ok_or_else(|| "the file scanner gave no rules".to_owned())
            }
        }
    }

    /// Ends the engine when nobody used it for this long. The next request starts it again.
    pub fn rest_after(&mut self, idle: Duration) {
        if self.used.elapsed() > idle {
            self.room = None;
        }
    }

    /// Reads files by name. One that crashes the engine counts as not read, and the others are read.
    pub fn files(&mut self, files: Vec<PathBuf>) -> Result<Answer, String> {
        match self.ask(&Request { files: files.clone(), ..Request::default() }) {
            Err(problem) if self.rules.is_none() => Err(problem),
            Err(_) => {
                let mut all = Answer { files: files.len(), ..Answer::default() };
                for file in files {
                    // An engine that cannot start is a problem to announce, not a file that could not be read.
                    self.open()?;
                    match self.ask(&Request { files: vec![file.clone()], ..Request::default() }) {
                        Ok(mut answer) => {
                            all.threats.append(&mut answer.threats);
                            all.clean.append(&mut answer.clean);
                            all.unread.append(&mut answer.unread);
                        }
                        Err(_) => all.unread.push((file, Unread::Refused)),
                    }
                }
                Ok(all)
            }
            answer => answer,
        }
    }

    pub fn ask(&mut self, request: &Request) -> Result<Answer, String> {
        let answer = self.open().and_then(|room| room.ask(request));
        self.used = Instant::now();
        if answer.is_err() {
            self.room = None;
        }
        answer
    }

    fn open(&mut self) -> Result<&mut Room, String> {
        if self.background {
            // Before the room opens: it reads the memory of clean files as it starts.
            self.turn.get_or_insert_with(|| LONG_SCANS.take(1));
        }
        if self.room.is_none() {
            let (room, rules) = Room::open(&self.data, self.background)?;
            self.rules = Some(rules);
            self.room = Some(room);
        }
        self.used = Instant::now();
        self.room.as_mut().ok_or_else(|| "the file scanner is closed".to_owned())
    }
}

impl Room {
    fn open(data: &PathBuf, background: bool) -> Result<(Room, Rules), String> {
        let text = |error: std::io::Error| format!("the file scanner could not start: {error}");
        let mut command = Command::new(std::env::current_exe().map_err(text)?);
        command.arg(COMMAND).args(background.then_some(BACKGROUND)).arg("--data").arg(data);
        // macOS otherwise keeps the large blocks a program gave back, in case it asks again: more than 1 GB here.
        command.env("MallocLargeCache", "0");
        let mut process = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(text)?;
        let (Some(requests), Some(replies)) = (process.stdin.take(), process.stdout.take()) else {
            return Err("the file scanner could not start".to_owned());
        };
        let mut room = Room { process, requests, replies: BufReader::new(replies) };
        match room.next()? {
            Reply::Ready(rules) => Ok((room, rules)),
            Reply::Failed(problem) => Err(problem),
            _ => Err("the file scanner did not answer as expected".to_owned()),
        }
    }

    fn next(&mut self) -> Result<Reply, String> {
        let mut line = String::new();
        match self.replies.read_line(&mut line) {
            Ok(0) | Err(_) => Err("the file scanner stopped unexpectedly".to_owned()),
            Ok(_) => serde_json::from_str(&line).map_err(|error| error.to_string()),
        }
    }

    fn ask(&mut self, request: &Request) -> Result<Answer, String> {
        let mut line = serde_json::to_vec(request).map_err(|error| error.to_string())?;
        line.push(b'\n');
        self.requests.write_all(&line).map_err(|error| error.to_string())?;
        // A hostile file could take the room over: it may only speak about what it was asked.
        let named: HashSet<&PathBuf> = request.files.iter().collect();
        let expected =
            |path: &PathBuf| named.contains(path) || request.folders.iter().any(|folder| path.starts_with(folder));
        let mut answer = Answer::default();
        loop {
            match self.next()? {
                Reply::Threat(found) if expected(&found.path) => answer.threats.push(found),
                Reply::Unread(path, reason) if expected(&path) => answer.unread.push((path, reason)),
                Reply::Clean(mut keys) => answer.clean.append(&mut keys),
                Reply::Done { files, refused } => {
                    answer.files = files;
                    answer.refused = refused;
                    return Ok(answer);
                }
                _ => return Err("the file scanner did not answer as expected".to_owned()),
            }
        }
    }
}
