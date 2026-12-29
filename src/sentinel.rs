//! Judges each program as soon as it starts, and what it connects to.
//!
//! Apple only lets approved vendors see a program before it runs. Ronde asks the kernel to be woken up
//! each time a program starts another one instead. It sleeps in between, which costs nothing.
use crate::checks::behaviour::{self, Behaviour};
use crate::checks::programs::is_odd_place;
use crate::incident::Alarm;
use crate::mac::{self, Births, News, Run, Signatures};
use crate::network::{Network, Servers};
use crate::pipes::{Link, Pipes, Role};
use crate::sites::{self, Sites};
use crate::store::{Store, read_untrusted};
use crate::text::clip;
use crate::traps;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Without the help of the kernel, the list of programs is read this often.
const TICK: Duration = Duration::from_millis(100);
/// With its help, it is still read again at this pace, in case some news was lost.
const SLOW_TICK: Duration = Duration::from_secs(1);
/// A program often changes, or opens what it came for, just after it started.
const YOUNG: Duration = Duration::from_secs(20);
const FILES_LOOK: Duration = Duration::from_millis(300);
/// Doubtful acts of one script count together during this time.
const CHAIN: Duration = Duration::from_secs(600);
/// Closing an app counts together with the others closed during this time.
const LOCKOUT: Duration = Duration::from_secs(60);
/// A longer script is not read.
const LONGEST_SCRIPT: u64 = 64 * 1024;

/// Shared between the live watch and the app.
#[derive(Default)]
pub struct Live {
    pub stop: AtomicBool,
    pub network: Mutex<Network>,
    /// Addresses known for attacks, from the lists the owner added.
    pub servers: Servers,
    /// Programs the owner does not want to run.
    pub blocked: Mutex<BTreeSet<PathBuf>>,
    has_new_blocks: AtomicBool,
    /// Folders of the traps that are set.
    pub traps: Mutex<Vec<PathBuf>>,
    /// How many programs were judged since the start.
    pub judged: AtomicUsize,
}

impl Live {
    /// Ready to watch, with the last choices of the owner.
    pub fn open(store: &Store) -> std::io::Result<Live> {
        let live = Live { servers: Servers::load(&store.path("servers")), ..Live::default() };
        live.block(store.blocked()?);
        Ok(live)
    }

    pub fn is_stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Replaces the list of blocked programs.
    pub fn block(&self, programs: BTreeSet<PathBuf>) {
        *self.blocked.lock().unwrap_or_else(PoisonError::into_inner) = programs;
        self.has_new_blocks.store(true, Ordering::Relaxed);
    }

    /// An app is blocked with everything inside it.
    fn blocks(&self, program: &Path) -> bool {
        let blocked = self.blocked.lock().unwrap_or_else(PoisonError::into_inner);
        blocked.iter().any(|one| program.starts_with(one))
    }
}

/// Lets a program that is no longer blocked continue, with everything inside it.
pub fn resume(program: &Path) {
    let inside = mac::pids().into_iter().filter(|pid| mac::path_of(*pid).is_some_and(|path| path.starts_with(program)));
    for run in inside.filter_map(Run::of).filter(|run| run.is_paused()) {
        // Fails only when it ended meanwhile.
        let _ = run.resume();
    }
}

/// Something to do regularly, starting now.
pub struct Pace {
    every: Duration,
    last: Option<Instant>,
}

impl Pace {
    pub fn new(every: Duration) -> Pace {
        Pace { every, last: None }
    }

    pub fn is_due(&mut self) -> bool {
        let is_due = self.last.is_none_or(|last| last.elapsed() >= self.every);
        if is_due {
            self.last = Some(Instant::now());
        }
        is_due
    }
}

struct Newcomer {
    run: Run,
    path: PathBuf,
    since: Instant,
}

pub struct Sentinel<'a> {
    pub alarm: &'a Alarm<'a>,
    pub live: &'a Live,
    pub home: &'a Path,
    /// Programs whose file has to be compared with known malware.
    pub launched: Sender<(Run, PathBuf)>,
    /// Programs with a known author that talk to a dangerous server: one act among others.
    pub doubtful: Receiver<(Run, Vec<String>)>,
}

/// One thing a group of programs did.
struct Act {
    at: Instant,
    behaviour: Behaviour,
    details: Vec<String>,
}

/// What the sentinel remembers while it stands guard.
#[derive(Default)]
struct Memory {
    pids: HashSet<i32>,
    young: HashMap<i32, Newcomer>,
    /// Whose secrets each group of programs opened, and where.
    secrets: HashMap<i32, BTreeMap<&'static str, PathBuf>>,
    signatures: Signatures,
    /// What each group of programs did, in order.
    acts: HashMap<i32, Vec<Act>>,
    /// How many times each group of programs closed each everyday app, and since when.
    closings: HashMap<i32, (Instant, HashMap<&'static str, usize>)>,
    /// Who sends what to whom.
    pipes: Pipes,
}

impl Sentinel<'_> {
    /// Runs until `over`, or until the watch is stopped.
    pub fn stand(self, over: &AtomicBool) {
        let mut memory = Memory { pids: mac::pids().into_iter().collect(), ..Memory::default() };
        // Without this help from the kernel, the regular looks still see all but the briefest programs.
        let births = Births::new().ok();
        if let Some(births) = &births {
            for pid in &memory.pids {
                births.follow(*pid);
            }
        }
        // The first look at the list comes at once: others may have started meanwhile.
        let (mut roll_call, mut files) = (Pace::new(SLOW_TICK), Pace::new(FILES_LOOK));
        while !over.load(Ordering::Relaxed) && !self.live.is_stopping() {
            let news = match &births {
                Some(births) => births.wait(if memory.young.is_empty() { SLOW_TICK } else { FILES_LOOK }),
                None => {
                    thread::sleep(TICK);
                    News { has_births: true, ..News::default() }
                }
            };
            if self.live.has_new_blocks.swap(false, Ordering::Relaxed) {
                self.pause_blocked(&memory.pids);
            }
            news.changed.into_iter().for_each(|pid| self.meet(pid, &mut memory));
            if roll_call.is_due() || news.has_births {
                self.meet_new(births.as_ref(), &mut memory);
            }
            if files.is_due() {
                self.look_again(&mut memory);
            }
            for (run, details) in self.doubtful.try_iter() {
                self.accuse(Behaviour::KnownServer, run, details, false, &mut memory);
            }
        }
    }

    /// Follows each new program, then looks again: it may already have started others.
    fn meet_new(&self, births: Option<&Births>, memory: &mut Memory) {
        loop {
            let pids: HashSet<i32> = mac::pids().into_iter().collect();
            let new: Vec<i32> = pids.difference(&memory.pids).copied().collect();
            memory.pids = pids;
            if new.is_empty() {
                return;
            }
            for pid in new {
                births.map(|births| births.follow(pid));
                self.meet(pid, memory);
            }
        }
    }

    /// Programs blocked earlier may already be running.
    fn pause_blocked(&self, pids: &HashSet<i32>) {
        for pid in pids {
            if let Some(path) = mac::path_of(*pid).filter(|path| self.live.blocks(path))
                && let Some(run) = Run::of(*pid).filter(|run| !run.is_paused())
            {
                self.alarm.tell(Behaviour::Blocked, run, vec![path.display().to_string()], true);
            }
        }
    }

    fn meet(&self, pid: i32, memory: &mut Memory) {
        // Programs of another user cannot be looked at, nor paused.
        let (Some(run), Some(path)) = (Run::of(pid), mac::path_of(pid)) else { return };
        self.live.judged.fetch_add(1, Ordering::Relaxed);
        if self.live.blocks(&path) {
            self.alarm.tell(Behaviour::Blocked, run, vec![path.display().to_string()], true);
        }
        let named = mac::files_named(pid);
        self.judge_command(run, &path, &named, memory);
        if !mac::is_sealed(&path) {
            let libraries = mac::forced_libraries(pid);
            if behaviour::is_injected(&libraries, self.home) {
                let details = libraries.iter().map(|library| library.display().to_string()).collect();
                self.accuse(Behaviour::Injection, run, details, false, memory);
            }
            self.judge_identity(run, &path, memory);
            // Nobody listens when the watch is ending.
            let _ = self.launched.send((run, path.clone()));
        }
        let newcomer = Newcomer { run, path, since: Instant::now() };
        // `cp` and its like name what they take, and are gone a moment later.
        self.look_at_files(&newcomer, named, memory);
        memory.young.insert(pid, newcomer);
    }

    /// Judges a program by its name and its place, against who answers for it.
    fn judge_identity(&self, run: Run, path: &Path, memory: &mut Memory) {
        let is_wallet = behaviour::imitated_wallet(path).is_some();
        // Reading a signature takes time: only for a program that a command has just unmarked.
        let is_unmarked = || {
            let acts = memory.acts.get(&run.group);
            acts.is_some_and(|acts| acts.iter().any(|act| act.behaviour == Behaviour::MarkRemoval))
        };
        let is_dropped = !is_wallet && is_odd_place(path, self.home) && is_unmarked();
        if !(is_wallet || is_dropped) || !behaviour::is_nobodys(memory.signatures.of(path)) {
            return;
        }
        let behaviour = if is_wallet { Behaviour::FalseApp } else { Behaviour::Dropper };
        // Elsewhere, it may be the work of somebody who builds this wallet from its code.
        let is_installed = path.starts_with("/Applications") || path.starts_with(self.home.join("Applications"));
        self.accuse(behaviour, run, vec![path.display().to_string()], is_wallet && is_installed, memory);
    }

    /// `curl … | osascript` or `… | base64 -d | sh`, whatever stands between them.
    fn judge_pipe(&self, run: Run, path: &Path, command: &[String], memory: &mut Memory) {
        // First of all: the program may end at any moment.
        let ends = mac::pipe_ends(run.pid);
        let role = Role::of(path, command);
        let command = clip(&format!("{} {}", path.display(), command.join(" ")), 1_000);
        let link = Link { run, role, ends, command };
        let now = |other: Run| if other.is_alive() { mac::pipe_ends(other.pid) } else { mac::Ends::default() };
        if let Some(unseen) = memory.pipes.meet(link, now) {
            let details = vec![unseen.commands.join(" | ")];
            self.accuse(unseen.behaviour, unseen.reader, details, unseen.behaviour.is_paused(), memory);
        }
    }

    /// Counts the everyday apps this group of programs closes.
    fn judge_closing(&self, run: Run, path: &Path, command: &[String], memory: &mut Memory) {
        let closed = behaviour::closed_apps(path, command);
        if closed.is_empty() {
            return;
        }
        memory.closings.retain(|_, (since, _)| since.elapsed() < LOCKOUT);
        let (_, closings) = memory.closings.entry(run.group).or_insert_with(|| (Instant::now(), HashMap::new()));
        closed.into_iter().for_each(|app| *closings.entry(app).or_default() += 1);
        if behaviour::is_lockout(closings) {
            let mut apps: Vec<&str> = closings.keys().copied().collect();
            apps.sort_unstable();
            self.accuse(Behaviour::Lockout, run, vec![apps.join(", ")], true, memory);
        }
    }

    /// Judges what this program was asked to do.
    fn judge_command(&self, run: Run, path: &Path, named: &[PathBuf], memory: &mut Memory) {
        let command = mac::command_line(run.pid);
        self.judge_pipe(run, path, &command, memory);
        let line = || vec![clip(&format!("{} {}", path.display(), command.join(" ")), 1_000)];
        let accused = behaviour::judge_command(path, &command, self.home).or_else(|| {
            // The words may be in a file instead.
            let script = behaviour::is_script_reader(path).then(|| named.iter().find(|file| file.is_file()))??;
            let script = String::from_utf8(read_untrusted(script, LONGEST_SCRIPT).ok()?).ok()?;
            behaviour::judge_command(path, &[script], self.home)
        });
        if let Some(behaviour) = accused {
            self.accuse(behaviour, run, line(), behaviour.is_paused(), memory);
        }
        if behaviour::fetches(path)
            && let Some(sites) = Sites::open(self.alarm.store)
            && let Some(host) =
                sites::hosts_in(command.join("\n").as_bytes()).into_iter().find(|host| sites.knows(host))
        {
            self.accuse(Behaviour::KnownSite, run, vec![host, line().concat()], true, memory);
        }
        self.judge_closing(run, path, &command, memory);
        let is_taken = {
            let traps = self.live.traps.lock().unwrap_or_else(PoisonError::into_inner);
            traps::taken(path, named, &traps).cloned()
        };
        if let Some(trap) = is_taken.filter(|_| !traps::is_typed(run, path)) {
            self.accuse(Behaviour::Trap, run, vec![trap.display().to_string()], true, memory);
        }
    }

    /// A new program often starts as a copy of the one that called it, and becomes itself a moment later.
    fn look_again(&self, memory: &mut Memory) {
        let young = std::mem::take(&mut memory.young);
        for (pid, newcomer) in young {
            if newcomer.since.elapsed() > YOUNG || !newcomer.run.is_alive() {
                continue;
            }
            if mac::path_of(pid).is_some_and(|path| path != newcomer.path) {
                self.meet(pid, memory);
                continue;
            }
            self.look_at_files(&newcomer, mac::files_open(pid), memory);
            memory.young.insert(pid, newcomer);
        }
        if memory.young.is_empty() {
            memory.secrets.clear();
            memory.pipes.clear();
        }
    }

    fn look_at_files(&self, newcomer: &Newcomer, files: Vec<PathBuf>, memory: &mut Memory) {
        let Newcomer { run, path, .. } = newcomer;
        // Somebody who looks for a word in every folder opens everything, one file after the other.
        if traps::is_typed_search(*run, path) {
            return;
        }
        let secrets = files.into_iter().filter_map(|file| {
            let owner = behaviour::secret_owner(&file, self.home)?;
            (!behaviour::may_read(path, owner)).then_some((owner, file))
        });
        let secrets: Vec<(&str, PathBuf)> = secrets.collect();
        if secrets.is_empty() {
            return;
        }
        let opened = memory.secrets.entry(run.group).or_default();
        opened.extend(secrets);
        if behaviour::is_theft(&opened.keys().copied().collect::<Vec<_>>()) {
            let details = opened.iter().map(|(owner, file)| format!("{owner}: {}", file.display())).collect();
            let signature = memory.signatures.of(path);
            let pause = behaviour::may_pause_reader(signature, path);
            self.accuse(Behaviour::SecretTheft, *run, details, pause, memory);
        }
    }

    /// Reports an act, then looks at everything this group of programs did: one doubtful act has honest
    /// reasons, several in a row are how an attack looks.
    fn accuse(&self, behaviour: Behaviour, run: Run, details: Vec<String>, pause: bool, memory: &mut Memory) {
        if !behaviour.is_minor() {
            self.alarm.raise(behaviour, run, details.clone(), pause);
        }
        if pause {
            return;
        }
        memory.acts.retain(|_, acts| acts.last().is_some_and(|act| act.at.elapsed() < CHAIN));
        let acts = memory.acts.entry(run.group).or_default();
        if acts.iter().any(|act| act.behaviour == behaviour) {
            return;
        }
        acts.push(Act { at: Instant::now(), behaviour, details });
        if behaviour::is_attack(&acts.iter().map(|act| act.behaviour).collect::<Vec<_>>()) {
            let story = acts.iter().enumerate();
            let story = story.map(|(index, act)| format!("{}. {}", index + 1, act.details.join(" ")));
            self.alarm.raise(Behaviour::Chain, run, story.collect(), true);
        }
    }
}
