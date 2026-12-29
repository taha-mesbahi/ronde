//! Judges each program as soon as it starts, and what it connects to.
//!
//! Apple only lets approved vendors see a program before it runs. Ronde asks the kernel to be woken up
//! each time a program starts another one instead. It sleeps in between, which costs nothing.
use crate::checks::behaviour::{self, Behaviour, Pipe};
use crate::checks::clean::{Key, key};
use crate::checks::programs::is_odd_place;
use crate::incident::{Alarm, Culprit, Incident, Kind};
use crate::mac::{self, Births, News, Remote, Run, Signature};
use crate::network::{self, Network, Servers, is_internet};
use crate::sites::{self, Sites};
use crate::store::{Store, read_untrusted};
use crate::text::clip;
use crate::traps;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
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
const NETWORK_LOOK: Duration = Duration::from_secs(5);
/// Doubtful acts of one script count together during this time.
const CHAIN: Duration = Duration::from_secs(600);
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

/// One of the runs of this program.
fn run_of(program: &Path) -> Option<Run> {
    mac::pids().into_iter().filter(|pid| mac::path_of(*pid).as_deref() == Some(program)).find_map(Run::of)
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
struct Pace {
    every: Duration,
    last: Option<Instant>,
}

impl Pace {
    fn new(every: Duration) -> Pace {
        Pace { every, last: None }
    }

    fn is_due(&mut self) -> bool {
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
    signatures: HashMap<PathBuf, (Option<Key>, Signature)>,
    /// What each group of programs did, in order.
    acts: HashMap<i32, Vec<Act>>,
    /// Which halves of “decode, then run” each group of programs has started.
    pipes: HashMap<i32, HashSet<Pipe>>,
}

impl Memory {
    fn signature(&mut self, path: &Path) -> Signature {
        let now = fs::metadata(path).ok().map(|info| key(&info));
        match self.signatures.get(path) {
            Some((known, signature)) if *known == now => *signature,
            _ => {
                let signature = Signature::of(path);
                self.signatures.insert(path.to_path_buf(), (now, signature));
                signature
            }
        }
    }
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
        let (mut roll_call, mut files, mut network) =
            (Pace::new(SLOW_TICK), Pace::new(FILES_LOOK), Pace::new(NETWORK_LOOK));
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
            if network.is_due() {
                self.look_outside(&mut memory);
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
            // Nobody listens when the watch is ending.
            let _ = self.launched.send((run, path.clone()));
        }
        let newcomer = Newcomer { run, path, since: Instant::now() };
        // `cp` and its like name what they take, and are gone a moment later.
        self.look_at_files(&newcomer, named, memory);
        memory.young.insert(pid, newcomer);
    }

    /// Judges what this program was asked to do.
    fn judge_command(&self, run: Run, path: &Path, named: &[PathBuf], memory: &mut Memory) {
        let command = mac::command_line(run.pid);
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
        if let Some(pipe) = behaviour::pipe_of(path, &command) {
            let pipes = memory.pipes.entry(run.group).or_default();
            pipes.insert(pipe);
            if behaviour::runs_piped_code(pipes) {
                self.accuse(Behaviour::HiddenCode, run, line(), false, memory);
            }
        }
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
            let signature = memory.signature(path);
            let pause = behaviour::may_pause_reader(signature, path);
            self.accuse(Behaviour::SecretTheft, *run, details, pause, memory);
        }
    }

    fn look_outside(&self, memory: &mut Memory) {
        let now = network::connections();
        self.look_for_known_servers(&now, memory);
        let mut suspects = Vec::new();
        let mut network = self.live.network.lock().unwrap_or_else(PoisonError::into_inner);
        for program in network.update(now, |path| memory.signature(path)) {
            let talker = &network.talkers[&program];
            let anonymous = matches!(talker.signature, Signature::Anonymous | Signature::Unsigned | Signature::Broken);
            let internet = talker.remotes.iter().find(|remote| is_internet(remote.address));
            if let Some(remote) = internet.filter(|_| anonymous && is_odd_place(&program, self.home)) {
                let details = vec![format!("{} → {}, port {}", program.display(), remote.address, remote.port)];
                // Honest sites share their addresses with bad ones: alone, the public list proves nothing.
                let sites = Sites::open(self.alarm.store);
                let is_known =
                    |remote: &Remote| sites.as_ref().is_some_and(|sites| sites.knows(&remote.address.to_string()));
                let run = talker.remotes.iter().any(is_known).then(|| run_of(&program)).flatten();
                match run {
                    Some(run) => suspects.push((run, details)),
                    None => self.report_talker(program, details),
                }
            }
        }
        drop(network);
        for (run, details) in suspects {
            self.accuse(Behaviour::KnownServer, run, details, true, memory);
        }
    }

    /// Compares each address with the lists of dangerous servers the owner added.
    fn look_for_known_servers(&self, now: &HashMap<PathBuf, BTreeSet<Remote>>, memory: &mut Memory) {
        if self.live.servers.is_empty() {
            return;
        }
        for (program, remotes) in now {
            let Some(remote) = remotes.iter().find(|remote| self.live.servers.contains(remote.address)) else {
                continue;
            };
            let details = vec![format!("{} → {}, port {}", program.display(), remote.address, remote.port)];
            // A browser may meet such an address by accident: a known author is reported, not paused.
            let pause = !memory.signature(program).has_author();
            if let Some(run) = run_of(program) {
                self.accuse(Behaviour::KnownServer, run, details, pause, memory);
            }
        }
    }

    /// Told once: a tool you use every day must not come back every day.
    fn report_talker(&self, program: PathBuf, details: Vec<String>) {
        let kind = Kind::Behaviour(Behaviour::OddTalker);
        let incidents = self.alarm.store.incidents().unwrap_or_default();
        let already = incidents
            .iter()
            .any(|incident| incident.kind == kind && incident.culprits.iter().any(|known| known.program == program));
        if !already {
            let culprit = Culprit { program, paused: Vec::new() };
            (self.alarm.report)(Incident::new(kind, vec![culprit], details));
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
