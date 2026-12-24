//! Judges each program as soon as it starts, and what it connects to.
//!
//! Apple only lets approved vendors see a program before it runs. Ronde asks the kernel to be woken up
//! each time a program starts another one instead. It sleeps in between, which costs nothing.
use crate::checks::behaviour::{self, Behaviour};
use crate::checks::clean::{Key, key};
use crate::checks::programs::is_odd_place;
use crate::incident::{Incident, Kind, stop};
use crate::mac::{self, Births, Remote, Run, Signature};
use crate::network::{self, Network, Servers, is_internet};
use crate::store::Store;
use crate::text::clip;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Without news, programs that just started are looked at again this often, and the list of programs
/// is checked at the slower pace.
const TICK: Duration = Duration::from_millis(100);
const SLOW_TICK: Duration = Duration::from_secs(1);
/// A program often changes, or opens what it came for, just after it started.
const YOUNG: Duration = Duration::from_secs(20);
const FILES_LOOK: Duration = Duration::from_millis(300);
const NETWORK_LOOK: Duration = Duration::from_secs(5);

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

struct Newcomer {
    run: Run,
    path: PathBuf,
    since: Instant,
}

pub struct Sentinel<'a> {
    pub store: &'a Store,
    pub live: &'a Live,
    pub home: &'a Path,
    pub may_pause: bool,
    /// Programs whose file has to be compared with known malware.
    pub launched: Sender<(Run, PathBuf)>,
    pub report: &'a (dyn Fn(Incident) + Sync),
}

/// What the sentinel remembers while it stands guard.
#[derive(Default)]
struct Memory {
    pids: HashSet<i32>,
    young: HashMap<i32, Newcomer>,
    /// Whose secrets each group of programs opened, and where.
    secrets: HashMap<i32, BTreeMap<&'static str, PathBuf>>,
    signatures: HashMap<PathBuf, (Option<Key>, Signature)>,
    told: HashSet<(Behaviour, i32)>,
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
        let (mut last_files, mut last_network) = (Instant::now(), None::<Instant>);
        // Without this help from the kernel, the regular looks still see all but the briefest programs.
        let births = Births::new().ok();
        if let Some(births) = &births {
            for pid in &memory.pids {
                births.follow(*pid);
            }
        }
        while !over.load(Ordering::Relaxed) && !self.live.is_stopping() {
            let longest = if memory.young.is_empty() { SLOW_TICK } else { TICK };
            let changed = match &births {
                Some(births) => births.wait(longest),
                None => {
                    thread::sleep(TICK);
                    Vec::new()
                }
            };
            if self.live.has_new_blocks.swap(false, Ordering::Relaxed) {
                self.pause_blocked(&memory.pids);
            }
            changed.into_iter().for_each(|pid| self.meet(pid, &mut memory));
            self.meet_new(births.as_ref(), &mut memory);
            self.look_again(&mut memory, last_files.elapsed() >= FILES_LOOK);
            if last_files.elapsed() >= FILES_LOOK {
                last_files = Instant::now();
            }
            if last_network.is_none_or(|last| last.elapsed() >= NETWORK_LOOK) {
                self.look_outside(&mut memory);
                last_network = Some(Instant::now());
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
                self.tell(Behaviour::Blocked, run, vec![path.display().to_string()], true);
            }
        }
    }

    fn meet(&self, pid: i32, memory: &mut Memory) {
        // Programs of another user cannot be looked at, nor paused.
        let (Some(run), Some(path)) = (Run::of(pid), mac::path_of(pid)) else { return };
        self.live.judged.fetch_add(1, Ordering::Relaxed);
        if self.live.blocks(&path) {
            self.tell(Behaviour::Blocked, run, vec![path.display().to_string()], true);
        }
        let command = mac::command_line(pid);
        if let Some(behaviour) = behaviour::judge_command(&path, &command) {
            let line = clip(&format!("{} {}", path.display(), command.join(" ")), 1_000);
            self.accuse(behaviour, run, vec![line], behaviour.is_paused(), memory);
        }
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
        self.look_at_files(&newcomer, mac::files_named(pid), memory);
        memory.young.insert(pid, newcomer);
    }

    /// A new program often starts as a copy of the one that called it, and becomes itself a moment later.
    fn look_again(&self, memory: &mut Memory, at_files: bool) {
        let young = std::mem::take(&mut memory.young);
        for (pid, newcomer) in young {
            if newcomer.since.elapsed() > YOUNG || !newcomer.run.is_alive() {
                continue;
            }
            if mac::path_of(pid).is_some_and(|path| path != newcomer.path) {
                self.meet(pid, memory);
                continue;
            }
            if at_files {
                self.look_at_files(&newcomer, mac::files_open(pid), memory);
            }
            memory.young.insert(pid, newcomer);
        }
        if memory.young.is_empty() {
            memory.secrets.clear();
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
        let mut network = self.live.network.lock().unwrap_or_else(PoisonError::into_inner);
        for program in network.update(now, |path| memory.signature(path)) {
            let talker = &network.talkers[&program];
            let anonymous = matches!(talker.signature, Signature::Anonymous | Signature::Unsigned | Signature::Broken);
            let internet = talker.remotes.iter().find(|remote| is_internet(remote.address));
            if let Some(remote) = internet.filter(|_| anonymous && is_odd_place(&program, self.home)) {
                let details = vec![format!("{} → {}, port {}", program.display(), remote.address, remote.port)];
                self.report_talker(program, details);
            }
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
            let mut runs = mac::pids().into_iter().filter(|pid| mac::path_of(*pid).as_ref() == Some(program));
            if let Some(run) = runs.find_map(Run::of) {
                self.accuse(Behaviour::KnownServer, run, details, pause, memory);
            }
        }
    }

    /// Told once: a tool you use every day must not come back every day.
    fn report_talker(&self, program: PathBuf, details: Vec<String>) {
        let kind = Kind::Behaviour(Behaviour::OddTalker);
        let incidents = self.store.incidents().unwrap_or_default();
        let already = incidents
            .iter()
            .any(|incident| incident.kind == kind && incident.culprits.iter().any(|known| known.program == program));
        if !already {
            let culprit = crate::incident::Culprit { program, paused: Vec::new() };
            (self.report)(Incident::new(kind, vec![culprit], details));
        }
    }

    /// Reports a behaviour once for each group of programs, unless the owner allowed it.
    fn accuse(&self, behaviour: Behaviour, run: Run, details: Vec<String>, pause: bool, memory: &mut Memory) {
        if memory.told.insert((behaviour, run.group)) && !crate::incident::is_released(self.store, run) {
            self.tell(behaviour, run, details, pause);
        }
    }

    fn tell(&self, behaviour: Behaviour, run: Run, details: Vec<String>, pause: bool) {
        // Paused before anything else: the rest can wait, the program does not.
        let Some(culprit) = stop(run, pause && self.may_pause) else { return };
        if crate::incident::is_trusted(self.store, behaviour, &culprit.program) {
            culprit.paused.iter().for_each(|run| drop(run.resume()));
            return;
        }
        (self.report)(Incident::new(Kind::Behaviour(behaviour), vec![culprit], details));
    }
}
