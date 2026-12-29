//! Looks at who the programs of this Mac talk to.
//!
//! Apart from the watchman: reading who signed a talkative program can take a fifth of a second, and a thief
//! may come and go meanwhile.
use crate::checks::behaviour::Behaviour;
use crate::checks::programs::is_odd_place;
use crate::incident::{Alarm, Culprit, Incident, Kind};
use crate::mac::{self, Remote, Run, Signature, Signatures};
use crate::network::{self, is_internet};
use crate::sentinel::{Live, Pace};
use crate::sites::Sites;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

const LOOK: Duration = Duration::from_secs(5);
const NAP: Duration = Duration::from_millis(500);

pub struct Outside<'a> {
    pub alarm: &'a Alarm<'a>,
    pub live: &'a Live,
    pub home: &'a Path,
    /// Programs with a known author that talk to a dangerous server, for the watchman.
    pub doubtful: Sender<(Run, Vec<String>)>,
}

impl Outside<'_> {
    /// Runs until `over`, or until the watch is stopped.
    pub fn stand(self, over: &AtomicBool) {
        let mut signatures = Signatures::default();
        let mut pace = Pace::new(LOOK);
        while !over.load(Ordering::Relaxed) && !self.live.is_stopping() {
            if pace.is_due() {
                self.look(&mut signatures);
            }
            thread::sleep(NAP);
        }
    }

    fn look(&self, signatures: &mut Signatures) {
        let now = network::connections();
        self.look_for_known_servers(&now, signatures);
        let mut suspects = Vec::new();
        let mut network = self.live.network.lock().unwrap_or_else(PoisonError::into_inner);
        for program in network.update(now, |path| signatures.of(path)) {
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
            self.alarm.raise(Behaviour::KnownServer, run, details, true);
        }
    }

    /// Compares each address with the lists of dangerous servers the owner added.
    fn look_for_known_servers(&self, now: &HashMap<PathBuf, BTreeSet<Remote>>, signatures: &mut Signatures) {
        if self.live.servers.is_empty() {
            return;
        }
        for (program, remotes) in now {
            let Some(remote) = remotes.iter().find(|remote| self.live.servers.contains(remote.address)) else {
                continue;
            };
            let details = vec![format!("{} → {}, port {}", program.display(), remote.address, remote.port)];
            // A browser may meet such an address by accident: a known author is reported, not paused.
            let has_author = signatures.of(program).has_author();
            match run_of(program) {
                // Nobody listens when the watch is ending.
                Some(run) if has_author => drop(self.doubtful.send((run, details))),
                Some(run) => self.alarm.raise(Behaviour::KnownServer, run, details, true),
                None => {}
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
}

/// One of the runs of this program.
fn run_of(program: &Path) -> Option<Run> {
    mac::pids().into_iter().filter(|pid| mac::path_of(*pid).as_deref() == Some(program)).find_map(Run::of)
}
