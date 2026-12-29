//! Who sends what to whom: `curl … | base64 -d | sh`.
//!
//! The kernel gives a number to both ends of each pipe. They are written down when a program starts, because
//! some last a millisecond, and compared: two programs that only ran side by side are never confused.
use crate::checks::behaviour::{self, Behaviour};
use crate::mac::{Ends, Run};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

/// Programs remembered for each group: a long build starts thousands of them.
const MOST: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Gets something from the internet.
    Fetcher,
    /// Turns scrambled text into something else.
    Decoder,
    /// Runs whatever comes, without showing it.
    Shell,
    /// The same, with the power to ask questions in the name of macOS.
    Script,
    Other,
}

impl Role {
    pub fn of(program: &Path, arguments: &[String]) -> Role {
        if behaviour::fetches(program) {
            Role::Fetcher
        } else if behaviour::decodes(program, arguments) {
            Role::Decoder
        } else if behaviour::runs_what_comes(program, arguments) {
            if behaviour::is_script_reader(program) { Role::Script } else { Role::Shell }
        } else {
            Role::Other
        }
    }
}

/// A program, and what it is tied to.
#[derive(Clone, Debug)]
pub struct Link {
    pub run: Run,
    pub role: Role,
    pub ends: Ends,
    pub command: String,
}

/// The programs that hold a pipe, by group.
#[derive(Default)]
pub struct Pipes(HashMap<i32, VecDeque<Link>>);

/// Code that nobody could read before it ran.
#[derive(Debug)]
pub struct Unseen {
    pub behaviour: Behaviour,
    pub reader: Run,
    pub commands: Vec<String>,
}

impl Pipes {
    /// Writes a new program down, and says what its group now does. `now` gives the pipes a program holds at
    /// this moment, or none once it ended.
    pub fn meet(&mut self, link: Link, now: impl Fn(Run) -> Ends) -> Option<Unseen> {
        // A source that ended too soon still counts: the one that reads it has a pipe with nobody behind.
        if link.ends == Ends::default() && !matches!(link.role, Role::Fetcher | Role::Decoder) {
            return None;
        }
        let links = self.0.entry(link.run.group).or_default();
        links.push_back(link);
        if links.len() > MOST {
            links.pop_front();
        }
        let newest = links.len() - 1;
        let is_there = |at: usize| at == newest || now(links[at].run) == links[at].ends;
        // A reader stays until its source is done: one that left has nothing to do with the newcomer.
        let readers = (0..links.len()).filter(|at| matches!(links[*at].role, Role::Shell | Role::Script));
        readers.filter(|at| is_there(*at)).find_map(|reader| judge(reader, links, &is_there))
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// Follows the pipes back from this reader.
fn judge(reader: usize, links: &VecDeque<Link>, is_there: &impl Fn(usize) -> bool) -> Option<Unseen> {
    let mut chain = vec![reader];
    let mut is_proven = true;
    // Never longer than the group, so that a circle has an end.
    while let Some(pipe) = links[*chain.last()?].ends.input
        && chain.len() <= links.len()
    {
        let at = |is_it: &dyn Fn(&Link) -> bool| (0..links.len()).rev().find(|at| is_it(&links[*at]));
        let writer = at(&|link| link.ends.output == Some(pipe));
        let next = match writer {
            Some(writer) if is_there(writer) => writer,
            // macOS gives the number of a closed pipe to the next one. Somebody else read this one before.
            Some(_) if links.iter().filter(|link| link.ends.input == Some(pipe)).count() > 1 => break,
            ended => {
                is_proven = false;
                let Some(ended) = ended.or_else(|| at(&|link| link.ends == Ends::default())) else { break };
                ended
            }
        };
        chain.push(next);
    }
    let has = |role: Role| chain.iter().any(|at| links[*at].role == role);
    let behaviour = if links[reader].role == Role::Script && has(Role::Fetcher) && is_proven {
        Behaviour::RemoteScript
    } else if has(Role::Decoder) {
        Behaviour::HiddenCode
    } else {
        // `curl … | sh` alone is how many honest tools are installed.
        return None;
    };
    let commands = chain.iter().rev().map(|at| links[*at].command.clone()).collect();
    Some(Unseen { behaviour, reader: links[reader].run, commands })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVES: bool = true;
    const ENDED: bool = false;

    /// Plays programs of one group: role, pipe it reads, pipe it writes to, and whether it is still there when
    /// the last one is met. 0 means no pipe.
    fn plays(programs: &[(Role, u64, u64, bool)]) -> Option<Behaviour> {
        let me = Run::of(i32::try_from(std::process::id()).unwrap()).unwrap();
        let end = |number: u64| (number > 0).then_some(number);
        let run = |at: usize| {
            let mut run = me;
            run.pid = i32::try_from(at).unwrap();
            run
        };
        let mut pipes = Pipes::default();
        let mut last = None;
        for (at, (role, input, output, _)) in programs.iter().enumerate() {
            let ends = Ends { input: end(*input), output: end(*output) };
            let link = Link { run: run(at), role: *role, ends, command: String::new() };
            last = pipes.meet(link, |other| {
                let (_, input, output, lives) = programs[usize::try_from(other.pid).unwrap()];
                if lives { Ends { input: end(input), output: end(output) } } else { Ends::default() }
            });
        }
        last.map(|unseen| unseen.behaviour)
    }

    #[test]
    fn follows_each_pipe_to_its_source() {
        use Role::{Decoder, Fetcher, Other, Script, Shell};
        assert_eq!(plays(&[(Fetcher, 0, 1, LIVES), (Script, 1, 0, LIVES)]), Some(Behaviour::RemoteScript));
        let backwards = [(Script, 2, 0, LIVES), (Other, 1, 2, LIVES), (Fetcher, 0, 1, LIVES)];
        assert_eq!(plays(&backwards), Some(Behaviour::RemoteScript));
        // The decoder is often gone when the shell comes, sometimes before its pipe could be read.
        let quick = [(Decoder, 3, 1, ENDED), (Other, 1, 2, ENDED), (Shell, 2, 0, LIVES)];
        assert_eq!(plays(&quick), Some(Behaviour::HiddenCode));
        assert_eq!(plays(&[(Decoder, 0, 0, ENDED), (Shell, 2, 0, LIVES)]), Some(Behaviour::HiddenCode));
    }

    #[test]
    fn programs_side_by_side_are_not_linked() {
        use Role::{Decoder, Fetcher, Other, Script, Shell};
        // An installer.
        assert_eq!(plays(&[(Fetcher, 0, 1, LIVES), (Shell, 1, 0, LIVES)]), None);
        assert_eq!(plays(&[(Decoder, 1, 9, LIVES), (Other, 0, 2, LIVES), (Shell, 2, 0, LIVES)]), None);
        assert_eq!(plays(&[(Fetcher, 0, 9, LIVES), (Other, 0, 2, LIVES), (Script, 2, 0, LIVES)]), None);
        // The number of a closed pipe is used again: `… | sh; base64 -d | cat`, then the other way round.
        assert_eq!(plays(&[(Shell, 2, 0, ENDED), (Decoder, 0, 2, LIVES), (Other, 2, 0, LIVES)]), None);
        assert_eq!(plays(&[(Shell, 2, 0, ENDED), (Decoder, 0, 2, LIVES)]), None);
        assert_eq!(plays(&[(Decoder, 0, 2, ENDED), (Other, 2, 0, ENDED), (Shell, 2, 0, LIVES)]), None);
        // Nothing is paused without a proof.
        assert_eq!(plays(&[(Fetcher, 0, 0, ENDED), (Script, 2, 0, LIVES)]), None);
        assert_eq!(plays(&[(Fetcher, 0, 2, ENDED), (Script, 2, 0, LIVES)]), None);
        assert_eq!(plays(&[(Other, 2, 1, LIVES), (Other, 1, 2, LIVES), (Shell, 1, 0, LIVES)]), None, "a circle ends");
        let many: Vec<_> = (1..200).map(|n| (Other, n, n + 1, LIVES)).collect();
        assert_eq!(plays(&many), None);
    }
}
