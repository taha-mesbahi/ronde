//! Runs other programs, never for ever.
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const TIME_LIMIT: Duration = Duration::from_secs(10);
/// How long a program that was asked to leave may put its things away.
const GOODBYE: Duration = Duration::from_secs(5);
const LONGEST_ANSWER: u64 = 64 * 1024;

/// A program at work. Dropped, it is ended.
pub struct Child {
    process: std::process::Child,
    /// Read while it works: a full pipe would stop it.
    answers: Vec<thread::JoinHandle<Vec<u8>>>,
}

impl Child {
    pub fn start(command: &mut Command) -> io::Result<Child> {
        let mut process = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        // Some tools answer on one channel, some on the other.
        let channels = [
            process.stdout.take().map(|out| Box::new(out) as Box<dyn Read + Send>),
            process.stderr.take().map(|out| Box::new(out) as _),
        ];
        let read = |mut channel: Box<dyn Read + Send>| {
            thread::spawn(move || {
                let mut answer = Vec::new();
                let _ = channel.by_ref().take(LONGEST_ANSWER).read_to_end(&mut answer);
                let _ = io::copy(&mut channel, &mut io::sink());
                answer
            })
        };
        Ok(Child { process, answers: channels.into_iter().flatten().map(read).collect() })
    }

    /// Everything it will ever hear.
    pub fn tell(&mut self, words: &[u8]) -> io::Result<()> {
        self.process.stdin.take().map_or(Ok(()), |mut input| input.write_all(words))
    }

    /// Whether it succeeded, and what it said.
    pub fn finish(mut self, limit: Duration) -> Result<(bool, String), String> {
        let is_success = match self.wait(limit) {
            Some(status) => status.success(),
            None => return Err(format!("no answer after {} s", limit.as_secs())),
        };
        let answers = self.answers.drain(..).filter_map(|answer| answer.join().ok()).flatten().collect::<Vec<u8>>();
        Ok((is_success, String::from_utf8_lossy(&answers).into_owned()))
    }

    fn wait(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
        let start = Instant::now();
        loop {
            match self.process.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) if start.elapsed() < limit => {
                    // Short answers come at once, long work can wait a little.
                    thread::sleep((start.elapsed() / 20).clamp(Duration::from_millis(3), Duration::from_secs(1)));
                }
                _ => return None,
            }
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if matches!(self.process.try_wait(), Ok(Some(_))) {
            return;
        }
        let run = i32::try_from(self.process.id()).ok().and_then(super::Run::of);
        if run.is_some_and(|run| run.ask_to_leave().is_ok()) && self.wait(GOODBYE).is_some() {
            return;
        }
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Runs one of Apple's own tools, for the few settings macOS offers no other way to read.
/// Full path only, no shell and an empty environment: nothing on this Mac can swap the tool for another.
pub fn run(tool: &str, args: &[&str]) -> Result<String, String> {
    if !super::is_sealed(Path::new(tool)) {
        return Err(format!("{tool} is not part of macOS"));
    }
    let child = Child::start(Command::new(tool).args(args).env_clear().stdin(Stdio::null()));
    let answer = child.map_err(|error| error.to_string()).and_then(|child| child.finish(TIME_LIMIT));
    answer.map(|(_, answer)| answer).map_err(|problem| format!("{tool}: {problem}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hears_both_channels_and_never_waits_for_ever() {
        let shell = |script: &str| Child::start(Command::new("/bin/sh").args(["-c", script]).stdin(Stdio::piped()));
        let mut child = shell("read word; echo out $word; echo err >&2; exit 3").unwrap();
        child.tell(b"heard\n").unwrap();
        assert_eq!(child.finish(TIME_LIMIT), Ok((false, "out heard\nerr\n".to_owned())));
        // More than a pipe holds.
        let long =
            shell("i=0; while [ $i -lt 3000 ]; do echo 0123456789012345678901234567890123456789; i=$((i+1)); done");
        let (is_success, answer) = long.unwrap().finish(TIME_LIMIT).unwrap();
        assert!(is_success && answer.len() as u64 == LONGEST_ANSWER);
        let start = Instant::now();
        assert!(shell("sleep 60").unwrap().finish(Duration::from_millis(50)).is_err());
        assert!(start.elapsed() < Duration::from_secs(4));
    }
}
