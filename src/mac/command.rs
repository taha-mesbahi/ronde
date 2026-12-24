//! Runs one of Apple's own tools, for the few settings macOS offers no other way to read.
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const TIME_LIMIT: Duration = Duration::from_secs(10);
const LONGEST_ANSWER: u64 = 64 * 1024;

/// Full path only, no shell and an empty environment: nothing on this Mac can swap the tool for another.
pub fn run(tool: &str, args: &[&str]) -> Result<String, String> {
    if !super::is_sealed(Path::new(tool)) {
        return Err(format!("{tool} is not part of macOS"));
    }
    let mut child = Command::new(tool)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{tool}: {error}"))?;
    let deadline = Instant::now() + TIME_LIMIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(3)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{tool}: no answer after {} s", TIME_LIMIT.as_secs()));
            }
        }
    }
    // Apple's tools answer on either channel.
    let mut answer = Vec::new();
    let channels = [
        child.stdout.take().map(|out| Box::new(out) as Box<dyn Read>),
        child.stderr.take().map(|out| Box::new(out) as _),
    ];
    for channel in channels.into_iter().flatten() {
        channel.take(LONGEST_ANSWER).read_to_end(&mut answer).map_err(|error| format!("{tool}: {error}"))?;
    }
    Ok(String::from_utf8_lossy(&answer).into_owned())
}
