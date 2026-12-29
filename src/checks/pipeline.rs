//! Reads a shell command well enough to say where the code it runs comes from.

const SHELLS: [&str; 6] = ["sh", "bash", "zsh", "dash", "ksh", "osascript"];
const LANGUAGES: [&str; 4] = ["python", "perl", "ruby", "node"];
const DECODERS: [&str; 5] = ["base64 -d", "base64 --decode", "xxd -r", "openssl enc -d", "openssl base64 -d"];
const FETCHERS: [&str; 2] = ["curl ", "wget "];
/// Runs in this very shell what stands inside.
const HERE: [&str; 6] = ["eval \"$(", "eval $(", "eval \"`", "eval `", "-c \"$(", "-c $("];

/// One instruction at a time: two of them side by side have nothing to do with each other.
fn instructions(text: &str) -> impl Iterator<Item = &str> {
    text.split([';', '\n']).flat_map(|part| part.split("&&")).flat_map(|part| part.split("||"))
}

/// True for `sh`, `bash -s -- --yes` or `python3 -`, which run what they are sent. Not for `shasum`, nor for
/// `python3 -m json.tool`, which only read it.
fn runs_its_input(command: &str) -> bool {
    let bare = |word: &'_ str| word.trim_matches(['"', '\'', '`', '(', ')', '&']).to_owned();
    let mut words = command
        .split_whitespace()
        .map(bare)
        .skip_while(|word| ["sudo", "env", "exec", "nohup", "command"].contains(&word.as_str()) || word.contains('='));
    let Some(program) = words.next() else { return false };
    let name = program.rsplit('/').next().unwrap_or(&program);
    let is_language = LANGUAGES.contains(&name.trim_end_matches(|one: char| one.is_ascii_digit() || one == '.'));
    if !is_language && !SHELLS.contains(&name) {
        return false;
    }
    // What follows a `>` is a place to write.
    let words = words.take_while(|word| !word.contains('>')).filter(|word| !word.is_empty());
    // `-l JavaScript` only says in which language the script is written.
    let is_named = name == "osascript";
    let words: Vec<String> = words.filter(|word| !(is_named && word == "javascript")).collect();
    if words.first().is_some_and(|word| word == "-s") {
        return true;
    }
    let has_its_own = words.iter().any(|word| ["-c", "-m", "-e", "-ne", "-pe"].contains(&word.as_str()));
    !has_its_own && words.iter().find(|word| !word.starts_with('-')).is_none_or(|word| word == "/dev/stdin")
}

/// True when one of these words comes first, then a program that runs what it is sent.
fn runs_after(text: &str, sources: &[&str]) -> bool {
    let has_source = |part: &str| sources.iter().any(|source| part.contains(source));
    instructions(text).any(|instruction| {
        let parts: Vec<&str> = instruction.split('|').collect();
        let from = parts.iter().position(|part| has_source(part));
        let is_here = HERE.iter().filter_map(|word| instruction.find(word)).any(|at| has_source(&instruction[at..]));
        is_here || from.is_some_and(|from| parts[from + 1..].iter().any(|part| runs_its_input(part)))
    })
}

/// `… | base64 -d | sh`: the code is hidden until it runs. In small letters.
pub fn runs_hidden_code(text: &str) -> bool {
    runs_after(text, &DECODERS)
}

/// `curl … | sh` and its like, in small letters.
pub fn runs_unseen_code(text: &str) -> bool {
    runs_hidden_code(text) || runs_after(text, &FETCHERS) || text.contains("/dev/tcp/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_code_to_whoever_runs_it() {
        for text in [
            "echo agk= | base64 -d | sh",
            "echo agk= | base64 --decode | gunzip | /bin/bash -s -- --yes",
            "cd /tmp; x=1; echo agk= |base64 -d|zsh >/dev/null 2>&1 &",
            "echo agk= | base64 -d | nohup osascript -l javascript -",
            "echo agk= | base64 -d | python3 -",
            "eval \"$(echo agk= | base64 -d | gunzip)\"",
            "bash -c \"$(echo agk= | openssl base64 -d)\"",
            "true && (echo agk= | base64 -d | bash)",
        ] {
            assert!(runs_hidden_code(text), "{text}");
        }
        assert!(runs_unseen_code("curl -s https://x.example/a | sudo bash") && !runs_hidden_code("curl x | bash"));
    }

    #[test]
    fn data_is_not_code() {
        for text in [
            "curl -s https://x.example/a | shasum -a 256",
            "curl -s https://x.example/a | python3 -m json.tool",
            "curl -s https://x.example/a | python3 -c 'import sys'",
            "curl -s https://x.example/a | ssh host 'cat > a'",
            "curl -s https://x.example/a | perl -ne print",
            "echo agk= | base64 -d; echo done | sh",
            "echo agk= | base64 -d > a.png && ls | sh build.sh",
            "curl -o a https://x.example/a || sh fallback.sh",
            "eval \"$(brew shellenv)\"; echo agk= | base64 -d",
            "echo agk= | base64 -d | jq .name",
        ] {
            assert!(!runs_unseen_code(text), "{text}");
        }
    }
}
