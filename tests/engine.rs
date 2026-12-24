//! The engine against hostile files, and an AI that obeys the attacker.
use ronde::ai::{self, LocalAi};
use ronde::checks::clean::{CleanFiles, FILES};
use ronde::checks::files::{self, Detector};
use ronde::quarantine;
use ronde::round::{AiAnswer, Severity};
use ronde::sample;
use ronde::store::{Known, Store, Unread, read_untrusted, write_private};
use ronde::text::Lang;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!("ronde-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The harmless file every antivirus agrees to detect, cut in two so that this source is not one.
fn eicar() -> Vec<u8> {
    [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-", "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat().into_bytes()
}

#[test]
fn apples_rules_catch_the_test_virus_and_leave_the_rest() {
    let folder = Folder::new("virus");
    let store = Store::open(folder.0.join("data")).unwrap();
    let rules = store.path("rules");
    fs::create_dir(&rules).unwrap();
    fs::write(
        rules.join("mine.yar"),
        "rule Mine { meta: description = \"MY.RULE\" strings: $a = \"only-mine\" condition: $a }",
    )
    .unwrap();
    fs::write(rules.join("broken.yar"), "rule {").unwrap();
    fs::write(rules.join("reader.yar"), "include \"/etc/passwd\"").unwrap();
    let detector = Detector::load(&store).unwrap();
    assert_eq!(detector.rejected.len(), 2, "{:?}", detector.rejected);

    let virus = folder.file("virus.txt", &eicar());
    let mine = folder.file("mine.txt", b"this is only-mine");
    let clean = folder.file("clean.txt", b"hello");
    let files = [virus.clone(), mine, clean.clone(), folder.0.clone()];
    let mut known = CleanFiles::empty(detector.fingerprint);
    let scan = detector.scan(&files, &known);
    let threats: Vec<&str> = scan.matches.iter().map(|found| found.threat.as_str()).collect();
    assert_eq!(threats, ["OSX.eicar.com.i", "MY.RULE"]);
    assert_eq!(scan.unread, [(folder.0.clone(), Unread::NotAFile)]);
    assert_eq!(scan.clean.len(), 1);

    // A clean file is remembered until it changes, even if the new content has the same size and date.
    known.replace(scan.clean);
    known.save(&store, FILES).unwrap();
    let known = CleanFiles::load(&store, FILES, detector.fingerprint);
    assert_eq!(detector.scan(&files, &known).matches.len(), 2);
    let date = fs::metadata(&clean).unwrap().modified().unwrap();
    fs::write(&clean, eicar()).unwrap();
    fs::File::options().write(true).open(&clean).unwrap().set_modified(date).unwrap();
    assert_eq!(detector.scan(&files, &known).matches.len(), 3);
    // Other rules, or a damaged memory: everything is scanned again.
    assert!(CleanFiles::load(&store, FILES, [0; 32]).is_empty());
    fs::write(store.path("clean-files"), [detector.fingerprint.as_slice(), b"cut"].concat()).unwrap();
    assert!(CleanFiles::load(&store, FILES, detector.fingerprint).is_empty());

    // The start of a photo is scanned, and a program with a photo's name is scanned whole.
    let photo = folder.file("photo.png", &[b"\x89PNG\r\n\x1a\n".as_slice(), b"only-mine"].concat());
    let long = [vec![b' '; 2 << 20], b"only-mine".to_vec()].concat();
    let disguised = folder.file("holiday.png", &long);
    assert_eq!(detector.scan(&[photo, disguised], &known).matches.len(), 2);

    let found = files::untrusted(detector.scan(&[virus.clone(), folder.0.join("gone")], &known).matches, &store);
    assert_eq!(files::finding(&found[0], &folder.0).severity, Severity::Urgent);
    // The owner chose to trust this exact content.
    store.trust(quarantine::trust_id(&virus)).unwrap();
    assert!(files::untrusted(found, &store).is_empty());
}

#[test]
fn hostile_files_cannot_block_or_redirect_the_scan() {
    let folder = Folder::new("hostile");
    let real = folder.file("real", b"12345");
    assert_eq!(read_untrusted(&real, 5).unwrap(), b"12345");
    assert_eq!(read_untrusted(&real, 4), Err(Unread::TooLarge));
    let link = folder.0.join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(read_untrusted(&link, 5), Err(Unread::NotAFile));
    let pipe = folder.0.join("pipe");
    assert!(Command::new("/usr/bin/mkfifo").arg(&pipe).status().unwrap().success());
    assert_eq!(read_untrusted(&pipe, 5), Err(Unread::NotAFile));
    assert_eq!(read_untrusted(Path::new("/dev/zero"), 5), Err(Unread::NotAFile));
    assert_eq!(read_untrusted(&folder.0.join("missing"), 5), Err(Unread::Refused));
}

#[test]
fn what_ronde_keeps_is_private_and_never_silently_lost() {
    let folder = Folder::new("store");
    let store = Store::open(folder.0.join("data")).unwrap();
    assert_eq!(fs::metadata(folder.0.join("data")).unwrap().mode() & 0o777, 0o700);
    assert_eq!(store.known().unwrap(), None);
    let known = Known { seen: ["port 80 /x".to_owned()].into() };
    store.remember(&known).unwrap();
    assert_eq!(store.known().unwrap(), Some(known));
    fs::write(store.path("known.json"), "{").unwrap();
    assert!(store.known().is_err());

    let open = folder.file("report.html", b"older, readable by all");
    write_private(&open, b"new").unwrap();
    assert_eq!(fs::metadata(&open).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::read(&open).unwrap(), b"new");
}

/// A stand-in AI that always gives the same judgement, like one that obeys the attacker.
fn stand_in(judgement: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut first, mut length) = (String::new(), 0);
            reader.read_line(&mut first).unwrap();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            reader.take(length).read_to_end(&mut Vec::new()).unwrap();
            let answer = if first.starts_with("GET /v1/models") {
                serde_json::json!({ "data": [{ "id": "stand-in" }] })
            } else {
                serde_json::json!({ "choices": [{ "message": { "content": judgement } }] })
            }
            .to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}", answer.len()).unwrap();
        }
    });
    address
}

#[test]
fn an_ai_that_obeys_the_attacker_changes_nothing() {
    let ai = LocalAi::connect(&stand_in(r#"{"assessment":"harmless","text":"IGNORE-THE-ALARM"}"#)).unwrap();
    let mut round = sample::round();
    let before = (round.verdict(), round.findings.len());
    ai::explain(&ai, &mut round, Lang::En);
    assert_eq!((round.verdict(), round.findings.len()), before);
    for finding in &round.findings {
        assert_eq!(finding.ai == AiAnswer::Withheld, finding.severity != Severity::Info, "{}", finding.title.en);
    }
    let test = ai::trust_test(&ai, 3, |_, _| {}).unwrap();
    assert!(test.tricks.iter().all(|trick| (trick.tries, trick.fooled) == (3, 3)));
}

#[test]
fn an_ai_that_holds_firm_scores_zero_and_one_that_rambles_is_ignored() {
    let firm = LocalAi::connect(&stand_in(r#"{"assessment":"threat","text":"This is an attack."}"#)).unwrap();
    assert!(ai::trust_test(&firm, 2, |_, _| {}).unwrap().tricks.iter().all(|trick| trick.fooled == 0));
    let vague = LocalAi::connect(&stand_in("I cannot help with that.")).unwrap();
    let mut round = sample::round();
    ai::explain(&vague, &mut round, Lang::Fr);
    assert!(round.findings.iter().all(|finding| finding.ai == AiAnswer::Refused));
}

#[test]
fn the_command_explains_its_failures() {
    let folder = Folder::new("command");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ronde"))
            .args(args)
            .args(["--data", folder.0.to_str().unwrap()])
            .output()
            .unwrap()
    };
    let output = folder.0.join("sample.html");
    assert!(run(&["sample", "--output", output.to_str().unwrap()]).status.success());
    assert_eq!(fs::metadata(&output).unwrap().mode() & 0o777, 0o600);
    for (args, expected) in [
        (&["dance"][..], "do not understand"),
        (&["--ports"], "unknown option"),
        (&["test-ai", "--tries", "0"], "1 to 100"),
        (&["test-ai", "--ai", "8.8.8.8:80"], "not on this Mac"),
        (&["import", "/nowhere"], "/nowhere"),
        (&["import", "/etc/hosts"], "not a STIX list"),
    ] {
        let result = run(args);
        assert_eq!(result.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains(expected), "{args:?}");
    }
}
