//! The real program against harmless scripts that behave like ransomware.
//!
//! Each script works only in an invented home folder, made for the test and removed after it.
mod common;
use common::{DOCUMENTS, Home, Running, state, text};
use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

/// Replaces each document by an encrypted file with a new ending, calling a new tool each time.
const SCRIPT_WITH_TOOLS: &str = r#"
for file in "$1"/*.txt; do
  /usr/bin/openssl enc -aes-256-ctr -K 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
    -iv 00112233445566778899aabbccddeeff -in "$file" -out "$file.locked" 2>/dev/null && /bin/rm "$file"
done"#;

/// Overwrites each document in place, as fast as it can.
const FAST_PROGRAM: &str = r#"
srand(7);
for my $file (glob("'$ARGV[0]'/*.txt")) {
  open(my $out, '+<', $file) or next;
  my $noise = pack('C*', map { int(rand(256)) } 1..20000);
  print $out $noise;
  close($out);
}"#;

fn attack(name: &str, tool: &str, args: &[&str], folder_first: bool) {
    let home = Home::new(name);
    let watch = Running::start(&mut home.ronde(&["watch", &home.path("Documents"), "--quiet", "--copies"]));
    watch.wait_for("safe copies made");

    let mut command = Command::new(tool);
    command.args(args);
    if folder_first {
        command.arg("script");
    }
    let attacker = Running::start(command.arg(home.work()));
    let said = watch.wait_for("Ransomware was paused");
    assert_eq!(state(attacker.0.id()).chars().next(), Some('T'), "not paused");
    let healthy = home.healthy();
    println!("{name}: {} of {DOCUMENTS} documents damaged. {said}", DOCUMENTS - healthy);
    assert!(healthy > DOCUMENTS / 2, "only {healthy} documents left");
    thread::sleep(Duration::from_millis(500));
    assert_eq!(home.healthy(), healthy, "documents are still being damaged");

    // Every damaged document was given back, in a new folder.
    let folder = fs::read_dir(home.0.join("Desktop")).unwrap().next().unwrap().unwrap().path();
    let given_back = |number: &usize| {
        let copy = folder.join(format!("Documents/work/{number:04}.txt"));
        fs::read(copy).is_ok_and(|copy| copy == text(*number).as_bytes())
    };
    let damaged = |number: &usize| {
        let now = fs::read(home.work().join(format!("{number:04}.txt")));
        !now.is_ok_and(|now| now == text(*number).as_bytes())
    };
    let lost: Vec<usize> = (0..DOCUMENTS).filter(damaged).filter(|number| !given_back(number)).collect();
    assert!(lost.is_empty(), "not recovered: {lost:?}");

    // The owner decides: the program can continue.
    let answer = home.ronde(&["release"]).output().unwrap();
    assert!(!String::from_utf8_lossy(&answer.stdout).starts_with("0 "), "{answer:?}");
    assert_ne!(state(attacker.0.id()).chars().next(), Some('T'), "still paused");
}

#[test]
fn pauses_a_script_that_calls_tools() {
    attack("tools", "/bin/sh", &["-c", SCRIPT_WITH_TOOLS], true);
}

#[test]
fn pauses_a_fast_program() {
    attack("fast", "/usr/bin/perl", &["-e", FAST_PROGRAM], false);
}

#[test]
fn leaves_everyday_programs_alone() {
    let home = Home::new("calm");
    let watch = Running::start(&mut home.ronde(&["watch", &home.path("Documents"), "--quiet"]));
    watch.wait_for("Up to date");
    let work = home.work();
    // Compress everything, rewrite everything, delete half.
    let archive = Command::new("/usr/bin/zip").args(["-qr", "all.zip", "."]).current_dir(&work).status().unwrap();
    assert!(archive.success());
    for number in 0..DOCUMENTS {
        let file = work.join(format!("{number:04}.txt"));
        if number % 2 == 0 { fs::write(file, "short new text\n".repeat(50)) } else { fs::remove_file(file) }.unwrap();
    }
    thread::sleep(Duration::from_secs(3));
    let heard: Vec<String> = watch.1.try_iter().collect();
    assert!(heard.iter().all(|line| !line.contains("encrypted") && !line.contains("paused")), "{heard:?}");
    assert!(!home.0.join("data/incidents.json").exists());
}

#[test]
fn starts_again_where_it_stopped() {
    let home = Home::new("resume");
    fs::create_dir_all(home.0.join("Downloads")).unwrap();
    // Ronde's own folder is inside: what is in quarantine must not be caught again.
    let everything = home.path("");
    let command = ["watch", &everything, "--quiet"];
    let first = Running::start(&mut home.ronde(&command));
    first.wait_for("Up to date");
    // A second one refuses to start, and a crash frees the place.
    assert!(!home.ronde(&command).output().unwrap().status.success());
    drop(first);
    let virus = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-", "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
    fs::write(home.0.join("Downloads/arrived-while-stopped.txt"), virus).unwrap();
    let second = Running::start(&mut home.ronde(&command));
    second.wait_for("put in quarantine");
    second.wait_for("Up to date");
    fs::write(home.0.join("Downloads/harmless.txt"), "hello").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    // Out of reach, but not lost.
    assert!(!home.0.join("Downloads/arrived-while-stopped.txt").exists());
    assert_eq!(fs::read_dir(home.0.join("data/quarantine")).unwrap().count(), 1);
}
