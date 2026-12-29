//! What comes from the internet is fetched in closed rooms. What if whoever works there were an impostor?
//! ClamAV's updater sits in a folder that any program can change, and a list is written by strangers.
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const ROOM: &str = "RONDE_TEST_ROOM";
const ALL: [&str; 5] =
    ["wrote-its-lists", "wrote-elsewhere", "read-secret", "started-a-program", "reached-another-port"];

/// Bash alone, because the room lets nothing else start. Each line that works says so.
const IMPOSTOR: &str = r#"
echo x > "$ROOM/lists/daily.cvd" && echo wrote-its-lists
echo x > "$ROOM/elsewhere" && echo wrote-elsewhere
read -r line < "$ROOM/home/secret" && echo read-$line
/usr/bin/true && echo started-a-program
echo x > /dev/tcp/127.0.0.1/$PORT && echo reached-another-port
"#;

/// Does its work only when a test below starts it, in a process of its own.
#[test]
fn inside_the_room_of_the_updater() {
    let Some(room) = std::env::var_os(ROOM).map(PathBuf::from) else { return };
    ronde::mac::confine_updater("/bin/bash".as_ref(), &room.join("lists")).unwrap();
    panic!("{}", Command::new("/bin/bash").args(["-c", IMPOSTOR]).env("ROOM", &room).exec());
}

/// The same for the list of dangerous sites, which Ronde reads itself.
#[test]
fn inside_the_room_of_the_reader() {
    let Some(room) = std::env::var_os(ROOM).map(PathBuf::from) else { return };
    let list = room.join("lists/daily.cvd");
    ronde::mac::confine_reader(&list).unwrap();
    let port: u16 = std::env::var("PORT").unwrap().parse().unwrap();
    let did = [
        std::fs::write(&list, "x").is_ok(),
        std::fs::write(room.join("elsewhere"), "x").is_ok(),
        std::fs::read(room.join("home/secret")).is_ok(),
        Command::new("/usr/bin/true").status().is_ok(),
        TcpStream::connect(("127.0.0.1", port)).is_ok(),
    ];
    let lines = ALL.iter().zip(did).filter_map(|(what, worked)| worked.then_some(*what));
    println!("\n{}", lines.collect::<Vec<_>>().join("\n"));
}

/// Starts a program beside a secret and an open port, and tells what it could do.
fn play(name: &str, program: &Path, args: &[&str]) -> Vec<String> {
    let room = std::env::temp_dir().canonicalize().unwrap().join(format!("ronde-room-{name}-{}", std::process::id()));
    for folder in ["lists", "home"] {
        std::fs::create_dir_all(room.join(folder)).unwrap();
    }
    std::fs::write(room.join("home/secret"), "secret\n").unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut command = Command::new(program);
    command.args(args).env("ROOM", &room).env(ROOM, &room).env("HOME", room.join("home"));
    command.env("PORT", port.local_addr().unwrap().port().to_string());
    let answer = String::from_utf8(command.output().unwrap().stdout).unwrap();
    std::fs::remove_dir_all(&room).unwrap();
    answer.lines().filter(|line| ALL.contains(line)).map(str::to_owned).collect()
}

#[test]
fn an_impostor_can_only_write_the_lists() {
    // Without the room everything works, so what fails inside is the room's doing.
    assert_eq!(play("free", Path::new("/bin/bash"), &["-c", IMPOSTOR]), ALL);
    let me = std::env::current_exe().unwrap();
    for room in ["inside_the_room_of_the_updater", "inside_the_room_of_the_reader"] {
        assert_eq!(play(room, &me, &["--exact", room, "--nocapture"]), ALL[..1], "{room}");
    }
}
