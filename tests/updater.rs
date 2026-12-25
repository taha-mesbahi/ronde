//! ClamAV's updater sits in a folder that any program can change. What if another program took its place?
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

const ROOM: &str = "RONDE_TEST_ROOM";

/// Bash alone, because the room lets nothing else start. Each line that works says so.
const IMPOSTOR: &str = r#"
echo x > "$ROOM/lists/daily.cvd" && echo wrote-its-lists
echo x > "$ROOM/elsewhere" && echo wrote-elsewhere
read -r line < "$ROOM/home/secret" && echo read-$line
/usr/bin/true && echo started-a-program
echo x > /dev/tcp/127.0.0.1/$PORT && echo reached-another-port
"#;

/// Only does something when the test below starts it, in a process of its own.
#[test]
fn inside_the_room() {
    let Some(room) = std::env::var_os(ROOM).map(PathBuf::from) else { return };
    ronde::mac::confine_updater("/bin/bash".as_ref(), &room.join("lists")).unwrap();
    panic!("{}", Command::new("/bin/bash").args(["-c", IMPOSTOR]).env("ROOM", &room).exec());
}

#[test]
fn an_impostor_can_only_write_the_lists() {
    let room = std::env::temp_dir().canonicalize().unwrap().join(format!("ronde-room-{}", std::process::id()));
    for folder in ["lists", "home"] {
        std::fs::create_dir_all(room.join(folder)).unwrap();
    }
    std::fs::write(room.join("home/secret"), "secret\n").unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap();
    let start = |confined: bool| {
        let mut command = if confined {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", "inside_the_room", "--nocapture"]).env(ROOM, &room);
            command
        } else {
            let mut command = Command::new("/bin/bash");
            command.args(["-c", IMPOSTOR]).env("ROOM", &room);
            command
        };
        command.env("HOME", room.join("home")).env("PORT", port.local_addr().unwrap().port().to_string());
        let answer = String::from_utf8(command.output().unwrap().stdout).unwrap();
        let did = |line: &&str| ["wrote", "read", "started", "reached"].iter().any(|word| line.starts_with(word));
        answer.lines().filter(did).map(str::to_owned).collect::<Vec<_>>()
    };
    let free = start(false);
    let confined = start(true);
    std::fs::remove_dir_all(&room).unwrap();
    // Without the room everything works, so what fails inside is the room's doing.
    assert_eq!(
        free,
        ["wrote-its-lists", "wrote-elsewhere", "read-secret", "started-a-program", "reached-another-port"]
    );
    assert_eq!(confined, ["wrote-its-lists"]);
}
