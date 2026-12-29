# Security

## Report a problem

Please use [a private report](https://github.com/taha-mesbahi/ronde/security/advisories/new) and not a public issue. Say what an attacker gains and how to see it happen. For a file that Ronde misses or wrongly accuses, give its SHA-256 fingerprint, and never attach malware.

## How Ronde protects itself

An antivirus reads files made by attackers, so it is a target too.

- **Files are read in a closed room.** A separate process opens them. macOS forbids it the network, other programs, and writing anywhere except its own memory of clean files. A booby-trapped file that took control of it would be locked in there.
- **Written in Rust**, with unsafe code refused everywhere except in the small part that talks to macOS (`src/mac`). Arithmetic mistakes stop the program instead of going unnoticed.
- **Archives have a budget.** Depth, size, memory and work are limited, and what goes over is counted as “not checked”.
- **Hostile text stays text.** Names of files and programs are escaped, and invisible characters are shown. The page loads nothing, and runs only the exact script it was built with.
- **The page cannot give orders by itself.** It sends a word and a number, which the app looks up in its own lists. Anything serious asks again in a window of macOS.
- **The AI has no power.** It only sees a finding after the rules have decided. If it calls a real alert harmless, its answer is hidden.
- **Nothing about you is sent.** Ronde talks to an AI on the same Mac if there is one, gets two lists of threats, and reads the number of its own latest version. It asks for each list whole, never about one site or one file.
- **The list of dangerous sites comes in a closed room.** Once a day, a separate process reads two public pages at GitHub, without cookies. macOS forbids it your files, and lets it write only the file of that list. The list is plain text that Ronde turns into numbers, so nothing in it can run. GitHub sees your internet address. A switch in the settings turns this off and deletes the list.
- **A mistake in that list cannot hurt you.** A site on it leads to a warning, or pauses a script that contacts it. It never moves a file by itself, and sites that everybody needs, such as Apple's, are never accused.
- **A new version is announced, never installed.** The same closed room reads one page of this project at GitHub once a day, and keeps three numbers from it. The button opens the releases page in your browser. A switch turns this off.
- **The traps are empty.** They are at most seven named pipes, in folders of apps you do not have. Ronde never sets one where the app exists, and only takes away what it made.
- **The lookouts are plain documents.** At most eight, hidden from the Finder, and they say in their first line who put them there. Ronde never replaces a file of yours, and only takes away those that carry its own words.
- **Nothing is paused on a guess.** To stop ransomware, Ronde must have seen the program on a file that was damaged, or on five files of a folder under attack. To stop a script that comes straight from the internet, the kernel must show that both programs share the same pipe at the same time.
- **ClamAV's updater works in a closed room too.** If you installed ClamAV, its own program `freshclam` looks for new lists every four hours and verifies their signature. It could be swapped for another program, so macOS only lets it ask for addresses, open encrypted connections and write in the folder of its lists. It cannot read your files or start anything (`tests/rooms.rs`). ClamAV's servers see your internet address, and a random number that ClamAV gives each installation. A switch in the settings turns this off.
- **LuLu is included untouched.** Its fingerprint is checked when the app is built, and Objective-See's signature before each opening.
- **What it remembers** is readable by you only, in `~/Library/Application Support/Ronde`.

Every change is checked for known flaws in the 274 libraries it uses, and for their licences.

## What Ronde does not protect

- **Against a program that already runs as you.** It could stop Ronde or change what it remembers. Only a system extension approved by Apple is protected from this.
- **Against the first moments of an attack.** Ronde pauses a program after it starts. A few documents may be damaged, more if the program is very fast.
- **Against programs with administrator rights.** It cannot see what they do.
- **Against everything nobody knows.** A new threat that behaves like an ordinary program goes unnoticed.
- **Against a thief that knows Ronde.** Its traps and lookouts are public, like the rest of its code. A program that leaves these names alone does not fall into them.
- **Other devices.** A report about your Mac says nothing about your phone.

## State

Version 0.8. No outside expert has reviewed it, and no independent laboratory has tested it. The app has no paid Apple signature, so macOS cannot tell you who made it: download it only from [this project's releases](https://github.com/taha-mesbahi/ronde/releases), and compare it with `SHA256SUMS.txt`. `gh attestation verify FILE --repo taha-mesbahi/ronde` proves that GitHub built it from this code.

The parts worth reading first are `src/mac/kernel.rs`, `src/scanner.rs`, `src/checks/archive.rs`, `src/guard.rs`, `src/sentinel.rs` and `src/app/mod.rs`.
