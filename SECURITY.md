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
- **Nothing about you is sent.** The only connection Ronde itself can open is to an AI on the same Mac. It does not even look for its own updates.
- **ClamAV's updater works in a closed room too.** If you installed ClamAV, its own program `freshclam` looks for new lists every four hours and verifies their signature. It could be swapped for another program, so macOS only lets it ask for addresses, open encrypted connections and write in the folder of its lists. It cannot read your files or start anything (`tests/updater.rs`). ClamAV's servers see your internet address, and a random number that ClamAV gives each installation. A switch in the settings turns this off.
- **LuLu is included untouched.** Its fingerprint is checked when the app is built, and Objective-See's signature before each opening.
- **What it remembers** is readable by you only, in `~/Library/Application Support/Ronde`.

Every change is checked for known flaws in the 274 libraries it uses, and for their licences.

## What Ronde does not protect

- **Against a program that already runs as you.** It could stop Ronde or change what it remembers. Only a system extension approved by Apple is protected from this.
- **Against the first moments of an attack.** Ronde pauses a program after it starts. A few documents may be damaged, more if the program is very fast.
- **Against programs with administrator rights.** It cannot see what they do.
- **Against everything nobody knows.** A new threat that behaves like an ordinary program goes unnoticed.
- **Other devices.** A report about your Mac says nothing about your phone.

## State

Version 0.6. No outside expert has reviewed it, and no independent laboratory has tested it. The app has no paid Apple signature, so macOS cannot tell you who made it: download it only from [this project's releases](https://github.com/taha-mesbahi/ronde/releases), and compare it with `SHA256SUMS.txt`. `gh attestation verify FILE --repo taha-mesbahi/ronde` proves that GitHub built it from this code.

The parts worth reading first are `src/mac/kernel.rs`, `src/scanner.rs`, `src/checks/archive.rs`, `src/guard.rs` and `src/app/mod.rs`.
