<p align="center">
  <a href="https://taha-mesbahi.github.io/ronde/"><img src="assets/hero.svg" width="100%" alt="Ronde. Your Mac's night watchman."></a>
</p>

<p align="center">
  <a href="https://taha-mesbahi.github.io/ronde/"><img src="assets/button-website.svg" height="52" alt="Open the website"></a> &nbsp;
  <a href="https://github.com/taha-mesbahi/ronde/releases/latest"><img src="assets/button-download.svg" height="52" alt="Download the app"></a>
</p>

<p align="center"><a href="https://taha-mesbahi.github.io/ronde/">taha-mesbahi.github.io/ronde</a></p>

<p align="center">
  <a href="#why-a-mac-needs-one">Why</a> &nbsp;&nbsp;
  <a href="#measured">Measured</a> &nbsp;&nbsp;
  <a href="#what-it-cannot-do">Limits</a> &nbsp;&nbsp;
  <a href="#install">Install</a> &nbsp;&nbsp;
  <a href="#command-line">Command line</a>
</p>

A free antivirus for the Mac, in one Rust program. It looks for viruses, ransomware, adware and spyware, watches over your Mac between two rounds, and says in plain words what to do.

**Engines find, fixed rules decide, and your own AI only explains.** Your files never leave your Mac. It is new, and no independent laboratory has tested it yet: keep the protections of macOS on.

<p align="center"><img src="assets/demo.gif" width="800" alt="Ronde opens for the first time: four short steps, then a round. The lamp walks along a ring while nine checks finish, and the answer comes: nothing dangerous found on this Mac."></p>

## Four questions

| | It answers | By looking at |
|---|---|---|
| <img src="assets/module-files.svg" width="40" alt=""> | **Is one of your files dangerous?** | Downloads, Desktop, startup folders and apps, even inside archives, disk images and installers. Documents that someone locked to ask for money. |
| <img src="assets/module-programs.svg" width="40" alt=""> | **Is a program doing something it should not?** | Who made each program, what starts with your Mac, ads forced on your browser, programs your network can reach. |
| <img src="assets/module-system.svg" width="40" alt=""> | **Is this Mac properly locked?** | Firewall, disk encryption, Gatekeeper, SIP, locked screen, control from another computer, backup, waiting updates. |
| <img src="assets/module-spyware.svg" width="40" alt=""> | **Is someone spying on you?** | Crashes of the programs that read your messages, added certificates, public lists of Pegasus and similar. |

When a check could not finish, Ronde says “Not checked”. It never says “clean” instead.

## Between two rounds

<img src="assets/module-watchman.svg" width="40" align="left" alt="">

**The live watch** reads each file as it lands and judges each program as it starts. Known malware goes to quarantine. A program that locks your documents, shows a fake password window, closes your apps again and again, reads the passwords of several browsers or mines in secret is paused, with everything it started. You decide what comes next.

**Traps for password thieves.** Ronde puts empty drawers where thieves always look, under the name of up to seven wallets and browsers you do not have. No honest program needs them. macOS holds whoever opens one until Ronde answers, and the thief is paused before it could send anything away. The traps use no processor time, and leave when you quit Ronde.

**Lookouts for ransomware.** Two small documents of Ronde's own wait among yours, in Documents, Desktop, Pictures and Downloads. The Finder does not show them, but a program that encrypts everything meets them too. One is enough to raise the alarm, even when that program works slowly to go unnoticed. They also leave when you quit Ronde.

**Disks and cloud folders.** The documents on your external disks, in iCloud Drive, OneDrive and the like are followed as well. The disks of Time Machine are left alone.

**Hidden ways back in.** Thieves hide commands in the settings of the Terminal or of Git, take the name of Google or Microsoft to start with your Mac, or replace a wallet app by a copy. Ronde looks for all of these.

**One doubtful act is reported, several in a row are stopped.** A script that takes away a warning of macOS may be an installer. The same script hiding its commands and sending a file away is an attack.

**Dangerous sites.** Once a day Ronde gets [HaGeZi's public list](https://github.com/hagezi/dns-blocklists) of about 900,000 sites and servers, whole, and compares on your Mac where your downloads come from. Nobody learns what you downloaded.

**New versions.** Once a day Ronde reads its latest version number at GitHub, and tells you when there is a newer one. It never downloads or installs anything by itself.

The journal shows what is in quarantine and what was stopped, day by day. The same alert is counted, not repeated. “Been hacked?” says what to do after a theft, in the right order.

**Safe copies** give back the documents that ransomware damaged, in a new folder. A copy takes no space until its document changes, and Ronde always leaves 20 GB free. They are on for a new installation, and your choice stays when you update.

<img src="assets/module-network.svg" width="40" align="left" alt="">

**Connections** shows who your Mac is talking to. Turn the filter on, and a new program has to ask before it goes online. Its engine is [LuLu](https://objective-see.org/products/lulu.html) by Objective-See, included exactly as its author signed it.

<p align="center"><img src="assets/screens.webp" width="100%" alt="Two screens of Ronde with invented data. A finding, with what it means and what to do. The journal, with a file in quarantine and a thief caught by a trap."></p>

<p align="center"><sub>The app's own pages, with invented data.</sub></p>

## Why a Mac needs one

- **+38%**: malware detections on Macs in the first half of 2026, next to the six months before ([ESET](https://www.eset.com/blog/en/home-topics/device-protection/can-macs-get-viruses/)).
- **No. 1**: password thieves were the most common new kind of Mac malware in 2025 ([Objective-See](https://objective-see.org/blog/blog_0x84.html)).
- **45%** of what Bitdefender stops on Macs is a Trojan, a program that pretends to be something else ([Bitdefender](https://www.bitdefender.com/en-us/blog/hotforsecurity/macos-threat-report-2026-browser-attacks)).

macOS already [checks an app](https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web) the first time it opens and when it changes. Keep that on: Ronde adds the rest of the day.

## Measured

On 24 December 2026, on one Mac (Apple M5 Pro, 15 cores, macOS 27.2.1), next to ClamAV 1.5.5 with the same day's lists. `python3 bench/bench.py PATH_TO_RONDE` runs the comparison on yours.

| | Ronde | ClamAV |
|---|--:|--:|
| Reading a folder of 546 MB whole, start included | **1.6 s** | 43.8 s |
| A test virus hidden in 16 ways: archives, disk images, installers | **16** | 13 |

Ronde reads with every core, ClamAV's command with one. The files are harmless, so this does not say how many real threats each one catches. Only independent laboratories can measure that, and none has tested Ronde.

- **Quarantine:** a test virus was there 0.6 s after it arrived.
- **Ransomware:** simulated, on 600 documents, 8 runs each, on 29 December 2026 while about 1,150 programs were running. A script was paused after 5 to 7 documents, a fast program after 9 to 19. In the first seconds, while Ronde still reads its lists, it was up to 13 and 48. The safe copies gave all of them back. `python3 bench/ransomware.py PATH_TO_RONDE` does it again on yours.
- **Memory:** about 45 MB in the menu bar, up to 160 MB with the window open. The processes that read files took up to 400 MB each while they worked. Everything together stayed under 710 MB in normal use.

## What it cannot do

- **No tool can promise to catch a zero-day attack.** Against mercenary spyware, install updates quickly and turn on Lockdown Mode. Such spyware mostly targets phones, which Ronde does not check.
- **It reacts after the first damage.** Stopping a program before it touches a file needs an authorisation that Apple grants to security vendors. A very fast program can finish first: 400 small files were overwritten in 0.03 s in a test. Keep a backup on a disk that is not always plugged in.
- **Without ClamAV it knows less:** only Apple's own malware rules. With ClamAV's free lists, more than 540,000 descriptions.
- It cannot see what programs with administrator rights do, nor pause them.
- Malware running under your name could stop Ronde itself. Only a system extension approved by Apple is protected from this.
- Ransomware that keeps the start of photos, PDF or Office files intact, or that is very slow, is only noticed when it reaches one of the two lookouts of a folder. There are none on external disks, nor in folders that your devices share.
- On a very busy Mac, a program that lives for a thousandth of a second may pass unseen.
- It does not read the whole disk, nor attachments kept inside Mail or Messages. Of photos and videos it reads the first megabyte. Files over 128 MB, archives locked with a password and disk images inside other ones are counted as skipped.
- A trap only catches a thief that opens it. One that knows exactly which app it wants, and takes only that, passes beside.
- A site that is on no list yet is not recognised, and Ronde does not block web pages in your browser. Only the origin of downloads and the commands of scripts are compared.
- It speaks English and French only.

[SECURITY.md](SECURITY.md) says how it is built, and what it does not protect.

## Install

You need a Mac with an Apple chip and macOS 14 or later. The whole app has only been tried on macOS 27. Its automatic tests also pass on macOS 15 and 26, except those with simulated attacks, which have only run on macOS 27.

1. Download [the latest version](https://github.com/taha-mesbahi/ronde/releases/latest), open it, and drag Ronde to Applications.
2. The first time, macOS says that it cannot check the app, because Apple charges for that check and I have not paid for it. Open *System Settings*, *Privacy & Security*, and choose *Open Anyway*. If you prefer not to, [build it yourself](#build-and-test).
3. For many more malware descriptions, add ClamAV's free lists with [Homebrew](https://brew.sh): `brew install clamav`. Ronde then gets them, and looks for new ones every four hours. If a connection filter asks about `freshclam`, ClamAV's updater, allow it.

To update it: download the new version and drag it to Applications, over the old one. Your settings, your journal and the quarantine stay. macOS may ask again for access to your folders, for the same reason as in step 2.

New to this? Read [Do Macs need antivirus software?](https://taha-mesbahi.github.io/ronde/do-macs-need-antivirus/), [How to check a Mac for viruses, for free](https://taha-mesbahi.github.io/ronde/check-mac-for-viruses/) and [ClamAV on a Mac](https://taha-mesbahi.github.io/ronde/clamav-mac/).

To remove it: turn off *Open with your Mac* in Settings, uninstall the filter from LuLu's own menu if you turned it on, quit Ronde, which takes its traps away, then put the app in the Trash.

## Command line

The app also works in a terminal, as `/Applications/Ronde.app/Contents/MacOS/Ronde`.

```sh
ronde round           # check this Mac and write a report
ronde scan PATH       # look for malware in one file, folder or disk
ronde watch [FOLDER]  # live watch in the terminal
ronde import PATH     # add spyware lists: a .stix2 file or a folder of them
ronde update          # get the new lists now, and look for a newer Ronde; the app does it by itself
ronde journal         # what the live watch stopped or noticed, one JSON object per line
ronde accept          # trust the new programs and ports; never silences anything urgent
ronde test-ai         # count how often your local AI can be fooled
ronde sample          # a report with invented data
ronde uninstall       # stop opening the app at login
```

Spyware lists: download [mvt-indicators](https://github.com/mvt-project/mvt-indicators) and import its folder. Your own YARA rules go in `~/Library/Application Support/Ronde/rules/`, and lists of dangerous addresses, one per line, in `servers/` beside it. Ronde never downloads these by itself.

If an AI runs on your Mac, on `127.0.0.1:8787` or at the address you give with `--ai`, it explains each finding. It can never remove an alert, and `ronde test-ai` measures how easily it is fooled.

## Build and test

You need [Rust](https://rustup.rs) and Apple's command line tools.

```sh
# The connection filter, checked by its fingerprint
bash embedded/get-lulu.sh
# Makes Ronde.app on the Desktop
cargo build --release
cargo run --release --example bundle -- app target/release/ronde ~/Desktop
cargo test --release
```

Quit Ronde before the tests: they play harmless thieves, and it would catch them.

## The name

*Ronde* is French for the walk a night watchman takes, lamp in hand, to check that every door is shut.

## Credits

Built on [YARA-X](https://github.com/VirusTotal/yara-x) by VirusTotal, [LuLu](https://github.com/objective-see/LuLu) by Patrick Wardle and Objective-See, the lists of [ClamAV](https://www.clamav.net) by Cisco Talos, the list of dangerous sites of [HaGeZi](https://github.com/hagezi/dns-blocklists), and Apple's XProtect rules. The idea of false passwords as a trap comes from [a better antivirus](https://github.com/vulnix0x4/a-better-antivirus). The website uses the [Readex Pro](https://github.com/ThomasJockin/readexpro) typeface. Not connected with any of them. The Rust libraries inside, and their licences, are in [embedded/LIBRARIES.txt](embedded/LIBRARIES.txt).

Made by [Taha Mesbahi](https://github.com/taha-mesbahi). Ronde is free software under the [GPL-3.0](LICENSE), with no warranty. If you pass on a version, changed or not, pass on its source code under the same licence.
