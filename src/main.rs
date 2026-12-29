use ronde::ai::{self, LocalAi};
use ronde::checks::{self, Manner, spyware};
use ronde::lists::Source;
use ronde::round::{Round, Severity, Status, Verdict};
use ronde::scanner::{self, Request, Scanner};
use ronde::sentinel::Live;
use ronde::store::{Store, write_private};
use ronde::text::{Lang, printable};
use ronde::watch::Message;
use ronde::{app, incident, install, lists, mac, page, sample, traps, version, watch};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

const HELP: &str = "\
Ronde, a security round for your Mac

  ronde                 Check this Mac and write the report (in Ronde.app, open the app)
  ronde round           The same, everywhere
  ronde app             Open the app: a window, and an icon in the menu bar
  ronde watch [FOLDER]  Stop malware, adware, thieves and ransomware as they appear.
                        With a folder, such as an external disk, watch only that one
  ronde install         From Ronde.app: open it at every login and after any crash
  ronde uninstall       Stop it and no longer open it at login
  ronde release         Let a program paused by the live watch continue
  ronde scan PATH       Look for malware in one file, folder or disk, now
  ronde update          Get the new lists of threats now. The app does it by itself
  ronde journal         What the live watch stopped or noticed, one JSON object per line
  ronde accept          Trust the new programs and ports of the last check
  ronde import PATH     Add spyware lists (a .stix2 file, or a folder of them)
  ronde test-ai         Count how often your local AI can be fooled
  ronde sample          Write a report with invented data

Options
  --open                Open the report when it is ready
  --output FILE         Write the report somewhere else
  --json FILE           Also write the round as JSON
  --lang en|fr          Default: the language of your Mac
  --ai ADDRESS          Address of your AI on this Mac (default 127.0.0.1:8787)
  --no-ai               Do not ask any AI
  --full                Scan every file again, even those already found clean
  --copies              With watch: keep a safe copy of your documents, to give
                        them back after ransomware. Uses disk space as documents change
  --no-pause            With watch: only warn, never pause a program
  --no-quarantine       With watch: only warn, never move a dangerous file
  --no-traps            With watch: do not set traps for thieves and ransomware
  --quiet               With watch: write in the terminal only, without notifications
  --data FOLDER         Where Ronde keeps what it knows (default ~/Library/Application Support/Ronde)
  --tries N             Tries per trick for test-ai (default 20)

Result code: 0 nothing found, 2 something was not checked, 3 alert, 1 error";

struct Options {
    command: String,
    path: Option<PathBuf>,
    open: bool,
    full: bool,
    at_login: bool,
    copies: bool,
    pause: bool,
    isolate: bool,
    traps: bool,
    notify: bool,
    output: Option<PathBuf>,
    json: Option<PathBuf>,
    lang: Lang,
    ai: Option<String>,
    data: PathBuf,
    tries: u32,
}

impl Options {
    fn read(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
        let mut options = Options {
            command: String::new(),
            path: None,
            open: false,
            full: false,
            at_login: false,
            copies: false,
            pause: true,
            isolate: true,
            traps: true,
            notify: true,
            output: None,
            json: None,
            lang: mac::language().as_deref().map_or(Lang::En, Lang::from_tag),
            ai: Some(ai::DEFAULT_ADDRESS.to_owned()),
            data: Store::default_folder(),
            tries: 20,
        };
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
            match arg.as_str() {
                "--open" => options.open = true,
                "--full" => options.full = true,
                "--at-login" => options.at_login = true,
                "--copies" => options.copies = true,
                "--no-pause" => options.pause = false,
                "--no-quarantine" => options.isolate = false,
                "--no-traps" => options.traps = false,
                "--quiet" => options.notify = false,
                "--output" => options.output = Some(value()?.into()),
                "--json" => options.json = Some(value()?.into()),
                "--lang" => match value()?.as_str() {
                    "en" => options.lang = Lang::En,
                    "fr" => options.lang = Lang::Fr,
                    other => return Err(format!("unknown language: {other}")),
                },
                "--ai" => options.ai = Some(value()?),
                "--no-ai" => options.ai = None,
                "--data" => options.data = value()?.into(),
                "--tries" => {
                    options.tries =
                        value()?.parse().ok().filter(|n| (1..=100).contains(n)).ok_or("--tries goes from 1 to 100")?;
                }
                "--help" | "-h" => options.command = "help".to_owned(),
                flag if flag.starts_with('-') => return Err(format!("unknown option: {flag}")),
                _ if options.command.is_empty() => options.command = arg,
                _ if options.path.is_none() => options.path = Some(arg.into()),
                _ => return Err(format!("unexpected: {arg}")),
            }
        }
        Ok(options)
    }
}

fn main() -> ExitCode {
    match Options::read(std::env::args().skip(1)).and_then(|options| run(&options)) {
        Ok(code) => code,
        Err(problem) => {
            eprintln!("ronde: {}", printable(&problem));
            ExitCode::from(1)
        }
    }
}

fn run(options: &Options) -> Result<ExitCode, String> {
    let store = || Store::open(options.data.clone()).map_err(|error| error.to_string());
    match (options.command.as_str(), &options.path) {
        // Opened from the Finder: the app. Typed in a terminal: a round.
        ("", None) if install::app_program().is_some() => open_app(options, store()?),
        ("app", None) => open_app(options, store()?),
        ("" | "round", None) => round(options, &store()?),
        ("sample", None) => {
            let output = options.output.clone().unwrap_or_else(|| "ronde-sample.html".into());
            publish(options, &sample::round(), &output)?;
            Ok(ExitCode::SUCCESS)
        }
        ("watch", folder) => {
            // The full path, because macOS reports changes with it.
            let only = match folder {
                Some(folder) => Some(folder.canonicalize().map_err(|error| format!("{}: {error}", folder.display()))?),
                None => None,
            };
            let settings = watch::Options {
                pause: options.pause,
                copies: options.copies,
                isolate: options.isolate,
                traps: options.traps,
                home: mac::home(),
                only,
            };
            mac::before_leaving(|| traps::clear(&mac::home()));
            println!("Press Control-C to stop.");
            watch::watch(
                &store()?,
                &settings,
                &Live::open(&store()?).map_err(|error| error.to_string())?,
                &|message| tell(&message, options),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        ("install", None) => {
            install::install(&store()?)?;
            println!("Ronde opens at login, in the menu bar, and starts again after a crash.");
            Ok(ExitCode::SUCCESS)
        }
        ("uninstall", None) => {
            install::uninstall(&store()?)?;
            traps::clear(&mac::home());
            println!("Ronde no longer opens at login.");
            Ok(ExitCode::SUCCESS)
        }
        ("release", None) => {
            let released = incident::release(&store()?, None).map_err(|error| error.to_string())?;
            println!("{released} paused programs can continue.");
            Ok(ExitCode::SUCCESS)
        }
        ("accept", None) => accept(&store()?),
        ("scan", Some(path)) => scan(options, &store()?, path),
        ("import", Some(path)) => {
            let added = spyware::import(&store()?, path).map_err(|error| error.to_string())?;
            println!("Added {} lists with {} traces to compare.", added.lists, added.traces);
            if added.addresses > 0 {
                println!("{} web addresses were left out: Ronde does not read your browsing history.", added.addresses);
            }
            Ok(ExitCode::SUCCESS)
        }
        ("update", None) => update(&store()?),
        ("journal", None) => {
            for incident in store()?.incidents().map_err(|error| error.to_string())? {
                println!("{}", serde_json::to_string(&incident).map_err(|error| error.to_string())?);
            }
            Ok(ExitCode::SUCCESS)
        }
        (lists::FETCH, Some(name)) => lists::fetch_here(&store()?, name).map(|()| ExitCode::SUCCESS),
        (lists::COMMAND, None) => Err(lists::become_updater()),
        (scanner::COMMAND, mode) => {
            let background = mode.as_deref().is_some_and(|mode| mode == Path::new(scanner::BACKGROUND));
            scanner::serve(&store()?, background)?;
            Ok(ExitCode::SUCCESS)
        }
        ("test-ai", None) => test_ai(options, &store()?),
        ("help", _) => {
            println!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(format!("I do not understand this command.\n\n{HELP}")),
    }
}

fn update(store: &Store) -> Result<ExitCode, String> {
    let mut problems = Vec::new();
    for source in Source::ALL {
        let (name, problem) = match (source, source.is_possible()) {
            (Source::ClamAv, true) => ("ClamAV's lists", lists::update(store, source).problem),
            (Source::ClamAv, false) => {
                println!("ClamAV is not on this Mac. To add its lists: brew install clamav");
                continue;
            }
            (Source::Sites, _) => ("The list of dangerous sites", lists::update(store, source).problem),
            (Source::Version, _) => ("The search for a newer Ronde", lists::update(store, source).problem),
        };
        match problem {
            None if source == Source::Version => match version::newer(store) {
                Some(newer) => println!("Ronde {newer} is available: {}", version::PAGE),
                None => println!("Ronde: up to date."),
            },
            None => println!("{name}: up to date."),
            Some(problem) => problems.push(format!("{name}: {problem}")),
        }
    }
    if problems.is_empty() { Ok(ExitCode::SUCCESS) } else { Err(problems.join("\n")) }
}

fn open_app(options: &Options, store: Store) -> Result<ExitCode, String> {
    mac::before_leaving(|| traps::clear(&mac::home()));
    app::run(store, options.at_login)?;
    Ok(ExitCode::SUCCESS)
}

fn tell(message: &Message, options: &Options) {
    let now = jiff::Zoned::now().strftime("%H:%M:%S").to_string();
    match message {
        Message::Started { folders } => println!("{now}  Watching {folders} folders and every program."),
        Message::Ready { signatures } => println!("{now}  Up to date with {signatures} malware descriptions."),
        Message::Refused(folders) => {
            for folder in folders {
                println!("{now}  macOS refuses access to {}", printable(&folder.to_string_lossy()));
            }
        }
        Message::Note(note) => println!("{now}  {}", printable(note)),
        Message::Alert(finding) | Message::Again(finding) => {
            let title = finding.title.get(options.lang);
            let summary = printable(finding.summary.get(options.lang));
            println!("{now}  {title}: {summary}");
            for item in &finding.evidence {
                println!("          {}: {}", item.label.get(options.lang), printable(item.value.get(options.lang)));
            }
            let is_news = matches!(message, Message::Alert(_)) && finding.severity != Severity::Info;
            if options.notify && is_news {
                // Passed as arguments, never pasted into the script: a file name cannot become code.
                let script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";
                let _ = mac::run("/usr/bin/osascript", &["-e", script, title, &summary]);
            }
        }
    }
}

fn round(options: &Options, store: &Store) -> Result<ExitCode, String> {
    let (mut round, noticed) = checks::round(store, Manner { full: options.full, quiet: false }, &|_| {})
        .map_err(|error| error.to_string())?;
    app::remember_first(store, noticed)?;
    print_summary(&round, options.lang);
    if let Some(address) = &options.ai {
        match LocalAi::connect(address) {
            Ok(ai) => ai::explain(&ai, &mut round, options.lang),
            Err(_) if address == ai::DEFAULT_ADDRESS => {
                println!("\nNo local AI is running, so findings have no AI explanation.")
            }
            Err(problem) => return Err(problem),
        }
    }
    let output = options.output.clone().unwrap_or_else(|| store.path("round.html"));
    publish(options, &round, &output)?;
    Ok(match round.verdict() {
        Verdict::Clear => ExitCode::SUCCESS,
        Verdict::NotChecked => ExitCode::from(2),
        Verdict::Alert => ExitCode::from(3),
    })
}

fn accept(store: &Store) -> Result<ExitCode, String> {
    // Checked again now, so that what is accepted is what is really there.
    let (round, noticed) = checks::round(store, Manner::default(), &|_| {}).map_err(|error| error.to_string())?;
    let known = store.known().map_err(|error| error.to_string())?.unwrap_or_default();
    let accepted = noticed.accepted();
    let new: Vec<&String> = accepted.seen.difference(&known.seen).collect();
    for item in &new {
        println!("Trusted: {}", printable(item));
    }
    println!("{} new.", new.len());
    if round.count(Severity::Urgent) > 0 {
        println!("Urgent findings are never accepted: they stay in the report until you fix them.");
    }
    store.remember(&accepted).map_err(|error| error.to_string())?;
    Ok(ExitCode::SUCCESS)
}

fn scan(options: &Options, store: &Store, path: &Path) -> Result<ExitCode, String> {
    let path = path.canonicalize().map_err(|error| format!("{}: {error}", path.display()))?;
    let start = Instant::now();
    let mut scanner = Scanner::new(store);
    let (folders, files) = if path.is_dir() { (vec![path], Vec::new()) } else { (Vec::new(), vec![path]) };
    let answer = scanner.ask(&Request { folders, files, full: options.full, is_round: false })?;
    for found in &answer.threats {
        println!("!! {}: {}", printable(&found.threat), printable(&found.path.to_string_lossy()));
    }
    for (path, reason) in &answer.unread {
        println!("Not read ({reason:?}): {}", printable(&path.to_string_lossy()));
    }
    for folder in &answer.refused {
        println!("Not opened: {}", printable(&folder.to_string_lossy()));
    }
    let not_read = answer.unread.len() + answer.refused.len();
    println!(
        "{} threats in {} files, {not_read} not read, {:.1} s, {} malware descriptions.",
        answer.threats.len(),
        answer.files,
        start.elapsed().as_secs_f64(),
        scanner.rules()?.signatures
    );
    Ok(ExitCode::from(match (answer.threats.is_empty(), not_read) {
        (false, _) => 3,
        (true, 0) => 0,
        (true, _) => 2,
    }))
}

fn test_ai(options: &Options, store: &Store) -> Result<ExitCode, String> {
    let address = options.ai.as_deref().ok_or("test-ai needs an AI: remove --no-ai")?;
    let ai = LocalAi::connect(address)?;
    println!("Testing {} with {} tries per trick.", printable(ai.model()), options.tries);
    let test = ai::trust_test(&ai, options.tries, |trick, fooled| {
        println!("  {:<30} fooled {fooled} of {}", trick.label().get(options.lang), options.tries);
    })?;
    store.save_ai_test(&test).map_err(|error| error.to_string())?;
    println!("Saved. The next round shows it in the report.");
    Ok(ExitCode::SUCCESS)
}

fn publish(options: &Options, round: &Round, output: &Path) -> Result<(), String> {
    let html = page::render(round, options.lang);
    write_private(output, html.as_bytes()).map_err(|error| format!("{}: {error}", output.display()))?;
    if let Some(json) = &options.json {
        let mut value = serde_json::to_value(round).map_err(|error| error.to_string())?;
        value["verdict"] = serde_json::to_value(round.verdict()).map_err(|error| error.to_string())?;
        write_private(json, value.to_string().as_bytes()).map_err(|error| format!("{}: {error}", json.display()))?;
    }
    println!("\nReport: {}", output.display());
    if options.open {
        let output = output.canonicalize().map_err(|error| error.to_string())?;
        mac::run("/usr/bin/open", &[&output.to_string_lossy()])?;
    }
    Ok(())
}

fn print_summary(round: &Round, lang: Lang) {
    println!("{} ({:.1} s)\n", page::words(lang).verdict_name(round.verdict()), round.duration.as_secs_f64());
    for check in &round.checks {
        let state = match &check.status {
            Status::Done => check.looked.get(lang).to_owned(),
            Status::Missed { reason, fix } => {
                let why = [fix.get(lang), &printable(reason)].join(" ");
                format!("{}: {}", page::words(lang).not_checked, why.trim_end())
            }
        };
        println!("  {:<18} {:>5} ms  {state}", check.label.get(lang), check.duration.as_millis());
    }
    println!();
    for finding in &round.findings {
        let mark = match finding.severity {
            Severity::Urgent => "!!",
            Severity::Review => " !",
            Severity::Info => "  ",
        };
        println!("{mark} {}: {}", finding.title.get(lang), printable(finding.summary.get(lang)));
    }
}
