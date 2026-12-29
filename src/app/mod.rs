//! The Mac app: a window, an icon in the menu bar, and the live watch, in one program.
//!
//! Everything here runs on the main thread and never waits. The watch and the rounds work on their
//! own threads and send events.
mod contacts;
mod menu;
mod window;

use crate::ai::{self, LocalAi};
use crate::checks::{self, Manner, Noticed};
use crate::filter::{self, Filter};
use crate::incident;
use crate::install;
use crate::lists::{self, Source, Wanted};
use crate::mac::{self, notification};
use crate::page::about::LINKS;
use crate::page::desk::{Desk, Switches, Watch};
use crate::page::help::LINKS as HELP_LINKS;
use crate::page::why::SOURCES;
use crate::quarantine;
use crate::round::{Action, Finding, Round, Severity, Verdict};
use crate::sentinel::{self, Live};
use crate::settings::Settings;
use crate::sites::Sites;
use crate::store::{Store, write_private};
use crate::text::{Lang, both, printable};
use crate::traps;
use crate::version;
use crate::watch::{self, Message};
use menu::{Mood, Tray};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use tao::event::{Event as Native, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS, EventLoopWindowTargetExtMacOS};
use window::View;

/// How often an open window shows what changed.
const REFRESH: Duration = Duration::from_secs(2);
const DAY: Duration = Duration::from_secs(24 * 3600);
const AFTER_LOGIN: Duration = Duration::from_secs(120);
const MINUTE: Duration = Duration::from_secs(60);
/// Notifications in one minute, before a last one that speaks for the rest.
const MOST_ANNOUNCED: usize = 3;
/// How long a new Ronde waits for the previous one to leave.
const TAKE_OVER: Duration = Duration::from_secs(10);

pub enum Event {
    Watch(Message),
    WatchEnded(Result<(), String>),
    CheckDone(&'static str),
    ListsLooked,
    RoundDone(Result<Box<Round>, String>),
    Menu(String),
    Page(String),
    Decided(Decision),
    NotificationOpened,
}

/// The same thing, told twice. Two incidents may look alike: only their moment tells them apart.
fn is_same(one: &Finding, other: &Finding) -> bool {
    match (one.incident(), other.incident()) {
        (None, None) => one.title == other.title && one.summary == other.summary,
        (one, other) => one == other,
    }
}

/// Something serious, done only after the owner said yes in a window of macOS.
#[derive(Clone, Debug)]
pub enum Decision {
    End(jiff::Timestamp),
    Block(PathBuf),
    Restore(String),
    Delete(String),
    StopWatch,
    StartFilter,
    Quit,
}

/// What a button of the page asks for. Anything else is ignored.
#[derive(Deserialize)]
struct Order {
    r#do: String,
    #[serde(default)]
    id: String,
    on: Option<bool>,
}

struct Watching {
    live: Arc<Live>,
    state: Watch,
    signatures: usize,
    refused: Vec<PathBuf>,
}

/// Looks for new lists of threats several times a day, while its owner agrees.
struct Keeper {
    wanted: Arc<Wanted>,
    thread: thread::Thread,
}

struct App {
    store: Arc<Store>,
    proxy: EventLoopProxy<Event>,
    settings: Settings,
    at_login: bool,
    watching: Option<Watching>,
    keeper: Option<Keeper>,
    /// Start again as soon as the present watch has ended, with the new choices.
    restart: bool,
    round: Round,
    edition: u64,
    progress: Option<Vec<&'static str>>,
    next_round: Instant,
    announced: Vec<Instant>,
    /// The screen that the last notification is about.
    notified: &'static str,
    /// Alerts since the running round started.
    arrived: Vec<Finding>,
    /// What the owner chooses in the welcome about opening at login. `None` once the welcome is over.
    welcome: Option<bool>,
    /// Told when a notification is clicked. Kept until macOS may be asked for notifications.
    on_notification: Option<Box<dyn Fn() + Send + Sync>>,
    view: Option<View>,
    tray: Tray,
    menus: Option<tray_icon::menu::Menu>,
}

/// Opens the app. `at_login`: macOS started it by itself, so no window comes up.
pub fn run(store: Store, at_login: bool) -> Result<(), String> {
    let Some(_alone) = take_place(&store, at_login)? else { return Ok(()) };
    let window = store.path("open-window");
    if !at_login && install::is_installed() {
        // macOS starts the copy it looks after, which takes over as soon as this one leaves.
        let _ = write_private(&window, b"");
        if install::restart().is_ok() {
            return Ok(());
        }
    }
    // Its owner opened Ronde, and the copy that was opened left this message.
    let is_asked = std::fs::remove_file(&window).is_ok();
    let mut event_loop: EventLoop<Event> = EventLoopBuilder::with_user_event().build();
    event_loop.set_activation_policy(ActivationPolicy::Accessory);
    let proxy = event_loop.create_proxy();
    let clicked = Mutex::new(proxy.clone());
    let on_notification = move || {
        let _ = clicked.lock().map(|proxy| proxy.send_event(Event::NotificationOpened));
    };
    menu::listen(proxy.clone());
    if let Err(error) = incident::gather(&store) {
        // The page says it too, next to the check that needs this file.
        eprintln!("The journal could not be read: {error}");
    }
    let store = Arc::new(store);
    let settings = store.settings().map_err(|error| error.to_string())?;
    // A Mac that already had a round knows Ronde, even from before there was a welcome.
    let is_new = !settings.welcomed && store.known().map_err(|error| error.to_string())?.is_none();
    let mut app = App {
        proxy,
        at_login,
        watching: None,
        keeper: None,
        restart: false,
        round: Round::empty(mac::system_name()),
        edition: 0,
        progress: None,
        next_round: Instant::now(),
        announced: Vec::new(),
        notified: "findings",
        arrived: Vec::new(),
        welcome: is_new.then_some(true),
        on_notification: Some(Box::new(on_notification)),
        view: None,
        tray: Tray::default(),
        menus: None,
        settings,
        store,
    };
    event_loop.run(move |event, target, control| {
        *control = match event {
            Native::NewEvents(StartCause::Init) => {
                app.begin(target, !at_login || is_asked);
                app.pace()
            }
            Native::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                app.tick();
                app.pace()
            }
            Native::UserEvent(Event::Decided(Decision::Quit)) => {
                // The watch has no time to do it: the app is gone in a moment.
                traps::clear(&mac::home());
                ControlFlow::Exit
            }
            Native::UserEvent(event) => {
                app.hear(event, target);
                app.pace()
            }
            Native::Reopen { .. } => {
                app.show(target, None);
                app.pace()
            }
            Native::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                // The page and its memory go away. The watch goes on in the menu bar.
                app.view = None;
                if app.settings.welcomed {
                    app.welcome = None;
                }
                target.set_activation_policy_at_runtime(ActivationPolicy::Accessory);
                app.pace()
            }
            _ => return,
        };
    })
}

/// Only one Ronde at a time. Returns `None` when another one is staying.
fn take_place(store: &Store, at_login: bool) -> Result<Option<std::fs::File>, String> {
    let start = Instant::now();
    loop {
        if let Some(lock) = store.lock("app.lock").map_err(|error| error.to_string())? {
            return Ok(Some(lock));
        }
        if !at_login || start.elapsed() > TAKE_OVER {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

type Target = EventLoopWindowTarget<Event>;

impl App {
    fn lang(&self) -> Lang {
        match self.settings.lang.as_str() {
            "en" => Lang::En,
            "fr" => Lang::Fr,
            _ => mac::language().as_deref().map_or(Lang::En, Lang::from_tag),
        }
    }

    fn say(&self, en: &str, fr: &str) -> String {
        both(en, fr).get(self.lang()).to_owned()
    }

    /// Wakes up only when there is something to do.
    fn pace(&self) -> ControlFlow {
        let refresh = self.view.as_ref().map(|view| view.refreshed + REFRESH);
        ControlFlow::WaitUntil(refresh.map_or(self.next_round, |refresh| refresh.min(self.next_round)))
    }

    fn begin(&mut self, target: &Target, visible: bool) {
        // An earlier Ronde without a window may still start at login: this app takes its place.
        if install::is_outdated() && self.hand_over() {
            return;
        }
        if self.is_waiting() {
            // Nothing runs, and macOS asks nothing, before the owner knows why.
            self.next_round = Instant::now() + DAY;
            if visible {
                self.show(target, None);
            }
            return self.update();
        }
        self.wake();
        if visible {
            self.start_round(false);
            self.show(target, None);
        } else {
            // The Mac is busy enough while a session opens. The live watch does not wait.
            self.next_round = Instant::now() + AFTER_LOGIN;
        }
        self.update();
    }

    /// Starts what works all day.
    fn wake(&mut self) {
        if let Some(opened) = self.on_notification.take() {
            notification::prepare(opened);
        }
        self.keep_lists_fresh();
        if self.settings.watch && self.watching.is_none() {
            self.start_watch();
        }
    }

    fn keep_lists_fresh(&mut self) {
        let keeper = self.keeper.get_or_insert_with(|| {
            let wanted = Arc::new(Wanted::default());
            let (store, choice, proxy) = (Arc::clone(&self.store), Arc::clone(&wanted), self.proxy.clone());
            let looking = thread::spawn(move || {
                // Waits for the choice of the owner, which comes just below.
                thread::park();
                // Fails only when the app is closing.
                lists::keep_fresh(&store, &choice, &|| drop(proxy.send_event(Event::ListsLooked)));
            });
            Keeper { wanted, thread: looking.thread().clone() }
        });
        keeper.wanted.set(Source::ClamAv, self.settings.lists);
        keeper.wanted.set(Source::Sites, self.settings.sites);
        keeper.wanted.set(Source::Version, self.settings.updates);
        keeper.thread.unpark();
    }

    /// The first opening: nothing runs until the welcome ends.
    fn is_waiting(&self) -> bool {
        self.welcome.is_some() && !self.settings.welcomed
    }

    /// The last button of the welcome: everything starts, as its owner chose.
    fn end_welcome(&mut self) {
        let Some(at_login) = self.welcome.take() else { return };
        self.settings.welcomed = true;
        self.save_settings();
        if at_login != install::is_installed() {
            self.change("login", at_login);
        }
        self.wake();
        self.start_round(false);
        self.changed();
    }

    fn tick(&mut self) {
        if Instant::now() >= self.next_round {
            self.start_round(true);
        }
        if self.view.is_some() {
            self.refresh();
        }
    }

    fn hear(&mut self, event: Event, target: &Target) {
        match event {
            Event::Watch(message) => self.hear_watch(message),
            Event::WatchEnded(result) => self.watch_ended(result),
            Event::CheckDone(name) => {
                if let Some(done) = &mut self.progress {
                    done.push(name);
                }
                self.update();
            }
            Event::RoundDone(result) => {
                self.progress = None;
                match result {
                    Ok(round) => self.take(*round),
                    Err(problem) => self.complain(&problem),
                }
                self.changed();
            }
            Event::ListsLooked => {
                self.tell_of_newer();
                self.update();
            }
            Event::Menu(id) => self.choose(&id, target),
            Event::Page(order) => self.obey(&order),
            Event::Decided(decision) => self.decide(decision),
            Event::NotificationOpened => self.show(target, Some(self.notified)),
        }
    }

    // The live watch.

    fn start_watch(&mut self) {
        if self.watching.is_some() {
            // The old one leaves first: it may be in the middle of a file.
            self.restart = true;
            self.stop_watch();
            return;
        }
        let live = match Live::open(&self.store) {
            Ok(live) => Arc::new(live),
            Err(error) => return self.complain(&error.to_string()),
        };
        let options = watch::Options {
            pause: self.settings.pause,
            copies: self.settings.copies,
            isolate: self.settings.isolate,
            traps: self.settings.traps,
            home: mac::home(),
            only: None,
        };
        let (store, shared, proxy) = (Arc::clone(&self.store), Arc::clone(&live), self.proxy.clone());
        thread::spawn(move || {
            let proxy = Mutex::new(proxy);
            let send = |event| {
                // Fails only when the app is closing.
                let _ = proxy.lock().map(|proxy| proxy.send_event(event));
            };
            let result = watch::watch(&store, &options, &shared, &|message| send(Event::Watch(message)));
            send(Event::WatchEnded(result));
        });
        self.watching = Some(Watching { live, state: Watch::Starting, signatures: 0, refused: Vec::new() });
        self.update();
    }

    fn stop_watch(&self) {
        if let Some(watching) = &self.watching {
            watching.live.stop.store(true, Ordering::Relaxed);
        }
    }

    fn watch_ended(&mut self, result: Result<(), String>) {
        self.watching = None;
        if std::mem::take(&mut self.restart) && self.settings.watch {
            self.start_watch();
        } else if let Err(problem) = result {
            self.settings.watch = false;
            self.complain(&problem);
        }
        self.update();
    }

    fn hear_watch(&mut self, message: Message) {
        match message {
            Message::Alert(finding) => {
                self.announce_finding(&finding);
                return self.show_finding(*finding);
            }
            Message::Again(finding) => return self.show_finding(*finding),
            Message::Note(note) => {
                eprintln!("{}  {}", jiff::Zoned::now().strftime("%Y-%m-%d %H:%M:%S"), printable(&note));
            }
            Message::Started { .. } => {}
            Message::Refused(folders) => {
                if let Some(watching) = &mut self.watching {
                    watching.refused = folders;
                }
            }
            Message::Ready { signatures } => {
                if let Some(watching) = &mut self.watching {
                    watching.state = Watch::On;
                    watching.signatures = signatures;
                }
            }
        }
        self.update();
    }

    /// A folder full of malware must not bury the owner: after a few, one says that there are more.
    fn announce(&mut self, title: &str, text: &str) {
        self.announced.retain(|at| at.elapsed() < MINUTE);
        match self.announced.len() {
            0..MOST_ANNOUNCED => notification::show(title, text),
            MOST_ANNOUNCED => {
                let title = both("Several alerts at once", "Plusieurs alertes à la fois");
                let text = both("Open Ronde to see them all.", "Ouvrez Ronde pour toutes les voir.");
                notification::show(title.get(self.lang()), text.get(self.lang()));
            }
            _ => return,
        }
        self.announced.push(Instant::now());
        self.notified = "findings";
    }

    /// Once for each version: a security app that is out of date protects less, but nagging helps nobody.
    fn tell_of_newer(&mut self) {
        let Some(newer) = version::newer(&self.store).map(|newer| newer.to_string()) else { return };
        if self.settings.announced == newer {
            return;
        }
        let title = both(format!("Ronde {newer} is available"), format!("Ronde {newer} est disponible"));
        let text = both("Open Ronde to download it.", "Ouvrez Ronde pour la télécharger.");
        notification::show(title.get(self.lang()), text.get(self.lang()));
        self.notified = "overview";
        self.settings.announced = newer;
        self.save_settings();
    }

    fn announce_finding(&mut self, finding: &Finding) {
        let lang = self.lang();
        if finding.severity != Severity::Info {
            self.announce(finding.title.get(lang), &printable(finding.summary.get(lang)));
        }
    }

    fn show_finding(&mut self, finding: Finding) {
        if self.progress.is_some() {
            self.arrived.push(finding.clone());
        }
        self.add(finding);
        self.changed();
    }

    fn add(&mut self, finding: Finding) {
        self.round.findings.retain(|other| !is_same(other, &finding));
        self.round.findings.insert(0, finding);
        self.round.findings.sort_by_key(|finding| finding.severity);
    }

    /// Shows a finished round. What the live watch found in the meantime, and the owner did not settle, stays.
    fn take(&mut self, round: Round) {
        let before = std::mem::replace(&mut self.round, round);
        for finding in std::mem::take(&mut self.arrived) {
            if before.findings.iter().any(|other| is_same(other, &finding)) {
                self.add(finding);
            }
        }
    }

    // Rounds.

    /// `quiet`: its owner did not ask for it now.
    fn start_round(&mut self, quiet: bool) {
        self.next_round = Instant::now() + DAY;
        if self.progress.is_some() {
            return;
        }
        self.progress = Some(Vec::new());
        self.arrived.clear();
        let (store, proxy, lang) = (Arc::clone(&self.store), self.proxy.clone(), self.lang());
        thread::spawn(move || {
            let done = Mutex::new(proxy.clone());
            let result = checks::round(&store, Manner { full: false, quiet }, &|name| {
                let _ = done.lock().map(|proxy| proxy.send_event(Event::CheckDone(name)));
            });
            let result = result.map_err(|error| error.to_string()).and_then(|(mut round, noticed)| {
                remember_first(&store, noticed)?;
                if let Ok(ai) = LocalAi::connect(ai::DEFAULT_ADDRESS) {
                    ai::explain(&ai, &mut round, lang);
                }
                Ok(Box::new(round))
            });
            mac::release_memory();
            let _ = proxy.send_event(Event::RoundDone(result));
        });
        self.update();
    }

    // The window and the menu.

    fn show(&mut self, target: &Target, place: Option<&str>) {
        target.set_activation_policy_at_runtime(ActivationPolicy::Regular);
        if self.view.is_none() {
            self.menus = menu::install_app_menu(self.lang());
            let (html, desk) = self.page();
            match View::open(target, self.proxy.clone(), html, &desk, &self.settings.theme) {
                Ok(view) => self.view = Some(view),
                Err(problem) => {
                    eprintln!("The window could not open: {problem}");
                    return;
                }
            }
        }
        if let Some(view) = &self.view {
            view.focus();
            if let Some(place) = place {
                view.go_to(place);
            }
        }
    }

    fn page(&self) -> (String, Desk) {
        let desk = self.desk();
        (crate::page::render_app(&self.round, &desk, self.lang(), &self.settings.theme), desk)
    }

    fn desk(&self) -> Desk {
        let watching = self.watching.as_ref();
        let blocked = self.store.blocked().unwrap_or_default();
        Desk {
            watch: match watching {
                Some(watching) => watching.state,
                None if self.settings.watch => Watch::Trouble,
                None => Watch::Off,
            },
            progress: self.progress.clone(),
            judged: watching.map_or(0, |watching| watching.live.judged.load(Ordering::Relaxed)),
            signatures: watching.map_or(0, |watching| watching.signatures),
            refused: watching.map(|watching| watching.refused.clone()).unwrap_or_default(),
            contacts: contacts::list(watching.map(|watching| &*watching.live), &blocked),
            isolated: self.store.isolated().unwrap_or_default(),
            journal: self.store.incidents().unwrap_or_default(),
            switches: Switches {
                watch: self.settings.watch,
                login: self.welcome.unwrap_or_else(install::is_installed),
                pause: self.settings.pause,
                isolate: self.settings.isolate,
                copies: self.settings.copies,
                lists: self.settings.lists,
                sites: self.settings.sites,
                updates: self.settings.updates,
                traps: self.settings.traps,
            },
            lists: Source::ClamAv.is_possible().then(|| self.store.list_update(Source::ClamAv).unwrap_or_default()),
            sites: self.store.list_update(Source::Sites).unwrap_or_default(),
            search: self.store.list_update(Source::Version).unwrap_or_default(),
            newer: version::newer(&self.store).map(|newer| newer.to_string()),
            known_sites: Sites::open(&self.store).map_or(0, |sites| sites.count),
            traps: watching
                .map_or(0, |watching| watching.live.traps.lock().unwrap_or_else(PoisonError::into_inner).len()),
            filter: filter::state(),
            is_new: self.welcome.is_some(),
            is_in_place: install::is_in_place(),
            home: mac::home(),
            edition: self.edition,
        }
    }

    /// The list of findings changed: the whole page is drawn again, at the same place.
    fn changed(&mut self) {
        self.edition += 1;
        if self.view.is_some() {
            let (html, desk) = self.page();
            if let Some(view) = &mut self.view {
                view.replace(html, &desk);
            }
        }
        self.update_menu();
    }

    /// Something else changed: only the parts concerned are drawn again.
    fn update(&mut self) {
        self.refresh();
        self.update_menu();
    }

    fn refresh(&mut self) {
        if self.view.is_some() {
            let desk = self.desk();
            let parts = crate::page::parts(&self.round, &desk, self.lang());
            if let Some(view) = &mut self.view {
                view.update(parts, &desk);
            }
        }
    }

    fn update_menu(&mut self) {
        let incidents = self.store.incidents().unwrap_or_default();
        let paused: Vec<(jiff::Timestamp, String)> = incidents
            .iter()
            .filter(|incident| !incident.still_paused().is_empty())
            .map(|incident| (incident.at, incident.names()))
            .collect();
        let serious = self.round.count(Severity::Urgent) + self.round.count(Severity::Review);
        let mood = if !paused.is_empty() || self.round.count(Severity::Urgent) > 0 {
            Mood::Alert
        } else if self.watching.is_none() {
            Mood::Off
        } else {
            Mood::Calm
        };
        let headline = if self.is_waiting() {
            self.say("Open Ronde to start", "Ouvrez Ronde pour commencer")
        } else if let Some((_, name)) = paused.first() {
            let name = printable(name);
            both(format!("“{name}” is paused"), format!("« {name} » est en pause")).get(self.lang()).to_owned()
        } else if let Some(done) = &self.progress {
            let total = checks::JOBS.len();
            both(
                format!("Round in progress: {} of {total}", done.len()),
                format!("Ronde en cours : {} sur {total}", done.len()),
            )
            .get(self.lang())
            .to_owned()
        } else {
            match self.round.verdict() {
                Verdict::Clear => self.say("Nothing dangerous found", "Rien de dangereux trouvé"),
                Verdict::NotChecked => self.say("The last round is not complete", "La dernière ronde est incomplète"),
                Verdict::Alert => {
                    let (s, x) = if serious == 1 { ("", "") } else { ("s", "s") };
                    both(format!("{serious} thing{s} to check"), format!("{serious} point{x} à vérifier"))
                        .get(self.lang())
                        .to_owned()
                }
            }
        };
        let state = menu::State {
            lang: self.lang(),
            mood,
            headline,
            paused,
            newer: version::newer(&self.store).map(|newer| newer.to_string()),
            is_running: self.progress.is_some(),
            watch: self.settings.watch,
            login: install::is_installed(),
        };
        if let Err(problem) = self.tray.show(state) {
            eprintln!("The menu could not be shown: {problem}");
        }
    }

    // Choices of the owner.

    fn choose(&mut self, id: &str, target: &Target) {
        if self.is_waiting() && id != "quit" {
            return self.show(target, None);
        }
        match id {
            "open" => self.show(target, None),
            "round" => self.start_round(false),
            "network" | "journal" | "help" | "settings" | "findings" | "about" => self.show(target, Some(id)),
            "newer" => self.open(version::PAGE),
            "watch" => self.change("watch", !self.settings.watch),
            "login" => self.change("login", !install::is_installed()),
            "quit" => self.ask_to_quit(),
            _ => {
                let incident = |prefix: &str| id.strip_prefix(prefix)?.parse::<jiff::Timestamp>().ok();
                if let Some(at) = incident("release ") {
                    self.perform(Action::Release(at));
                } else if let Some(at) = incident("end ") {
                    self.perform(Action::End(at));
                }
            }
        }
        self.update_menu();
    }

    fn obey(&mut self, order: &str) {
        let Ok(Order { r#do: name, id, on }) = serde_json::from_str(order) else { return };
        match name.as_str() {
            "drag" => self.view.iter().for_each(View::drag),
            "zoom" => self.view.iter().for_each(View::zoom),
            "round" => self.start_round(false),
            "start" => self.end_welcome(),
            "welcome" => {
                self.settings.welcomed = true;
                self.welcome = Some(install::is_installed());
                // The address first: a page that is loading again would lose it.
                self.view.iter().for_each(|view| view.go_to("welcome"));
                self.changed();
            }
            "filter" => self.open_filter(),
            "set" => {
                if let Some(on) = on {
                    self.change(&id, on);
                }
            }
            "theme" if ["auto", "light", "dark"].contains(&id.as_str()) => {
                self.settings.theme = id;
                self.view.iter().for_each(|view| view.set_theme(&self.settings.theme));
                self.save_settings();
            }
            "lang" if ["auto", "en", "fr"].contains(&id.as_str()) => {
                self.settings.lang = id;
                self.save_settings();
                self.menus = menu::install_app_menu(self.lang());
                self.changed();
            }
            "act" => {
                if let Some((place, action)) = self.find_action(&id) {
                    let done = self.perform(action);
                    if done && place < self.round.findings.len() {
                        self.round.findings.remove(place);
                        self.changed();
                    }
                }
            }
            "pane" => self.open_pane(&id),
            "link" => {
                let known = self.round.findings.iter().flat_map(|finding| &finding.links).map(|link| link.url);
                if known.chain(LINKS).chain(SOURCES).chain(HELP_LINKS).chain([version::PAGE]).any(|link| link == id) {
                    self.open(&id);
                }
            }
            "block" => {
                if let Some(program) = self.desk().contacts.into_iter().find(|contact| contact.id == id) {
                    let name = printable(&program.name);
                    self.ask(
                        both(format!("Block “{name}”?"), format!("Bloquer « {name} » ?")).get(self.lang()),
                        &self.say(
                            "It is paused now and each time it starts, even if it has unsaved work. You can unblock it at any time.",
                            "Il est mis en pause maintenant et à chaque démarrage, même s'il a un travail non enregistré. Vous pourrez le débloquer à tout moment.",
                        ),
                        &self.say("Block", "Bloquer"),
                        Decision::Block(program.program),
                    );
                }
            }
            "unblock" => {
                let found = self.desk().contacts.into_iter().find(|contact| contact.id == id);
                if let Some(contact) = found {
                    self.block(&contact.program, false);
                }
            }
            "restore" => self.ask(
                &self.say("Give this file back?", "Reprendre ce fichier ?"),
                &self.say(
                    "It matches known malware or adware. Ronde puts it back where it was and trusts this exact file from now on.",
                    "Il correspond à un logiciel malveillant ou un publiciel connu. Ronde le remet à sa place et lui fait confiance tel quel à l'avenir.",
                ),
                &self.say("Give back", "Reprendre"),
                Decision::Restore(id),
            ),
            "delete" => self.ask(
                &self.say("Delete this file for good?", "Supprimer ce fichier pour de bon ?"),
                &self.say("This cannot be undone.", "Cette action est définitive."),
                &self.say("Delete", "Supprimer"),
                Decision::Delete(id),
            ),
            _ => {}
        }
    }

    /// Finds the action behind a button: edition of the page, place of the finding, place of the button.
    fn find_action(&self, id: &str) -> Option<(usize, Action)> {
        let mut numbers = id.split('.');
        let edition: u64 = numbers.next()?.parse().ok()?;
        let place: usize = numbers.next()?.parse().ok()?;
        let index: usize = numbers.next()?.parse().ok()?;
        let action = self.round.findings.get(place)?.actions.get(index)?;
        (edition == self.edition).then(|| (place, action.clone()))
    }

    /// Returns true when the finding is dealt with.
    fn perform(&mut self, action: Action) -> bool {
        let result = match action {
            Action::Trust(ids) => self.store.trust(ids).map(|()| true),
            Action::Settle(at) => incident::settle(&self.store, at).map(|_| true),
            Action::Release(at) => incident::release(&self.store, Some(at)).map(|_| true),
            Action::Isolate(path, threat) => quarantine::isolate(&self.store, &path, &threat).map(|_| true),
            Action::Open(pane) => {
                self.open_pane(pane.name());
                Ok(false)
            }
            Action::StartWatch => {
                self.change("watch", true);
                Ok(true)
            }
            Action::Block(program) => {
                self.block(&program, true);
                Ok(true)
            }
            Action::ShowQuarantine => {
                self.view.iter().for_each(|view| view.go_to("journal"));
                Ok(false)
            }
            Action::ShowHelp => {
                self.view.iter().for_each(|view| view.go_to("help"));
                Ok(false)
            }
            Action::End(at) => {
                self.ask(
                    &self.say("End this program for good?", "Arrêter ce programme pour de bon ?"),
                    &self.say(
                        "Work it did not save is lost. Its file stays on your Mac.",
                        "Le travail qu'il n'a pas enregistré est perdu. Son fichier reste sur votre Mac.",
                    ),
                    &self.say("End", "Arrêter"),
                    Decision::End(at),
                );
                Ok(false)
            }
        };
        self.update();
        result.unwrap_or_else(|error| {
            self.complain(&error.to_string());
            false
        })
    }

    fn decide(&mut self, decision: Decision) {
        let result = match decision {
            Decision::End(at) => {
                // The finding goes too: it has no paused program left.
                self.round.findings.retain(|finding| !finding.actions.contains(&Action::End(at)));
                incident::end(&self.store, at).map(drop)
            }
            Decision::Block(program) => {
                self.block(&program, true);
                Ok(())
            }
            Decision::Restore(id) => quarantine::restore(&self.store, &id).map(drop),
            Decision::Delete(id) => quarantine::delete(&self.store, &id).map(drop),
            Decision::StartFilter => filter::open().map_err(std::io::Error::other),
            Decision::StopWatch => {
                self.settings.watch = false;
                self.save_settings();
                self.stop_watch();
                Ok(())
            }
            Decision::Quit => Ok(()),
        };
        if let Err(error) = result {
            self.complain(&error.to_string());
        }
        self.changed();
    }

    fn change(&mut self, name: &str, on: bool) {
        match name {
            "watch" if on => {
                self.settings.watch = true;
                self.start_watch();
            }
            "watch" => {
                return self.ask(
                    &self.say("Stop the live watch?", "Arrêter la surveillance en direct ?"),
                    &self.say(
                        "Until you turn it on again, nothing will stop ransomware, a thief or adware as it appears.",
                        "Tant que vous ne la rallumez pas, rien n'arrêtera un rançongiciel, un voleur ou un publiciel à son arrivée.",
                    ),
                    &self.say("Stop it", "Arrêter"),
                    Decision::StopWatch,
                );
            }
            "login" if self.welcome.is_some() => {
                self.welcome = Some(on);
                return self.update();
            }
            "login" => {
                let result = if on { self.start_at_login() } else { install::forget() };
                if let Err(problem) = result {
                    self.complain(&problem);
                }
                return self.update();
            }
            "lists" | "sites" | "updates" => {
                let (choice, source) = match name {
                    "lists" => (&mut self.settings.lists, Source::ClamAv),
                    "sites" => (&mut self.settings.sites, Source::Sites),
                    _ => (&mut self.settings.updates, Source::Version),
                };
                *choice = on;
                if !on {
                    source.forget(&self.store);
                }
                self.save_settings();
                self.keep_lists_fresh();
                return self.update();
            }
            "pause" => self.settings.pause = on,
            "isolate" => self.settings.isolate = on,
            "copies" => self.settings.copies = on,
            "traps" => self.settings.traps = on,
            _ => return,
        }
        self.save_settings();
        // The watch starts again with the new choice.
        if name != "watch" && self.watching.is_some() {
            self.start_watch();
        }
        self.update();
    }

    fn start_at_login(&mut self) -> Result<(), String> {
        if self.at_login {
            // macOS already looks after this very process.
            return install::write(&self.store).map(drop);
        }
        if !self.hand_over() {
            return Err(self.say(
                "macOS refused to start Ronde at login",
                "macOS a refusé de lancer Ronde à l'ouverture de session",
            ));
        }
        Ok(())
    }

    /// Lets macOS start its own copy of Ronde, then leaves: that copy waits for this one to go.
    fn hand_over(&mut self) -> bool {
        let _ = write_private(&self.store.path("open-window"), b"");
        match install::install(&self.store) {
            Ok(_) => {
                self.stop_watch();
                let _ = self.proxy.send_event(Event::Decided(Decision::Quit));
                true
            }
            Err(problem) => {
                eprintln!("{problem}");
                false
            }
        }
    }

    fn block(&mut self, program: &std::path::Path, on: bool) {
        let mut blocked = self.store.blocked().unwrap_or_default();
        if on {
            blocked.insert(program.to_path_buf());
        } else {
            blocked.remove(program);
        }
        if let Err(error) = self.store.save_blocked(&blocked) {
            return self.complain(&error.to_string());
        }
        if let Some(watching) = &self.watching {
            watching.live.block(blocked);
        }
        if !on {
            sentinel::resume(program);
        }
        self.update();
    }

    fn save_settings(&mut self) {
        if let Err(error) = self.store.save_settings(&self.settings) {
            self.complain(&error.to_string());
        }
    }

    // macOS.

    /// The filter's own window, or what to expect before it starts for the first time.
    fn open_filter(&mut self) {
        if filter::state() != Filter::Off {
            return self.decide(Decision::StartFilter);
        }
        self.ask(
            &self.say("Turn on the connection filter?", "Activer le filtre de connexions ?"),
            &self.say(
                "Its engine, LuLu, opens. In System Settings, turn on its switch, then click Allow. Keep “Allow Already Installed Programs”. Tools without an app, such as node, will still ask, and wait for your answer: choose a quiet moment.",
                "Son moteur, LuLu, s'ouvre. Dans Réglages Système, activez son interrupteur, puis cliquez sur Autoriser. Gardez l'option qui autorise les programmes déjà installés. Les outils sans app, comme node, demanderont quand même et attendront votre réponse : choisissez un moment calme.",
            ),
            &self.say("Turn on", "Activer"),
            Decision::StartFilter,
        );
    }

    fn open_pane(&self, name: &str) {
        const FILTERS: &str = "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.system_extension.endpoint_security.extension-point";
        const PRIVACY: &str = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension";
        let address = match name {
            "access" => format!("{PRIVACY}?Privacy_AllFiles"),
            "security" => format!("{PRIVACY}?Security"),
            "filevault" => format!("{PRIVACY}?FileVault"),
            "lockdown" => format!("{PRIVACY}?LockdownMode"),
            "firewall" => "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall".to_owned(),
            "updates" => "x-apple.systempreferences:com.apple.Software-Update-Settings.extension".to_owned(),
            "login" => "x-apple.systempreferences:com.apple.LoginItems-Settings.extension".to_owned(),
            "lock-screen" => "x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension".to_owned(),
            "sharing" => "x-apple.systempreferences:com.apple.Sharing-Settings.extension".to_owned(),
            "backup" => "x-apple.systempreferences:com.apple.Time-Machine-Settings.extension".to_owned(),
            "users" => "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension".to_owned(),
            "filters" => FILTERS.to_owned(),
            _ => return,
        };
        self.open(&address);
    }

    fn open(&self, address: &str) {
        let address = address.to_owned();
        thread::spawn(move || mac::run("/usr/bin/open", &[&address]));
    }

    fn ask_to_quit(&self) {
        if self.settings.watch {
            self.ask(
                &self.say("Quit Ronde?", "Quitter Ronde ?"),
                &self.say(
                    "The live watch stops until you open Ronde again.",
                    "La surveillance en direct s'arrête jusqu'à la prochaine ouverture de Ronde.",
                ),
                &self.say("Quit", "Quitter"),
                Decision::Quit,
            );
        } else {
            let _ = self.proxy.send_event(Event::Decided(Decision::Quit));
        }
    }

    fn ask(&self, title: &str, text: &str, yes: &str, decision: Decision) {
        let no = self.say("Cancel", "Annuler");
        window::ask(self.view.as_ref(), title, text, yes, &no, self.proxy.clone(), decision);
    }

    fn complain(&self, problem: &str) {
        eprintln!("{}", printable(problem));
        let title = self.say("Ronde could not do this", "Ronde n'a pas pu faire cela");
        window::warn(self.view.as_ref(), &title, &printable(problem));
    }
}

/// Only the first round sets the point of comparison. Later ones never replace it silently.
pub fn remember_first(store: &Store, noticed: Noticed) -> Result<(), String> {
    match store.known() {
        Ok(None) => store.remember(&noticed.baseline()).map_err(|error| error.to_string()),
        Ok(Some(_)) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::behaviour::Behaviour;
    use crate::incident::{Again, Culprit, Incident, Kind};

    #[test]
    fn two_incidents_that_look_alike_stay_apart() {
        let culprit = Culprit { program: "/bin/zsh".into(), paused: Vec::new() };
        let kind = Kind::Behaviour(Behaviour::HiddenStart);
        let one = Incident::new(kind, vec![culprit], vec!["launchctl load a.plist".to_owned()]);
        let later = one.at + jiff::SignedDuration::from_mins(1);
        let other = Incident { at: later, details: vec!["launchctl load b.plist".to_owned()], ..one.clone() };
        let again = Incident { again: Some(Again { times: 2, last: later }), ..one.clone() };
        let [one, other, again] = [one, other, again].map(|incident| incident.finding(&PathBuf::from("/Users/sample")));
        assert_eq!((&one.title, &one.summary), (&other.title, &other.summary));
        assert!(!is_same(&one, &other));
        assert!(is_same(&one, &again));
    }
}
