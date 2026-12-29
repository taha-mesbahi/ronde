//! The icon in the menu bar, its menu, and the menus of the app itself.
use super::Event;
use crate::text::{Lang, both, printable};
use jiff::Timestamp;
use tao::event_loop::EventLoopProxy;
use tray_icon::menu::accelerator::{Accelerator, CMD_OR_CTRL, Code};
use tray_icon::menu::{CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

/// Drawn by `examples/bundle.rs`. macOS colours them to suit the menu bar.
const SIDE: u32 = 44;
const CALM: &[u8] = include_bytes!("../../assets/menu-calm.rgba");
const ALERT: &[u8] = include_bytes!("../../assets/menu-alert.rgba");
const OFF: &[u8] = include_bytes!("../../assets/menu-off.rgba");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    Calm,
    Alert,
    Off,
}

/// Everything the menu shows. It is built again only when this changes.
#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub lang: Lang,
    pub mood: Mood,
    pub headline: String,
    /// Programs Ronde paused, waiting for a decision.
    pub paused: Vec<(Timestamp, String)>,
    /// The number of a newer Ronde.
    pub newer: Option<String>,
    pub is_running: bool,
    pub watch: bool,
    pub login: bool,
}

#[derive(Default)]
pub struct Tray {
    icon: Option<TrayIcon>,
    state: Option<State>,
}

pub fn listen(proxy: EventLoopProxy<Event>) {
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = proxy.send_event(Event::Menu(event.id.0));
    }));
}

impl Tray {
    pub fn show(&mut self, state: State) -> Result<(), String> {
        if self.state.as_ref() == Some(&state) {
            return Ok(());
        }
        let picture = match state.mood {
            Mood::Calm => CALM,
            Mood::Alert => ALERT,
            Mood::Off => OFF,
        };
        let picture = Icon::from_rgba(picture.to_vec(), SIDE, SIDE).map_err(|error| error.to_string())?;
        let menu = Box::new(state.menu().map_err(|error| error.to_string())?);
        let tooltip = format!("Ronde: {}", state.headline);
        match &self.icon {
            Some(icon) => {
                icon.set_menu(Some(menu));
                icon.set_icon_templated(Some(picture)).map_err(|error| error.to_string())?;
                icon.set_tooltip(Some(tooltip)).map_err(|error| error.to_string())?;
            }
            None => {
                let builder = TrayIconBuilder::new().with_icon_templated(picture).with_menu(menu).with_tooltip(tooltip);
                self.icon = Some(builder.build().map_err(|error| error.to_string())?);
            }
        }
        self.state = Some(state);
        Ok(())
    }
}

impl State {
    fn say(&self, en: &str, fr: &str) -> String {
        both(en, fr).get(self.lang).to_owned()
    }

    fn menu(&self) -> tray_icon::menu::Result<Menu> {
        let item = |id: &str, en: &str, fr: &str| MenuItem::with_id(id, self.say(en, fr), true, None);
        let line = PredefinedMenuItem::separator;
        let menu = Menu::new();
        menu.append(&MenuItem::new(&self.headline, false, None))?;
        for (at, name) in &self.paused {
            let name = printable(name);
            let title = both(format!("“{name}” is paused"), format!("« {name} » est en pause"));
            menu.append(&Submenu::with_items(
                title.get(self.lang),
                true,
                &[
                    &item(&format!("end {at}"), "End it for good…", "L'arrêter pour de bon…") as &dyn IsMenuItem,
                    &item(&format!("release {at}"), "Let it continue", "Le laisser continuer"),
                ],
            )?)?;
        }
        if let Some(newer) = &self.newer {
            let title = both(format!("Download Ronde {newer}…"), format!("Télécharger Ronde {newer}…"));
            menu.append(&MenuItem::with_id("newer", title.get(self.lang), true, None))?;
        }
        let round = MenuItem::with_id("round", self.say("Run a round", "Lancer une ronde"), !self.is_running, None);
        menu.append_items(&[
            &line(),
            &item("open", "Open Ronde", "Ouvrir Ronde"),
            &round,
            &item("network", "Outgoing connections", "Connexions sortantes"),
            &item("journal", "Journal and quarantine", "Journal et quarantaine"),
            &line(),
            &CheckMenuItem::with_id("watch", self.say("Live watch", "Surveillance en direct"), true, self.watch, None),
            &CheckMenuItem::with_id(
                "login",
                self.say("Open with your Mac", "Ouvrir avec votre Mac"),
                true,
                self.login,
                None,
            ),
            &item("settings", "Settings…", "Réglages…"),
            &item("about", "About Ronde", "À propos de Ronde"),
            &line(),
            &item("quit", "Quit Ronde", "Quitter Ronde"),
        ])?;
        Ok(menu)
    }
}

/// Shows the menus at the top of the screen. They last as long as what this returns.
pub fn install_app_menu(lang: Lang) -> Option<Menu> {
    match app_menu(lang) {
        Ok(menu) => {
            menu.init_for_nsapp();
            Some(menu)
        }
        Err(problem) => {
            eprintln!("The menus could not be shown: {problem}");
            None
        }
    }
}

fn app_menu(lang: Lang) -> tray_icon::menu::Result<Menu> {
    let say = |en: &str, fr: &str| both(en, fr).get(lang).to_owned();
    let key = |code| Some(Accelerator::new(CMD_OR_CTRL, code));
    let line = PredefinedMenuItem::separator;
    let ronde = Submenu::with_items(
        "Ronde",
        true,
        &[
            &MenuItem::with_id("about", say("About Ronde", "À propos de Ronde"), true, None) as &dyn IsMenuItem,
            &line(),
            &MenuItem::with_id("settings", say("Settings…", "Réglages…"), true, key(Code::Comma)),
            &line(),
            &PredefinedMenuItem::hide(Some(&say("Hide Ronde", "Masquer Ronde"))),
            &PredefinedMenuItem::hide_others(Some(&say("Hide Others", "Masquer les autres"))),
            &line(),
            &MenuItem::with_id("quit", say("Quit Ronde", "Quitter Ronde"), true, key(Code::KeyQ)),
        ],
    )?;
    let round = Submenu::with_items(
        say("Round", "Ronde de contrôle"),
        true,
        &[
            &MenuItem::with_id("round", say("Run a round", "Lancer une ronde"), true, key(Code::KeyR))
                as &dyn IsMenuItem,
            &MenuItem::with_id("findings", say("Findings", "Constats"), true, key(Code::Digit1)),
            &MenuItem::with_id("network", say("Outgoing connections", "Connexions sortantes"), true, key(Code::Digit2)),
            &MenuItem::with_id(
                "journal",
                say("Journal and quarantine", "Journal et quarantaine"),
                true,
                key(Code::Digit3),
            ),
        ],
    )?;
    let edit = Submenu::with_items(
        say("Edit", "Édition"),
        true,
        &[
            &PredefinedMenuItem::cut(Some(&say("Cut", "Couper"))) as &dyn IsMenuItem,
            &PredefinedMenuItem::copy(Some(&say("Copy", "Copier"))),
            &PredefinedMenuItem::paste(Some(&say("Paste", "Coller"))),
            &PredefinedMenuItem::select_all(Some(&say("Select All", "Tout sélectionner"))),
        ],
    )?;
    let window = Submenu::with_items(
        say("Window", "Fenêtre"),
        true,
        &[
            &PredefinedMenuItem::minimize(Some(&say("Minimize", "Placer dans le Dock"))) as &dyn IsMenuItem,
            &PredefinedMenuItem::fullscreen(Some(&say("Full Screen", "Plein écran"))),
            &PredefinedMenuItem::close_window(Some(&say("Close", "Fermer"))),
        ],
    )?;
    Menu::with_items(&[&ronde, &round, &edit, &window])
}
