//! The window. It shows Ronde's own page and nothing else: no address leads out of it, and the page
//! can only send short orders that `App::obey` checks one by one.
use super::{Decision, Event, Target};
use crate::mac;
use crate::page::desk::Desk;
use rfd::{AsyncMessageDialog, MessageButtons, MessageDialogResult, MessageLevel};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Instant;
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event_loop::EventLoopProxy;
use tao::platform::macos::WindowBuilderExtMacOS;
use tao::window::{Theme, Window, WindowBuilder};
use window_vibrancy::{NSVisualEffectMaterial, NSVisualEffectState, apply_vibrancy};
use wry::http::{Request, Response, header};
use wry::{NewWindowResponse, WebView, WebViewBuilder};

const HOME: &str = "ronde://localhost/";

/// What the page can load: itself, and the icons of the programs it lists.
#[derive(Default)]
struct Content {
    html: String,
    programs: HashMap<String, PathBuf>,
    icons: HashMap<String, Vec<u8>>,
}

pub struct View {
    // Dropped in this order: the page lives inside the window.
    page: WebView,
    window: Window,
    content: Arc<Mutex<Content>>,
    /// What each part shows now, to send only what changed.
    shown: HashMap<&'static str, String>,
    pub refreshed: Instant,
}

impl View {
    pub fn open(
        target: &Target,
        proxy: EventLoopProxy<Event>,
        html: String,
        desk: &Desk,
        theme: &str,
    ) -> Result<View, String> {
        let window = WindowBuilder::new()
            .with_title("Ronde")
            .with_inner_size(LogicalSize::new(1180.0, 800.0))
            .with_min_inner_size(LogicalSize::new(680.0, 520.0))
            .with_theme(theme_named(theme))
            .with_transparent(true)
            .with_titlebar_transparent(true)
            .with_title_hidden(true)
            .with_fullsize_content_view(true)
            .with_traffic_light_inset(LogicalPosition::new(20.0, 24.0))
            .build(target)
            .map_err(|error| error.to_string())?;
        // Without this effect the sidebar is only plainer.
        let _ = apply_vibrancy(
            &window,
            NSVisualEffectMaterial::Sidebar,
            Some(NSVisualEffectState::FollowsWindowActiveState),
            None,
        );
        let content = Arc::new(Mutex::new(Content { html, programs: programs(desk), ..Content::default() }));
        let served = Arc::clone(&content);
        let page = WebViewBuilder::new()
            .with_transparent(true)
            .with_incognito(true)
            .with_devtools(false)
            // A click also counts when another window was in front. What is serious asks again anyway.
            .with_accept_first_mouse(true)
            .with_general_autofill_enabled(false)
            .with_custom_protocol("ronde".to_owned(), move |_, request| serve(&served, &request))
            .with_ipc_handler(move |request: Request<String>| {
                if request.uri().to_string().starts_with(HOME) {
                    // Fails only when the app is closing.
                    let _ = proxy.send_event(Event::Page(request.into_body()));
                }
            })
            .with_navigation_handler(|address| address.starts_with(HOME))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_download_started_handler(|_, _| false)
            .with_url(HOME)
            .build(&window)
            .map_err(|error| error.to_string())?;
        Ok(View { page, window, content, shown: HashMap::new(), refreshed: Instant::now() })
    }

    fn run(&self, script: &str) {
        if let Err(problem) = self.page.evaluate_script(script) {
            eprintln!("The page did not answer: {problem}");
        }
    }

    /// Draws the whole page again. The address says which screen was open, and stays.
    pub fn replace(&mut self, html: String, desk: &Desk) {
        self.remember(desk).html = html;
        self.shown.clear();
        self.refreshed = Instant::now();
        self.run("location.reload()");
    }

    pub fn update(&mut self, parts: Vec<(&'static str, String)>, desk: &Desk) {
        drop(self.remember(desk));
        self.refreshed = Instant::now();
        let changed: HashMap<&str, &String> = parts
            .iter()
            .filter(|(name, html)| self.shown.get(name) != Some(html))
            .map(|(name, html)| (*name, html))
            .collect();
        if changed.is_empty() {
            return;
        }
        // JSON is also valid JavaScript, and the page's policy refuses any script inside these parts.
        if let Ok(changed) = serde_json::to_string(&changed) {
            self.run(&format!("window.ronde?.({changed})"));
        }
        self.shown = parts.into_iter().collect();
    }

    fn remember(&self, desk: &Desk) -> std::sync::MutexGuard<'_, Content> {
        let mut content = self.content.lock().unwrap_or_else(PoisonError::into_inner);
        content.programs = programs(desk);
        content
    }

    /// `place` is always one of Ronde's own words.
    pub fn go_to(&self, place: &str) {
        self.run(&format!("location.hash = '#{place}'"));
    }

    pub fn focus(&self) {
        self.window.set_visible(true);
        self.window.set_minimized(false);
        self.window.set_focus();
    }

    pub fn drag(&self) {
        let _ = self.window.drag_window();
    }

    pub fn zoom(&self) {
        self.window.set_maximized(!self.window.is_maximized());
    }

    pub fn set_theme(&self, theme: &str) {
        self.window.set_theme(theme_named(theme));
    }
}

fn theme_named(theme: &str) -> Option<Theme> {
    match theme {
        "light" => Some(Theme::Light),
        "dark" => Some(Theme::Dark),
        _ => None,
    }
}

fn programs(desk: &Desk) -> HashMap<String, PathBuf> {
    desk.contacts.iter().map(|contact| (contact.id.clone(), contact.program.clone())).collect()
}

fn serve(content: &Mutex<Content>, request: &Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let mut content = content.lock().unwrap_or_else(PoisonError::into_inner);
    let (status, kind, body) = match request.uri().path() {
        "/" => (200, "text/html; charset=utf-8", content.html.clone().into_bytes()),
        path => match path.strip_prefix("/icon/").and_then(|id| content.icon(id)) {
            Some(icon) => (200, "image/png", icon),
            None => (404, "text/plain", Vec::new()),
        },
    };
    let answer = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, kind)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Cow::Owned(body));
    answer.unwrap_or_default()
}

impl Content {
    fn icon(&mut self, id: &str) -> Option<Vec<u8>> {
        if !self.icons.contains_key(id) {
            let icon = mac::icon_of(self.programs.get(id)?)?;
            self.icons.insert(id.to_owned(), icon);
        }
        self.icons.get(id).cloned()
    }
}

/// Asks in a window of macOS, which the page cannot click, and sends the decision after a yes.
pub fn ask(
    view: Option<&View>,
    title: &str,
    text: &str,
    yes: &str,
    no: &str,
    proxy: EventLoopProxy<Event>,
    decision: Decision,
) {
    let buttons = MessageButtons::OkCancelCustom(yes.to_owned(), no.to_owned());
    let answer = dialog(view, title, text).set_buttons(buttons).show();
    let yes = yes.to_owned();
    thread::spawn(move || {
        if pollster::block_on(answer) == MessageDialogResult::Custom(yes) {
            let _ = proxy.send_event(Event::Decided(decision));
        }
    });
}

pub fn warn(view: Option<&View>, title: &str, text: &str) {
    let answer = dialog(view, title, text).show();
    thread::spawn(move || pollster::block_on(answer));
}

fn dialog(view: Option<&View>, title: &str, text: &str) -> AsyncMessageDialog {
    let dialog = AsyncMessageDialog::new().set_level(MessageLevel::Warning).set_title(title).set_description(text);
    match view {
        Some(view) => dialog.set_parent(&view.window),
        None => dialog,
    }
}
