//! Notifications under Ronde's own name and icon.
use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, define_class, msg_send};
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNNotificationSound, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Told when a notification is clicked.
static OPENED: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// macOS may not register an app without a paid Apple signature. An alert must be seen all the same.
static IS_BORROWED: AtomicBool = AtomicBool::new(false);

define_class!(
    // SAFETY: `NSObject` asks nothing of its children, and this one has no memory of its own to free.
    #[unsafe(super(NSObject))]
    #[name = "RondeNotifications"]
    struct Delegate;

    // SAFETY: this protocol asks nothing more.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: both methods have the types Apple documents, and call their block exactly once.
    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _notification: &UNNotification,
            show: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            // Shown even when Ronde's own window is in front.
            show.call((UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::Sound,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn was_opened(
            &self,
            _center: &UNUserNotificationCenter,
            _response: &UNNotificationResponse,
            done: &block2::DynBlock<dyn Fn()>,
        ) {
            if let Some(opened) = OPENED.get() {
                opened();
            }
            done.call(());
        }
    }
);

/// macOS ends a program that asks for notifications without being an app.
fn center() -> Option<Retained<UNUserNotificationCenter>> {
    NSBundle::mainBundle().bundleIdentifier()?;
    Some(UNUserNotificationCenter::currentNotificationCenter())
}

/// Asks the owner once, the first time. macOS remembers the answer.
/// `opened` is called when a notification is clicked.
pub fn prepare(opened: impl Fn() + Send + Sync + 'static) {
    let Some(center) = center() else { return };
    let _ = OPENED.set(Box::new(opened));
    // SAFETY: `init` is the ordinary way to make this object.
    let delegate: Retained<Delegate> = unsafe { msg_send![Delegate::alloc(), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    // The centre does not keep its delegate alive: it has to live as long as the app.
    std::mem::forget(delegate);
    let answered = RcBlock::new(|allowed: Bool, error: *mut NSError| {
        // SAFETY: macOS gives either nothing or a valid error, for the time of this call.
        if let Some(error) = unsafe { error.as_ref() } {
            eprintln!("Notifications go through Apple's script tool: {}", error.localizedDescription());
            IS_BORROWED.store(true, Ordering::Relaxed);
        } else if !allowed.as_bool() {
            eprintln!("The owner refused notifications.");
        }
    });
    center.requestAuthorizationWithOptions_completionHandler(
        UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
        &answered,
    );
}

pub fn show(title: &str, text: &str) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let Some(center) = center() else { return };
    if IS_BORROWED.load(Ordering::Relaxed) {
        return borrow(title, text);
    }
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(text));
    content.setSound(Some(&UNNotificationSound::defaultSound()));
    let id = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let request =
        UNNotificationRequest::requestWithIdentifier_content_trigger(&NSString::from_str(&id), &content, None);
    let sent = RcBlock::new(|error: *mut NSError| {
        // SAFETY: macOS gives either nothing or a valid error, for the time of this call.
        if let Some(error) = unsafe { error.as_ref() } {
            eprintln!("A notification was not shown: {}", error.localizedDescription());
        }
    });
    center.addNotificationRequest_withCompletionHandler(&request, Some(&sent));
}

/// Shows it through Apple's own tool. The texts are arguments, never part of the script.
fn borrow(title: &str, text: &str) {
    const SCRIPT: [&str; 3] = [
        "on run words",
        "display notification (item 2 of words) with title (item 1 of words) sound name \"Submarine\"",
        "end run",
    ];
    let mut command = Command::new("/usr/bin/osascript");
    command.args(SCRIPT.iter().flat_map(|line| ["-e", line])).args(["--", title, text]);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // Waited for apart: the window must not freeze, and nothing is left behind.
    std::thread::spawn(move || command.status());
}
