//! Developer tool: draws the icons and puts the Mac app together.
//!
//!   cargo run --example bundle -- draw                 menu bar icons, kept in `assets`
//!   cargo run --example bundle -- app PROGRAM FOLDER   makes FOLDER/Ronde.app around this program
use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{Options, Resolvers, Tree};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command;

const ID: &str = "local.ronde.app";
const FILTER: &str = "embedded/LuLu.app";

fn draw(drawing: &str, side: u32) -> Result<Pixmap, Box<dyn Error>> {
    let tree = Tree::from_data(&fs::read(drawing)?, &Options::default(), &Resolvers::default())?;
    let mut picture = Pixmap::new(side, side).ok_or("no picture")?;
    let scale = side as f32 / tree.size().width();
    resvg::render(&tree, Transform::from_scale(scale, scale), &mut picture.as_mut());
    Ok(picture)
}

fn run(tool: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
    if Command::new(tool).args(args).status()?.success() { Ok(()) } else { Err(format!("{tool} failed").into()) }
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap_or_default()
}

fn description() -> plist::Dictionary {
    let reason = "Ronde looks for malware and ransomware in this folder. Nothing leaves your Mac.";
    let mut keys = plist::Dictionary::new();
    for (key, value) in [
        ("CFBundleIdentifier", ID),
        ("CFBundleName", "Ronde"),
        ("CFBundleDisplayName", "Ronde"),
        ("CFBundleExecutable", "Ronde"),
        ("CFBundleIconFile", "Ronde"),
        ("CFBundlePackageType", "APPL"),
        ("CFBundleInfoDictionaryVersion", "6.0"),
        ("CFBundleDevelopmentRegion", "en"),
        ("CFBundleShortVersionString", env!("CARGO_PKG_VERSION")),
        ("CFBundleVersion", env!("CARGO_PKG_VERSION")),
        ("LSMinimumSystemVersion", "14.0"),
        ("LSApplicationCategoryType", "public.app-category.utilities"),
        ("NSHumanReadableCopyright", "© 2026 Taha Mesbahi. Free software under the GPL-3.0, with no warranty."),
        ("NSDocumentsFolderUsageDescription", reason),
        ("NSDesktopFolderUsageDescription", reason),
        ("NSDownloadsFolderUsageDescription", reason),
    ] {
        keys.insert(key.to_owned(), value.into());
    }
    // In the menu bar only. The Dock shows it while the window is open.
    keys.insert("LSUIElement".to_owned(), true.into());
    keys.insert("NSHighResolutionCapable".to_owned(), true.into());
    let languages = ["en", "fr"].map(plist::Value::from).to_vec();
    keys.insert("CFBundleLocalizations".to_owned(), plist::Value::Array(languages));
    keys
}

fn app(program: &str, folder: &str) -> Result<(), Box<dyn Error>> {
    let app = Path::new(folder).join("Ronde.app");
    if app.exists() {
        return Err(format!("{} already exists", app.display()).into());
    }
    let (programs, resources) = (app.join("Contents/MacOS"), app.join("Contents/Resources"));
    fs::create_dir_all(&programs)?;
    fs::create_dir_all(&resources)?;
    fs::copy(program, programs.join("Ronde"))?;
    plist::Value::Dictionary(description()).to_file_xml(app.join("Contents/Info.plist"))?;
    fs::copy("LICENSE", resources.join("LICENSE.txt"))?;
    fs::copy("embedded/LIBRARIES.txt", resources.join("LIBRARIES.txt"))?;
    // The connection filter, exactly as its author signed it, with its licence and the address of its source.
    if !ronde::mac::is_made_by(Path::new(FILTER), ronde::filter::AUTHOR) {
        return Err(format!("{FILTER} is not the one its author signed").into());
    }
    fs::create_dir_all(app.join("Contents/Helpers"))?;
    run("/usr/bin/ditto", &[FILTER, text(&app.join("Contents/Helpers/LuLu.app"))])?;
    fs::copy("embedded/LuLu-LICENSE.md", resources.join("LuLu-LICENSE.md"))?;
    fs::write(resources.join("LuLu-SOURCE.txt"), "https://github.com/objective-see/LuLu/tree/v4.6.0\n")?;

    let icons = Path::new(folder).join("Ronde.iconset");
    fs::create_dir_all(&icons)?;
    for side in [16, 32, 128, 256, 512] {
        draw("assets/icon.svg", side)?.save_png(icons.join(format!("icon_{side}x{side}.png")))?;
        draw("assets/icon.svg", side * 2)?.save_png(icons.join(format!("icon_{side}x{side}@2x.png")))?;
    }
    run("/usr/bin/iconutil", &["-c", "icns", "-o", text(&resources.join("Ronde.icns")), text(&icons)])?;
    fs::remove_dir_all(&icons)?;
    // The malware engine turns its rules into machine code as it starts, which has to be declared.
    let rights = Path::new(folder).join("rights.plist");
    let right = "com.apple.security.cs.allow-unsigned-executable-memory".to_owned();
    plist::Value::Dictionary(plist::Dictionary::from_iter([(right, plist::Value::from(true))])).to_file_xml(&rights)?;
    // Signed on this Mac, for this Mac. The hardened runtime refuses foreign code inside Ronde.
    let signing =
        ["--force", "--options", "runtime", "--identifier", ID, "--entitlements", text(&rights), "--sign", "-"];
    run("/usr/bin/codesign", &[signing.as_slice(), &[text(&app)]].concat())?;
    fs::remove_file(&rights)?;
    run("/usr/bin/codesign", &["--verify", "--strict", text(&app)])?;
    println!("{}", app.display());
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["draw"] => {
            for name in ["calm", "alert", "off"] {
                fs::write(format!("assets/menu-{name}.rgba"), draw(&format!("assets/menu-{name}.svg"), 44)?.data())?;
            }
            Ok(())
        }
        ["app", program, folder] => app(program, folder),
        _ => Err("draw, or app PROGRAM FOLDER".into()),
    }
}
