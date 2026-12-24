//! Asks macOS for the icon of a program, as shown in the Finder.
use objc2::AnyThread;
use objc2::rc::autoreleasepool;
use objc2_app_kit::{NSBitmapImageFileType, NSBitmapImageRep, NSWorkspace};
use objc2_foundation::{NSDictionary, NSRect, NSSize, NSString};
use std::path::Path;

/// A PNG picture. `None` when the path is not text or macOS has no picture for it.
pub fn icon_of(path: &Path) -> Option<Vec<u8>> {
    const SIDE: f64 = 64.0;
    let path = path.to_str()?;
    autoreleasepool(|_| {
        let image = NSWorkspace::sharedWorkspace().iconForFile(&NSString::from_str(path));
        let mut place = NSRect { size: NSSize::new(SIDE, SIDE), ..NSRect::default() };
        // SAFETY: `place` lives until the end of the call, and the other two may be absent.
        let picture = unsafe { image.CGImageForProposedRect_context_hints(&mut place, None, None) }?;
        let picture = NSBitmapImageRep::initWithCGImage(NSBitmapImageRep::alloc(), &picture);
        // SAFETY: an empty list of options is valid for every kind of picture.
        let png =
            unsafe { picture.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new()) }?;
        Some(png.to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_program_has_a_picture() {
        for path in ["/System/Applications/Calculator.app", "/bin/ls", "/nothing/here"] {
            assert!(icon_of(Path::new(path)).unwrap().starts_with(b"\x89PNG"), "{path}");
        }
    }
}
