//! Apple's own LZFSE decoder, for the disk images made on a Mac.
use std::ffi::c_void;

const LZFSE: i32 = 0x801;

#[link(name = "compression")]
unsafe extern "C" {
    fn compression_decode_buffer(
        output: *mut u8,
        output_size: usize,
        input: *const u8,
        input_size: usize,
        scratch: *mut c_void,
        algorithm: i32,
    ) -> usize;
}

/// Unpacks at most `size` bytes, however much the content claims to hold.
pub fn unpack_lzfse(content: &[u8], size: usize) -> Vec<u8> {
    let mut out = vec![0; size];
    // SAFETY: `out` is valid for writes of its length and `content` for reads of its own. macOS
    // allocates its own working memory when `scratch` is null.
    let written = unsafe {
        compression_decode_buffer(
            out.as_mut_ptr(),
            out.len(),
            content.as_ptr(),
            content.len(),
            std::ptr::null_mut(),
            LZFSE,
        )
    };
    out.truncate(written);
    out
}
