//! C ABI over preflate-rs's whole-stream API, for linking into Go with cgo.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use preflate_rs::{PreflateConfig, RecreateStreamProcessor, preflate_whole_deflate_stream};

#[repr(C)]
pub struct PfBuf {
    ptr: *mut u8,
    len: usize,
}

impl PfBuf {
    fn from(v: Vec<u8>) -> Self {
        let b = v.into_boxed_slice();
        let len = b.len();
        PfBuf { ptr: Box::into_raw(b) as *mut u8, len }
    }
}

unsafe fn input<'a>(p: *const u8, n: usize) -> &'a [u8] {
    if n == 0 { &[] } else { unsafe { slice::from_raw_parts(p, n) } }
}

/// Runs f, turning an error or a panic into a message in *err and a non-zero return.
fn guard(err: *mut PfBuf, f: impl FnOnce() -> Result<(), String>) -> i32 {
    let msg = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => return 0,
        Ok(Err(e)) => e,
        Err(p) => format!("panic: {}", p.downcast_ref::<&str>().copied().or(p.downcast_ref::<String>().map(|s| s.as_str())).unwrap_or("?")),
    };
    unsafe { *err = PfBuf::from(msg.into_bytes()) };
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyze(
    data: *const u8,
    len: usize,
    plain_limit: usize,
    plain: *mut PfBuf,
    corrections: *mut PfBuf,
    consumed: *mut usize,
    err: *mut PfBuf,
) -> i32 {
    guard(err, || {
        let data = unsafe { input(data, len) };
        // Ingest rebuilds every proposal and checks its SHA-256, so preflate's own
        // recompress-and-compare would only run the same work twice.
        // The effort limit's default refuses zlib -9 streams over about 4 MB of plain text;
        // PlainLimit already bounds the work.
        let config = PreflateConfig {
            plain_text_limit: plain_limit,
            verify_compression: false,
            compression_effort_limit: None,
            ..PreflateConfig::default()
        };
        let (r, text) = preflate_whole_deflate_stream(data, &config).map_err(|e| format!("{e:?}"))?;
        unsafe {
            *consumed = r.compressed_size;
            *corrections = PfBuf::from(r.corrections);
            *plain = PfBuf::from(text.text().to_vec());
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_recreate(
    plain: *const u8,
    plain_len: usize,
    corr: *const u8,
    corr_len: usize,
    plain_limit: usize,
    out: *mut PfBuf,
    err: *mut PfBuf,
) -> i32 {
    guard(err, || {
        let (p, c) = unsafe { (input(plain, plain_len), input(corr, corr_len)) };
        // recreate_whole_deflate_stream's default 128 MiB limit refused streams analysis took.
        let config = PreflateConfig { plain_text_limit: plain_limit, ..PreflateConfig::default() };
        let (v, _) = RecreateStreamProcessor::with_config(config)
            .recompress(&mut std::io::Cursor::new(p), c)
            .map_err(|e| format!("{e:?}"))?;
        unsafe { *out = PfBuf::from(v) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_free(b: PfBuf) {
    if !b.ptr.is_null() {
        drop(unsafe { Box::from_raw(slice::from_raw_parts_mut(b.ptr, b.len)) });
    }
}
