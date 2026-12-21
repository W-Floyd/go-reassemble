//! C ABI over preflate-rs's chunked stream API, for linking into Go with cgo. A stream is
//! analyzed and recreated in chunks of bounded plain text, so neither side holds a whole
//! stream in memory.

use std::alloc::{GlobalAlloc, Layout, System};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::Once;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Counts what Rust holds of the heap, which the Go runtime does not see: pf_live.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            LIVE.fetch_add(n, Relaxed);
            LIVE.fetch_sub(l.size(), Relaxed);
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// The bytes preflate-rs holds allocated now, across every analyzer and recreator.
#[unsafe(no_mangle)]
pub extern "C" fn pf_live() -> usize {
    LIVE.load(Relaxed)
}

use preflate_rs::{
    ExitCode, ParallelRecreateStreamProcessor, PreflateConfig, PreflateStreamProcessor, TokenPredictorParameters,
};

#[repr(C)]
pub struct PfBuf {
    ptr: *mut u8,
    len: usize,
}

impl PfBuf {
    fn from(v: Vec<u8>) -> Self {
        // An empty Vec's pointer is dangling but non-null, which Go's stack copier rejects
        // in a pointer-typed field.
        if v.is_empty() {
            return PfBuf { ptr: std::ptr::null_mut(), len: 0 };
        }
        let b = v.into_boxed_slice();
        let len = b.len();
        PfBuf { ptr: Box::into_raw(b) as *mut u8, len }
    }
}

unsafe fn input<'a>(p: *const u8, n: usize) -> &'a [u8] {
    if n == 0 { &[] } else { unsafe { slice::from_raw_parts(p, n) } }
}

/// Silences the default panic hook: a panic, on the caller's thread or a worker's (joined
/// onto it), reaches the caller as guard's message, so the stderr line only adds noise.
fn quiet() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| std::panic::set_hook(Box::new(|_| {})));
}

/// Runs f, turning an error or a panic into a message in *err and a non-zero return.
fn guard(err: *mut PfBuf, f: impl FnOnce() -> Result<(), String>) -> i32 {
    quiet();
    let msg = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => return 0,
        Ok(Err(e)) => e,
        Err(p) => format!("panic: {}", p.downcast_ref::<&str>().copied().or(p.downcast_ref::<String>().map(|s| s.as_str())).unwrap_or("?")),
    };
    unsafe { *err = PfBuf::from(msg.into_bytes()) };
    1
}

pub struct PfAnalyzer {
    p: PreflateStreamProcessor,
    // The last chunk's plain text is lent to the caller until the next feed, which first
    // drops all but the dictionary the next chunk needs.
    lent: bool,
}

/// The analyzer's configuration: chunks of at most chunk_plain bytes of plain text, each
/// recompressed and compared if verify (the caller otherwise checks a rebuild itself), on a
/// thread of its own behind the analysis: a chunk's failure fails the next call. The
/// effort limit's default refuses zlib -9 streams over about 4 MB of plain text; the caller
/// bounds the work instead.
fn analyzer_config(chunk_plain: usize, verify: i32, parallel: i32) -> PreflateConfig {
    PreflateConfig {
        plain_text_limit: chunk_plain,
        verify_compression: verify != 0,
        verify_in_background: verify != 0,
        compression_effort_limit: None,
        parallel: parallel != 0,
        ..PreflateConfig::default()
    }
}

/// A stream analyzer whose chunks hold at most chunk_plain bytes of plain text each.
#[unsafe(no_mangle)]
pub extern "C" fn pf_analyzer_new(chunk_plain: usize, verify: i32, parallel: i32) -> *mut PfAnalyzer {
    let config = analyzer_config(chunk_plain, verify, parallel);
    Box::into_raw(Box::new(PfAnalyzer { p: PreflateStreamProcessor::new(&config), lent: false }))
}

/// The parameters a stream's first chunk estimated, copied for analyzers resumed while the
/// first goes on.
pub struct PfParams(TokenPredictorParameters);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_params(a: *const PfAnalyzer) -> *mut PfParams {
    match (unsafe { &*a }).p.parameters() {
        Some(p) => Box::into_raw(Box::new(PfParams(p))),
        None => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_params_free(p: *mut PfParams) {
    if !p.is_null() {
        drop(unsafe { Box::from_raw(p) });
    }
}

/// An analyzer at a block boundary mid-stream, predicting with params.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_resume(
    params: *const PfParams,
    chunk_plain: usize,
    verify: i32,
    parallel: i32,
    dict: *const u8,
    dict_len: usize,
    position: u64,
    skip_bits: u32,
) -> *mut PfAnalyzer {
    let config = analyzer_config(chunk_plain, verify, parallel);
    let dict = unsafe { input(dict, dict_len) };
    let p = PreflateStreamProcessor::resume(&config, unsafe { &*params }.0, dict, position, skip_bits);
    Box::into_raw(Box::new(PfAnalyzer { p, lent: false }))
}

/// Parses the blocks before the first chunk of a resumed analyzer and fills its predictor
/// from them; *consumed is the bytes of data they took.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_warm(
    a: *mut PfAnalyzer,
    data: *const u8,
    len: usize,
    consumed: *mut usize,
    err: *mut PfBuf,
) -> i32 {
    let a = unsafe { &mut *a };
    guard(err, || {
        let n = a.p.warm(unsafe { input(data, len) }).map_err(|e| format!("{e:?}"))?;
        unsafe { *consumed = n };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_skip_bits(a: *const PfAnalyzer) -> u32 {
    unsafe { &*a }.p.next_skip_bits()
}

/// Analyzes as many whole deflate blocks of data, the stream from where the last chunk
/// ended, as fit one chunk. Returns 0 with the chunk's corrections, its plain text (lent:
/// valid until the next call on a), how many bytes of data it took and whether the stream
/// is done; 2 if data holds no whole block, so the caller should pass more; 3 if a single
/// block holds more plain text than a chunk, so the stream cannot be chunked; 1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_feed(
    a: *mut PfAnalyzer,
    data: *const u8,
    len: usize,
    corrections: *mut PfBuf,
    plain: *mut *const u8,
    plain_len: *mut usize,
    consumed: *mut usize,
    done: *mut i32,
    err: *mut PfBuf,
) -> i32 {
    let a = unsafe { &mut *a };
    let (mut short, mut big) = (false, false);
    let rc = guard(err, || {
        if a.lent {
            a.p.shrink_to_dictionary();
            a.lent = false;
        }
        let data = unsafe { input(data, len) };
        match a.p.decompress(data) {
            Ok(r) => {
                let text = a.p.plain_text().text();
                unsafe {
                    *consumed = r.compressed_size;
                    *corrections = PfBuf::from(r.corrections);
                    *plain = text.as_ptr();
                    *plain_len = text.len();
                    *done = a.p.is_done() as i32;
                }
                a.lent = true;
                Ok(())
            }
            Err(e) if e.exit_code() == ExitCode::ShortRead => {
                short = true;
                Ok(())
            }
            Err(e) if e.exit_code() == ExitCode::PlainTextLimit => {
                big = true;
                Ok(())
            }
            Err(e) => Err(format!("{e:?}")),
        }
    });
    match (rc, short, big) {
        (0, true, _) => 2,
        (0, _, true) => 3,
        _ => rc,
    }
}

/// Waits for the checks of the chunks analyzed so far: what stopping before the stream's end
/// takes before its last chunk's corrections are trusted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_finish(a: *mut PfAnalyzer, err: *mut PfBuf) -> i32 {
    let a = unsafe { &mut *a };
    guard(err, || a.p.finish_verification().map_err(|e| format!("{e:?}")))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_analyzer_free(a: *mut PfAnalyzer) {
    if !a.is_null() {
        drop(unsafe { Box::from_raw(a) });
    }
}

pub struct PfRecreator {
    r: ParallelRecreateStreamProcessor,
}

/// Frames recreated at once: each holds its plain text and output (up to a 64 MiB chunk
/// each), and several streams may be rebuilt side by side. Idle threads still help the
/// oldest frames, so this bounds memory without leaving cores idle.
const MAX_IN_FLIGHT: usize = 8;

/// A stream recreator that accepts chunks of up to plain_limit bytes of plain text, and,
/// if parallel, recreates several at once where the stream allows; otherwise on the calling
/// thread, which a small stream is faster on than a pool of a thread a core started for it.
#[unsafe(no_mangle)]
pub extern "C" fn pf_recreator_new(plain_limit: usize, parallel: i32) -> *mut PfRecreator {
    let config = PreflateConfig { plain_text_limit: plain_limit, parallel: parallel != 0, ..PreflateConfig::default() };
    Box::into_raw(Box::new(PfRecreator { r: ParallelRecreateStreamProcessor::new(config, MAX_IN_FLIGHT) }))
}

/// A recreator resuming at a chunk boundary mid-stream, in *r. first is the stream's first
/// chunk's corrections, for its parameters; lead the plain text ending at the chunk's plain
/// start, position (its last 32 KiB matter, all of it if shorter); boundary the stream's byte
/// holding the chunk's first bit, skip_bits (0-7) of whose low bits belong to the chunk
/// before. Its output starts with that byte, those bits filled in. Returns 2, setting *r to
/// NULL, for a stream not position-determined: one only recreated from its start.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_recreator_resume(
    plain_limit: usize,
    parallel: i32,
    first: *const u8,
    first_len: usize,
    lead: *const u8,
    lead_len: usize,
    position: u64,
    boundary: u8,
    skip_bits: u32,
    r: *mut *mut PfRecreator,
    err: *mut PfBuf,
) -> i32 {
    unsafe { *r = std::ptr::null_mut() };
    let mut not_resumable = false;
    let rc = guard(err, || {
        let config = PreflateConfig { plain_text_limit: plain_limit, parallel: parallel != 0, ..PreflateConfig::default() };
        let (f, l) = unsafe { (input(first, first_len), input(lead, lead_len)) };
        match ParallelRecreateStreamProcessor::resume(config, MAX_IN_FLIGHT, f, l, position, boundary, skip_bits) {
            Ok(p) => {
                unsafe { *r = Box::into_raw(Box::new(PfRecreator { r: p })) };
                Ok(())
            }
            Err(e) if e.exit_code() == ExitCode::NotResumable => {
                not_resumable = true;
                Ok(())
            }
            Err(e) => Err(format!("{e:?}")),
        }
    });
    if rc == 0 && not_resumable { 2 } else { rc }
}

/// Takes the next chunk's plain text and corrections, as pf_analyzer_feed gave them, and
/// puts into *out the stream recreated so far and not yet returned: it lags the chunks fed,
/// and may be empty.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_recreator_feed(
    r: *mut PfRecreator,
    plain: *const u8,
    plain_len: usize,
    corr: *const u8,
    corr_len: usize,
    out: *mut PfBuf,
    err: *mut PfBuf,
) -> i32 {
    let r = unsafe { &mut *r };
    guard(err, || {
        let (p, c) = unsafe { (input(plain, plain_len), input(corr, corr_len)) };
        let v = r.r.feed(p, c).map_err(|e| format!("{e:?}"))?;
        unsafe { *out = PfBuf::from(v) };
        Ok(())
    })
}

/// Waits for every chunk fed and puts the rest of the stream into *out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_recreator_finish(r: *mut PfRecreator, out: *mut PfBuf, err: *mut PfBuf) -> i32 {
    let r = unsafe { &mut *r };
    guard(err, || {
        let v = r.r.finish().map_err(|e| format!("{e:?}"))?;
        unsafe { *out = PfBuf::from(v) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_recreator_free(r: *mut PfRecreator) {
    if !r.is_null() {
        drop(unsafe { Box::from_raw(r) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pf_free(b: PfBuf) {
    if !b.ptr.is_null() {
        drop(unsafe { Box::from_raw(slice::from_raw_parts_mut(b.ptr, b.len)) });
    }
}
