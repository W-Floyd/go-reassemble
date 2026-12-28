use blake3::{hazmat::HasherExt, Hasher};
extern crate alloc;
#[no_mangle]
pub extern "C" fn alloc(n: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(n);
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}
#[no_mangle]
pub extern "C" fn new_at(off: u64) -> *mut Hasher {
    let mut h = Hasher::new();
    h.set_input_offset(off);
    Box::into_raw(Box::new(h))
}
#[no_mangle]
pub unsafe extern "C" fn update(h: *mut Hasher, p: *const u8, n: usize) {
    (*h).update(core::slice::from_raw_parts(p, n));
}
/// root!=0: the whole file's hash; else the subtree's chaining value, which another worker's joins
#[no_mangle]
pub unsafe extern "C" fn finish(h: *mut Hasher, out: *mut u8, root: u32) {
    let h = Box::from_raw(h);
    let o = if root != 0 {
        *h.finalize().as_bytes()
    } else {
        h.finalize_non_root()
    };
    core::ptr::copy_nonoverlapping(o.as_ptr(), out, 32);
}
/// joins two chaining values in place; root on the last join
#[no_mangle]
pub unsafe extern "C" fn join(l: *mut u8, r: *const u8, root: u32) {
    use blake3::hazmat::*;
    let a = *(l as *const [u8; 32]);
    let b = *(r as *const [u8; 32]);
    let o = if root != 0 {
        *merge_subtrees_root(&a, &b, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&a, &b, Mode::Hash)
    };
    core::ptr::copy_nonoverlapping(o.as_ptr(), l, 32);
}
