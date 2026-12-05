pub mod kernel;

use std::alloc::{alloc as std_alloc, Layout};

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::NonNull::<u8>::dangling().as_ptr();
    }
    let layout = Layout::from_size_align(len, 16).unwrap();
    unsafe { std_alloc(layout) }
}

#[no_mangle]
pub extern "C" fn run(in_ptr: *const u8, in_len: usize, out_ptr: *mut u8, out_cap: usize) -> usize {
    let inp = unsafe { core::slice::from_raw_parts(in_ptr, in_len) };
    let mut out = Vec::new();
    kernel::solve(inp, &mut out);
    let n = out.len().min(out_cap);
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, n);
    }
    n
}
