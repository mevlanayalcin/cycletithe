pub mod kernel;

use std::alloc::{alloc as std_alloc, handle_alloc_error, Layout};

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::NonNull::<u8>::dangling().as_ptr();
    }
    let layout = Layout::from_size_align(len, 16).unwrap();
    let ptr = unsafe { std_alloc(layout) };
    if ptr.is_null() {
        handle_alloc_error(layout);
    }
    ptr
}

/// # Safety
/// Caller (Wasmtime host) must ensure `in_ptr` is non-null and valid for reads of `in_len` bytes
/// (when `in_len > 0`) and `out_ptr` is non-null and valid for writes of `out_cap` bytes (when `out_cap > 0`).
#[no_mangle]
pub unsafe extern "C" fn run(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> usize {
    let inp = if in_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(in_ptr, in_len) }
    };
    let mut out = Vec::new();
    kernel::solve(inp, &mut out);
    let n = out.len().min(out_cap);
    if n > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, n);
        }
    }
    n
}
