from pathlib import Path
import pytest

from cycletithe.meter import DeterministicWasmMeter, MeterError, inspect_wasm_binary
import subprocess
from cycletithe.sandbox import (
    SandboxBuildError,
    SandboxSecurityError,
    compile_kernel_to_wasm,
    extract_kernel_from_payload,
    validate_kernel_source,
)


def _create_mini_crate(base: Path) -> Path:
    (base / "src").mkdir(parents=True)
    (base / "Cargo.toml").write_text(
        '[package]\nname = "mini_probe"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[lib]\ncrate-type = ["cdylib"]\n\n'
        '[profile.release]\nopt-level = 3\nlto = true\ncodegen-units = 1\npanic = "abort"\n',
        encoding="utf-8",
    )
    (base / "src" / "lib.rs").write_text(
        'mod kernel;\n'
        'use std::alloc::{alloc as std_alloc, Layout};\n'
        '#[no_mangle]\n'
        'pub extern "C" fn alloc(len: usize) -> *mut u8 {\n'
        '    if len == 0 { return core::ptr::NonNull::<u8>::dangling().as_ptr(); }\n'
        '    let layout = Layout::from_size_align(len, 16).unwrap();\n'
        '    unsafe { std_alloc(layout) }\n'
        '}\n'
        '#[no_mangle]\n'
        'pub extern "C" fn run(in_ptr: *const u8, in_len: usize, out_ptr: *mut u8, out_cap: usize) -> usize {\n'
        '    let inp = unsafe { core::slice::from_raw_parts(in_ptr, in_len) };\n'
        '    let mut out = Vec::new();\n'
        '    kernel::solve(inp, &mut out);\n'
        '    let n = out.len().min(out_cap);\n'
        '    unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, n); }\n'
        '    n\n'
        '}\n',
        encoding="utf-8",
    )
    (base / "src" / "kernel.rs").write_text(
        'pub fn solve(input: &[u8], out: &mut Vec<u8>) {\n'
        '    let mut acc: u32 = 0;\n'
        '    for &b in input { acc = acc.wrapping_add(b as u32); }\n'
        '    out.extend_from_slice(&acc.to_le_bytes());\n'
        '}\n',
        encoding="utf-8",
    )
    return base


def test_sandbox_blocks_unsafe_and_disallowed_diff() -> None:
    with pytest.raises(SandboxSecurityError):
        validate_kernel_source(b"pub fn solve() { unsafe { } }")
    with pytest.raises(SandboxSecurityError):
        validate_kernel_source(b"use std::fs; pub fn solve() {}")

    bad_diff = b"--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    with pytest.raises(SandboxSecurityError):
        extract_kernel_from_payload(bad_diff, b"a\n")


def test_deterministic_wasm_compile_and_meter(tmp_path: Path) -> None:
    crate_dir = _create_mini_crate(tmp_path / "mini")
    ref_src = (crate_dir / "src" / "kernel.rs").read_bytes()
    cand_src = (
        b"pub fn solve(input: &[u8], out: &mut Vec<u8>) {\n"
        b"    let acc: u32 = input.iter().map(|&b| b as u32).fold(0u32, u32::wrapping_add);\n"
        b"    out.extend_from_slice(&acc.to_le_bytes());\n"
        b"}\n"
    )

    ref_wasm = compile_kernel_to_wasm(crate_dir, ref_src)
    cand_wasm = compile_kernel_to_wasm(crate_dir, cand_src)

    sha, data_sz = inspect_wasm_binary(ref_wasm)
    assert len(sha) == 64 and data_sz < 32768

    meter = DeterministicWasmMeter()
    inputs = [bytes(range(256)) * 4, b"\xff" * 999]
    ok1, r1, c1, rf1, cf1, _, _, err1 = meter.evaluate_candidate(ref_wasm, cand_wasm, inputs)
    ok2, r2, c2, rf2, cf2, _, _, err2 = meter.evaluate_candidate(ref_wasm, cand_wasm, inputs)
    assert ok1 and ok2 and err1 is None and err2 is None
    assert rf1 == rf2
    assert cf1 == cf2
    assert r1 == r2 and c1 == c2


def test_meter_rejects_oversized_data_segment(tmp_path: Path) -> None:
    bad_wasm = b"\x00asm\x01\x00\x00\x00\x0b\x80\xb8\x02" + b"\x00" * 40000
    with pytest.raises(MeterError):
        inspect_wasm_binary(bad_wasm, max_data_segment_bytes=32768)


def test_sandbox_blocks_whitespace_braced_attr_and_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bypasses = [
        b'pub fn solve() { let _ = include_str ! ("/etc/passwd"); }',
        b'use std::{fs, env}; pub fn solve() {}',
        b'#[path = "/tmp/leak.rs"] mod leak;',
        b'#[cfg_attr(all(), no_mangle)] pub fn solve() {}',
        b'macro_rules! boom { () => {} } pub fn solve() {}',
        b'pub fn solve() { global_asm ! ("nop"); }',
    ]
    for code in bypasses:
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(code)

    crate_dir = _create_mini_crate(tmp_path / "timeout_probe")
    def fake_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="cargo", timeout=1)
    monkeypatch.setattr(subprocess, "run", fake_timeout)
    with pytest.raises(SandboxBuildError, match="cargo_timeout"):
        compile_kernel_to_wasm(crate_dir, b"pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}", timeout_sec=1)


def test_sandbox_blocks_spaced_std_io_and_global_allocator() -> None:
    bypasses = [
        b"use std :: fs :: read; pub fn solve() {}",
        b"use std::io::Write; pub fn solve() {}",
        b"use std :: { io, collections }; pub fn solve() {}",
        b"#[global_allocator] static A: usize = 0; pub fn solve() {}",
    ]
    for code in bypasses:
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(code)


def test_meter_rejects_oversized_initial_memory_and_code_section() -> None:
    # WASM Memory section (id=5), len=3, count=1, flags=0 (no max), initial_pages=100 (>64)
    big_mem_wasm = b"\x00asm\x01\x00\x00\x00\x05\x03\x01\x00\x64"
    with pytest.raises(MeterError, match="initial_memory_too_large"):
        inspect_wasm_binary(big_mem_wasm, max_initial_memory_pages=64)

    # WASM Code section (id=10) exceeding max_code_section_bytes
    big_code_wasm = b"\x00asm\x01\x00\x00\x00\x0a\x80\x80\x0d" + b"\x00" * 212_992
    with pytest.raises(MeterError, match="code_section_too_large"):
        inspect_wasm_binary(big_code_wasm, max_wasm_bytes=300_000, max_code_section_bytes=196_608)


def test_cached_reference_batch_matches_uncached_evaluation(tmp_path: Path) -> None:
    crate_dir = _create_mini_crate(tmp_path / "mini_cache")
    ref_src = (crate_dir / "src" / "kernel.rs").read_bytes()
    ref_wasm = compile_kernel_to_wasm(crate_dir, ref_src)
    meter = DeterministicWasmMeter()
    inputs = [b"\x01\x02\x03\x04" * 16, b"\xaa\xbb" * 32]
    ref_stats = meter.evaluate_reference_batch(ref_wasm, inputs)
    r_uncached = meter.evaluate_candidate(ref_wasm, ref_wasm, inputs)
    r_cached = meter.evaluate_candidate(ref_wasm, ref_wasm, inputs, ref_stats=ref_stats)
    assert r_cached == r_uncached
