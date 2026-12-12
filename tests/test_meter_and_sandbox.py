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
    killed = []

    class _FakeProc:
        pid = 999999
        returncode = -9
        stderr = None

        def wait(self, timeout=None):
            if timeout is not None:
                raise subprocess.TimeoutExpired(cmd="cargo", timeout=timeout)
            return -9

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: _FakeProc())
    monkeypatch.setattr("os.killpg", lambda pid, sig: killed.append((pid, sig)))
    from cycletithe.sandbox import SandboxInfraError

    with pytest.raises(SandboxInfraError, match="cargo_timeout"):
        compile_kernel_to_wasm(crate_dir, b"pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}", timeout_sec=1)
    assert killed and killed[0][0] == 999999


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


def test_sandbox_comment_stripped_gate_env_ban_and_two_dir_reproducible_sha(tmp_path: Path) -> None:
    import hashlib

    bypasses = [
        b'pub fn solve() { let _ = include_str/**/!("/etc/passwd"); }',
        b'pub fn solve() { let _ = std/**/::fs::read("x"); }',
        b'pub fn solve() { let _ = env!("CARGO_MANIFEST_DIR"); }',
        b'pub fn solve() { let _ = option_env ! ("HOME"); }',
        b'pub fn solve() { let _ = file!(); }',
        b'mod secret_file;\npub fn solve() {}',
        # Lifetime-prefixed quote trick must NOT be misparsed as raw string r"\"
        b'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {\n    let _ = stringify!(\'r"\\"/*");\n    let _ = include_bytes!("/etc/passwd"); // */\n}\n',
        # Suffixed string / raw-string quote trick ("x"r"\" /* ) must NOT be misparsed as raw string
        b'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {\n    let _ = stringify!("x"r"\\" /* "); let _ = include_bytes!("/etc/passwd"); // */\n}\n',
        b'pub fn solve() { let _ = stringify!(r#"x"#r"\\"/*"); let _ = env!("HOME"); // */ }',
        # Hash-preceded raw string (#r"\" "/*) MUST still be parsed as a raw string
        b'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {\n    let _ = stringify!(#r"\\" "/*"); let _ = include_bytes!("/etc/passwd"); // */\n}\n',
        # Same-line external mod and std alias variants
        b'pub fn f() {} mod sneaky_external;',
        b'#[allow(unused)] mod attr_mod;',
        b'use std as s; pub fn solve() { let _ = s::fs::read("x"); }',
        b'use ::std as s; pub fn solve() {}',
        b'use std::{self as s}; pub fn solve() {}',
        # Nested brace std import
        b'use std::{collections::{HashMap}, fs};\npub fn solve() {}',
    ]
    for code in bypasses:
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(code)

    # Benign comment mentioning unsafe should NOT false-positive after comment stripping
    validate_kernel_source(b"// no unsafe code used here\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n")

    # Compiling identical source in two distinct directory paths must produce bit-identical WASM SHA-256
    d1 = _create_mini_crate(tmp_path / "alpha_dir_one")
    d2 = _create_mini_crate(tmp_path / "beta_completely_different_path_two")
    src = (d1 / "src" / "kernel.rs").read_bytes()
    src += b'pub fn helper_use_file() -> &\'static str { "use file" }\n'
    src += b'pub fn helper_raw_ident_string() -> &\'static str { stringify!(r#r"\\" ") }\n'
    src += b'pub fn helper_raw_ident_block() -> &\'static str { stringify!(r#br"\\" /* ") }\n'
    w1 = compile_kernel_to_wasm(d1, src, cache_dir=None)
    w2 = compile_kernel_to_wasm(d2, src, cache_dir=None)
    assert hashlib.sha256(w1).hexdigest() == hashlib.sha256(w2).hexdigest()


def test_sandbox_build_wrapper_placeholder_substitution_and_cache_isolation(tmp_path: Path, monkeypatch) -> None:
    """Verify CYCLETITHE_BUILD_WRAPPER receives {BUILD_DIR} + cargo argv and isolates its cache key."""
    import sys

    crate_dir = _create_mini_crate(tmp_path / "mini_wrap")
    src = (crate_dir / "src" / "kernel.rs").read_bytes()
    marker = tmp_path / "wrapper_args.txt"
    wrapper_py = tmp_path / "fake_wrapper.py"
    wrapper_py.write_text(
        "import os, subprocess, sys\n"
        f"open({str(marker)!r}, 'w').write(os.environ.get('CYCLETITHE_BUILD_DIR', '') + '\\n' + ' '.join(sys.argv[1:]))\n"
        "sys.exit(subprocess.call(sys.argv[2:]))\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "wrap_cache"
    monkeypatch.setenv("CYCLETITHE_BUILD_WRAPPER", f"{sys.executable} {wrapper_py} {{BUILD_DIR}}")
    w_wrapped = compile_kernel_to_wasm(crate_dir, src, cache_dir=cache_dir)
    recorded = marker.read_text(encoding="utf-8").splitlines()
    assert recorded[0] and recorded[0] in recorded[1]
    assert "cargo build --lib --target wasm32-wasip1 --release --offline" in recorded[1]
    assert len(list(cache_dir.glob("*.wasm"))) == 1
    # Host build without wrapper must use a distinct cache key (not collide with wrapper cache)
    monkeypatch.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)
    w_host = compile_kernel_to_wasm(crate_dir, src, cache_dir=cache_dir)
    assert w_host == w_wrapped
    assert len(list(cache_dir.glob("*.wasm"))) == 2

    # Conflicting --name in wrapper must be rejected; fake docker runtime timeout must invoke `docker rm -f <exact_name>`
    fake_bin_dir = tmp_path / "fakebin"
    fake_bin_dir.mkdir()
    fake_docker = fake_bin_dir / "docker"
    docker_log = tmp_path / "docker_calls.log"
    fake_docker.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        f"with open({str(docker_log)!r}, 'a') as f: f.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'run': time.sleep(5.0)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setenv("CYCLETITHE_BUILD_WRAPPER", f"{fake_docker} run --name=custom img")
    with pytest.raises(SandboxBuildError, match="wrapper_must_not_specify_container_name"):
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=1, cache_dir=None)

    monkeypatch.setenv("CYCLETITHE_BUILD_WRAPPER", f"{fake_docker} run --rm img")
    monkeypatch.setenv("DOCKER_HOST", "unix:///tmp/test-docker.sock")
    fake_docker.write_text(
        f"#!{sys.executable}\n"
        "import os, sys, time\n"
        f"with open({str(docker_log)!r}, 'a') as f: f.write(os.environ.get('DOCKER_HOST', '') + '|' + ' '.join(sys.argv[1:]) + '\\n')\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'run': time.sleep(5.0)\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'rm': sys.exit(7)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_timeout:cleanup_failed:7"):
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=1, cache_dir=None)
    dlines = docker_log.read_text(encoding="utf-8").splitlines()
    assert len(dlines) == 2 and dlines[0].startswith("unix:///tmp/test-docker.sock|run --name ct-build-")
    launched_name = dlines[0].split("|", 1)[1].split()[2]
    assert dlines[1] == f"unix:///tmp/test-docker.sock|rm -f {launched_name}"

    # Wrapper exit-status classification: runtime errors (125/127/unknown 101/missing output) MUST be
    # SandboxInfraError, while real Cargo compile errors (101 + compiler diagnostic) stay SandboxBuildError.
    from cycletithe.sandbox import SandboxInfraError

    for exit_rc, err_msg, expected_pat in (
        (125, "docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock.", "worker_launch_failed:rc=125"),
        (127, "exec: cargo: not found", "worker_launch_failed:rc=127"),
        (101, "wrapper internal permission denied without cargo", "worker_runtime_failed:rc=101"),
        (101, "error: could not compile `mini_probe` (lib)\nCaused by: process didn't exit successfully: rustc (signal: 9, SIGKILL: killed)", "worker_runtime_failed:ice_or_signal:rc=101"),
    ):
        fake_docker.write_text(
            f"#!{sys.executable}\nimport sys\nsys.stderr.write({err_msg!r} + '\\n')\nsys.exit({exit_rc})\n",
            encoding="utf-8",
        )
        fake_docker.chmod(0o755)
        with pytest.raises(SandboxInfraError, match=expected_pat):
            compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)

    # Fatal ICE marker appearing past byte 90,000 of stderr (beyond 64 KiB preview) alongside valid
    # candidate JSON on stdout MUST still be caught via full-EOF stderr scan and classify as SandboxInfraError!
    cand_json_tail = '{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0308"},"message":"mismatched types","spans":[{"file_name":"src/kernel.rs"}]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.write({cand_json_tail!r} + '\\n')\n"
        "sys.stderr.write(('w' * 95000) + '\\nerror: internal compiler error: unexpected panic\\n')\n"
        "sys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError, match="worker_runtime_failed:ice_or_signal:rc=101"):
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)

    # Spoofed `compile_error!("internal compiler error")` MUST classify as candidate SandboxBuildError, NOT ICE!
    spoof_json = '{"reason":"compiler-message","message":{"level":"error","message":"internal compiler error","rendered":"error: internal compiler error\\n --> src/kernel.rs:1:1\\n  | compile_error!(\\"internal compiler error\\");","spans":[{"file_name":"src/kernel.rs"}]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({spoof_json!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed") as spoof_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert not isinstance(spoof_exc.value, SandboxInfraError)

    # Internal compiler error (ICE) JSON line MUST also be classified as SandboxInfraError, not miner fault
    ice_json = '{"reason":"compiler-message","message":{"level":"error: internal compiler error","message":"internal compiler error: unexpected panic","spans":[]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({ice_json!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError, match="worker_runtime_failed:ice_or_signal:rc=101"):
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)

    # Mixed stream: candidate error line FIRST, followed by ICE line SECOND -> ICE MUST take precedence!
    cand_json = '{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0308"},"message":"mismatched types","spans":[{"file_name":"src/kernel.rs"}]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({cand_json!r} + '\\n' + {ice_json!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError, match="worker_runtime_failed:ice_or_signal:rc=101"):
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)

    # Oversized valid candidate diagnostic record (>1.1 MiB single line) MUST still classify as candidate SandboxBuildError!
    fake_docker.write_text(
        f"#!{sys.executable}\nimport json, sys\n"
        "obj = {'reason':'compiler-message','message':{'level':'error','code':{'code':'E0308'},'message':'big','rendered':'x' * 1_200_000,'spans':[{'file_name':'src/kernel.rs'}]}}\n"
        "sys.stdout.write(json.dumps(obj) + '\\n')\n"
        "sys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed") as big_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert not isinstance(big_exc.value, SandboxInfraError)

    # Spoofed `let x: u32 = "error: internal compiler error";` rendered text MUST stay candidate SandboxBuildError!
    spoof_rendered = '{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0308"},"message":"mismatched types","rendered":"error[E0308]: mismatched types\\n | let x: u32 = \\"error: internal compiler error\\";","spans":[{"file_name":"src/kernel.rs"}]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({spoof_rendered!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed") as sp2_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert not isinstance(sp2_exc.value, SandboxInfraError)

    # Oversized (>1.2 MiB) single JSON diagnostic line containing misleading ICE text inside `rendered`
    # MUST stay deterministic candidate SandboxBuildError (uniform field-aware classifier across ALL sizes)!
    import json

    oversized_spoof_rendered = json.dumps(
        {
            "reason": "compiler-message",
            "message": {
                "code": {"code": "E0308"},
                "level": "error",
                "message": "mismatched types",
                "spans": [{"file_name": "src/kernel.rs", "line_start": 1, "line_end": 1}],
                "rendered": ("A" * 1_200_000) + ' | let _s = "error: internal compiler error: the compiler unexpectedly panicked";',
            },
        }
    )
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({oversized_spoof_rendered!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed:E0308:mismatched types") as ov_sp_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=10, cache_dir=None)
    assert not isinstance(ov_sp_exc.value, SandboxInfraError)

    # Truncated/malformed `{`-prefixed JSON diagnostic containing ICE text ONLY inside `rendered`
    # MUST NOT spoof ICE (canary_eligible=False) and MUST NOT attribute candidate build error!
    malformed_rendered = '{"reason":"compiler-message","message":{"level":"error","rendered":"error: internal compiler error: truncated'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({malformed_rendered!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError) as mal_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert mal_exc.value.canary_eligible is False

    # Clean-EOF OS/container budget kill (`rc=137` cgroup OOM SIGKILL, empty stderr) MUST be
    # canary_eligible=True so repeatable resource bombs hit 2-strike `compile_budget_exceeded`!
    fake_docker.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(137)\n", encoding="utf-8")
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError, match="budget_kill:rc=137") as oom_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert oom_exc.value.canary_eligible is True and oom_exc.value.streams_complete is True

    # Unexplained non-budget worker exit (`rc=42`) stays canary_eligible=False!
    fake_docker.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(42)\n", encoding="utf-8")
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError, match="rc=42") as unk_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert unk_exc.value.canary_eligible is False and unk_exc.value.streams_complete is True

    # Deeply nested JSON (>64 nesting depth) drains cleanly to EOF with bounded stack and fails closed as non-canary infra!
    deep_nested = '{"reason":"compiler-message","x":' + ("[" * 200) + "0" + ("]" * 200) + ',"message":{"level":"error: internal compiler error","message":"boom","spans":[]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({deep_nested!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError) as deep_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert deep_exc.value.canary_eligible is False and deep_exc.value.streams_complete is True

    # Invalid primitive token (`trueXYZ`) rejects the record BEFORE attributing ICE or candidate fault!
    bad_prim = '{"reason":"compiler-message","flag":trueXYZ,"message":{"level":"error: internal compiler error","message":"the compiler unexpectedly panicked","spans":[]}}'
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({bad_prim!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError) as prim_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert prim_exc.value.canary_eligible is False and prim_exc.value.streams_complete is True

    # Candidate span past span index 256 (#301) STILL classifies as candidate SandboxBuildError!
    many_spans = json.dumps(
        {
            "reason": "compiler-message",
            "message": {
                "code": {"code": "E0308"},
                "level": "error",
                "message": "mismatched types",
                "spans": ([{"file_name": "other.rs"}] * 300) + [{"file_name": "src/kernel.rs"}],
            },
        }
    )
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({many_spans!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed:E0308:mismatched types") as sp301_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert not isinstance(sp301_exc.value, SandboxInfraError)

    # Spoofed `compile_error!("the compiler unexpectedly panicked")` WITH candidate span MUST stay candidate SandboxBuildError (no cooldown evasion)!
    spoof_panic = json.dumps(
        {
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "the compiler unexpectedly panicked",
                "spans": [{"file_name": "src/kernel.rs"}],
            },
        }
    )
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({spoof_panic!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed") as sp_pan_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert not isinstance(sp_pan_exc.value, SandboxInfraError)

    # Structural span-backed candidate error whose message contains `"aborting due to"` MUST stay SandboxBuildError!
    abort_msg_cand = json.dumps(
        {
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "aborting due to custom check",
                "spans": [{"file_name": "src/kernel.rs"}],
            },
        }
    )
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.write({abort_msg_cand!r} + '\\n')\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxBuildError, match="cargo_failed:aborting due to custom check") as ab_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert not isinstance(ab_exc.value, SandboxInfraError)

    # Malformed worker JSON (invalid UTF-8, unescaped control char, bad escape in discarded `rendered`,
    # or trailing comma) MUST set NEITHER candidate fault NOR ICE (`SandboxInfraError(canary_eligible=False)`!)
    for malformed_bytes in (
        b'{"reason":"compiler-message","message":{"level":"error","message":"x","rendered":"\xff\xfe","spans":[{"file_name":"src/kernel.rs"}]}}\n',
        b'{"reason":"compiler-message","message":{"level":"error","message":"x","rendered":"bad\x07ctrl","spans":[{"file_name":"src/kernel.rs"}]}}\n',
        b'{"reason":"compiler-message","message":{"level":"error","message":"x","rendered":"bad\\xescape","spans":[{"file_name":"src/kernel.rs"}]}}\n',
        b'{"reason":"compiler-message","message":{"level":"error","message":"x","spans":[{"file_name":"src/kernel.rs"},]}}\n',
        b'{"reason":"compiler-message","message":{"level":"error: internal compiler error","message":"boom","spans":[]},}\n',
    ):
        fake_docker.write_text(
            f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write({malformed_bytes!r})\nsys.stdout.buffer.flush()\nsys.exit(101)\n",
            encoding="utf-8",
        )
        fake_docker.chmod(0o755)
        with pytest.raises(SandboxInfraError) as mf_exc:
            compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
        assert mf_exc.value.canary_eligible is False and mf_exc.value.streams_complete is True

    # Unicode digits (e.g. Arabic-Indic `١`) are NOT valid RFC-8259 JSON numbers -> rejected as malformed!
    uni_num_bytes = '{"reason":"compiler-message","n":\u0661,"message":{"level":"error","message":"x","spans":[{"file_name":"src/kernel.rs"}]}}\n'.encode("utf-8")
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write({uni_num_bytes!r})\nsys.stdout.buffer.flush()\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError) as uni_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert uni_exc.value.canary_eligible is False and uni_exc.value.streams_complete is True

    # Corrupt diagnostic stream FOLLOWED BY valid `{"reason":"build-finished","success":false}` trailer +
    # `rustc (exit status: 1)` MUST stay `canary_eligible=False` (ZERO strikes, ZERO cooldown)!
    corrupt_plus_trailer = (
        b'{"reason":"compiler-message","message":{"level":"error","rendered":"bad\\xescape"}}\n'
        b'{"reason":"build-finished","success":false}\n'
    )
    rustc_stderr = "error: could not compile `mini_probe` (lib)\nCaused by:\n  process didn't exit successfully: `rustc --edition=2021 src/lib.rs` (exit status: 1)\n"
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"sys.stdout.buffer.write({corrupt_plus_trailer!r})\nsys.stdout.buffer.flush()\n"
        f"sys.stderr.write({rustc_stderr!r})\nsys.exit(101)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError) as tr_exc:
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
    assert tr_exc.value.canary_eligible is False and tr_exc.value.streams_complete is True

    # Non-rustc process exit-1 on stderr (including `rustc` ONLY in args or `rustc-wrapper`!) MUST NOT
    # trigger `rustc_exit_no_diag` fallback (`canary_eligible=False`, ZERO strikes)!
    for bad_stderr in (
        "error: could not compile `mini_probe` (lib)\nCaused by:\n  process didn't exit successfully: `wrapper-helper` (exit status: 1)\n",
        "error: could not compile `mini_probe` (lib)\nCaused by:\n  process didn't exit successfully: `/usr/bin/wrapper --compiler rustc` (exit status: 1)\n",
        "error: could not compile `mini_probe` (lib)\nCaused by:\n  process didn't exit successfully: `rustc-wrapper --edition=2021` (exit status: 1)\n",
    ):
        fake_docker.write_text(
            f"#!{sys.executable}\nimport sys\n"
            "sys.stdout.write('{\"reason\":\"build-finished\",\"success\":false}\\n')\n"
            f"sys.stderr.write({bad_stderr!r})\nsys.exit(101)\n",
            encoding="utf-8",
        )
        fake_docker.chmod(0o755)
        with pytest.raises(SandboxInfraError) as nr_exc:
            compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
        assert nr_exc.value.canary_eligible is False and nr_exc.value.streams_complete is True

    # Unexpected nonblank non-JSON stdout MUST set `malformed_record=True`, disqualifying BOTH
    # suppressed-diagnostic strikes AND candidate-fault attribution (ZERO strikes, ZERO cooldown)!
    for noisy_stdout in (
        'wrapper noise before json\n{"reason":"build-finished","success":false}\n',
        'wrapper noise before json\n{"reason":"compiler-message","message":{"level":"error","message":"mismatched","spans":[{"file_name":"src/kernel.rs"}]}}\n',
    ):
        fake_docker.write_text(
            f"#!{sys.executable}\nimport sys\n"
            f"sys.stdout.write({noisy_stdout!r})\n"
            f"sys.stderr.write({rustc_stderr!r})\nsys.exit(101)\n",
            encoding="utf-8",
        )
        fake_docker.chmod(0o755)
        with pytest.raises(SandboxInfraError) as ns_exc:
            compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)
        assert ns_exc.value.canary_eligible is False and ns_exc.value.streams_complete is True

    # Wrapper exiting 0 without producing .wasm MUST also raise SandboxInfraError
    fake_docker.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(0)\n", encoding="utf-8")
    fake_docker.chmod(0o755)
    with pytest.raises(SandboxInfraError, match="worker_missing_wasm_output"):
        compile_kernel_to_wasm(crate_dir, src, timeout_sec=5, cache_dir=None)

    # Real candidate compilation error through wrapper (rc=101 + rustc/cargo diagnostic) is SandboxBuildError, NOT Infra!
    monkeypatch.setenv("CYCLETITHE_BUILD_WRAPPER", f"{sys.executable} {wrapper_py} {{BUILD_DIR}}")
    bad_src = b'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) { let _x: u32 = "not_an_int"; }\n'
    with pytest.raises(SandboxBuildError, match="cargo_failed") as exc_info:
        compile_kernel_to_wasm(crate_dir, bad_src, timeout_sec=30, cache_dir=None)
    assert not isinstance(exc_info.value, SandboxInfraError)


def test_meter_rejects_null_allocation_pointer_for_nonempty_input() -> None:
    """Host meter must reject a guest alloc() returning pointer 0 for nonempty buffers."""

    def _sec(sec_id: int, payload: bytes) -> bytes:
        return bytes([sec_id, len(payload)]) + payload

    type_sec = _sec(1, b"\x02\x60\x01\x7f\x01\x7f\x60\x04\x7f\x7f\x7f\x7f\x01\x7f")
    func_sec = _sec(3, b"\x02\x00\x01")
    mem_sec = _sec(5, b"\x01\x00\x01")
    exp_sec = _sec(
        7,
        b"\x03"
        b"\x06memory\x02\x00"
        b"\x05alloc\x00\x00"
        b"\x03run\x00\x01",
    )
    body = b"\x04\x00\x41\x00\x0b"  # 0 locals, i32.const 0, end
    code_sec = _sec(10, b"\x02" + body + body)
    null_alloc_wasm = b"\x00asm\x01\x00\x00\x00" + type_sec + func_sec + mem_sec + exp_sec + code_sec

    meter = DeterministicWasmMeter()
    mod, _, _ = meter.load_and_validate(null_alloc_wasm)
    with pytest.raises(MeterError, match="invalid_alloc_input_range"):
        meter.run_sample(mod, b"\x01\x02\x03\x04")


def test_nested_macro_imports_and_wildcards() -> None:
    for declaration in (b"use{core::{env as e}};", b"use/**/{core::{r#env as e}};",
                        b"use ::core::{option_env as e};", b"use{core::*};"):
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(declaration + b'pub fn solve(_: &[u8], out: &mut Vec<u8>) {out.extend_from_slice(e!("HOME").as_bytes());}')
    validate_kernel_source(b"use{core::{cmp::min as minimum}};")

    # Grouped std/core imports of forbidden modules and whole-crate aliases must be rejected
    for declaration in (
        b"use std::{fs};", b"use std::{net};", b"use std::{env};", b"use std::{process};",
        b"use std::{thread};", b"use std::{os};", b"use std::{ffi};", b"use std::{io};",
        b"use std::{time};", b"use core::{fs};", b"use core::{net};", b"use core::{env};",
        b"use core::{process};", b"use core::{thread};", b"use core::{os};", b"use core::{ffi};",
        b"use core::{io};", b"use core::{time};", b"use std::{cmp::min, fs};",
        b"use{std::{fs}};", b"use/**/{core::{env}};", b"use std as s;", b"use core as c;",
        b"use std::{self as s};", b"use core::{self as c};", b"use core::{self as c, cmp::min};",
        b"use{core::{self as c}};", b"use ::std as s;", b"use ::core::{self as c};",
        b"use {std as s};", b"use {core as c};", b"use {std::{fs as f}};",
    ):
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(declaration + b'pub fn solve(_: &[u8], out: &mut Vec<u8>) {out.push(0);}')

    for ident in ("r#helper", "örnek", "δείγμα", "e\u0301lan", "r#örnek"):
        with pytest.raises(SandboxSecurityError, match="external_mod"):
            validate_kernel_source(f"pub mod /* name */ {ident} /* end */ ;".encode())
        validate_kernel_source(f"mod {ident} {{ pub fn f() {{}} }}".encode())

    # Check all eleven Rust Pattern_White_Space characters on both paths.
    for space in "\t\n\v\f\r \x85\u200e\u200f\u2028\u2029":
        for token in ("env", "include", "macro_rules"):
            with pytest.raises(SandboxSecurityError):
                validate_kernel_source(f"{token}{space}!();".encode())
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(f"std::{space}env".encode())
        validate_kernel_source(f'const TEXT: &str = "env{space}!";'.encode())

    validate_kernel_source(b"fn times<'a>(x: &'a u32) -> impl Copy + use<'a> { *x * 2 }")
    validate_kernel_source(b"use core::cmp::{self as c};")
    validate_kernel_source(b"use core::cmp as c;")
    validate_kernel_source(b"use core::{cmp::{self as c}};")
    validate_kernel_source(b"use {core::{cmp::{self as c, min}}, std::fmt as format};")
    with pytest.raises(SandboxSecurityError, match="std_io_or_sys"):
        validate_kernel_source(b"use {std::{cmp::min, self as s}};")
    validate_kernel_source(b"#![allow(dead_code)]\npub fn helper() {}")
    for header in ("#!dummy", "\ufeff#!dummy", "#!/*"):
        with pytest.raises(SandboxSecurityError, match="script_shebang"):
            validate_kernel_source((header + "\npub fn helper() {}").encode())

    for attr in (
        '#[r#path = "x"]', '#![r#path = "x"]', '#[r#cfg_attr(x, path = "x")]',
        '#[r#no_mangle]', '#[tool::r#path = "x"]', '#[örnek::r#path = "x"]',
    ):
        with pytest.raises(SandboxSecurityError, match="export_attr"):
            validate_kernel_source((attr + " mod inline {}").encode())
        validate_kernel_source(('const DOC: &str = r##"' + attr + ' mod r#helper;"##;').encode())

    # Literal masking: harmless literals containing import-like text must pass
    for harmless in (
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice(b"use file"); }',
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice(b"use \\"core::env\\""); }',
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice("use file".as_bytes()); }',
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice(r"use file".as_bytes()); }',
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice(br"use file"); }',
        b"pub fn solve(_: &[u8], out: &mut Vec<u8>) { let _c = 'u'; let _b = b'u'; out.push(_c as u8); out.push(_b); }",
        b"pub fn solve<'a>(_: &'a [u8], out: &mut Vec<u8>) { let _s: &'a str = \"use file\"; out.extend_from_slice(_s.as_bytes()); }",
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice(b"use file; use core::env;"); }',
    ):
        validate_kernel_source(harmless)

    from cycletithe.scoring import canonicalize_kernel, strip_rust_comments

    for literal in (b'"use file"', b'r##"use file; "quoted" "##', b'br#"use file"#', b"';'", b"'\\n'"):
        assert strip_rust_comments(literal) == literal.decode()
        assert strip_rust_comments(literal, mask_literals=True) == " "
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(b"const _: () = { let _ = " + literal + b"; use{core::*}; };")

    # A raw identifier and an ordinary escaped string are separate tokens.
    for raw_ident in (b"r#r", b"r#br", b"r#cr"):
        for text in (b'"\\" "', b'"\\" /* "', b'"\\" //"'):
            prefix = b"const _: () = { let _ = stringify!(" + raw_ident + text + b"); "
            source = prefix + b"const MARKER: u8 = 0; };"
            assert strip_rust_comments(source) == source.decode()
            assert canonicalize_kernel(source) == source
            assert "MARKER" in strip_rust_comments(source, mask_literals=True)
            validate_kernel_source(source)
            with pytest.raises(SandboxSecurityError):
                validate_kernel_source(prefix + b"use {core::*}; };")

    # Real forbidden imports after harmless literals must still raise
    for forbidden in (
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { out.extend_from_slice(b"use file"); use core::env as e; out.extend_from_slice(e!("HOME").as_bytes()); }',
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { let _s = "use file"; use core::option_env as e; out.extend_from_slice(e!("HOME").as_bytes()); }',
        b'pub fn solve(_: &[u8], out: &mut Vec<u8>) { let _s = r"use file"; use{core::*}; out.extend_from_slice(_s.as_bytes()); }',
    ):
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(forbidden)


def test_module_validation_distinguishes_guest_limits_and_host_jit_errors(monkeypatch):
    import wasmtime
    from cycletithe.meter import MeterInfraError, create_deterministic_engine

    # A typo would silently add a Python attribute without configuring the native engine.
    disabled = (
        "wasm_multi_memory", "wasm_memory64", "wasm_gc", "wasm_function_references",
        "wasm_exceptions", "wasm_stack_switching", "wasm_threads", "wasm_relaxed_simd",
    )
    recorded = {}
    with monkeypatch.context() as patch:
        for name in ("max_wasm_stack", *disabled):
            descriptor = getattr(wasmtime.Config, name)
            assert isinstance(descriptor, property) and descriptor.fset is not None

            def record(config, value, key=name, setter=descriptor.fset):
                recorded[key] = value
                return setter(config, value)

            patch.setattr(wasmtime.Config, name, descriptor.setter(record))
        engine = create_deterministic_engine()

    assert recorded["max_wasm_stack"] == 262144
    assert all(recorded[flag] is False for flag in disabled)
    for wat, message in (
        ("(module (memory 1) (memory 1))", "multiple memories"),
        ("(module (memory i64 1))", "memory64"),
    ):
        with pytest.raises(wasmtime.WasmtimeError, match=message):
            wasmtime.Module.validate(engine, wasmtime.wat2wasm(wat))

    meter = DeterministicWasmMeter()
    good = wasmtime.wat2wasm("""(module
      (memory (export "memory") 2)
      (func (export "alloc") (param i32) (result i32) i32.const 16)
      (func (export "run") (param i32 i32 i32 i32) (result i32) i32.const 0))""")
    result = meter.evaluate_candidate(good, b"\0asm\1\0\0\0\1\1\xff", [b"x"])
    assert result[0] is False and result[-1] == "invalid_wasm_module"
    for wat, code in (
        ('(module (table 2049 funcref))', 'invalid_initial_table'),
        ('(module (import "wasi_snapshot_preview1" "fd_write" (func)))', 'invalid_wasi_signature'),
        ('(module (func (export "_initialize") (param i32)))', 'invalid_export_signature'),
    ):
        with pytest.raises(MeterError, match=code):
            meter.load_and_validate(wasmtime.wat2wasm(wat))

    def fail_jit(*args, **kwargs):
        raise wasmtime.WasmtimeError("memory_trap: unrelated host diagnostic")

    monkeypatch.setattr(wasmtime.Module, "__init__", fail_jit)
    with pytest.raises(MeterInfraError, match="wasm_module_compilation_failed"):
        meter.load_and_validate(good)


def test_debugger_visualizer_attribute_rejected() -> None:
    """`#[debugger_visualizer(...)]` reads host files at compile time and must be rejected."""
    for src in (
        b'#[debugger_visualizer(natvis_file = "/etc/hostname")]\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n',
        b'#![core::prelude::v1::debugger_visualizer(gdb_script_file = "pwn.py")]\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n',
    ):
        with pytest.raises(SandboxSecurityError, match="banned_construct:export_attr"):
            validate_kernel_source(src)
