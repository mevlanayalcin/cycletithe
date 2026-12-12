"""Isolated Rust-to-WASM compilation sandbox and static patch gate."""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import resource
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Iterator

from cycletithe.scoring import _consume_rust_identifier, _consume_rust_raw_ident, strip_rust_comments

BANNED_KERNEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe_keyword", re.compile(r"\bunsafe\b")),
    ("include_macro", re.compile(r"\binclude(?:_bytes|_str)?\s*!")),
    ("env_macro", re.compile(r"\b(?:option_)?env\s*!")),
    ("location_macro", re.compile(r"\b(?:file|line|column|module_path)\s*!")),
    # Structural ban on macro-import aliases & path-qualified references (e.g. `use core::include_bytes as ib;`)
    (
        "host_macro_identifier",
        re.compile(r"\b(?:include_bytes|include_str|option_env|module_path|global_asm|concat_bytes)\b"),
    ),
    (
        "host_macro_path_or_import",
        re.compile(
            r"::\s*(?:r#)?(?:include|env|file|line|column|asm)\b"
            r"|\buse\s+[^;]*\b(?:include(?:_bytes|_str)?|option_env|env|file|line|column|module_path|(?:global_)?asm)\b"
        ),
    ),
    (
        "std_io_or_sys",
        re.compile(
            r"\b(?:std|core)\s*::\s*(?:r#)?(?:time|fs|net|env|process|thread|os|ffi|io)\b"
            r"|\buse\s+(?:::)?(?:std|core)\s*::[^;]*\b(?:time|fs|net|env|process|thread|os|ffi|io)\b"
            r"|\buse\s+(?:::)?(?:std|core)(?:\s+as\b|\s*::\s*\{[^;]*\bself\s+as\b)"
        ),
    ),
    ("extern_abi", re.compile(r"\bextern\b")),
    ("inline_asm", re.compile(r"\b(?:global_)?asm\s*!")),
    ("macro_rules_def", re.compile(r"\bmacro_rules\s*!")),
)

DEFAULT_COMPILE_MAX_AS_BYTES = 6 * 1024 * 1024 * 1024  # 6 GiB virtual address ceiling
DEFAULT_COMPILE_MAX_FSIZE_BYTES = 64 * 1024 * 1024  # 64 MiB single-file output ceiling
DEFAULT_MAX_WASM_OUTPUT_BYTES = 262_144

_JSON_NUMBER_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$", re.ASCII)
_JSON_STR_SPECIAL_RE = re.compile(r'["\\\x00-\x1f]')
_CARGO_EXIT_1_PREFIX_RE = re.compile(rb"process didn't exit successfully:\s+`")
_CARGO_EXIT_1_SUFFIX_RE = re.compile(rb"^\s+\(exit status:\s*1\)\s*$")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
MAX_CARGO_JSON_DEPTH = 64


def _cmd_prefix_is_rustc(cmd_str: str) -> bool:
    cmd_str = cmd_str.strip()
    if not cmd_str:
        return False
    try:
        toks = shlex.split(cmd_str)
    except ValueError:
        toks = cmd_str.split()
    if not toks:
        return False
    exe_name = Path(toks[0].replace("\\", "/")).name.lower()
    return exe_name in ("rustc", "rustc.exe")


class _RustcExit1LineMatcher:
    """O(1)-memory streaming matcher for Cargo's `process didn't exit successfully: `<cmd>` (exit status: 1)`.

    Tracks prefix -> executable basename (`rustc`/`rustc.exe`) -> arbitrarily long command body ->
    closing backtick -> exact `(exit status: 1)` trailer across ANY chunk or buffer boundary.
    """

    __slots__ = ("state", "buf", "quote", "escape")

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        # 0=SEEK_PREFIX, 1=READ_EXE, 2=IN_CMD, 3=READ_SUFFIX, 4=FAIL
        self.state = 0
        self.buf = bytearray()
        self.quote = 0
        self.escape = False

    def feed(self, seg: bytes) -> None:
        if self.state == 4 or not seg:
            return
        idx = 0
        n = len(seg)
        while idx < n and self.state != 4:
            if self.state == 0:
                room = 4096 - len(self.buf)
                take = min(room, n - idx)
                if take > 0:
                    self.buf.extend(seg[idx : idx + take])
                    idx += take
                m = _CARGO_EXIT_1_PREFIX_RE.search(self.buf)
                if m is not None:
                    rem = bytes(self.buf[m.end() :])
                    self.buf.clear()
                    self.state = 1
                    if rem:
                        self.feed(rem)
                elif len(self.buf) >= 4096:
                    self.state = 4
            elif self.state == 1:
                b = seg[idx]
                idx += 1
                if not self.buf and b in (0x20, 0x09):
                    continue
                if self.quote:
                    self.buf.append(b)
                    if self.escape:
                        self.escape = False
                    elif b == 0x5C and self.quote == 0x22:
                        self.escape = True
                    elif b == self.quote:
                        self.quote = 0
                elif b in (0x22, 0x27) and not self.buf:
                    self.quote = b
                    self.buf.append(b)
                elif b == 0x60:  # closing backtick immediately after executable token
                    if _cmd_prefix_is_rustc(self.buf.decode("utf-8", errors="replace")):
                        self.buf.clear()
                        self.state = 3
                    else:
                        self.state = 4
                elif b in (0x20, 0x09):
                    if _cmd_prefix_is_rustc(self.buf.decode("utf-8", errors="replace")):
                        self.buf.clear()
                        self.state = 2
                    else:
                        self.state = 4
                else:
                    self.buf.append(b)
                if self.state == 1 and len(self.buf) > 4096:
                    self.state = 4
            elif self.state == 2:
                bt = seg.find(b"`", idx)
                if bt == -1:
                    return
                idx = bt + 1
                self.buf.clear()
                self.state = 3
            elif self.state == 3:
                rem = seg[idx:]
                idx = n
                room = 64 - len(self.buf)
                if room > 0:
                    self.buf.extend(rem[:room])
                if len(rem) > room:
                    self.state = 4

    def finish(self) -> bool:
        if self.state != 3:
            return False
        return _CARGO_EXIT_1_SUFFIX_RE.match(bytes(self.buf)) is not None


def _line_is_rustc_exit_1(line_bytes: bytes) -> bool:
    """Return True ONLY when a Cargo stderr line names `rustc` itself as the failed executable with exit status 1."""
    matcher = _RustcExit1LineMatcher()
    matcher.feed(line_bytes.rstrip(b"\r\n"))
    return matcher.finish()

_RUSTC_VERSION_CACHE: dict[str, str] = {}


def _get_rustc_version(cargo_bin: str) -> str:
    if cargo_bin in _RUSTC_VERSION_CACHE:
        return _RUSTC_VERSION_CACHE[cargo_bin]
    rustc_bin = str(Path(cargo_bin).parent / "rustc")
    try:
        out = subprocess.check_output([rustc_bin, "--version"], text=True, timeout=10).strip()
    except Exception as exc:
        raise SandboxInfraError(f"rustc_version_unavailable:{exc}") from exc
    if not out:
        raise SandboxInfraError("rustc_version_empty")
    _RUSTC_VERSION_CACHE[cargo_bin] = out
    return out


class SandboxSecurityError(ValueError):
    """Raised when a miner patch violates allowlist or static safety rules."""


class SandboxBuildError(RuntimeError):
    """Raised when deterministic candidate cargo compilation fails or times out."""


class SandboxInfraError(SandboxBuildError):
    """Raised on validator-local compiler/worker infrastructure outages; must NOT penalize miners.

    Typed flags (`canary_eligible`, `streams_complete`) prevent brittle string parsing in validator
    strike adjudication: incomplete stream reads, launch errors, and cleanup failures are NEVER
    canary- or strike-eligible.
    """

    def __init__(self, message: str, *, canary_eligible: bool = False, streams_complete: bool = True) -> None:
        super().__init__(message)
        self.canary_eligible = bool(canary_eligible)
        self.streams_complete = bool(streams_complete)


def extract_kernel_from_payload(payload_bytes: bytes, base_kernel: bytes | None = None) -> bytes:
    """Accept raw src/kernel.rs or a strict single-file unified diff targeting src/kernel.rs."""
    text = payload_bytes.decode("utf-8")
    if text.startswith("diff --git ") or text.startswith("--- "):
        touched_files: set[str] = set()
        for line in text.splitlines():
            if line.startswith("+++ ") or line.startswith("--- "):
                path = line[4:].strip().split("\t")[0]
                if path in ("/dev/null", ""):
                    continue
                if path.startswith("a/") or path.startswith("b/"):
                    path = path[2:]
                touched_files.add(path)
        if touched_files != {"src/kernel.rs"}:
            raise SandboxSecurityError(f"disallowed_diff_targets:{sorted(touched_files)}")
        if base_kernel is None:
            raise SandboxSecurityError("diff_requires_base_kernel")
        return apply_unified_diff_single_file(base_kernel.decode("utf-8"), text).encode("utf-8")
    return payload_bytes


def apply_unified_diff_single_file(base_text: str, diff_text: str) -> str:
    """Apply a unified diff to a single file deterministically in pure Python."""
    base_lines = base_text.splitlines(keepends=True)
    out_lines: list[str] = []
    idx = 0
    lines = diff_text.splitlines(keepends=True)
    i = 0
    while i < len(lines) and not lines[i].startswith("@@ "):
        i += 1
    if i >= len(lines):
        raise SandboxSecurityError("invalid_unified_diff_no_hunks")

    hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    while i < len(lines):
        m = hunk_re.match(lines[i])
        if not m:
            i += 1
            continue
        old_start = max(0, int(m.group(1)) - 1)
        out_lines.extend(base_lines[idx:old_start])
        idx = old_start
        i += 1
        while i < len(lines) and not lines[i].startswith("@@ "):
            hline = lines[i]
            if hline.startswith("+"):
                out_lines.append(hline[1:])
            elif hline.startswith("-"):
                if idx >= len(base_lines) or base_lines[idx] != hline[1:]:
                    raise SandboxSecurityError("diff_context_mismatch_del")
                idx += 1
            elif hline.startswith(" "):
                if idx >= len(base_lines) or base_lines[idx] != hline[1:]:
                    raise SandboxSecurityError("diff_context_mismatch_ctx")
                out_lines.append(base_lines[idx])
                idx += 1
            elif hline.startswith("\\"):
                pass
            else:
                raise SandboxSecurityError("malformed_hunk_line")
            i += 1
    out_lines.extend(base_lines[idx:])
    return "".join(out_lines)


def _rust_tokens(source: str) -> Iterator[str]:
    """Read identifiers and punctuation from the masked source."""
    i = 0
    while i < len(source):
        if source[i].isspace():
            i += 1
            continue
        if source.startswith("::", i):
            end = i + 2
        else:
            end = _consume_rust_raw_ident(source, i) or _consume_rust_identifier(source, i)
            if end == i:
                end += 1
        yield source[i:end]
        i = end


_PROHIBITED_ATTRS = frozenset({
    "no_mangle", "export_name", "link", "link_section", "path", "cfg_attr",
    "recursion_limit", "global_allocator",
})


def _check_mod_and_attr_tokens(tokens: list[str]) -> None:
    """Reject external mod declarations and prohibited attributes by token."""
    n = len(tokens)
    for idx, tok in enumerate(tokens):
        if tok == "mod" and idx + 2 < n and tokens[idx + 2] == ";":
            if tokens[idx + 1].removeprefix("r#").isidentifier():
                raise SandboxSecurityError("banned_construct:external_mod")
        if tok != "#":
            continue
        j = idx + 1
        if j < n and tokens[j] == "!":
            j += 1
        if j >= n or tokens[j] != "[":
            continue
        j += 1
        if j < n and tokens[j] == "::":
            j += 1
        while j < n:
            segment = tokens[j].removeprefix("r#")
            if segment in _PROHIBITED_ATTRS:
                raise SandboxSecurityError("banned_construct:export_attr")
            if not segment.isidentifier() or j + 1 >= n or tokens[j + 1] != "::":
                break
            j += 2


def validate_kernel_source(kernel_bytes: bytes, max_patch_bytes: int = 32_768) -> None:
    """Check source tokens outside comments and literals before invoking cargo.

    Note: Defense-in-depth static filter (not a full Rust AST parser). Production
    permissionless validators should additionally isolate compilation inside a
    networkless, read-only container worker (see Dockerfile.compile-worker).
    """
    if len(kernel_bytes) == 0:
        raise SandboxSecurityError("empty_kernel")
    if len(kernel_bytes) > max_patch_bytes:
        raise SandboxSecurityError(f"patch_too_large:{len(kernel_bytes)}>{max_patch_bytes}")
    try:
        kernel_text = kernel_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxSecurityError("non_utf8_kernel") from exc

    # Kernel modules cannot contain script headers. Check before removing
    # comments so a header cannot alter where a Rust comment begins.
    first_line = kernel_text.partition("\n")[0].removeprefix("\ufeff")
    if first_line.startswith("#!") and not first_line[2:].lstrip(" \t").startswith("["):
        raise SandboxSecurityError("script_shebang")

    # Scan the same lexical stream in both checks. Keep the canonical source
    # used for scoring and compilation unchanged.
    stripped = strip_rust_comments(kernel_bytes, mask_literals=True)
    # Rust Pattern_White_Space includes two marks outside Python's \s.
    stripped = stripped.replace("\u200e", " ").replace("\u200f", " ")
    # A use-tree is delimited by its terminating semicolon, independent of
    # whitespace, nesting, leading ::, and raw identifiers. Inspect identifiers
    # conservatively even in malformed trees. Never allow a wildcard macro import.
    forbidden_imports = {
        "include", "include_bytes", "include_str", "option_env", "env", "file",
        "line", "column", "module_path", "asm", "global_asm", "concat_bytes", "*",
    }
    system_roots = {"std", "core"}
    system_children = {"time", "fs", "net", "env", "process", "thread", "os", "ffi", "io"}
    tokens = list(_rust_tokens(stripped))
    in_use = False
    # Depth below std/core, or None outside a standard library subtree.
    system_depth: int | None = None
    parents: list[int | None] = []
    for idx, name in enumerate(tokens):
        if name == ";":
            in_use = False
        elif name == "use":
            # Precise capture bounds (`+ use<'a>`) do not introduce imports.
            in_use = idx + 1 < len(tokens) and tokens[idx + 1] != "<"
            system_depth = None
            parents.clear()
        elif in_use:
            if name == "{":
                parents.append(system_depth)
            elif name == "}":
                system_depth = parents.pop() if parents else None
            elif name == ",":
                system_depth = parents[-1] if parents else None
            elif name == "as":
                if system_depth == 0:
                    raise SandboxSecurityError("banned_construct:std_io_or_sys")
            elif name != "::":
                bare = name.removeprefix("r#")
                if bare in forbidden_imports:
                    raise SandboxSecurityError("banned_construct:host_macro_path_or_import")
                if bare in system_roots:
                    system_depth = 0
                elif system_depth is not None:
                    if bare in system_children:
                        raise SandboxSecurityError("banned_construct:std_io_or_sys")
                    if bare != "self":
                        system_depth += 1
    _check_mod_and_attr_tokens(tokens)
    for label, pattern in BANNED_KERNEL_PATTERNS:
        if pattern.search(stripped):
            raise SandboxSecurityError(f"banned_construct:{label}")


def _find_cargo() -> str:
    cargo = shutil.which("cargo")
    if cargo:
        return cargo
    candidate = Path.home() / ".cargo" / "bin" / "cargo"
    if candidate.exists():
        return str(candidate)
    raise SandboxInfraError("cargo_not_found")


def _extract_crate_name(cargo_toml: Path) -> str:
    text = cargo_toml.read_text(encoding="utf-8")
    m = re.search(r'^name\s*=\s*"([^"]+)"', text, flags=re.M)
    if not m:
        raise SandboxBuildError("missing_package_name_in_cargo_toml")
    return m.group(1).replace("-", "_")


def compile_kernel_to_wasm(
    template_dir: Path,
    kernel_bytes: bytes,
    max_patch_bytes: int = 32_768,
    max_wasm_bytes: int = DEFAULT_MAX_WASM_OUTPUT_BYTES,
    timeout_sec: int = 60,
    cache_dir: Path | None = None,
    *,
    build_wrapper: str | None = None,
    allow_host_fallback: bool = True,
) -> bytes:
    """Compile validated src/kernel.rs inside an isolated temp crate to wasm32-wasip1.

    Uses --remap-path-prefix so identical source compiled from distinct host directories
    produces bit-identical WASM output; enforces output size caps before reading/caching,
    drains stderr into a bounded 64 KiB memory buffer (never unbounded disk/RAM growth),
    publishes cache artifacts via atomic rename, and terminates the compiler process group
    (and any launched container using identical runtime/env) on timeout.
    """
    validate_kernel_source(kernel_bytes, max_patch_bytes=max_patch_bytes)

    crate_lib_name = _extract_crate_name(template_dir / "Cargo.toml")
    wrapper = (
        build_wrapper.strip()
        if build_wrapper is not None
        else os.environ.get("CYCLETITHE_BUILD_WRAPPER", "").strip()
    )
    if not wrapper and not allow_host_fallback:
        raise SandboxInfraError("isolated_worker_required_no_host_fallback")
    cargo_bin = _find_cargo() if not wrapper else "cargo"
    worker_id = f"wrapper:{wrapper}" if wrapper else f"host:{_get_rustc_version(cargo_bin)}"

    cache_path: Path | None = None
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        key_h = hashlib.blake2b(digest_size=24)
        key_h.update(b"ct-wasm-v3|")
        key_h.update(worker_id.encode("utf-8"))
        key_h.update(b"|")
        key_h.update((template_dir / "Cargo.toml").read_bytes())
        key_h.update((template_dir / "src" / "lib.rs").read_bytes())
        if (template_dir / "Cargo.lock").exists():
            key_h.update((template_dir / "Cargo.lock").read_bytes())
        key_h.update(kernel_bytes)
        cache_path = cache_dir / f"{crate_lib_name}_{key_h.hexdigest()}.wasm"
        if cache_path.exists():
            if cache_path.stat().st_size > max_wasm_bytes:
                raise SandboxBuildError(f"cached_wasm_too_large:{cache_path.stat().st_size}>{max_wasm_bytes}")
            return cache_path.read_bytes()

    with tempfile.TemporaryDirectory(prefix="cycletithe_build_", ignore_cleanup_errors=True) as tmp:
        tmp_home = Path(tmp) / "empty_home"
        tmp_home.mkdir()
        work = Path(tmp) / "crate"
        shutil.copytree(
            template_dir,
            work,
            ignore=shutil.ignore_patterns("target", ".git", "__pycache__", "miners"),
        )
        (work / "src" / "kernel.rs").write_bytes(kernel_bytes)
        if wrapper:
            os.chmod(tmp, 0o755)
            os.chmod(work, 0o777)

        rustup_home = os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))
        cargo_home = os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))
        remap_flags = (
            f"--remap-path-prefix={work}=/build/crate "
            f"--remap-path-prefix={cargo_home}=/cargo "
            f"--remap-path-prefix={rustup_home}=/rustup"
        )
        host_cargo_dir = str(Path(cargo_bin).parent) if not wrapper else str(Path.home() / ".cargo" / "bin")
        clean_env = {
            "PATH": f"{host_cargo_dir}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(tmp_home),
            "RUSTUP_HOME": rustup_home,
            "CARGO_HOME": cargo_home,
            "RUSTFLAGS": remap_flags,
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1",
            "CARGO_PROFILE_RELEASE_LTO": "true",
            "CARGO_NET_OFFLINE": "true",
            "CYCLETITHE_BUILD_DIR": str(work),
        }

        def _limit_compile_resources() -> None:
            os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU, (timeout_sec, timeout_sec))
            resource.setrlimit(resource.RLIMIT_FSIZE, (DEFAULT_COMPILE_MAX_FSIZE_BYTES, DEFAULT_COMPILE_MAX_FSIZE_BYTES))
            try:
                soft_as, hard_as = resource.getrlimit(resource.RLIMIT_AS)
                cap = DEFAULT_COMPILE_MAX_AS_BYTES
                if hard_as != resource.RLIM_INFINITY:
                    cap = min(cap, hard_as)
                if soft_as == resource.RLIM_INFINITY or soft_as > cap:
                    resource.setrlimit(resource.RLIMIT_AS, (cap, cap if hard_as == resource.RLIM_INFINITY else hard_as))
            except (ValueError, OSError):
                pass

        cargo_args = ["build", "--lib", "--target", "wasm32-wasip1", "--release", "--offline", "--message-format=json"]
        if (work / "Cargo.lock").exists():
            cargo_args.append("--locked")
        worker_container_name: str | None = None
        container_runtime_exe: str | None = None
        if wrapper:
            # Sandbox owns container naming so timeout cleanup always terminates the exact launched container.
            raw_tokens = shlex.split(wrapper)
            if any(t == "--name" or t.startswith("--name=") for t in raw_tokens):
                raise SandboxInfraError("wrapper_must_not_specify_container_name")
            worker_container_name = f"ct-build-{os.getpid()}-{os.urandom(4).hex()}"
            clean_env["CYCLETITHE_CONTAINER_NAME"] = worker_container_name
            clean_env["CYCLETITHE_COMPILE_TIMEOUT_SEC"] = str(int(timeout_sec))
            wrap_tokens = [
                tok.replace("{BUILD_DIR}", str(work))
                .replace("{CONTAINER_NAME}", worker_container_name)
                .replace("{TIMEOUT_SEC}", str(int(timeout_sec)))
                for tok in raw_tokens
            ]
            if (
                len(wrap_tokens) >= 2
                and Path(wrap_tokens[0]).name in ("docker", "podman")
                and wrap_tokens[1] == "run"
            ):
                container_runtime_exe = wrap_tokens[0]
                wrap_tokens = wrap_tokens[:2] + ["--name", worker_container_name] + wrap_tokens[2:]
                # Propagate container daemon endpoint consistently to BOTH launch and rm -f cleanup
                for env_k in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "CONTAINER_HOST", "XDG_RUNTIME_DIR"):
                    if env_k in os.environ:
                        clean_env[env_k] = os.environ[env_k]
            cmd = wrap_tokens + ["cargo", *cargo_args]
        else:
            cmd = [cargo_bin, *cargo_args]

        # Apply OS rlimits to host builds; for container runtimes only isolate process group so the
        # container runtime enforces its own --memory/--cpus/--pids-limit cleanly.
        preexec = (lambda: os.setsid()) if container_runtime_exe else _limit_compile_resources
        stderr_buf = bytearray()
        stderr_meta: dict[str, Any] = {
            "fatal_infra": False,
            "saw_could_not_compile": False,
            "saw_rustc_exit_1": False,
            "eof": False,
        }
        structured_err: dict[str, Any] = {
            "found": False,
            "infra_ice": False,
            "build_finished_false": False,
            "malformed_record": False,
            "eof": False,
            "summary": "",
        }
        _fatal_markers = (
            b"error: internal compiler error",
            b"the compiler unexpectedly panicked",
            b"query stack during panic",
            b"sigkill",
            b"sigxcpu",
            b"sigsegv",
            b"sigbus",
            b"sigabrt",
        )

        def _drain_stderr_bounded(pipe: Any) -> None:
            """Drain COMPLETE stderr to EOF while scanning every byte for fatal infra/ICE/signal
            markers and process-specific `rustc (exit status: 1)` lines, storing at most 64 KiB
            for local diagnostics.
            """
            if pipe is None:
                stderr_meta["eof"] = True
                return
            tail_overlap = b""
            line_matcher = _RustcExit1LineMatcher()
            try:
                while True:
                    chunk = pipe.read(4096)
                    if not chunk:
                        if not stderr_meta["saw_rustc_exit_1"] and line_matcher.finish():
                            stderr_meta["saw_rustc_exit_1"] = True
                        stderr_meta["eof"] = True
                        break
                    rem = 65_536 - len(stderr_buf)
                    if rem > 0:
                        stderr_buf.extend(chunk[:rem])
                    scan_block = (tail_overlap + chunk).lower()
                    if not stderr_meta["fatal_infra"] and any(tok in scan_block for tok in _fatal_markers):
                        stderr_meta["fatal_infra"] = True
                    if not stderr_meta["saw_could_not_compile"] and b"error: could not compile" in scan_block:
                        stderr_meta["saw_could_not_compile"] = True
                    # Stream every stderr line through O(1)-memory `_RustcExit1LineMatcher` so
                    # executable basename `rustc` + closing backtick + `(exit status: 1)` match across ANY line length!
                    if not stderr_meta["saw_rustc_exit_1"]:
                        pos = 0
                        while pos < len(chunk):
                            nl = chunk.find(b"\n", pos)
                            seg = chunk[pos:] if nl == -1 else chunk[pos:nl]
                            line_matcher.feed(seg.rstrip(b"\r") if nl != -1 else seg)
                            if nl != -1:
                                if line_matcher.finish():
                                    stderr_meta["saw_rustc_exit_1"] = True
                                    break
                                line_matcher.reset()
                                pos = nl + 1
                            else:
                                break
                    tail_overlap = chunk[-256:]
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass

        def _scan_cargo_json_stdout(pipe: Any) -> None:
            """Drain the COMPLETE Cargo `--message-format=json` stream with bounded O(1) memory,
            using ONE uniform field-aware streaming JSON classifier across ALL record sizes.

            Only `reason`, `message.level`, `message.message`, `message.code.code`, and
            `message.spans[*].file_name` are ever inspected; `rendered`, `text`, and deeply
            nested fields are skipped in O(1) memory at ANY line length (preventing `rendered`
            spoofing even on >1 MiB or truncated/malformed JSON diagnostics).
            """
            if pipe is None:
                structured_err["eof"] = True
                return

            def _decode_json_str(raw_s: str) -> tuple[bool, str]:
                try:
                    return True, str(json.loads('"' + raw_s + '"'))
                except Exception:
                    return False, ""

            def _stream_parse_one_line() -> bool:
                """Read and strictly validate one line from `pipe` per RFC 8259; returns False at EOF."""
                line_started = False
                is_json_line = False
                non_json_buf: list[str] = []
                non_json_len = 0
                utf8_dec = codecs.getincrementaldecoder("utf-8")(errors="strict")

                # Streaming strict JSON state (active iff first non-WS char is '{')
                stack: list[list[Any]] = []  # ["{", state, cur_key] or ["[", state]
                valid_json = True
                closed_root = False
                in_str = False
                str_escape = False
                str_uhex_rem = 0
                str_is_key = False
                str_target: str | None = None
                str_cap = 0
                str_buf: list[str] = []
                str_len = 0
                str_trunc = False
                in_prim = False
                prim_buf: list[str] = []

                fields: dict[str, Any] = {
                    "reason": None,
                    "success": None,
                    "level": "",
                    "message": "",
                    "code": "",
                }
                has_cand_span = False

                def _validate_prim_token() -> bool:
                    tok = "".join(prim_buf)
                    prim_buf.clear()
                    if tok in ("true", "false", "null"):
                        if len(stack) == 1 and stack[0][0] == "{" and stack[0][2] == "success":
                            fields["success"] = (tok == "true") if tok != "null" else None
                        return True
                    return _JSON_NUMBER_RE.fullmatch(tok) is not None

                def _resolve_target() -> tuple[str | None, int]:
                    # Determine if current value slot matches one of our 5 inspected paths
                    path: list[str] = []
                    for frame in stack:
                        if frame[0] == "{":
                            k = frame[2]
                            if k is None:
                                return None, 0
                            path.append(k)
                        else:
                            path.append("[]")
                    pt = tuple(path)
                    if pt == ("reason",):
                        return "reason", 128
                    if pt == ("message", "level"):
                        return "level", 128
                    if pt == ("message", "message"):
                        return "message", 4096
                    if pt == ("message", "code", "code"):
                        return "code", 128
                    if pt == ("message", "spans", "[]", "file_name"):
                        return "span_file", 512
                    return None, 0

                def _finish_value() -> None:
                    if not stack:
                        return
                    top = stack[-1]
                    if top[0] == "{":
                        top[1] = "comma_or_end"
                        top[2] = None
                    else:
                        top[1] = "comma_or_end"

                def _append_str_raw(piece: str) -> None:
                    nonlocal str_len, str_trunc
                    if not piece or str_cap <= 0 or str_trunc:
                        return
                    if str_len + len(piece) <= str_cap:
                        str_buf.append(piece)
                        str_len += len(piece)
                    else:
                        # Stop cleanly before adding a partial escape sequence; keep validating remaining bytes!
                        str_trunc = True

                while True:
                    raw_chunk = pipe.readline(65_536)
                    if not raw_chunk:
                        if is_json_line and valid_json:
                            try:
                                tail_txt = utf8_dec.decode(b"", final=True)
                                if tail_txt:
                                    valid_json = False
                            except UnicodeDecodeError:
                                valid_json = False
                        break
                    line_started = True
                    eol = raw_chunk.endswith(b"\n")

                    if not is_json_line and non_json_len == 0:
                        # Peek first non-WS byte to decide strict JSON vs non-JSON panic line
                        stripped_lead = raw_chunk.lstrip(b" \t\r\n")
                        if not stripped_lead:
                            if eol:
                                break
                            continue
                        if stripped_lead.startswith(b"{"):
                            is_json_line = True
                        else:
                            txt_non = raw_chunk.decode("utf-8", errors="replace").lstrip(" \t\r\n")
                            take = txt_non[: max(0, 4096 - non_json_len)]
                            non_json_buf.append(take)
                            non_json_len += len(take)
                            if eol:
                                break
                            continue
                    elif not is_json_line:
                        if non_json_len < 4096:
                            txt_non = raw_chunk.decode("utf-8", errors="replace")
                            take = txt_non[: 4096 - non_json_len]
                            non_json_buf.append(take)
                            non_json_len += len(take)
                        if eol:
                            break
                        continue

                    if not valid_json:
                        if eol:
                            break
                        continue

                    try:
                        text = utf8_dec.decode(raw_chunk, final=eol)
                    except UnicodeDecodeError:
                        valid_json = False
                        if eol:
                            break
                        continue

                    n = len(text)
                    i = 0
                    while i < n and valid_json:
                        if in_str:
                            # ONE unified strict RFC-8259 string scanner for BOTH captured AND discarded strings:
                            # validates every escape (`\" \\ \/ \b \f \n \r \t \uXXXX`) and rejects control chars `< 0x20`.
                            if str_uhex_rem > 0:
                                ch = text[i]
                                if ch not in _HEX_DIGITS:
                                    valid_json = False
                                    break
                                if not str_trunc and str_cap > 0:
                                    str_buf.append(ch)
                                    str_len += 1
                                str_uhex_rem -= 1
                                i += 1
                                continue
                            if str_escape:
                                ch = text[i]
                                if ch in '"\\/bfnrt':
                                    if not str_trunc and str_cap > 0:
                                        if str_len + 2 <= str_cap:
                                            str_buf.append("\\" + ch)
                                            str_len += 2
                                        else:
                                            str_trunc = True
                                    str_escape = False
                                    i += 1
                                    continue
                                if ch == "u":
                                    if not str_trunc and str_cap > 0:
                                        if str_len + 6 <= str_cap:
                                            str_buf.append("\\u")
                                            str_len += 2
                                        else:
                                            str_trunc = True
                                    str_escape = False
                                    str_uhex_rem = 4
                                    i += 1
                                    continue
                                valid_json = False
                                break

                            m = _JSON_STR_SPECIAL_RE.search(text, i)
                            if m is None:
                                _append_str_raw(text[i:])
                                i = n
                                break
                            pos = m.start()
                            if pos > i:
                                _append_str_raw(text[i:pos])
                            ch = text[pos]
                            if ord(ch) < 0x20:
                                valid_json = False
                                break
                            if ch == "\\":
                                str_escape = True
                                i = pos + 1
                                continue
                            # ch == '"' -> cleanly closed string!
                            in_str = False
                            i = pos + 1
                            if str_is_key:
                                if str_cap > 0:
                                    ok_dec, decoded = _decode_json_str("".join(str_buf))
                                    str_buf.clear()
                                    if not ok_dec:
                                        valid_json = False
                                        break
                                    if stack and stack[-1][0] == "{":
                                        stack[-1][2] = decoded if not str_trunc else None
                                        stack[-1][1] = "colon"
                                else:
                                    if stack and stack[-1][0] == "{":
                                        stack[-1][2] = None
                                        stack[-1][1] = "colon"
                            else:
                                if str_target is not None:
                                    ok_dec, decoded = _decode_json_str("".join(str_buf))
                                    str_buf.clear()
                                    if not ok_dec:
                                        valid_json = False
                                        break
                                    if str_target == "reason":
                                        fields["reason"] = decoded
                                    elif str_target == "level":
                                        fields["level"] = decoded
                                    elif str_target == "message":
                                        fields["message"] = decoded
                                    elif str_target == "code":
                                        fields["code"] = decoded
                                    elif str_target == "span_file":
                                        if decoded.replace("\\", "/").endswith(("src/kernel.rs", "src/lib.rs")):
                                            has_cand_span = True
                                _finish_value()
                            str_target = None
                            str_is_key = False
                            continue

                        if in_prim:
                            ch = text[i]
                            if ch in " \t\r\n,}]":
                                in_prim = False
                                if not _validate_prim_token():
                                    valid_json = False
                                    break
                                _finish_value()
                                continue
                            if len(prim_buf) >= 64:
                                valid_json = False
                                break
                            prim_buf.append(ch)
                            i += 1
                            continue

                        ch = text[i]
                        if ch in " \t\r\n":
                            i += 1
                            continue

                        if closed_root:
                            valid_json = False
                            break

                        if not stack:
                            if ch == "{":
                                stack.append(["{", "key_or_end", None])
                                i += 1
                                continue
                            valid_json = False
                            break

                        top = stack[-1]
                        if top[0] == "{":
                            st = top[1]
                            if st in ("key_or_end", "key_required"):
                                if ch == "}" and st == "key_or_end":
                                    stack.pop()
                                    i += 1
                                    if not stack:
                                        closed_root = True
                                    else:
                                        _finish_value()
                                elif ch == '"':
                                    in_str = True
                                    str_escape = False
                                    str_uhex_rem = 0
                                    str_is_key = True
                                    str_target = None
                                    str_cap = 64 if len(stack) <= 5 else 0
                                    str_buf.clear()
                                    str_len = 0
                                    str_trunc = False
                                    i += 1
                                else:
                                    valid_json = False
                                    break
                            elif st == "colon":
                                if ch == ":":
                                    top[1] = "val"
                                    i += 1
                                else:
                                    valid_json = False
                                    break
                            elif st == "val":
                                if ch == '"':
                                    in_str = True
                                    str_escape = False
                                    str_uhex_rem = 0
                                    str_is_key = False
                                    str_target, str_cap = _resolve_target()
                                    str_buf.clear()
                                    str_len = 0
                                    str_trunc = False
                                    i += 1
                                elif ch == "{":
                                    if len(stack) >= MAX_CARGO_JSON_DEPTH:
                                        valid_json = False
                                        break
                                    stack.append(["{", "key_or_end", None])
                                    i += 1
                                elif ch == "[":
                                    if len(stack) >= MAX_CARGO_JSON_DEPTH:
                                        valid_json = False
                                        break
                                    stack.append(["[", "val_or_end"])
                                    i += 1
                                elif ch in "-0123456789tfn":
                                    in_prim = True
                                    prim_buf = [ch]
                                    i += 1
                                else:
                                    valid_json = False
                                    break
                            elif st == "comma_or_end":
                                if ch == ",":
                                    top[1] = "key_required"
                                    top[2] = None
                                    i += 1
                                elif ch == "}":
                                    stack.pop()
                                    i += 1
                                    if not stack:
                                        closed_root = True
                                    else:
                                        _finish_value()
                                else:
                                    valid_json = False
                                    break
                        else:  # '['
                            st = top[1]
                            if st in ("val_or_end", "val_required"):
                                if ch == "]" and st == "val_or_end":
                                    stack.pop()
                                    i += 1
                                    _finish_value()
                                elif ch == '"':
                                    in_str = True
                                    str_escape = False
                                    str_uhex_rem = 0
                                    str_is_key = False
                                    str_target, str_cap = _resolve_target()
                                    str_buf.clear()
                                    str_len = 0
                                    str_trunc = False
                                    i += 1
                                elif ch == "{":
                                    if len(stack) >= MAX_CARGO_JSON_DEPTH:
                                        valid_json = False
                                        break
                                    stack.append(["{", "key_or_end", None])
                                    i += 1
                                elif ch == "[":
                                    if len(stack) >= MAX_CARGO_JSON_DEPTH:
                                        valid_json = False
                                        break
                                    stack.append(["[", "val_or_end"])
                                    i += 1
                                elif ch in "-0123456789tfn":
                                    in_prim = True
                                    prim_buf = [ch]
                                    i += 1
                                else:
                                    valid_json = False
                                    break
                            elif st == "comma_or_end":
                                if ch == ",":
                                    top[1] = "val_required"
                                    i += 1
                                elif ch == "]":
                                    stack.pop()
                                    i += 1
                                    _finish_value()
                                else:
                                    valid_json = False
                                    break

                    if eol:
                        break

                if not line_started:
                    return False

                if not is_json_line:
                    # Strictly non-JSON stdout: recognize rustc panic lines as ICE; ANY other
                    # unexpected nonblank non-JSON stdout marks `malformed_record=True` so ambiguous
                    # worker output NEVER triggers candidate faults or compile strikes!
                    low_raw = "".join(non_json_buf).strip().lower()
                    if not low_raw:
                        return True
                    if (
                        "thread 'rustc' panicked at" in low_raw
                        or "the compiler unexpectedly panicked" in low_raw
                        or "query stack during panic" in low_raw
                        or low_raw.startswith("error: internal compiler error")
                        or low_raw.startswith("internal compiler error:")
                    ):
                        structured_err["infra_ice"] = True
                    else:
                        structured_err["malformed_record"] = True
                    return True

                if in_prim:
                    in_prim = False
                    if not _validate_prim_token():
                        valid_json = False
                if in_str or str_escape or str_uhex_rem > 0 or stack or not closed_root:
                    valid_json = False

                # Require a strictly valid complete JSON record BEFORE attributing ANY structured
                # diagnostic (either ICE or candidate fault); record `malformed_record` at stream level
                # so a damaged diagnostic stream followed by a valid trailer NEVER enters strike attribution!
                if not valid_json:
                    structured_err["malformed_record"] = True
                    return True

                reason = fields["reason"]
                if reason == "build-finished":
                    if fields["success"] is False:
                        structured_err["build_finished_false"] = True
                    return True
                if reason != "compiler-message":
                    return True

                msg_text = str(fields["message"] or "")
                low_msg = msg_text.lower()
                msg_level = str(fields["level"] or "").lower()
                # Classify ICE ONLY from rustc diagnostic `level` or non-candidate-span `message.message`
                # (NEVER from `rendered`, and guarding user `compile_error!(...)` spans against ICE spoofing).
                if (
                    msg_level == "error: internal compiler error"
                    or (
                        not has_cand_span
                        and (
                            "the compiler unexpectedly panicked" in low_msg
                            or "query stack during panic" in low_msg
                            or low_msg.startswith("internal compiler error")
                            or "error: internal compiler error" in low_msg
                        )
                    )
                ):
                    structured_err["infra_ice"] = True
                    return True

                # Classify span-backed error diagnostics structurally (NEVER suppressing by message wording,
                # since rustc's `"aborting due to N previous errors"` summary line carries empty `spans: []`!).
                if msg_level == "error" and has_cand_span and not structured_err["found"]:
                    code_str = str(fields["code"] or "")
                    structured_err["found"] = True
                    structured_err["summary"] = f"{code_str}:{msg_text[:200]}" if code_str else msg_text[:200]
                return True

            try:
                while _stream_parse_one_line():
                    pass
                structured_err["eof"] = True
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=work,
                env=clean_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=preexec,
            )
            stdout_t = threading.Thread(target=_scan_cargo_json_stdout, args=(getattr(proc, "stdout", None),), daemon=True)
            drain_t = threading.Thread(target=_drain_stderr_bounded, args=(getattr(proc, "stderr", None),), daemon=True)
            stdout_t.start()
            drain_t.start()
            try:
                proc.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                cleanup_err = ""
                try:
                    if container_runtime_exe and worker_container_name:
                        try:
                            rm_res = subprocess.run(
                                [container_runtime_exe, "rm", "-f", worker_container_name],
                                env=clean_env,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=10,
                            )
                            if rm_res.returncode != 0:
                                cleanup_err = f":cleanup_failed:{rm_res.returncode}"
                        except Exception as rm_exc:
                            cleanup_err = f":cleanup_error:{rm_exc}"
                finally:
                    proc.wait()
                    stdout_t.join(timeout=2.0)
                    drain_t.join(timeout=2.0)
                timeout_streams_complete = (
                    not stdout_t.is_alive()
                    and not drain_t.is_alive()
                    and bool(structured_err["eof"])
                    and bool(stderr_meta["eof"])
                )
                incomplete_tag = "" if timeout_streams_complete else ":incomplete_stream"
                # Wall-clock deadlines are host-speed-dependent and never prove candidate fault:
                # canary_eligible ONLY when cleanup succeeded AND both streams reached clean EOF.
                raise SandboxInfraError(
                    f"cargo_timeout{cleanup_err}{incomplete_tag}",
                    canary_eligible=(not cleanup_err and timeout_streams_complete),
                    streams_complete=timeout_streams_complete,
                ) from exc
            stdout_t.join(timeout=5.0)
            drain_t.join(timeout=5.0)
            stderr_txt = stderr_buf.decode("utf-8", errors="replace")
        except SandboxBuildError:
            raise
        except subprocess.TimeoutExpired as exc:
            raise SandboxInfraError("cargo_timeout", canary_eligible=False, streams_complete=False) from exc
        except Exception as exc:
            raise SandboxInfraError(f"cargo_exec_error:{exc}", canary_eligible=False, streams_complete=False) from exc

        streams_complete = (
            not stdout_t.is_alive()
            and not drain_t.is_alive()
            and bool(structured_err["eof"])
            and bool(stderr_meta["eof"])
        )
        if proc.returncode != 0:
            # Explicit wrapper/runtime launch failures (Docker/Podman 125/126/127) are pure infra
            # failures and NEVER strike-eligible candidate faults.
            if wrapper and proc.returncode in (125, 126, 127):
                raise SandboxInfraError(
                    f"worker_launch_failed:rc={proc.returncode}:{(stderr_txt or '')[-300:]}",
                    canary_eligible=False,
                    streams_complete=streams_complete,
                )
            # Require BOTH reader threads to finish draining to EOF before attributing candidate fault!
            if not streams_complete:
                prefix = "worker_runtime_failed" if wrapper else "cargo_infra_failed"
                raise SandboxInfraError(
                    f"{prefix}:incomplete_stream:rc={proc.returncode}:{(stderr_txt or '')[-300:]}",
                    canary_eligible=False,
                    streams_complete=False,
                )
            # Infrastructure / ICE / killed-child evidence anywhere in stdout or full stderr ALWAYS
            # takes precedence over candidate error lines even in mixed diagnostic streams.
            if structured_err["infra_ice"] or stderr_meta["fatal_infra"]:
                prefix = "worker_runtime_failed" if wrapper else "cargo_infra_failed"
                raise SandboxInfraError(
                    f"{prefix}:ice_or_signal:rc={proc.returncode}:{(stderr_txt or '')[-300:]}",
                    canary_eligible=True,
                    streams_complete=True,
                )
            if proc.returncode == 101 and structured_err["found"] and not structured_err["malformed_record"]:
                diag = structured_err["summary"] or (stderr_txt or "")[-600:]
                raise SandboxBuildError(f"cargo_failed:{diag}")
            # If Cargo itself emitted strictly valid `{"reason":"build-finished","success":false}`
            # and stderr confirms `rustc` exited cleanly with status 1 (no signal/ICE), but Cargo
            # suppressed the JSON diagnostic (e.g. `compile_error!("aborting due to ...")`), route
            # through the reference-kernel canary so broken hosts fail safely while adversarial
            # submissions converge via 2-strike `compile_budget_exceeded` without halting settlement!
            if (
                proc.returncode == 101
                and not structured_err["malformed_record"]
                and structured_err["build_finished_false"]
                and stderr_meta["saw_could_not_compile"]
                and stderr_meta["saw_rustc_exit_1"]
            ):
                prefix = "worker_runtime_failed" if wrapper else "cargo_infra_failed"
                raise SandboxInfraError(
                    f"{prefix}:rustc_exit_no_diag:rc=101:{(stderr_txt or '')[-300:]}",
                    canary_eligible=True,
                    streams_complete=True,
                )
            # Clean-EOF OS/container resource-budget kills (cgroup OOM SIGKILL=137/-9,
            # RLIMIT_CPU SIGXCPU=152/-24, or wrapper `timeout` rc=124) without textual stderr
            # markers are canary-eligible so repeatable bombs reach `compile_budget_exceeded`
            # instead of wedging epoch settlement; unexplained exit codes stay non-canary.
            if proc.returncode in (124, 137, 152, -9, -24):
                prefix = "worker_runtime_failed" if wrapper else "cargo_infra_failed"
                raise SandboxInfraError(
                    f"{prefix}:budget_kill:rc={proc.returncode}:{(stderr_txt or '')[-300:]}",
                    canary_eligible=True,
                    streams_complete=True,
                )
            prefix = "worker_runtime_failed" if wrapper else "cargo_infra_failed"
            raise SandboxInfraError(
                f"{prefix}:rc={proc.returncode}:{(stderr_txt or '')[-300:]}",
                canary_eligible=False,
                streams_complete=True,
            )

        # Require clean reader completion BEFORE accepting an exit-0 artifact!
        if not streams_complete:
            prefix = "worker_runtime_failed" if wrapper else "cargo_infra_failed"
            raise SandboxInfraError(
                f"{prefix}:incomplete_stream:rc=0",
                canary_eligible=False,
                streams_complete=False,
            )

        wasm_file = work / "target" / "wasm32-wasip1" / "release" / f"{crate_lib_name}.wasm"
        if not wasm_file.exists():
            prefix = "worker_missing_wasm_output" if wrapper else "missing_wasm_output"
            raise SandboxInfraError(f"{prefix}:{crate_lib_name}")
        wasm_size = wasm_file.stat().st_size
        if wasm_size > max_wasm_bytes:
            raise SandboxBuildError(f"wasm_output_too_large:{wasm_size}>{max_wasm_bytes}")

        wasm_bytes = wasm_file.read_bytes()
        if cache_path is not None:
            tmp_cache = cache_dir / f".{cache_path.name}.{os.getpid()}.tmp"
            tmp_cache.write_bytes(wasm_bytes)
            os.replace(tmp_cache, cache_path)
        return wasm_bytes
