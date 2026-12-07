"""Isolated Rust-to-WASM compilation sandbox and static patch gate."""

from __future__ import annotations

import hashlib
import os
import re
import resource
import shutil
import subprocess
import tempfile
from pathlib import Path

BANNED_KERNEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unsafe_keyword", re.compile(r"\bunsafe\b")),
    ("include_macro", re.compile(r"\binclude(?:_bytes|_str)?\s*!")),
    (
        "std_io_or_sys",
        re.compile(
            r"\b(?:std|core)\s*::\s*(?:time|fs|net|env|process|thread|os|ffi|io)\b"
            r"|\buse\s+(?:std|core)\s*::\s*\{[^}]*\b(?:time|fs|net|env|process|thread|os|ffi|io)\b"
        ),
    ),
    ("extern_abi", re.compile(r"\bextern\b")),
    (
        "export_attr",
        re.compile(
            r"#\s*!?\s*\[\s*(?:no_mangle|export_name|link(?:_section)?|path|cfg_attr|recursion_limit|global_allocator)\b"
        ),
    ),
    ("inline_asm", re.compile(r"\b(?:global_)?asm\s*!")),
    ("macro_rules_def", re.compile(r"\bmacro_rules\s*!")),
)

DEFAULT_COMPILE_MAX_AS_BYTES = 6 * 1024 * 1024 * 1024  # 6 GiB virtual address ceiling

_RUSTC_VERSION_CACHE: dict[str, str] = {}


def _get_rustc_version(cargo_bin: str) -> str:
    if cargo_bin in _RUSTC_VERSION_CACHE:
        return _RUSTC_VERSION_CACHE[cargo_bin]
    rustc_bin = str(Path(cargo_bin).parent / "rustc")
    try:
        out = subprocess.check_output([rustc_bin, "--version"], text=True, timeout=10).strip()
    except Exception:
        out = "unknown-rustc"
    _RUSTC_VERSION_CACHE[cargo_bin] = out
    return out


class SandboxSecurityError(ValueError):
    """Raised when a miner patch violates allowlist or static safety rules."""


class SandboxBuildError(RuntimeError):
    """Raised when isolated cargo compilation fails or times out."""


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


def validate_kernel_source(kernel_bytes: bytes, max_patch_bytes: int = 32_768) -> None:
    """Static security checks enforced before invoking cargo."""
    if len(kernel_bytes) == 0:
        raise SandboxSecurityError("empty_kernel")
    if len(kernel_bytes) > max_patch_bytes:
        raise SandboxSecurityError(f"patch_too_large:{len(kernel_bytes)}>{max_patch_bytes}")
    try:
        text = kernel_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxSecurityError("non_utf8_kernel") from exc

    for label, pattern in BANNED_KERNEL_PATTERNS:
        if pattern.search(text):
            raise SandboxSecurityError(f"banned_construct:{label}")


def _find_cargo() -> str:
    cargo = shutil.which("cargo")
    if cargo:
        return cargo
    candidate = Path.home() / ".cargo" / "bin" / "cargo"
    if candidate.exists():
        return str(candidate)
    raise SandboxBuildError("cargo_not_found")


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
    timeout_sec: int = 60,
    cache_dir: Path | None = None,
) -> bytes:
    """Compile validated src/kernel.rs inside an isolated temp crate to wasm32-wasip1."""
    validate_kernel_source(kernel_bytes, max_patch_bytes=max_patch_bytes)

    cargo_bin = _find_cargo()
    crate_lib_name = _extract_crate_name(template_dir / "Cargo.toml")

    rustc_ver = _get_rustc_version(cargo_bin)
    cache_path: Path | None = None
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        key_h = hashlib.blake2b(digest_size=24)
        key_h.update(rustc_ver.encode("utf-8"))
        key_h.update((template_dir / "Cargo.toml").read_bytes())
        key_h.update((template_dir / "src" / "lib.rs").read_bytes())
        if (template_dir / "Cargo.lock").exists():
            key_h.update((template_dir / "Cargo.lock").read_bytes())
        key_h.update(kernel_bytes)
        cache_path = cache_dir / f"{crate_lib_name}_{key_h.hexdigest()}.wasm"
        if cache_path.exists():
            return cache_path.read_bytes()

    with tempfile.TemporaryDirectory(prefix="cycletithe_build_") as tmp:
        tmp_home = Path(tmp) / "empty_home"
        tmp_home.mkdir()
        work = Path(tmp) / "crate"
        shutil.copytree(
            template_dir,
            work,
            ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
        )
        (work / "src" / "kernel.rs").write_bytes(kernel_bytes)

        clean_env = {
            "PATH": f"{Path(cargo_bin).parent}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(tmp_home),
            "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
            "CARGO_HOME": os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1",
            "CARGO_PROFILE_RELEASE_LTO": "true",
            "CARGO_NET_OFFLINE": "true",
        }
        def _limit_compile_resources() -> None:
            resource.setrlimit(resource.RLIMIT_CPU, (timeout_sec, timeout_sec))
            try:
                soft_as, hard_as = resource.getrlimit(resource.RLIMIT_AS)
                cap = DEFAULT_COMPILE_MAX_AS_BYTES
                if hard_as != resource.RLIM_INFINITY:
                    cap = min(cap, hard_as)
                if soft_as == resource.RLIM_INFINITY or soft_as > cap:
                    resource.setrlimit(resource.RLIMIT_AS, (cap, cap if hard_as == resource.RLIM_INFINITY else hard_as))
            except (ValueError, OSError):
                pass

        try:
            proc = subprocess.run(
                [cargo_bin, "build", "--lib", "--target", "wasm32-wasip1", "--release", "--offline"],
                cwd=work,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
                preexec_fn=_limit_compile_resources,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxBuildError("cargo_timeout") from exc
        if proc.returncode != 0:
            raise SandboxBuildError(f"cargo_failed:{proc.stderr[-600:]}")

        wasm_file = work / "target" / "wasm32-wasip1" / "release" / f"{crate_lib_name}.wasm"
        if not wasm_file.exists():
            raise SandboxBuildError(f"missing_wasm_output:{wasm_file}")

        wasm_bytes = wasm_file.read_bytes()
        if cache_path is not None:
            cache_path.write_bytes(wasm_bytes)
        return wasm_bytes
