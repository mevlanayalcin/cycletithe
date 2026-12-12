"""Deterministic Wasmtime fuel & memory evaluator for CycleTithe WASM kernels."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import wasmtime

from cycletithe.scoring import TaskContract, compute_cost

MAX_WASM_STACK_BYTES = 256 * 1024
MAX_TABLE_ELEMENTS = 2048

ALLOWED_WASI_IMPORTS: frozenset[tuple[str, str]] = frozenset({
    ("wasi_snapshot_preview1", "environ_get"),
    ("wasi_snapshot_preview1", "environ_sizes_get"),
    ("wasi_snapshot_preview1", "clock_time_get"),
    ("wasi_snapshot_preview1", "random_get"),
    ("wasi_snapshot_preview1", "fd_write"),
    ("wasi_snapshot_preview1", "proc_exit"),
})


class MeterError(RuntimeError):
    """Raised when a WASM module violates determinism, size, import, or runtime caps."""


class MeterInfraError(RuntimeError):
    """No verdict on the guest. Propagate out of evaluation and abort the epoch."""


class GuestExecutionError(MeterError):
    """A deterministic violation reported by the guest ABI or a typed trap."""


class GuestFailure(str):
    """String-compatible evidence of a guest failure, never inferred from diagnostics."""


@dataclass(frozen=True)
class WasmRunStats:
    """Single deterministic execution measurement for one input sample."""

    fuel_used: int
    peak_pages: int
    grow_calls: int
    cost: int
    output_bytes: bytes
    output_sha256: str


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 35:
            raise MeterError("invalid_wasm_uleb128")
    raise MeterError("truncated_wasm_uleb128")


def inspect_wasm_binary(
    wasm_bytes: bytes,
    max_wasm_bytes: int = 262_144,
    max_data_segment_bytes: int = 32_768,
    max_code_section_bytes: int = 196_608,
    max_initial_memory_pages: int = 64,
) -> tuple[str, int]:
    """Validate WASM header, total/code/data caps, and initial linear memory page ceiling."""
    if len(wasm_bytes) < 8 or wasm_bytes[:4] != b"\x00asm":
        raise MeterError("invalid_wasm_magic")
    if wasm_bytes[4:8] != b"\x01\x00\x00\x00":
        raise MeterError("unsupported_wasm_version")
    if len(wasm_bytes) > max_wasm_bytes:
        raise MeterError(f"wasm_too_large:{len(wasm_bytes)}>{max_wasm_bytes}")

    pos = 8
    data_section_bytes = 0
    code_section_bytes = 0
    while pos < len(wasm_bytes):
        sec_id = wasm_bytes[pos]
        pos += 1
        sec_len, pos = _read_uleb128(wasm_bytes, pos)
        sec_end = pos + sec_len
        if sec_end > len(wasm_bytes):
            raise MeterError("truncated_wasm_section")
        if sec_id == 4:  # Single conventional Rust function table.
            count, cursor = _read_uleb128(wasm_bytes, pos)
            if count > 1:
                raise MeterError("too_many_tables")
            if count:
                if cursor >= sec_end or wasm_bytes[cursor] != 0x70:
                    raise MeterError("unsupported_table_type")
                flags, cursor = _read_uleb128(wasm_bytes, cursor + 1)
                initial, cursor = _read_uleb128(wasm_bytes, cursor)
                if flags not in (0, 1) or initial > MAX_TABLE_ELEMENTS:
                    raise MeterError("invalid_initial_table")
        elif sec_id == 5:  # WASM Memory section
            mpos = pos
            mem_count, mpos = _read_uleb128(wasm_bytes, mpos)
            for _ in range(mem_count):
                if mpos >= sec_end:
                    raise MeterError("truncated_wasm_memory_section")
                flags = wasm_bytes[mpos]
                mpos += 1
                init_pages, mpos = _read_uleb128(wasm_bytes, mpos)
                if init_pages > max_initial_memory_pages:
                    raise MeterError(f"initial_memory_too_large:{init_pages}>{max_initial_memory_pages}")
                if flags & 0x01:
                    _, mpos = _read_uleb128(wasm_bytes, mpos)
        elif sec_id == 10:  # WASM Code section
            code_section_bytes += sec_len
        elif sec_id == 11:  # WASM Data section
            data_section_bytes += sec_len
        pos = sec_end

    if code_section_bytes > max_code_section_bytes:
        raise MeterError(f"code_section_too_large:{code_section_bytes}>{max_code_section_bytes}")
    if data_section_bytes > max_data_segment_bytes:
        raise MeterError(f"data_segment_too_large:{data_section_bytes}>{max_data_segment_bytes}")

    wasm_sha = hashlib.sha256(wasm_bytes).hexdigest()
    return wasm_sha, data_section_bytes


def create_deterministic_engine() -> wasmtime.Engine:
    """Create a pinned Wasmtime Engine with fuel metering and deterministic semantics."""
    cfg = wasmtime.Config()
    cfg.consume_fuel = True
    cfg.max_wasm_stack = MAX_WASM_STACK_BYTES
    cfg.wasm_multi_memory = False
    cfg.wasm_memory64 = False
    cfg.wasm_gc = False
    cfg.wasm_function_references = False
    cfg.wasm_exceptions = False
    cfg.wasm_stack_switching = False
    cfg.cranelift_nan_canonicalization = True
    cfg.wasm_threads = False
    cfg.wasm_relaxed_simd = False
    cfg.wasm_simd = True
    return wasmtime.Engine(cfg)


def _make_stubbed_linker(engine: wasmtime.Engine) -> wasmtime.Linker:
    linker = wasmtime.Linker(engine)
    i32 = wasmtime.ValType.i32()
    i64 = wasmtime.ValType.i64()

    def env_sizes_get(caller: wasmtime.Caller, count_ptr: int, buf_size_ptr: int) -> int:
        mem = caller["memory"]
        size = mem.data_len(caller)
        if any(ptr < 0 or ptr + 4 > size for ptr in (count_ptr, buf_size_ptr)):
            raise GuestExecutionError("invalid_wasi_output_bounds")
        mem.write(caller, b"\x00\x00\x00\x00", count_ptr)
        mem.write(caller, b"\x00\x00\x00\x00", buf_size_ptr)
        return 0

    def env_get(caller: wasmtime.Caller, environ: int, environ_buf: int) -> int:
        return 0

    def fd_write(caller: wasmtime.Caller, fd: int, iovs: int, iovs_len: int, nwritten: int) -> int:
        return 8  # EBADF

    def proc_exit(caller: wasmtime.Caller, code: int) -> None:
        raise GuestExecutionError(f"guest_proc_exit:{code}")

    linker.define_func("wasi_snapshot_preview1", "environ_sizes_get", wasmtime.FuncType([i32, i32], [i32]), env_sizes_get, access_caller=True)
    linker.define_func("wasi_snapshot_preview1", "environ_get", wasmtime.FuncType([i32, i32], [i32]), env_get, access_caller=True)
    linker.define_func("wasi_snapshot_preview1", "fd_write", wasmtime.FuncType([i32, i32, i32, i32], [i32]), fd_write, access_caller=True)
    def clock_time_get(caller: wasmtime.Caller, clock_id: int, precision: int, time_ptr: int) -> int:
        raise GuestExecutionError("non_deterministic_wasi_call:clock_time_get")

    def random_get(caller: wasmtime.Caller, buf_ptr: int, buf_len: int) -> int:
        raise GuestExecutionError("non_deterministic_wasi_call:random_get")

    linker.define_func("wasi_snapshot_preview1", "proc_exit", wasmtime.FuncType([i32], []), proc_exit, access_caller=True)
    linker.define_func("wasi_snapshot_preview1", "clock_time_get", wasmtime.FuncType([i32, i64, i32], [i32]), clock_time_get, access_caller=True)
    linker.define_func("wasi_snapshot_preview1", "random_get", wasmtime.FuncType([i32, i32], [i32]), random_get, access_caller=True)
    return linker


class DeterministicWasmMeter:
    """Executes compiled WASM kernels against inputs under strict determinism and limits."""

    def __init__(self) -> None:
        self.engine = create_deterministic_engine()
        self.linker = _make_stubbed_linker(self.engine)

    def load_and_validate(
        self,
        wasm_bytes: bytes,
        max_wasm_bytes: int = 262_144,
        max_data_segment_bytes: int = 32_768,
    ) -> tuple[wasmtime.Module, str, int]:
        wasm_sha, data_bytes = inspect_wasm_binary(
            wasm_bytes,
            max_wasm_bytes=max_wasm_bytes,
            max_data_segment_bytes=max_data_segment_bytes,
        )
        # WasmtimeError from validation means invalid or unsupported guest
        # bytes. A JIT failure *after* validation is not proof of misconduct.
        try:
            wasmtime.Module.validate(self.engine, wasm_bytes)
        except wasmtime.WasmtimeError as exc:
            raise MeterError("invalid_wasm_module") from exc
        except Exception as exc:
            raise MeterInfraError("wasm_validation_failed") from exc
        try:
            mod = wasmtime.Module(self.engine, wasm_bytes)
        except Exception as exc:
            raise MeterInfraError("wasm_module_compilation_failed") from exc

        seen_imports = {(imp.module, imp.name) for imp in mod.imports}
        disallowed = seen_imports - ALLOWED_WASI_IMPORTS
        if disallowed:
            raise MeterError(f"disallowed_imports:{sorted(disallowed)}")

        # Reject bad guest import signatures before invoking any host callback.
        i32, i64 = wasmtime.ValType.i32(), wasmtime.ValType.i64()
        signatures = {
            "environ_sizes_get": ([i32, i32], [i32]),
            "environ_get": ([i32, i32], [i32]),
            "clock_time_get": ([i32, i64, i32], [i32]),
            "random_get": ([i32, i32], [i32]),
            "fd_write": ([i32] * 4, [i32]),
            "proc_exit": ([i32], []),
        }
        for imp in mod.imports:
            ty = imp.type
            if not isinstance(ty, wasmtime.FuncType) or (list(ty.params), list(ty.results)) != signatures[imp.name]:
                raise MeterError("invalid_wasi_signature")

        export_map = {exp.name: exp.type for exp in mod.exports}
        init = export_map.get("_initialize")
        if init is not None and (not isinstance(init, wasmtime.FuncType) or init.params or init.results):
            raise MeterError("invalid_export_signature:_initialize")
        for req in ("memory", "alloc", "run"):
            if req not in export_map:
                raise MeterError(f"missing_export:{req}")
        if not isinstance(export_map["memory"], wasmtime.MemoryType):
            raise MeterError("invalid_export_type:memory")
        alloc_ty = export_map["alloc"]
        run_ty = export_map["run"]
        if not isinstance(alloc_ty, wasmtime.FuncType) or list(alloc_ty.params) != [i32] or list(alloc_ty.results) != [i32]:
            raise MeterError("invalid_export_signature:alloc")
        if not isinstance(run_ty, wasmtime.FuncType) or list(run_ty.params) != [i32, i32, i32, i32] or list(run_ty.results) != [i32]:
            raise MeterError("invalid_export_signature:run")
        return mod, wasm_sha, data_bytes

    def run_sample(
        self,
        mod: wasmtime.Module,
        input_bytes: bytes,
        out_cap: int = 65_536,
        fuel_cap: int = 200_000_000,
        max_memory_bytes: int = 16 * 1024 * 1024,
        alpha_memory_page: int = 1024,
        beta_memory_grow: int = 4096,
    ) -> WasmRunStats:
        """Instantiate fresh guest per sample so zero state leaks between inputs."""
        if any(exp.name == "memory" and exp.type.limits.min * 65536 > max_memory_bytes for exp in mod.exports):
            raise GuestExecutionError("initial_memory_over_budget")
        store = wasmtime.Store(self.engine)
        store.set_limits(memory_size=max_memory_bytes, table_elements=MAX_TABLE_ELEMENTS, instances=1, tables=1, memories=1)
        store.set_fuel(fuel_cap)

        try:
            inst = self.linker.instantiate(store, mod)
            exports = inst.exports(store)
            if "_initialize" in exports:
                exports["_initialize"](store)

            mem: wasmtime.Memory = exports["memory"]
            alloc_fn = exports["alloc"]
            run_fn = exports["run"]

            pages_before = mem.size(store)

            in_ptr = int(alloc_fn(store, len(input_bytes)))
            mem_len = int(mem.data_len(store))
            if len(input_bytes) > 0:
                if in_ptr <= 0 or in_ptr + len(input_bytes) > mem_len:
                    raise GuestExecutionError(f"invalid_alloc_input_range:{in_ptr}+{len(input_bytes)}>{mem_len}")
                mem.write(store, input_bytes, in_ptr)
            out_ptr = int(alloc_fn(store, out_cap))
            mem_len = int(mem.data_len(store))
            if out_cap > 0 and (out_ptr <= 0 or out_ptr + out_cap > mem_len):
                raise GuestExecutionError(f"invalid_alloc_output_range:{out_ptr}+{out_cap}>{mem_len}")

            written = int(run_fn(store, in_ptr, len(input_bytes), out_ptr, out_cap))
            fuel_left = store.get_fuel()
            pages_after = mem.size(store)
        except MeterError:
            raise
        except wasmtime.Trap as exc:
            code = exc.trap_code
            if code == wasmtime.TrapCode.STACK_OVERFLOW:
                raise GuestExecutionError("wasm_stack_overflow") from exc
            if code == wasmtime.TrapCode.OUT_OF_FUEL:
                raise GuestExecutionError("fuel_cap_exceeded") from exc
            if code == wasmtime.TrapCode.MEMORY_OUT_OF_BOUNDS:
                raise GuestExecutionError("memory_trap:out_of_bounds") from exc
            if code in (
                wasmtime.TrapCode.UNREACHABLE, wasmtime.TrapCode.INTEGER_OVERFLOW,
                wasmtime.TrapCode.INTEGER_DIVISION_BY_ZERO, wasmtime.TrapCode.BAD_CONVERSION_TO_INTEGER,
                wasmtime.TrapCode.TABLE_OUT_OF_BOUNDS, wasmtime.TrapCode.INDIRECT_CALL_TO_NULL,
                wasmtime.TrapCode.BAD_SIGNATURE,
            ):
                raise GuestExecutionError(f"wasm_trap:{code.name}") from exc
            # Interrupts and unknown trap codes are
            # inconclusive. Never classify them using the text of an exception.
            raise MeterInfraError("unclassified_wasmtime_trap") from exc
        except Exception as exc:
            raise MeterInfraError("wasmtime_execution_failed") from exc

        if written < 0 or written > out_cap:
            raise GuestExecutionError(f"invalid_output_length:{written}")
        mem_len_post = int(mem.data_len(store))
        if out_ptr + written > mem_len_post:
            raise GuestExecutionError(f"invalid_output_bounds:{out_ptr}+{written}>{mem_len_post}")

        raw_out = mem.read(store, out_ptr, out_ptr + written)
        out_bytes = bytes(raw_out)
        fuel_used = fuel_cap - fuel_left
        grow_delta = max(0, pages_after - pages_before)  # grown linear memory pages
        cost = compute_cost(
            fuel=fuel_used,
            peak_pages=pages_after,
            grow_calls=grow_delta,
            alpha=alpha_memory_page,
            beta=beta_memory_grow,
        )
        return WasmRunStats(
            fuel_used=fuel_used,
            peak_pages=pages_after,
            grow_calls=grow_delta,
            cost=cost,
            output_bytes=out_bytes,
            output_sha256=hashlib.sha256(out_bytes).hexdigest(),
        )

    def evaluate_reference_batch(
        self,
        ref_wasm: bytes,
        inputs: Iterable[bytes],
        contract: TaskContract | None = None,
        out_cap: int = 65_536,
    ) -> list[WasmRunStats]:
        """Execute and validate reference WASM once across all epoch samples for caching."""
        fuel_cap = contract.fuel_cap if contract else 200_000_000
        max_mem = contract.max_memory_bytes if contract else 16 * 1024 * 1024
        max_wasm = contract.max_wasm_bytes if contract else 262_144
        max_data = contract.max_data_segment_bytes if contract else 32_768
        alpha = contract.alpha_memory_page if contract else 1024
        beta = contract.beta_memory_grow if contract else 4096

        ref_mod, ref_sha, _ = self.load_and_validate(
            ref_wasm, max_wasm_bytes=max_wasm, max_data_segment_bytes=max_data
        )
        if contract and contract.canonical_ref_wasm_sha256 and ref_sha != contract.canonical_ref_wasm_sha256:
            raise MeterError(f"reference_hash_mismatch:{ref_sha}!={contract.canonical_ref_wasm_sha256}")

        return [
            self.run_sample(
                ref_mod,
                sample,
                out_cap=out_cap,
                fuel_cap=fuel_cap,
                max_memory_bytes=max_mem,
                alpha_memory_page=alpha,
                beta_memory_grow=beta,
            )
            for sample in inputs
        ]

    def evaluate_candidate(
        self,
        ref_wasm: bytes,
        cand_wasm: bytes,
        inputs: Iterable[bytes],
        contract: TaskContract | None = None,
        out_cap: int = 65_536,
        ref_stats: list[WasmRunStats] | None = None,
    ) -> tuple[bool, list[int], list[int], list[int], list[int], int, int, str | None]:
        """Evaluate candidate WASM against reference WASM across all inputs.

        Returns (parity_ok, ref_costs, cand_costs, ref_fuels, cand_fuels, peak_pages, grow_calls, error).
        """
        fuel_cap = contract.fuel_cap if contract else 200_000_000
        max_mem = contract.max_memory_bytes if contract else 16 * 1024 * 1024
        max_wasm = contract.max_wasm_bytes if contract else 262_144
        max_data = contract.max_data_segment_bytes if contract else 32_768
        alpha = contract.alpha_memory_page if contract else 1024
        beta = contract.beta_memory_grow if contract else 4096

        inputs_list = list(inputs)
        if ref_stats is None:
            ref_stats = self.evaluate_reference_batch(
                ref_wasm, inputs_list, contract=contract, out_cap=out_cap
            )
        elif len(ref_stats) != len(inputs_list):
            raise MeterError(f"ref_stats_length_mismatch:{len(ref_stats)}!={len(inputs_list)}")

        try:
            cand_mod, _, _ = self.load_and_validate(cand_wasm, max_wasm_bytes=max_wasm, max_data_segment_bytes=max_data)
        except MeterError as exc:
            return False, [], [], [], [], 0, 0, str(exc)

        ref_costs: list[int] = []
        cand_costs: list[int] = []
        ref_fuels: list[int] = []
        cand_fuels: list[int] = []
        max_peak_pages = 0
        total_grows = 0

        for sample, r_stat in zip(inputs_list, ref_stats):
            try:
                c_stat = self.run_sample(
                    cand_mod,
                    sample,
                    out_cap=out_cap,
                    fuel_cap=fuel_cap,
                    max_memory_bytes=max_mem,
                    alpha_memory_page=alpha,
                    beta_memory_grow=beta,
                )
            except GuestExecutionError as exc:
                return False, ref_costs, cand_costs, ref_fuels, cand_fuels, max_peak_pages, total_grows, GuestFailure(str(exc))
            except MeterError as exc:
                raise MeterInfraError("inconclusive_sample") from exc

            if c_stat.output_sha256 != r_stat.output_sha256:
                return (
                    False,
                    ref_costs,
                    cand_costs,
                    ref_fuels,
                    cand_fuels,
                    max_peak_pages,
                    total_grows,
                    GuestFailure(f"parity_mismatch:ref={r_stat.output_sha256[:12]}!=cand={c_stat.output_sha256[:12]}"),
                )

            ref_costs.append(r_stat.cost)
            cand_costs.append(c_stat.cost)
            ref_fuels.append(r_stat.fuel_used)
            cand_fuels.append(c_stat.fuel_used)
            max_peak_pages = max(max_peak_pages, c_stat.peak_pages)
            total_grows += c_stat.grow_calls

        return True, ref_costs, cand_costs, ref_fuels, cand_fuels, max_peak_pages, total_grows, None


def verify_reference_startup(ref_wasm_path: Path, expected_sha256: str) -> str:
    """Refuse validator startup if local reference WASM diverges from pinned contract hash."""
    wasm_bytes = ref_wasm_path.read_bytes()
    actual = hashlib.sha256(wasm_bytes).hexdigest()
    if actual != expected_sha256:
        raise MeterError(f"canonical_ref_mismatch:{actual}!={expected_sha256}")
    return actual
