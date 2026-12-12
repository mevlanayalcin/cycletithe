# CycleTithe

Verifiable compute and algorithmic code-optimization subnet for Bittensor (`wasm32-wasip1` + Wasmtime deterministic fuel metering + standing-champion archive + telescoping frontier attribution).

**Author:** `@mevlanayalcin` (solo entry, 2026 Bittensor Global Hackathon — Track 1: *Build a Subnet*)  
**Repository:** `https://github.com/mevlanayalcin/cycletithe` (MIT)  
**Explorer & Reveal API:** `https://cycletithe.94-237-97-125.sslip.io` | **Finney Testnet:** **`NetUID 673`**

---

## Verify the demo without a wallet

CycleTithe pays for a **new improvement** in a correct program. Copying an earlier winner earns no new credit. In [Finney Epoch 4](docs/evidence/finney_673_epoch4.json), two miners met the deadline. Neither improved the standing result. A third commitment landed two blocks late and was excluded. Existing rewards continued to decay.

Run this from the repository root with Python 3.12. The verifier needs no RPC or Rust build.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m scripts.verify_epoch4
```

| What to inspect | Expected result |
|---|---|
| Quicknet signature and deadline | Round `34735170`, published 30 seconds after the recorded deadline |
| Eligible vs late submissions | UIDs `1` and `3` evaluated, UID `4` excluded |
| Two validator hotkeys | Both export UIDs `[0, 1, 3]` and SDK weights `[52296, 65535, 17531]` |

The verifier checks the BLS signature cryptographically and tests the other fields for consistency with the archived run. It does not establish chain inclusion or replay the historical WASM evaluation. Both validator hotkeys ran on one host. [Execution details and transaction identifiers](docs/TESTNET_STATUS.md) document what was live. The new crash-recovery and credit-revocation rules are covered by local tests. Credits awarded in Finney Epochs 1–4 have no recorded binary binding and cannot be withdrawn by this rule. The archive CLI checks a canonical SHA-256 of the complete Epoch 4 fixture and does not reconstruct the manifest digest. Submitted Epoch 5–6 records written by prior software are recognized strictly as read-only history pairs for live DB continuity, with no claim of public Epoch 5–6 inclusion evidence.

## Component Status

The [15 offline verifier tests](tests/test_epoch4_evidence.py) check the two-block delay, agreement on rejection reasons and weights, and the signature for the expected round. They include records where both validators report the same incorrect reason.

| Component | Status | Scope / Verification |
|---|---|---|
| Core incentive, champion archive & hotkey-bound ledger (`cycletithe/scoring.py`) | `reproducible locally` | 28-digit IEEE-754 decimal consensus arithmetic (`1e-12` quantized, zero `libm`/Python-`sum` drift), locked per-advance `bounty_weight`, hotkey-keyed full 2-epoch cooldowns, lifetime-safe comment stripper, canonical largest-remainder & bit-exact `bittensor==11.3.8` `u16` wire weights (`tests/test_scoring.py`, 13 tests) |
| Isolated Rust→WASM sandbox & Wasmtime meter (`sandbox.py`, `meter.py`) | `reproducible locally` | Comment-stripped token and regex checks (`unsafe`, `env!`, `file!`, `include*!`, `mod x;`, `macro_rules!`, `#[global_allocator]`, `#[debugger_visualizer]`, lifetime-quote bypass fixed), `--remap-path-prefix` path-independent builds (verified identical SHA-256 across 2 directories), `RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_FSIZE`, process-group `SIGKILL`, `CYCLETITHE_BUILD_WRAPPER` contract verified (`Dockerfile.compile-worker` shipped as host-untested blueprint; Docker daemon unavailable on testnet host), pinned `wasmtime==51.0.0` + `startup_ref_fuel_vector`, `unsafe extern "C"` ABI + pointer-bounds + code/data/initial-memory caps (`tests/test_meter_and_sandbox.py`, 13 tests) |
| 5 Rust optimization and LLM inference tasks (`scripts/measure_correlation.py`) | Measured on Zen 5 | The committed benchmark selected the fastest native variant on 5/5 tasks. A repeat selected 4/5. Both runs had deterministic fuel counts and rejected all 15 adversarial kernels. |
| 10-epoch adversarial simulation & synthetic SN83 comparator (`cycletithe/sim/adversarial_sim.py`) | `reproducible locally` | Deterministic SHA-verified JSON replay (CI checks against committed receipt); real comment-obfuscated Sybil clones earn `0.0000` vs `97.62%` (`20.5/21`) in synthetic SN83 comparator (`tests/test_adversarial_sim.py`, 1 test) |
| Validator / Miner HTTP runtime (`bittensor==11.3.8`, FastAPI Axon) | `Epoch 4 archived, current changes tested locally` | Compact 72B `ct1|...` authenticated `sub.at(deadline_block)` channel commits (`ct2` domain-separated hashing mandatory live), strictly future (`ceil` >= 30.0s post-deadline) BLS12-381 Quicknet Drand verification, strict `finalized > deadline` window + live-verified HTTP 425 reveal phase gate (bounded 2-block grace; persistent 425 past grace incurs cooldown without halting epoch), SSRF-guarded hard-deadline raw-byte-capped reveal fetch, durable `ready -> pending -> submitted/failed` staging + joint paired decision record via opaque validator-bound `prepare_epoch` / `stage_prepared_epoch` / `broadcast_staged_epoch` with 3-way SDK outcomes, wire `u16` parity check & canary 2-strike compile-bomb liveness, write-once parent-CAS SQLite epochs isolated by `(network, netuid, mode, hotkey)`, `K=8` champion archive + permanent `paid_binaries` table (`tests/test_subnet_protocol.py`, 42 tests) |
| Verification Console & Counterfactual Simulator (`web/app.py`, `web/index.html`) | `live` | Hosted at `https://cycletithe.94-237-97-125.sslip.io` (archived `/api/testnet` receipts + `/api/reveal/{hash}` + clearly badged `SIMULATION — NO CHAIN TRANSACTION` `/api/simulate`, XSS-safe `textContent` rendering, `tests/test_web.py`, 3 tests) |
| Finney Testnet **`NetUID 673`** Multi-Epoch Execution (Epochs 1–4) | `live (single operator host)` | 5 registered UIDs (`0..4`), two validator hotkeys (`UID 0` & `UID 2`, both `chain_active=true` post-Epoch 3 auto-reveal at block `8638749`) with separate Subtensor clients & isolated cold WASM caches; Epoch 4 live nonempty run (`blocks 8638755..8638777`) verified pre-announced window, live pre-deadline `HTTP 425`, finalized deadline hash `0xd24b...`, `+30.0s` future BLS round `34735170`, late-commit exclusion via `sub.at(8638769)`, zero re-farming, identical `epoch_manifest_digest` (`30ff51...`), bit-exact `u16` `[52296, 65535, 17531]`, and live timelocked extrinsics `8638774-0006` & `8638777-0007`. Receipts: [docs/TESTNET_STATUS.md](docs/TESTNET_STATUS.md) & [docs/testnet_live_epochs.json](docs/testnet_live_epochs.json) |
| External multi-operator validators & sponsor kernel bounties | `planned` | Checkpoint #2 (Dec 13–22, 2026) and post-hackathon Bitstarter rollout |

---

## Why CycleTithe Exists

Our synthetic comparison pays multiple UIDs per epoch using normalized scores and raw-source deduplication (`counts[artifact_hash]`). A single actor running 20 comment-obfuscated clone UIDs plus a post-reveal copier captured **`97.62%` (`20.5 / 21`)** in our synthetic SN83-style baseline while delivering zero additional speedup, and stale leaders retained weight indefinitely once global progress stalled.

CycleTithe addresses these failure modes at the mechanism layer:

1. **Telescoping marginal attribution + anti-ping-pong champion archive & paid-binary ledger:** Each epoch re-meters an archive of up to `K = 8` prior admitted champion WASM binaries on that epoch's **strictly post-deadline Drand Quicknet** seed $X_e$ (`ceil` >= `30.0s` strictly after `Timestamp.Now(deadline_block)`, verified cryptographically with `bittensor-drand` BLS12-381) and checks a persistent `paid_binaries` set of exact previously paid WASM hashes. Only net-new improvements beating `max(archived champions)` by `tick_eps = 0.005` earn positive $\Delta$; the tested post-reveal copies and exact paid binaries earn no additional credit. The mechanism does not establish authorship.
2. **Deterministic Wasmtime metering without trusted wall-clock timers:** Candidates submit only `src/kernel.rs` (`<= 32 KiB`). A comment-stripped static filter checks for `unsafe`, `extern`, `env!`, `option_env!`, `file!/line!/column!/module_path!`, `include*!`, `mod <ident>;`, `macro_rules!`, and `#[global_allocator]`. Offline `cargo` builds run with `--remap-path-prefix` (producing identical `.wasm` SHA-256 across different host directories), `RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_FSIZE`, process-group `SIGKILL` on timeout, and worker-isolated build caching (`ct-wasm-v3|`). **Host isolation status:** `Dockerfile.compile-worker` (pinned to Rust `1.100.1`, wired via `CYCLETITHE_BUILD_WRAPPER`) is shipped as a blueprint (host-untested because Docker is unavailable on the single-operator testnet host; wrapper substitution & cache separation are unit-tested) and is required for production permissionless validators. Every sample executes in a fresh `wasmtime==51.0.0` `Store` (verified at startup against pinned `startup_ref_fuel_vector`) with a single fuel budget across instantiation, `_initialize`, `alloc`, and `run`, `16 MiB` RAM cap, `32 KiB` Data-section, `192 KiB` Code-section, and `64`-page initial-memory caps, plus `unsafe extern "C"` ABI signature and pointer-bounds checks.
3. **Dual tail gate + pre-compile hotkey cooldown:** Submissions must pass byte-exact SHA-256 parity across all $m$ Drand-seeded inputs and avoid regression below `-delta_floor` (`-0.02`) against **both** the canonical reference and the standing champion. Parity failures and missing reveals trigger a full `2`-epoch **hotkey-keyed** cooldown checked *before* HTTP fetch, compilation, or execution.
4. **Hotkey-bound decayed credit, locked bounty weights & UID 0 reserve target:** Credits lock each task's `bounty_weight` at award time (preventing retroactive repricing), bind strictly to `(hotkey -> registered_uid)`, decay exponentially (`0.97^age`), and route shortfall (`S_target = 2.0`) as reserve target weight to `UID 0` (owner-held sink on Finney Testnet; on-chain burning requires enabling Subtensor owner-burn configuration on mainnet).

---

## Measured Fuel / Paid-Cost vs AMD EPYC Zen 5 Native Results (Measured on Zen 5)

The timings below come from the [committed benchmark](docs/benchmarks/fuel_wallclock_correlation.json). Native timings vary with machine load. Measured via `scripts/measure_correlation.py` (`wasmtime 51.0.0` single-budget execution vs native `rustc 1.100.1 -C target-cpu=native` median of 80 runs after 10 warmup iterations on the generated 12-sample batch — speedups are relative to each task's reference kernel):

| Task (`bounty_weight`) | Variant | Fuel Speedup | Zen 5 Native Speedup | Paid Mean Log Gain | Min Sample Gain |
|---|---|---:|---:|---:|---:|
| `int4_kv_cache_dequant` (`0.25`, LLM KV-Cache) | `honest_v1` | `5.39x` | `21.84x` | `1.4645` | `1.2169` |
| `int4_kv_cache_dequant` (`0.25`, LLM KV-Cache) | `honest_v2` | `6.13x` | **`25.59x`** | `1.5566` | `1.2579` |
| `int8_quant_dot` (`0.25`) | `honest_v1` | `1.87x` | `3.26x` | `0.5219` | `0.4007` |
| `int8_quant_dot` (`0.25`) | `honest_v2` | `2.18x` | `4.15x` | `0.6447` | `0.4975` |
| `json_ndjson_scan` (`0.20`) | `honest_v1` | `6.08x` | `8.20x` | `1.7181` | `1.5830` |
| `json_ndjson_scan` (`0.20`) | `honest_v2` | `16.75x` | **`28.04x`** | `2.5656` | `2.4489` |
| `merkle_blake3_batch` (`0.15`) | `honest_v1` | `1.78x` | `1.57x` | `0.5575` | `0.5455` |
| `merkle_blake3_batch` (`0.15`) | `honest_v2` | `2.39x` | `1.92x` | `0.8344` | `0.8153` |
| `rle_delta_codec` (`0.15`) | `honest_v1` | `2.00x` | `2.81x` | `0.6603` | `0.6285` |
| `rle_delta_codec` (`0.15`) | `honest_v2` | `2.34x` | `6.75x` | `0.8032` | `0.7568` |

- **Aggregate correlation (all 10 variants):** Fuel Pearson **`r = 0.8677`** (`rho = 0.8545`); **Paid full-cost Pearson `r = 0.8345`** (`rho = 0.7697`); `determinism_verified = true` (`0` fuel variance; exact JSON in `docs/benchmarks/fuel_wallclock_correlation.json`).
- The higher paid-cost score picked the faster native variant on 5 of 5 tasks in the committed measurement and 4 of 5 in a repeat at `4c21357`. In that repeat, Pearson correlations were `0.9335` for fuel and `0.9109` for paid cost. Native rankings vary with load. Both runs had zero fuel variance and rejected all 15 adversarial kernels.
- **Adversarial gates:** `15 / 15` adversarial kernels across all 5 tasks rejected (`5` wrong-parity `parity_mismatch`, `5` seed-overfit `tail_regression`, `5` 24 MiB allocation traps `wasm_trap`).

---

## Quickstart (No Wallet Required for Local Verification)

```bash
# 1. Environment (Rust 1.100.1 + wasm32-wasip1, Python 3.12+)
rustup target add wasm32-wasip1 --toolchain 1.100.1
python -m venv .venv && .venv/bin/pip install -e . pytest

# 2. Run full test suite (87 unit, WASM sandbox/meter, P0/P1 consensus/security, sim, web tests)
PYTHONPATH=. .venv/bin/pytest -v

# 3. Reproduce 10-epoch adversarial simulation & compare SHA-256 with committed receipt
PYTHONPATH=. .venv/bin/python -m cycletithe.sim.adversarial_sim
sha256sum web/data/epoch_receipts.json

# 4. Run Fuel / Paid-Cost vs Native CPU benchmark & 15-adversary gate check
PYTHONPATH=. .venv/bin/python scripts/measure_correlation.py

# 5. Launch verification explorer & counterfactual simulator (SIMULATION — NO CHAIN TRANSACTION)
PYTHONPATH=. .venv/bin/uvicorn web.app:app --host 127.0.0.1 --port 8080
```

See [docs/MECHANISM_SPEC.md](docs/MECHANISM_SPEC.md) for formal mechanism math, [docs/PROPOSAL_CHECKPOINT1.md](docs/PROPOSAL_CHECKPOINT1.md) for the Track 1 proposal, and [docs/TESTNET_STATUS.md](docs/TESTNET_STATUS.md) for verified `NetUID 673` on-chain receipts and Epoch 1→4 reconciliation.
