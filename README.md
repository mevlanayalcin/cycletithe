# CycleTithe

Verifiable compute and algorithmic code-optimization subnet for Bittensor (`wasm32-wasip1` + Wasmtime deterministic fuel metering + telescoping frontier attribution).

**Author:** `@mevlanayalcin` (solo entry, 2026 Bittensor Global Hackathon — Track 1: *Build a Subnet*)  
**Repository:** `https://github.com/mevlanayalcin/cycletithe` (MIT)  
**Live Explorer MVP:** `https://cycletithe.94-237-97-125.sslip.io` | **Live Finney Testnet:** **`NetUID 673`**

---

## Component Status

| Component | Status | Scope / Verification |
|---|---|---|
| Core incentive & hotkey-bound ledger math (`cycletithe/scoring.py`) | `reproducible locally` | 10 unit tests in `tests/test_scoring.py` (includes intra-epoch champion ratchet & string-safe canonicalizer) |
| Isolated Rust->WASM sandbox & Wasmtime meter (`sandbox.py`, `meter.py`) | `reproducible locally` | `rustc 1.100.1`, `wasmtime==51.0.0`, `RLIMIT_CPU`+`RLIMIT_AS`, WASM code/data/initial-memory caps, 7 tests in `tests/test_meter_and_sandbox.py` |
| 5 Rust optimization & LLM inference tasks + Zen 5 vs Fuel benchmark (`scripts/measure_correlation.py`) | `reproducible locally` | Includes `int4_kv_cache_dequant` (**30.66x** native Zen 5 speedup via algebraic zero-point hoisting); `fuel_pearson=0.8999`, `fuel_spearman=0.8545`, `per_task_sel=5/5`, 15/15 adversaries rejected |
| 10-epoch adversarial simulation & SN83 counterfactual (`cycletithe/sim/adversarial_sim.py`) | `reproducible locally` | Deterministic SHA-verified JSON replay, 20-UID Sybil share `0.0000` vs `97.6%` synthetic SN83 |
| Validator / Miner HTTP runtime (`bittensor==11.3.8`, FastAPI Axon) | `live` | Compact 72B `ct1|...` commitments, `Neuron.raw["axon_info"]` resolution, block-pinned Drand, idempotent SQLite (`tests/test_subnet_protocol.py`) |
| Live Verification Console & Counterfactual Simulator (`web/app.py`, `web/index.html`) | `live` | Hosted at `https://cycletithe.94-237-97-125.sslip.io` (`/api/testnet`, `/api/reveal/{hash}`, plus clearly badged `SIMULATION — NO CHAIN TRANSACTION` `/api/simulate`, 3 tests in `tests/test_web.py`) |
| Live 5-UID Finney Testnet & Multi-Epoch Dual-Validator Consensus (**`NetUID 673`**) | `live` | 5 live UIDs (`0..4`), Epoch 1 bit-exact on-chain auto-reveal convergence (`UID 0 == UID 2 == {0: 0.399535, 1: 0.433783, 3: 0.166682}` + live Yuma dividends on `UID 2`), AND Epoch 2 live 5-task onboarding (`int4_kv_cache_dequant` Ch.4, 15x 72B commits, dual `set_weights` `8608503-0005` + `8608506-0006` in round `34613693`, adversary `UID 4 = 0.0000`); full receipts in [docs/TESTNET_STATUS.md](docs/TESTNET_STATUS.md) & [docs/testnet_live_epochs.json](docs/testnet_live_epochs.json) |
| External kernel sponsor bounties & rootless container workers | `planned` | Target for Checkpoint #2 (Dec 13–22, 2026) and post-hackathon rollout |

---

## Why CycleTithe Exists

First-generation optimization subnets paid multiple UIDs in every epoch proportional to normalized performance or naive syntactic deduplication (`counts[artifact_hash]`). A single miner operating $N$ UIDs with whitespace/constant permutations bypassed syntactic deduplication and captured up to `97.6%` (`21 / 21.5`) in our synthetic per-UID baseline while contributing zero incremental speedup, and stale leaders retained weights after global progress stalled.

CycleTithe fixes four failure modes structurally:

1. **Telescoping marginal attribution anchored to standing champion:** Each epoch re-meters the current global champion binary on that epoch's post-commit **Drand Quicknet** seed $X_e$ (eliminating inter-epoch seed variance). Only net-new improvements passing `tick_eps = 0.005` earn positive $\Delta$; obfuscated clones and post-reveal copiers earn `0.0000`.
2. **Deterministic Wasmtime metering without trusted clocks:** Candidates replace only `src/kernel.rs` (static gate banning `unsafe`, `extern`, `macro_rules!`, `include*`, `#[path]`, `#[cfg_attr]`, and std/core I/O), compile under `RLIMIT_CPU` and timeout guards with canonicalized build cache keys, and execute in fresh per-sample `wasmtime.Store` sandboxes counting full guest fuel from instantiation through `run`, peak pages (`<= 16 MiB`), grown pages, and Data sections (`<= 32 KiB`).
3. **Dual tail gate + non-reveal cooldown:** Submissions must keep bit-exact parity across all $m$ Drand-seeded inputs and avoid regression below `-delta_floor` (`-0.02`) against **both** the canonical reference and the standing champion. Failures and selective non-reveals trigger `2`-epoch SQLite-persisted cooldowns.
4. **Hotkey-bound decayed credit & UID 0 target weight:** Credits key strictly to `(hotkey -> active_uid)` (blocking UID reassignment/deregistration credit inheritance), decay exponentially (`0.97^age`), and route shortfall (`S_target = 2.0`) as target weight to `UID 0`.

---

## Measured Fuel / Paid-Cost vs AMD EPYC Zen 5 Native Results (`reproducible locally`)

Measured via `scripts/measure_correlation.py` (`wasmtime 51.0.0` single-budget execution vs native `rustc 1.100.1 -C target-cpu=native` median of 80 runs after 10 warmup iterations):

| Task (`bounty_weight`) | Variant | Fuel Speedup | Zen 5 Native Speedup | Paid Mean Log Gain | Min Sample Gain |
|---|---|---:|---:|---:|---:|
| `int4_kv_cache_dequant` (`0.25`, LLM KV-Cache) | `honest_v1` | `5.43x` | `16.18x` | `1.5207` | `1.2388` |
| `int4_kv_cache_dequant` (`0.25`, LLM KV-Cache) | `honest_v2` | `6.16x` | **`30.66x`** | `1.6180` | `1.2849` |
| `int8_quant_dot` (`0.25`) | `honest_v1` | `1.86x` | `3.07x` | `0.5054` | `0.3866` |
| `int8_quant_dot` (`0.25`) | `honest_v2` | `2.17x` | `4.80x` | `0.6245` | `0.4782` |
| `json_ndjson_scan` (`0.20`) | `honest_v1` | `6.51x` | `9.17x` | `1.7748` | `1.6440` |
| `json_ndjson_scan` (`0.20`) | `honest_v2` | `17.02x` | **`31.00x`** | `2.5759` | `2.4755` |
| `merkle_blake3_batch` (`0.15`) | `honest_v1` | `1.78x` | `1.69x` | `0.5575` | `0.5341` |
| `merkle_blake3_batch` (`0.15`) | `honest_v2` | `2.39x` | `2.15x` | `0.8342` | `0.7931` |
| `rle_delta_codec` (`0.15`) | `honest_v1` | `2.01x` | `2.00x` | `0.6679` | `0.6258` |
| `rle_delta_codec` (`0.15`) | `honest_v2` | `2.34x` | `4.28x` | `0.8081` | `0.7169` |

- **Aggregate correlation (all 10 variants):** Fuel Pearson `r = 0.8999` (`rho = 0.8545`); **Paid full-cost Pearson `r = 0.8762`** (`rho = 0.7697`); `determinism_verified = true` (0 fuel variance).
- **Within-task selection accuracy:** **`5 / 5` tasks** — the higher-scoring paid-cost variant strictly matches the faster bare-metal Zen 5 binary in every task.
- **Adversarial gates:** `15 / 15` adversarial kernels across all 5 tasks rejected (`5` wrong-parity `parity_mismatch`, `5` seed-overfit `tail_regression`, `5` 24 MiB allocation traps `wasm_trap`).

---

## Quickstart

```bash
# 1. Environment (Rust 1.100.1 + wasm32-wasip1, Python 3.12+)
rustup target add wasm32-wasip1 --toolchain 1.100.1
python -m venv .venv && .venv/bin/pip install -e . pytest

# 2. Run full test suite (unit, WASM sandbox/meter, offline Bittensor, sim, web)
PYTHONPATH=. .venv/bin/pytest -v

# 3. Reproduce 10-epoch adversarial simulation & receipt hash
PYTHONPATH=. .venv/bin/python -m cycletithe.sim.adversarial_sim

# 4. Run Fuel / Paid-Cost vs Native Zen 5 benchmark & 12-adversary gate check
PYTHONPATH=. .venv/bin/python scripts/measure_correlation.py

# 5. Launch verification explorer & counterfactual simulator (SIMULATION — NO CHAIN TRANSACTION)
PYTHONPATH=. .venv/bin/uvicorn web.app:app --host 127.0.0.1 --port 8080
```

See [docs/MECHANISM_SPEC.md](docs/MECHANISM_SPEC.md) for formal math and [docs/PROPOSAL_CHECKPOINT1.md](docs/PROPOSAL_CHECKPOINT1.md) for the Track 1 proposal.

Live Testnet telemetry and dedicated public SS58 addresses are logged in [docs/TESTNET_STATUS.md](docs/TESTNET_STATUS.md).
