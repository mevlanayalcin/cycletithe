# CycleTithe — Checkpoint #1 Project Proposal (Track 1: Build a Subnet)

- **Hackathon:** 2026 Bittensor Global Hackathon (HackQuest) — Track 1 (*Build a Subnet*)
- **Builder:** Mevlana Yalcin (`@mevlanayalcin`), Solo Independent Developer
- **Repository:** `https://github.com/mevlanayalcin/cycletithe` (MIT)  
- **Live HTTPS Explorer & Reveal Verifier:** `https://cycletithe.94-237-97-125.sslip.io` (`/api/testnet`, `/api/reveal/{commit_hash}`, `/api/simulate`)  
- **Verified CI:** `https://github.com/mevlanayalcin/cycletithe/actions/runs/47565880898` (`completed / success`, deterministic WASM replay + pytest)  
- **Live Finney Testnet Subnet:** **`NetUID 673`** (5 active UIDs, `register_subnet` `8596581-0007`, `start_call` `8596587-0006`, 3 live `serve_axon` endpoints `8607422/8607425/8607428`, 12 compact 72B `ct1|...` channel commitments, bit-exact dual-validator consensus between `UID 0` and `UID 2` on pinned Drand round `34609506`, adversary `UID 4 = 0.0000`, live Drand timelock `set_weights` `8607497-0008` from independent validator `UID 2`; full JSON proof in `docs/testnet_live_epochs.json` and `docs/TESTNET_STATUS.md`)
- **Status Summary:** Core engine, Rust/WASM meter, 4 task suites, Fuel & Paid-Cost vs Native benchmark (`paid_cost_pearson=0.9015`, `per_task_sel=4/4`), 10-epoch adversarial simulation, and Bittensor `11.3.8` validator/miner HTTP runtime are tested and `reproducible locally`. Live Finney Testnet **`NetUID 673`** (5 UIDs, dual-validator bit-exact consensus, live Drand timelock weights) and the public HTTPS Verification Console (`https://cycletithe.94-237-97-125.sslip.io`) are `live`. External kernel sponsor bounties remain `planned` for Checkpoint #2 (Dec 13–22) and post-hackathon rollout.

---

## 1. Problem Statement & Bittensor Rationale (Suitability & Relevance)

High-value algorithmic kernels — quantized int8 GEMV/GEMM inner loops, NDJSON metric scanners, Merkle hash verifiers, and compressed columnar codecs — sit on the critical path of AI inference and data systems, yet optimizing them requires discrete combinatorial search that does not fit static gradient training.

Why centralized bounty boards and first-generation optimization subnets fail:
- **Centralized bounties** cannot sustain continuous adversarial competition or re-run permissionless verification when input distributions evolve.
- **First-generation optimization subnets** suffered brittle scoring: rewarding multiple UIDs per epoch via top-score normalization and syntactic source-hash diversity allowed a single actor running $N$ UIDs with harmless identifier/comment tweaks to capture `97.6%` in our synthetic SN83-style baseline while delivering zero additional speedup, while stale leaders retained high weights indefinitely after progress stalled.

Bittensor gives CycleTithe two primitives centralized systems lack: (1) continuous stake-weighted decentralized validation with Yuma Consensus accountability, and (2) native `UID 0` weight allocation paired with owner-burn configuration so idle capacity during stagnation stops subsidizing stale miners.

---

## 2. Incentive Mechanism Design (30% Weight)

CycleTithe turns algorithmic optimization into a **Telescoping Frontier Optimization Commodity**:

1. **Deterministic Cost Metric (`cycletithe/meter.py`):**
   Every candidate `src/kernel.rs` (`<= 32 KiB`, static AST/regex gate banning `unsafe`, `extern`, `macro_rules!`, `include*`, `#[path]`, `#[cfg_attr]`, std I/O) compiles offline to `wasm32-wasip1` under `RLIMIT_CPU` and timeout guards and runs inside fresh per-sample `wasmtime.Store` instances (`consume_fuel=True`, `cranelift_nan_canonicalization=True`, `16 MiB` RAM cap, `32 KiB` Data-section cap). A **single fuel budget** spans instantiation, `_initialize`, and `run` (zero post-init fuel refill):
   $$\text{Cost}(M, x) = F(M, x) + 1024 \cdot P_{\text{peak}}(M, x) + 4096 \cdot G_{\text{grown}}(M, x)$$
2. **Pre-Commit + Post-Seed Reveal (`cycletithe/scoring.py`, `cycletithe/subnet/chain.py`):**
   Miners submit `BLAKE2b-256(patch_bytes || "|" || hotkey || "|" || salt)` to Subtensor `set_channel_commitment` mapped per task (`TASK_CHANNELS`), using chain-authenticated `block` and `hotkey -> metagraph uid` mappings (ignoring self-reported block/UID fields). Validators fetch Drand Quicknet beacons (fail-closed in live mode), derive $X_e$, and pull reveals over `/reveal/{commit_hash}`. Missing or late reveals trigger `2`-epoch cooldowns.
3. **Dual Tail Regression Gate (`delta_floor = 0.02`):**
   A miner must pass byte-exact SHA-256 parity on every $x_{e,i} \in X_e$ and keep $\min_i \ln(\text{Cost}(A, x_{e,i}) / \text{Cost}(C, x_{e,i})) \ge -0.02$ against **both** canonical reference $R_T$ and standing champion $B_{T,e}$.
4. **Standing-Champion Re-Metering + Telescoping Frontier (`tick_eps = 0.005`):**
   Each epoch re-meters standing champion $B_{T,e}$ on that same $X_e$ (eliminating inter-epoch seed jitter), sorts candidates chronologically by `(commit_block, -mean_log_gain, commit_hash)`, and awards marginal gain $\Delta_k = d_k$ whenever $d_k = \bar{g}_k - F_{\text{run}} \ge 0.005$.
5. **Hotkey-Bound Decay & UID 0 Burn Target (`S_target = 2.0`, `decay = 0.97`):**
   Credits accrue strictly by **hotkey** (joined against active metagraph hotkeys so UID deregistration or reassignment cannot inherit old credits), decay by `0.97^age`, and route `w_burn = 1 - min(1, sum_S / 2.0)` as **target weight to `UID 0`** (paired with live on-chain owner-burn verification at subnet deployment).

---

## 3. Empirical Validation & Adversarial Proof (`reproducible locally`)

All metrics below are directly measured by `scripts/measure_correlation.py` (AMD EPYC Zen 5 host, 80 median-timed native runs after 10 warmup iterations vs Wasmtime `51.0.0`) and `cycletithe/sim/adversarial_sim.py`:

- **Proxy & Selection Fidelity:** Across 4 tasks x 2 stages (8 variants), fuel log-speedup correlates with Zen 5 native speedup at Pearson `r = 0.9132` (`rho = 0.7381`), and **actual paid cost gain (`mean_log_gain`)** correlates at **Pearson `r = 0.9015`** (`rho = 0.6190`). Most importantly for sponsors, **within-task native selection accuracy is `4 / 4` (`100%`)** — the paid winner matches the faster native binary on every task, with `0` fuel variance across replays.
- **Adversary Rejection:** `12 / 12` adversarial kernels rejected (`4 wrong -> parity_mismatch`, `4 overfit -> tail_regression`, `4 24 MiB memory_bomb -> wasm_trap`).
- **Sybil & Stagnation Simulation (SHA-verified deterministic 10-epoch replay):**
  - CycleTithe max weight captured by a 20-UID obfuscated clone farm + post-reveal copier across Epochs 1–10: **`0.000000` (`0.0%`)** vs **`97.6%` (`0.97619`)** in our synthetic SN83-style per-UID counterfactual.
  - First-mover split invariance (1 UID vs 20 UIDs within-epoch fixed endpoint): **`0.0`** weight difference.
  - Stagnation Epochs 6–10: `w_burn` target weight to `UID 0` rises strictly every epoch (`0.4673 -> 0.5284`), reaching **`96.96%` (`0.969591`)** by Epoch 100 without advances.

---

## 4. Technical Architecture & Tri-Model Hardening (25% Weight)

- `cycletithe/scoring.py`: Commitments, seed derivation, dual tail gates, chronological telescoping deltas, hotkey-bound decay ledger, SN83 counterfactual (`8/8` tests).
- `cycletithe/sandbox.py` & `cycletithe/meter.py`: `src/kernel.rs`-only patch gate, static bypass defenses (`include* !`, `#[path]`, `#[cfg_attr]`, `macro_rules!`, braced std imports), timeout/`RLIMIT_CPU` guards, canonicalized cache hashing, single-budget Wasmtime fuel + memory metering (`4/4` tests).
- `cycletithe/subnet/{protocol,chain,validator,miner}.py`: `bittensor==11.3.8` Subtensor client (`set_channel_commitment` multi-channel mapping, `channel_commitment`/`commitments` reads, chain-authenticated `block`/`hotkey` override, `commit_weights`/`set_weights`, fail-closed Drand), SQLite restart hydration (`history_advances`, `champions`, `cooldowns`, duplicate-commit filter), FastAPI HTTP reveal endpoints (`2/2` tests).
- `web/app.py` & `web/index.html`: Verification explorer & live counterfactual `/api/simulate` runner clearly badged `SIMULATION — NO CHAIN TRANSACTION` (`2/2` tests).
- **Tri-Model Red-Team Audit Summary:** Reviewed prior to Checkpoint #1 by **Gemini 4 Neon**, **Claude Fable 5.2**, and **GPT-6.2 Astra**. Their findings led directly to fixing live `bittensor==11.3.8` commitment key/channel bugs, closing UID reassignment credit inheritance, adding standing-champion dual tail regression checks, removing Wasmtime post-init fuel refills, persisting validator state across restarts, catching `TimeoutExpired`, and calibrating all spec equations to exact implemented constants.

---

## 5. Market Relevance & Go-to-Market (15% + 10% Weight)

**Delivered output:** Clean, zero-unsafe `src/kernel.rs` Rust modules verified for byte-exact output parity on $m$ Drand-seeded inputs against the sponsor's reference kernel, alongside reproducible fuel, memory, and held-out native runtime receipts.

**Target early adopters & Honest Pilot Ledger:**

| Pipeline / Milestone | Status | Evidence / Next Action |
|---|---|---|
| 4 reference kernel tasks (`int8_quant_dot`, `json_ndjson_scan`, `merkle_blake3_batch`, `rle_delta_codec`) | `reproducible locally` | Open Rust crates inside `tasks/` with full WASM + Zen 5 benchmark receipts |
| Dedicated Testnet NetUID (`673`) 5-UID deployment, dual-validator consensus & Drand `set_weights` | `live` | 5 live UIDs (`0..4`), 3 `serve_axon` endpoints, 12x 72B commits, bit-exact `UID 0` vs `UID 2` consensus (`8607497-0008`), live HTTPS dashboard `https://cycletithe.94-237-97-125.sslip.io` |
| External kernel maintainers (frozen holdout corpus + maintainer merge criteria) | `planned` | Zero fabricated customers or paid pilots claimed; outreach starts after Checkpoint #2 Testnet receipts go live |

---

## 6. Scalability & Economic Sustainability (10% Weight)

- **Warm-template & canonical cache:** Canonicalized source+toolchain hashing (`canonicalize_kernel`) neutralizes Sybil comment-permutation build misses (`O(unique AST)` compilations rather than `O(UIDs)`), while isolated Wasmtime runs execute in milliseconds per sample.
- **No stagnant emission bleeding:** Exponential `0.97^age` decay + `S_target = 2.0` returns unallocated weights to UID 0 rather than entrenching stale miners.
- **Future hardening (Checkpoint #2 / Final):** Ephemeral rootless build containers per compile worker, holdout-seeded evaluation corpus for sponsors, and safe template-level SIMD intrinsics wrappers so miners can unlock explicit `wasm32` / C-ABI SIMD without lifting the `unsafe` ban in `src/kernel.rs`.
