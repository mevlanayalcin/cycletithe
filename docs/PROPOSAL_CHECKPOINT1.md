# CycleTithe — Track 1 Project Proposal (`v0.2.0`, Testnet and local validation)

- **Hackathon:** 2026 Bittensor Global Hackathon (HackQuest) — Track 1 (*Build a Subnet*)
- **Builder:** Mevlana Yalcin (`@mevlanayalcin`), Solo Independent Developer
- **Repository:** `https://github.com/mevlanayalcin/cycletithe` (MIT)
- **Explorer & Public Reveal Verifier:** `https://cycletithe.94-237-97-125.sslip.io` (`/api/testnet`, `/api/reveal/{commit_hash}`, `/api/correlation`, `/api/simulate`)
- **Live Finney Testnet Subnet:** **`NetUID 673`** (5 registered UIDs `0..4`, `register_subnet` `8596581-0007`, `start_call` `8596587-0006`; Epochs 1–4 executed with two validator hotkeys `UID 0` & `UID 2` — both `chain_active=true` after Epoch 3 auto-revealed identically at block `8638749` — using separate Subtensor clients and isolated cold WASM caches; Epoch 4 live nonempty run verified pre-announced window, live pre-deadline `HTTP 425`, finalized deadline hash `0xd24b5765...`, strictly `+30.0s` future BLS12-381 Drand round `34735170`, late-commit exclusion via `sub.at(8638769)`, zero re-farming, identical `epoch_manifest_digest` (`30ff51a4...`), bit-exact `u16` `[52296, 65535, 17531]`, and live extrinsics `8638774-0006` & `8638777-0007`; full receipts in [docs/TESTNET_STATUS.md](TESTNET_STATUS.md) and [docs/testnet_live_epochs.json](testnet_live_epochs.json))
- **Status Summary:** Core incentive engine, Rust→WASM sandbox/meter (`wasmtime==51.0.0`, `rustc 1.100.1`), 5 task suites (including LLM grouped INT4 KV-cache dequantization), 10-epoch deterministic simulation, and Bittensor `11.3.8` validator/miner runtime passed all 85 local tests. The Zen 5 measurements below show how performance varies between runs. Finney Testnet **`NetUID 673`** multi-epoch receipts and the public HTTPS Verification Console are `live` (single operator host; independent second-operator validator onboarding, container worker deployment on Docker-enabled hosts, and sponsor kernel bounties are `planned` for Checkpoint #2 and Bitstarter rollout).

---

## 1. Problem Statement & Bittensor Rationale

High-value algorithmic kernels — LLM grouped INT4 KV-cache attention loops, quantized INT8 inner products, streaming NDJSON scanners, Merkle batch verifiers, and compressed columnar codecs — sit on the critical path of AI inference and data systems, yet optimizing them requires discrete combinatorial search rather than static gradient training.

Why centralized bounty boards and first-generation optimization subnets fall short:
- **Centralized bounties** cannot sustain continuous adversarial search or re-run permissionless verification as input distributions shift.
- **Our synthetic comparison** rewards multiple UIDs per epoch with naive raw-source deduplication (`counts[artifact_hash]`). In our synthetic SN83-style baseline, 20 comment-obfuscated clone UIDs plus a post-reveal copier captured **`97.62%` (`20.5 / 21`)** while delivering zero incremental speedup, and stale leaders retained weights once progress stalled.

Bittensor gives CycleTithe stake-weighted decentralized validation with Yuma Consensus accountability plus native `UID 0` weight routing (supporting owner-burn configuration on mainnet) so idle capacity during stagnation stops subsidizing stale miners.

---

## 2. Incentive Mechanism Design (30% Weight)

CycleTithe turns algorithmic optimization into a **Telescoping Frontier Optimization Commodity**:

1. **Deterministic Cost Metric (`cycletithe/meter.py`):**
   Candidates submit only `src/kernel.rs` (`<= 32 KiB` UTF-8), filtered by a comment-stripped token and regex filter (`unsafe`, `extern`, `env!`, `option_env!`, `file!`, `include*!`, `mod x;`, `macro_rules!`, `#[global_allocator]`), compiled offline to `wasm32-wasip1` with `--remap-path-prefix` (identical SHA-256 across distinct host paths), `RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_FSIZE`, process-group `SIGKILL`, and required container worker isolation on permissionless validators (`Dockerfile.compile-worker`, enforced at live startup unless explicitly opted in for single-operator testnet host), then executed in fresh per-sample `wasmtime.Store` sandboxes (single fuel budget spanning instantiation + `_initialize` + `alloc` + `run`, `16 MiB` RAM cap, `32 KiB` Data / `192 KiB` Code / `64`-page initial-memory caps, ABI signature & pointer-bounds checks):
   $$\text{Cost}(M, x) = F(M, x) + 1024 \cdot P_{\text{peak}}(M, x) + 4096 \cdot G_{\text{grown}}(M, x)$$
2. **Pre-Commit + Strictly Post-Deadline BLS12-381 Drand Reveal (`chain.py`, `protocol.py`, `validator.py`):**
   Miners post 72-byte `ct1|<ch>|<epoch>|<64hex>` channel commitments (`ct2` domain-separated hashing mandatory live) and phase-gate HTTP reveals (`425 Too Early`) until `finalized_block() > commit_deadline_block`. Validators enforce `finalized_block() > deadline_block` before snapshot reads, derive a strictly future Quicknet round via `ceil` (`>= 30.0s` after `Timestamp.Now(deadline_block)`, failing closed if unavailable), verify the beacon's **Quicknet BLS12-381 pairing signature** via `bittensor-drand`, and fetch reveals via SSRF-guarded, proxy-free, hard-deadline `64 KiB`-capped raw streaming HTTP.
3. **Dual Tail Regression Gate + Pre-Compile Hotkey Cooldown (`scoring.py`, `validator.py`):**
   Miners must pass byte-exact SHA-256 parity across all $m$ Drand-seeded inputs and maintain $\min_i \ln(\text{Cost}(A, x_{e,i}) / \text{Cost}(C, x_{e,i})) \ge -0.02$ against the canonical reference $R_T$ and the standing champion when present. Only candidates at least `0.005` above the running frontier face the additional comparison against the latest winner within the epoch. This includes previously paid resubmissions, which cannot earn again. Missing this threshold alone carries no cooldown. Failures and missing reveals trigger a full `2`-epoch **hotkey-keyed** cooldown checked *before* fetch or compilation.
4. **Champion Archive + Telescoping Frontier (`tick_eps = 0.005`):**
   Each epoch re-meters up to `K = 8` archived champions on $X_e$ (eliminating inter-epoch seed jitter, broken-champion stalls, and cross-epoch A/B ping-pong farming) and awards marginal gain $\Delta_k = \bar{g}_k - F_{\text{run}} \ge 0.005$ chronologically with `bounty_weight` locked at award time.
5. **Sealed Atomic Ledger, Exponential Decay & UID 0 Reserve Target (`S_target = 2.0`, `decay = 0.97`):**
   Full-precision state transitions seal atomically in SQLite *before* `set_weights` broadcast (retries and restarts yield identical `u16` wire vectors; live `dry_run` never mutates state). Shortfall routes to `UID 0` as a reserve target (owner-held sink on testnet; mainnet owner-burn configured at deployment).

---

## 3. Empirical Validation & Live Testnet Evidence

- **Proxy & Selection Fidelity (`scripts/measure_correlation.py`, 5 tasks × 2 stages = 10 variants vs AMD EPYC Zen 5 native):**
  - Native timings and correlations below are from the [committed benchmark](benchmarks/fuel_wallclock_correlation.json).
  - `int4_kv_cache_dequant` (`honest_v2`, algebraic zero-point hoisting + deinterleaved query lanes): `6.13x` Wasmtime fuel, **`25.59x` native Zen 5** vs reference kernel.
  - `json_ndjson_scan` (`honest_v2`): `16.75x` fuel, **`28.04x` native Zen 5** vs reference kernel.
  - Aggregate correlation: Fuel Pearson **`r = 0.8677`** (`rho = 0.8545`), Paid full-cost Pearson **`r = 0.8345`** (`rho = 0.7697`), within-task native selection accuracy `5 / 5` in the committed run, `0` fuel variance across replays (`wasmtime 51.0.0`, `rustc 1.100.1`).
  - A repeat at `4c21357` selected the fastest native variant in 4 of 5 tasks. Pearson correlations were `0.9335` for fuel and `0.9109` for paid cost. Native timings and rankings vary with load. Fuel counts were deterministic in both runs.
  - Both runs rejected all 15 adversarial kernels (`5` parity mismatch, `5` tail regression, `5` 24 MiB memory-bomb traps).
- **10-Epoch Deterministic Simulation (`web/data/epoch_receipts.json`, CI SHA-verified):**
  - 20 real comment-obfuscated Sybil clones + copier earn **`0.0000`** under CycleTithe vs **`97.62%` (`20.5/21`)** in the synthetic SN83 comparator.
  - Stagnation Epochs 6–10 raise `UID 0` reserve target strictly each epoch, reaching **`96.67%`** by Epoch 100 without advances.
- **Live Finney Testnet `NetUID 673` Multi-Epoch Results (Epochs 1–4):**
  - Epochs 1–3 converged identically on-chain across `UID 0` and `UID 2` (Epoch 3 auto-revealed at block `8638749` as `{0: 0.367362, 1: 0.499120, 3: 0.133518}`, flipping both validators to `chain_active = true`). In the Epoch 4 snapshot, metagraph `total_stake` balances stood at `UID 1` (`6,155.24 α₆₇₃`), `UID 3` (`502.80 α₆₇₃`), and `UID 2` (`105.02 α₆₇₃`). Adversary `UID 4` remained at **`0.000 α₆₇₃` (`0` emission, `0` incentive, `0` dividends)**.
  - Epoch 4 (`8638774-0006` & `8638777-0007`) exercised the full hardened commit-reveal path live on Channel 4 (`int4_kv_cache_dequant`): pre-announced window (`8638755..8638769`), live pre-deadline `HTTP 425 Too Early` lock (`finalized=8638764`), finalized deadline hash (`0xd24b5765...`), strictly `+30.0s` future BLS12-381 Quicknet round `34735170`, block-pinned `sub.at(8638769)` exclusion of late adversary commit (`block 8638771`), zero re-farming on re-submitted honest kernels, identical `epoch_manifest_digest` (`30ff51a4...`), bit-exact `bittensor 11.3.8` `u16` wire weights `[52296, 65535, 17531]`, and monotonic stagnation rise `0.367362 -> 0.386341`.

---

## 4. What a judge can reproduce

Run `python -m scripts.verify_epoch4` after installing the package. The [fixed Epoch 4 receipt](evidence/finney_673_epoch4.json) records two on-time evaluations, no new frontier credit, and one late commitment. The script verifies the Quicknet signature and checks the recorded validator outputs against the pinned SDK. It does not contact a chain node.

The current candidate includes changes made after Epoch 4. Local tests exercise interrupted settlement, forged JSON decisions, receipt tampering and the withdrawal of future credit on a demonstrated champion failure. The archived testnet run predates these changes. Credits awarded in Finney Epochs 1–4 have no recorded binary binding and cannot be withdrawn by this rule.

### Protocol features and test coverage beyond the offline archive verifier

- Strictly post-deadline Quicknet Drand rounds (`ceil` >= `30.0s` after finalized `Timestamp.Now(deadline_block)`) + real `bittensor-drand` BLS12-381 cryptographic verification + unconditional round enforcement + fail-closed timestamps;
- Lifetime-safe comment-stripped static filter (closing `'r"\"/*"` and nested `use std::{...}`) + `env!`/`option_env!`/`file!`/`mod x;` ban + `--remap-path-prefix` deterministic two-directory builds + process-group `SIGKILL` + pinned `wasmtime==51.0.0` + `startup_ref_fuel_vector` + `unsafe extern "C" fn run` + `CYCLETITHE_BUILD_WRAPPER` contract (`Dockerfile.compile-worker` shipped as blueprint);
- Write-once `BEGIN IMMEDIATE` persist-before-submit SQLite epochs isolated by `(network, netuid, execution_mode, validator_hotkey)`, non-destructive live `dry_run`, full-precision persistence, locked award-time `bounty_weight`, frozen migrated rows, exact Epoch 1→2 reconciliation (`S_2 = 1.304407624 -> 0.347796`), and bit-exact `bittensor==11.3.8` `u16` encoding;
- Persistent `K = 8` anti-ping-pong champion archive + permanent `paid_binaries` table + broken-champion recovery;
- Block-pinned `sub.at(deadline_block)` metagraph/channel reads + malformed record isolation + mandatory live `ct2` commitments + live-verified `HTTP 425` reveal gate + SSRF/raw-byte-capped/identity-encoded reveal fetching + pre-compile full 2-epoch hotkey cooldowns;
- Honest separation of testnet archive vs live RPC, single-operator two-key topology, and UID 0 owner-held reserve sink vs mainnet burning.

---

## 5. Market Relevance, Honest Pilot Ledger & Roadmap

| Milestone | Status | Evidence / Next Action |
|---|---|---|
| 5 reference & LLM inference Rust→WASM tasks (`int4_kv_cache_dequant`, `int8_quant_dot`, `json_ndjson_scan`, `merkle_blake3_batch`, `rle_delta_codec`) | `reproducible locally` | Open Rust crates in `tasks/` with reproducible WASM + Zen 5 benchmark receipts |
| Finney Testnet `NetUID 673` multi-epoch deployment (Epochs 1–4) & Explorer MVP | `live (single operator host)` | Live extrinsics in [docs/TESTNET_STATUS.md](TESTNET_STATUS.md); explorer at `https://cycletithe.94-237-97-125.sslip.io` |
| External second-operator validator host & sponsor-funded held-out kernel bounties | `planned` | Zero fabricated customers or paid pilots claimed; outreach & multi-operator testnet onboarding targeted for Checkpoint #2 (Dec 13–22) and Bitstarter incubation |
