# CycleTithe Mechanism Specification (`v0.1.1`)

## 1. Design Objective

CycleTithe turns algorithmic kernel optimization into a deterministically metered Bittensor commodity while defending against clone farms, post-reveal copiers, seed overfitters, UID reassignment hijacking, and validator consensus drift.

Miners submit candidate `src/kernel.rs` source modules inside an anchored template crate. Validators compile candidates to `wasm32-wasip1`, enforce byte-for-bit output parity against the canonical reference binary across $m$ Drand-seeded inputs $X_e$, meter execution inside isolated Wasmtime instances, gate tail regressions against **both** the canonical reference and the standing champion, and reward only strictly net-new marginal advances.

---

## 2. Deterministic Cost Functional

For task $T$, module $M \in \{R_T, B_{T,e}, C\}$, and input vector $X_e = (x_{e,1}, \dots, x_{e,m})$ derived from `BLAKE2b-256(drand_sig_e || "|" || task_id)`:

$$
\text{Cost}(M, x) = F(M, x) + \alpha \cdot P_{\text{peak}}(M, x) + \beta \cdot G(M, x)
$$

Where:
- $F(M, x)$: Wasmtime consumed fuel instructions over **all** guest execution from instantiation and `_initialize` through `alloc + run` completion (`consume_fuel = True`, `cranelift_nan_canonicalization = True`, `wasm_threads = False`, `wasm_relaxed_simd = False`, per-task `fuel_cap` from `TaskContract`). Zero post-init fuel refill is granted.
- $P_{\text{peak}}(M, x)$: peak Wasmtime linear memory pages (`64 KiB` per page, capped at `16 MiB` / `256` pages).
- $G(M, x) = \max(0, P_{\text{after}} - P_{\text{before}})$: **grown linear memory pages** added during candidate allocation and execution (`alpha = 1024`, `beta = 4096`; stored in `grown_pages` / legacy `grow_calls` field).
- Every sample instantiates a **fresh `wasmtime.Store` and guest instance**, eliminating static state leakage between samples.

---

## 3. Sandbox, Isolation & Anti-Regression Gates

1. **Patch & Build Gate (`cycletithe/sandbox.py`):** Submissions may modify **only** `src/kernel.rs` (`<= 32 KiB`). Whitespace-bypassed macros (`include* !`, `asm !`, `macro_rules !`), `unsafe`, `extern`, braced std/core I/O imports (`use std::{fs, ...}`), and path/section attributes (`#[path]`, `#[cfg_attr]`, `#[no_mangle]`, `#[export_name]`, `#[link_section]`, `#[recursion_limit]`) are rejected statically. Builds invoke `cargo build --lib --target wasm32-wasip1 --release --offline` under `RLIMIT_CPU`, isolated empty `HOME`, `TimeoutExpired` protection (`cargo_timeout`), and canonicalized source+toolchain cache keys (`rustc --version`, `Cargo.toml`, `src/lib.rs`, `canonicalize_kernel(src)`). Full container/namespace isolation per worker is tracked for mainnet validator hardening.
2. **Binary Inspection (`cycletithe/meter.py`):** Compiled `.wasm` binaries are capped at `262,144` bytes with static Data sections `<= 32,768` bytes (anti-lookup-table bound). Imports are strictly whitelisted to `wasi_snapshot_preview1`; `clock_time_get`, `random_get`, and `proc_exit` trap deterministically if called.
3. **Dual Tail Regression Gate (`cycletithe/scoring.py`):** Define sample log cost ratio against baseline $A \in \{R_T, B_{T,e}\}$:

$$
g_i(C; A) = \ln\!\left(\frac{\text{Cost}(A, x_{e,i})}{\text{Cost}(C, x_{e,i})}\right), \qquad \bar{g}(C; R_T) = \frac{1}{m}\sum_{i=1}^{m} g_i(C; R_T)
$$

A submission must pass **both**:
- **Reference gate:** $\min_i g_i(C; R_T) \ge -\delta_{\text{floor}}$ (`delta_floor = 0.02`)
- **Champion gate** (whenever $B_{T,e} \neq R_T$): $\min_i g_i(C; B_{T,e}) \ge -\delta_{\text{floor}}$

Any parity failure, trap, missing reveal, commit mismatch, or tail regression triggers `cooldown_epochs = 2` on that UID/task, persisted across validator restarts in SQLite.

---

## 4. Six-Phase Epoch State Machine

1. **Commit (`epoch == e`, `commit_block <= deadline`):** Miner hashes candidate source with hotkey and secret salt:
   $$
   H = \text{BLAKE2b-256}\big(\text{patch\_bytes} \parallel \text{"|"} \parallel \text{hotkey} \parallel \text{"|"} \text{salt}\big)
   $$
   and posts to Subtensor `set_channel_commitment` mapped per task (`TASK_CHANNELS[task_id]`, `reveal_round=None` for immediate public commit metadata or explicit future Drand round for timelock). Chain readers override self-reported `commit_block`, `hotkey`, and `uid` with authenticated chain/metagraph fields.
2. **Seed Derivation:** Validators fetch Drand Quicknet beacon (`target_round` pinned per epoch when configured; live mode fails closed without falling back to deterministic seed strings) and derive `inputs_by_task[T]`.
3. **Preimage Reveal & Compilation:** Validators fetch `/reveal/{commit_hash}` (rejecting previously evaluated `commit_hash`es and late blocks), verify `verify_commit_hash`, and compile `src/kernel.rs`. Missing/invalid reveals trigger cooldowns.
4. **Standing-Champion Anchored Evaluation:** When $B_{T,e} \neq R_T$, the standing champion WASM is re-metered once on the *same* $X_e$ so inter-epoch seed variance yields exact `0.0000` advantage to unimproved clones. Candidates are evaluated with their pinned `TaskContract` limits and checked for byte-exact SHA-256 parity across all $m$ samples.
5. **Telescoping Frontier Attribution (`score_epoch_deltas`):**
   - Eligible miners are sorted chronologically by `(commit_block, -mean_log_gain, commit_hash)`.
   - Starting from $F_{\text{prev}} = \bar{g}(B_{T,e}; R_T)$, each passing candidate checks:
     $$
     d_k = \bar{g}_k(C_k; R_T) - F_{\text{run}}
     $$
     If $d_k \ge \varepsilon$ (`tick_eps = 0.005` admission threshold), miner receives $\Delta_k = d_k$ and updates $F_{\text{run}} \leftarrow \bar{g}_k$. Otherwise $\Delta_k = 0$ (`below_frontier_or_tick`).
   - Within an epoch for a fixed accepted endpoint $\bar{g}_{\text{final}}$, admitted marginal increments sum identically regardless of clone count or clean subdivision: $\sum \Delta_k = \bar{g}_{\text{final}} - F_{\text{prev}}$.
6. **Hotkey-Bound Decayed Credit & UID 0 Burn Target (`update_ledger_and_weights`):**
   - Credits decay exponentially across epochs ($\gamma = 0.97$) and bind strictly to **hotkey** joined against the current active `active_hotkeys` snapshot (so deregistered UIDs drop cleanly and reassigned UIDs cannot inherit prior owners' credit):
     $$
     U_{\text{hk}, t} = \sum_{(e,T,\text{hk})} w_T \cdot \Delta_{e,T,\text{hk}} \cdot \gamma^{\,t - e}
     $$
   - Let $S_t = \sum_{\text{hk active}} U_{\text{hk}, t}$ and canonical target capacity $S_{\text{target}} = 2.0$:
     $$
     w_{\text{burn}}(t) = 1 - \min\!\left(1,\; \frac{S_t}{S_{\text{target}}}\right), \qquad w_u(t) = (1 - w_{\text{burn}}(t)) \cdot \frac{U_{\text{hk}(u), t}}{S_t}
     $$
   - **Operational Burn Requirement:** On Subtensor, `w_burn(t)` outputs a **target weight to `UID 0`**. Real emission burning requires verifying on-chain during subnet deployment that `UID 0` holds the subnet owner's burn hotkey / Subtensor owner-burn configuration and compatible `MaxWeightsLimit`.

---

## 5. Threat Model Summary

| Attack Vector | Defense Layer | Enforced Outcome |
|---|---|---|
| **Sybil clone farm** (exact or comment/obfuscated variants) | Sort by chain `commit_block` + standing-champion re-eval on $X_e$ + canonical cache hash | Clones earn `0.0000` weight; identical split invariance |
| **Post-reveal copier / spoofed `commit_block` or `uid`** | Chain `hotkey` / `block` override + deadline gate + `BLAKE2b` preimage | Spoofs fail; late copy earns `Delta = 0` |
| **Selective non-reveal ("free option")** | `missing_reveal` triggers `cooldown_epochs = 2` persisted in SQLite | Penalized across epochs/restarts |
| **Champion-relative tail overfitter** | Dual tail gate vs both $R_T$ and champion $B_{T,e}$ | Rejected (`champion_tail_regression`) + cooldown |
| **UID deregistration / reassignment hijack** | Credit ledger keyed by `(hotkey -> active_uid)` snapshot | New UID owner starts at `0.0000` |
| **Compiler DoS / attribute / `include!` escape** | Whitespace-aware AST/regex gate + `TimeoutExpired` + `RLIMIT_CPU` | Rejected cleanly before or during build |
| **Init-hook free fuel exploit** | Single `store.set_fuel` budget before WASM instantiation | `_initialize` + `alloc` + `run` metered together |
| **Stagnant rent extraction** | `0.97^age` decay + `S_target = 2.0` shortfall routed to UID 0 | Stale weight decays monotonically |
