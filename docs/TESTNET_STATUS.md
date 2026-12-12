# CycleTithe — Finney Testnet Verification & Multi-Epoch Status (`NetUID 673`)

- **Network:** Bittensor Finney Testnet (`wss://test.finney.opentensor.ai:443`)
- **Registered Subnet:** **`NetUID 673`** (`CycleTithe`, state `STARTED`, `tempo = 360`, `neuron_count = 5`, `pool_emission_enabled = True`, `commit_reveal_weights_enabled = True`, `commit_reveal_period = 1`)
- **Execution Topology Disclosure:** All five testnet keys (`UID 0..4`) are currently operated by `@mevlanayalcin` on one workstation host; in Epoch 3 onward, `UID 0` (`cycletithe_owner`) and `UID 2` (`cycletithe_val1`) run with **separate Subtensor WebSocket clients and separate isolated cold `.cache_wasm` directories**. Independent second-operator validator hosting is planned for Checkpoint #2.
- **UID 0 Reserve Sink Disclosure:** On Finney Testnet `NetUID 673`, unallocated reserve weight (`w_burn` / `w_reserve`) targets `UID 0` (the subnet owner's hotkey — an owner-held sink, not cryptographically burned on testnet). Mainnet emission burning requires enabling Subtensor owner-burn policy at deployment.
- **Public Receipt Explorer & Reveal Archive:** `https://cycletithe.94-237-97-125.sslip.io` (`/api/testnet` serves the archived snapshot below; `/api/reveal/{commit_hash}` serves public preimages; `/api/simulate` is a simulation-only counterfactual).
- **Archived JSON Receipt Artifact:** [docs/testnet_live_epochs.json](testnet_live_epochs.json)


This public demonstration covers Epochs 1–4. The operator’s later Epoch 5 and Epoch 6 database records show two successful submissions per epoch under the previous software and no new awards. The upgrade was tested on private copies of the two databases. The [read-only compatibility rule](MECHANISM_SPEC.md#reading-the-submitted-epoch-5-and-epoch-6-records) pins the four original records (two per epoch). The public verifier covers the Epoch 4 fixture only.

---

## 1. Genesis Subnet Activation & Initial Drand Auto-Reveal
- `register_subnet`: Extrinsic `8596581-0007` (`block_hash`: `0xe5a374f3e3e17c4c0755a9ae140906e679e2c2e84a74b79637436bf1664ad57c`, `registration_mode = immediate`, lock cost `τ1.000000000`, fee `τ0.001731779`)
- `set_subnet_identity`: Extrinsic `8596584-0007` (`block_hash`: `0xad7f5f78561766f9cf8cd295e4a6825868668e52c6ef25ed2920c2c9310c0053`, `subnet_name = CycleTithe`)
- `start_call`: Extrinsic `8596587-0006` (`block_hash`: `0x5beea0b8e20a05af733f6249238a4e9b8db01d93e342506b9d59fd96e97ac692`, event `FirstEmissionBlockNumberSet (673, 8596588)`)
- `add_stake` (`cycletithe_owner` UID 0, `0.20 τ`): Extrinsic `8596609-0006` (`0x131aab218bb65b5954bdd99b64ea51ddad0f6aadc83a1a5f213af104200f2ba2`)
- Initial `set_weights` (`UID 0` -> `[0: 0.10, 1: 0.90]`, Drand `reveal_round = 34567612`): Extrinsic `8596688-0006` (`0x41b848f6772023c63b0fe9bb0d8e356dd660b451b0f90a7ea57d3551df8f6782`) — verified auto-revealed on-chain as `{0: {0: 0.100004, 1: 0.899996}}`.

---

## 2. Historical Epochs 1 & 2 (Pre-Hardening Receipts & Exact Economic Reconciliation)

> **Audit Correction Note:** Epochs 1 and 2 were executed before the `v0.2.0` protocol hardening (`safety_lead_rounds = +10` future Drand rounds, BLS12-381 signature check, and award-time `bounty_weight` locking). They are preserved intact below as historical receipts rather than rewritten.

- **Epoch 1 (Blocks `8607422..8607976`, 4 Tasks — Channels `0..3`):**
  - `serve_axon`: `UID 1` (`8607422-0006`), `UID 3` (`8607425-0007`), `UID 4` (`8607428-0006`).
  - 12 compact 72B `ct1|...` commitments (`blocks 8607431..8607464`); Drand Quicknet round `34609506`.
  - 8 Wasmtime advances (`UID 1` + `UID 3`) and 4 dual-tail-gate rejections on adversary `UID 4` (`0.000000`).
  - Both validator hotkeys (`UID 2`: `8607497-0008`, `UID 0`: `8607974-0006`) auto-revealed identical on-chain weight vectors at block `8608373`: `{0: 0.399535, 1: 0.433783, 3: 0.166682}` (`UID 4` absent / `0.0`), yielding live Yuma dividends on `UID 2` (`dividends = 82`).
- **Epoch 2 (Blocks `8608448..8608508`, Adding 5th LLM Task `int4_kv_cache_dequant` — Channel `4`):**
  - 15 compact 72B `ct1|...` commitments across Channels `0..4`; Drand round `34613646`.
  - 2 advances on `int4_kv_cache_dequant` (`UID 1`: `+1.531841`, `UID 3`: `+0.096812` -> `1.62865`), 13 rejections (`UID 4` rejected by `tail_regression:-0.3775<-0.02` on Ch.4 and `cooldown_active` on Ch.0..3 -> `0.000000`).
  - Both validator hotkeys submitted identical target weights in the same reveal round `34613693`: `UID 0` (`8608503-0005`) and `UID 2` (`8608506-0006`) -> auto-revealed identically on-chain as `{0: 0.347796, 1: 0.514557, 3: 0.137647}` (`UID 4` absent / `0.0`).
  - **Exact Epoch 1 → Epoch 2 Credit Reconciliation:** Epoch 1 ran with 4-task weights `{int8_quant_dot: 0.35, json_ndjson_scan: 0.25, merkle_blake3_batch: 0.20, rle_delta_codec: 0.20}` (`S_1 = 1.200926200`, `w_reserve = 1 - 1.200926200 / 2 = 0.399537`). When Task 5 (`int4_kv_cache_dequant: 0.25`) was added prior to `v0.2.0` award-time locking, the 4 legacy task weights shifted to `{0.25, 0.20, 0.15, 0.15}`, repricing Epoch 1's 8 advance rows (`int8`: `0.513610+0.121392`, `json`: `1.751341+0.827625`, `merkle`: `0.557369+0.276525`, `rle`: `0.692447+0.143329`) to `S_1' = 0.924994200`:
    $$S_2 = 0.97 \times 0.924994200 + 0.25 \times (1.531841 + 0.096812) = 0.897244374 + 0.407163250 = 1.304407624 \implies w_{\text{reserve}, 2} = 1 - \frac{1.304407624}{2} = 0.347796188 \approx 0.347796$$
    *(UID 1 = `0.514560`, UID 3 = `0.137644`, exact to 6 decimals. In `v0.2.0`, migrated rows are frozen on DB startup and every new `FrontierAdvance` permanently locks `bounty_weight` at award time so future task additions never reprice historical credits.)*
- **4-Day On-Chain Emission Observation (Block `8638555`, 2026-12-11):**
  - Across ~30,000 blocks following Epoch 2's auto-reveal, real α₆₇₃ stake accrued on-chain to `UID 1` (`6,081.57 α₆₇₃`), `UID 3` (`483.09 α₆₇₃`, starting from `0.000`), `UID 2` (`104.83 α₆₇₃`), and `UID 0` (`13,232.97 α₆₇₃` subnet alpha stake), while adversary `UID 4` remained at **`0.000000000 α₆₇₃` (`0` emission)**.

---

## 3. Hardened `v0.2.0` Live Epoch 3 — Strictly Future BLS12-381 Drand & Stagnation Decay (Blocks `8638662..8638670`)

Executed with `v0.2.0` protocol hardening (`scripts/run_live_testnet_round.py --netuid 673 --epoch 3 --stagnation-only`):
- **Separate Clients & Cold WASM Caches:** `UID 0` (`cycletithe_owner`) and `UID 2` (`cycletithe_val1`) each created independent `CycleTitheChainClient` connections and compiled all 5 reference crates from scratch into isolated empty temporary cache directories (verified identical canonical reference hashes with `--remap-path-prefix`).
- **Strictly Post-Deadline Future Drand Quicknet Beacon (`BLS12-381 Verified`):**
  - `commit_deadline_block = 8638662` -> pinned `+10` rounds strictly in the future: **Round `34734642`** (`published_at_s = 1797007290`, `source = drand_quicknet_pinned_bls`, **`bls_verified = true`** via `bittensor-drand`, signature `ac5f8b0026d3a121573e23b344c5710eea8de0384d437c03d19d74cfc15fbf192d0ba91f7f913a5159a8a1e4ec2533a6`).
- **Exact Monotonic Stagnation Decay (`0.97`):**
  - With `0` new frontier advances in Epoch 3, `UID 0` reserve target rose strictly from `0.347796` (Epoch 2) to **`0.367362`** (`1 - 0.97 * (1 - 0.347796) = 0.36736212`).
  - **Identical Dual-Validator Consensus Vector:** `UID 0 (reserve target) = 0.367362`, `UID 1 (honest_v1) = 0.499123`, `UID 2 (val1) = 0.000000`, `UID 3 (honest_v2) = 0.133515`, `UID 4 (overfitter) = 0.000000` (`weights_identical = true`, `cost_matrix_identical = true`).
  - **Live Drand-Timelocked `set_weights` (`UID 0`):** Extrinsic `8638665-0009` (`block_hash`: `0x0b5dd95f0014b0584d939e9ddc44c8ba2bece55196df6f03cd1c71bfef7a2fbd`, `reveal_round = 34734993`)
  - **Live Drand-Timelocked `set_weights` (`UID 2`):** Extrinsic `8638668-0007` (`block_hash`: `0xfebfbc6896600f6d7e140ab5cd39e573bcf651283ad9df37066f365a2c79ce84`, `reveal_round = 34734998`)
  - **Auto-Reveal & Validator Activity Confirmed (Block `8638749`):** Both timelocked Epoch 3 commits auto-revealed identically on-chain as `{0: 0.3673620155215878, 1: 0.4991203418100395, 3: 0.13351764266837268}` (`UID 4` absent), flipping both validator hotkeys (`UID 0` & `UID 2`) to **`chain_active = true`** on Finney (`UID 0` `dividends=65370, incentive=24075`; `UID 1` `incentive=32709`; `UID 3` `incentive=8750`; `UID 2` `dividends=164`; adversary `UID 4` `emission=0, incentive=0, dividends=0`).

---

## 4. Hardened `v0.2.0` Live Nonempty Epoch 4 — Pre-Announced Window, Live HTTP 425 Lock & Zero Re-Farming (Blocks `8638755..8638777`)

Executed end-to-end on Finney Testnet `NetUID 673` (`scripts/run_live_testnet_round.py --netuid 673 --epoch 4 --tasks int4_kv_cache_dequant --commit-window-blocks 14`):
- **Pre-Announced Commit Window (Published Before First Commit):** `commit_start_block = 8638755`, `commit_deadline_block = 8638769`.
- **Live `serve_axon` & `ct2` Channel 4 Commitments:**
  - `UID 1` (`honest_v1`): `serve_axon` `8638756-0010`, 72B `ct1|4|4|5f371cf5...` at block **`8638765`** (in window).
  - `UID 3` (`honest_v2`): `serve_axon` `8638759-0006`, 72B `ct1|4|4|00d1c222...` at block **`8638768`** (in window).
  - `UID 4` (`overfitter`): `serve_axon` `8638762-0006`, 72B `ct1|4|4|8d755935...` at block **`8638771`** (> `8638769`, cleanly excluded by block-pinned `sub.at(8638769)` snapshot!).
- **Live Observed Pre-Deadline `HTTP 425 Too Early` Preimage Lock:**
  - Probed `GET /reveal/5f371cf5...` on `:8091` at finalized block `8638764 <= 8638769` -> returned **`HTTP 425`** (`{"detail":"preimage_locked_until_block:8638769"}`).
- **Finalized Deadline Hash & Strictly `+30.0s` Future BLS12-381 Quicknet Beacon:**
  - Waited for `finalized_block() >= 8638769` during Epoch 4 execution (`v0.2.0` subsequently tightened both validator and runner gates to strict `finalized_block() > deadline_block`): `commit_deadline_block_hash = 0xd24b5765c14b4aca1509926c5071be16413c2c222256bc7ad328d6cc0e72a7de`, `Timestamp.Now(8638769) = 1797008844.0`.
  - Pinned strictly future round **`34735170`** (`published_at_s = 1797008874 = ts + 30.0s`, `source = drand_quicknet_pinned_bls`, **`bls_verified = true`**).
- **Zero Re-Farming & Bit-Exact Dual-Validator Consensus (9/9 Checks `true`):**
  - Both validators (`UID 0` & `UID 2`, separate Subtensor clients, isolated cold WASM caches, pinned `wasmtime==51.0.0` + `startup_ref_fuel_vector`) fetched post-deadline reveals, compiled cold, re-metered the incumbent champion archive, and rejected both re-submissions via the champion tail & tick gates (`UID 1`: `champion_tail_regression:-0.1304<-0.02`; `UID 3`: `below_frontier_or_tick(gain=1.57210,frontier=1.57215)`) -> `0` advances, monotonic decay `0.367362 -> 0.386341`. *(Exact-binary re-payment prevention via `paid_binaries` is additionally enforced and verified in `tests/test_subnet_protocol.py`.)*
  - *Schedule note:* Testnet Epochs `1..4` used the single-operator runner's sequential epoch counter (`scripts/run_live_testnet_round.py`) with explicit pre-announced windows (`commit_start_block..commit_deadline_block`) stored write-once in `scheduled_windows.db` (`cycletithe/subnet/window.py`), which both `--daemon` and one-shot live validators read by default (`--allow-tempo-calendar` is opt-in only for standalone tempo-calendar operation).
  - Identical validator-invariant **`epoch_manifest_digest`:** `30ff51a4e43592ed854af8cb0c7575101c97970149d3f2723b8660f60c47f0ac`.
  - Identical bit-exact `bittensor==11.3.8` `u16` wire weights: `uids = [0, 1, 3]`, `values = [52296, 65535, 17531]` (`{0: 0.386341, 1: 0.484149, 2: 0.0, 3: 0.129510, 4: 0.0}`).
  - **Live Drand-Timelocked `set_weights` (`UID 0`):** Extrinsic `8638774-0006` (`block_hash`: `0xfc8824451ff9b15380952ba04cc1107a5b2bd45233c881f70d8835c77a0915f3`, `reveal_round = 34736537`).
  - **Live Drand-Timelocked `set_weights` (`UID 2`):** Extrinsic `8638777-0007` (`block_hash`: `0xee052d9c5846d18d4c6ca2e60097c3bac9f2c50e5976932e745dcb3edcb1f37e`, `reveal_round = 34736542`).
  - Persistent scheduled epoch sync timer (`cycletithe-epoch-sync.timer`, every 6h < 5,000-block `activity_cutoff`, writing to `~/.local/share/cycletithe/latest_live_epoch.json` without mutating committed repo docs) keeps both validators active continuously.

---

## 5. Dedicated Testnet Wallets (Public SS58 Only — stored outside repository at `~/.bittensor/wallets/`)
| UID | Role / Strategy | Coldkey SS58 | Hotkey SS58 | Stake at #8638755 (`α₆₇₃`) | Active / Permit |
|---|---|---|---|---|---|
| `0` | `cycletithe_owner` (validator + UID 0 reserve sink) | `5DCUfYZRNmVkZtdSu8xoKGaUrnEvY2aavp2yacdBpKRJbaJi` | `5ECa2JRiN7DztkwxjTpzEVcmy9qBAZdK6fUG3UX1Tt6HH84D` | `13,321.24` | `True / True` |
| `1` | `cycletithe_miner1` (`honest_v1`, `:8091`) | `5Dw53pAphCU5EPFcV2uFyXtBmag21Qd42GLbWf4sSGH71hFb` | `5DUd5iusjRrEPJr18FQnfBEXTGSASieHLyajN7RiQfY7tDHC` | `6,155.24` | `False / True` |
| `2` | `cycletithe_val1` (second validator key) | `5GvDsNHrTuGDHKQDSHbArAYncWXvEQWoC4tDuUjbp7LuYXVB` | `5EeEUjZdkc7H3nMU7iKQSNVp1JtrKBEcT9cKfcWcnR3fzsMR` | `105.02` | `True / True` |
| `3` | `cycletithe_miner2` (`honest_v2`, `:8093`) | `5DAiY3Qbrr8tFsDraeWNGzXF6R4THGymdeJEtbd5mhmGxaS8` | `5CHxAPJJCwU2yuMD52jMeDcxDAy6WtA5NW7qmZZCngAgbMy7` | `502.80` | `False / True` |
| `4` | `cycletithe_adversary` (`overfitter`, `:8094`) | `5CV1DFKqNii2cTZwC2g413SmsHVWkN1snGu6PjDPr1G3jgLE` | `5CcT4sKq4dzdAeZ33TZLLydKrGpvDvt2B276hw8YrWNTFixN` | `0.00` | `False / False` |
