# CycleTithe — Live Testnet & Verification Status

- **Network:** Bittensor Finney Testnet (`wss://test.finney.opentensor.ai:443`)
- **Live Registered Subnet:** **`NetUID 673`** (`CycleTithe`, state `STARTED`, `tempo = 360`, `neuron_count = 5`, `pool_emission_enabled = True`, `commit_reveal_weights_enabled = True`, `commit_reveal_period = 1`)
- **Live Public Explorer & Reveal Verification MVP:** `https://cycletithe.94-237-97-125.sslip.io` (`/api/testnet`, `/api/reveal/{commit_hash}`, `/api/simulate`)
- **Verified Live JSON Receipt Artifact:** [docs/testnet_live_epochs.json](testnet_live_epochs.json)

## 1. Genesis Subnet Activation & Initial Drand Auto-Reveal
- `register_subnet`: Extrinsic `8596581-0007` (`block_hash`: `0xe5a374f3e3e17c4c0755a9ae140906e679e2c2e84a74b79637436bf1664ad57c`, `registration_mode = immediate`, lock cost `τ1.000000000`, fee `τ0.001731779`)
- `set_subnet_identity`: Extrinsic `8596584-0007` (`block_hash`: `0xad7f5f78561766f9cf8cd295e4a6825868668e52c6ef25ed2920c2c9310c0053`, `subnet_name = CycleTithe`)
- `start_call`: Extrinsic `8596587-0006` (`block_hash`: `0x5beea0b8e20a05af733f6249238a4e9b8db01d93e342506b9d59fd96e97ac692`, event `FirstEmissionBlockNumberSet (673, 8596588)`)
- `add_stake` (`cycletithe_owner` UID 0, `0.20 τ`): Extrinsic `8596609-0006` (`0x131aab218bb65b5954bdd99b64ea51ddad0f6aadc83a1a5f213af104200f2ba2`)
- Initial `set_weights` (`UID 0` -> `[0: 0.10, 1: 0.90]`, Drand `reveal_round = 34567612`): Extrinsic `8596688-0006` (`0x41b848f6772023c63b0fe9bb0d8e356dd660b451b0f90a7ea57d3551df8f6782`) — verified auto-revealed on-chain as `{0: {0: 0.100004, 1: 0.899996}}`

## 2. Live 5-UID Protocol & Bit-Exact Dual-Validator Consensus (Blocks `8607422..8607976`)
Executed end-to-end with the production `cycletithe.subnet.{miner,chain,validator}` stack (`scripts/run_live_testnet_round.py`):

- **Live `serve_axon` Endpoints (parsed directly from `Neuron.raw["axon_info"]`):**
  - `UID 1` (`cycletithe_miner1`, `honest_v1`): `http://94.237.97.125:8091` — Extrinsic `8607422-0006` (`0x4972667163451ddc33f3f3a50dee1630adfe04c2a057b4dbe0083864cc6b9316`)
  - `UID 3` (`cycletithe_miner2`, `honest_v2`): `http://94.237.97.125:8093` — Extrinsic `8607425-0007` (`0x130a1809a85b03d1eca5500bc6771014c0dce1227d758fad2434c2259a3609a0`)
  - `UID 4` (`cycletithe_adversary`, `overfitter`): `http://94.237.97.125:8094` — Extrinsic `8607428-0006` (`0xd2a0fd5c3851149feb8f53c87e3a0950121aa8fda2ba7409302d39e36bf605f4`)
- **12 Live Compact On-Chain Channel Commitments (`ct1|<ch>|<epoch>|<64hex>`, `72 bytes <= 128B` Substrate `Raw` cap):**
  - `UID 1` (`honest_v1`, channels `0..3`): blocks `8607431`, `8607434`, `8607437`, `8607440`
  - `UID 3` (`honest_v2`, channels `0..3`): blocks `8607443`, `8607446`, `8607449`, `8607452`
  - `UID 4` (`overfitter`, channels `0..3`): blocks `8607455`, `8607458`, `8607461`, `8607464`
- **Block-Pinned Drand Quicknet Beacon (`commit_deadline_block = 8607466`):**
  - Round `34609506` (`source = drand_quicknet_pinned`, signature `b504fb706a88147228393b00993fe549f75f9807b0b7b765f97c6e618b4b414b2819a4490346e68623c624e47f3c2ec1`)
- **Independent Dual-Validator Consensus (`UID 0` `cycletithe_owner` vs `UID 2` `cycletithe_val1`):**
  - `cost_matrix_identical = true`, `weights_identical = true`, `advances_identical = true`, `w_burn_identical = true`
  - **8 live Wasmtime frontier advances** across all 4 tasks (`UID 1` Stage 1 + `UID 3` incremental telescoping delta)
  - **4 live dual-tail-gate rejections** on adversary `UID 4` (`tail_regression` -> weight **`0.000000`**)
  - **Exact Consensus Weight Vector:** `UID 0 (burn) = 0.399537`, `UID 1 (honest_v1) = 0.433781`, `UID 2 (val1) = 0.000000`, `UID 3 (honest_v2) = 0.166682`, `UID 4 (overfitter) = 0.000000`
  - **Live Drand-Timelocked `set_weights` by Independent Validator `UID 2` (`cycletithe_val1`):** Extrinsic `8607497-0008` (`block_hash`: `0xaaa1e73594c357fd341da385ff08a1483b670ce33ba9fcc0a11969ca8ce7ab69`, `reveal_round = 34610814`) — **verified auto-revealed on-chain** at block `8607963` as `{0: 0.399535, 1: 0.433783, 3: 0.166682}` (`UID 4` adversary = `0.000000`)
  - **Live Matching Drand-Timelocked `set_weights` by Owner Validator `UID 0` (`cycletithe_owner`):** Extrinsic `8607974-0006` (`block_hash`: `0x152bdf65d77c238144fd446cdf6479704818c12d09ea618af6b7964aadf4aa3b`, `reveal_round = 34612253`) — **verified auto-revealed on-chain** at block `8608373` as `{0: 0.39953533936112473, 1: 0.43378254941156225, 3: 0.16668211122731305}` — **17-decimal bit-exact convergence with `UID 2`**, triggering live Yuma Consensus dividends on `UID 2` (`dividends = 82`, `emission = 186,644,466` rao).

## 3. Live Multi-Epoch Execution: Epoch 2 with 5th LLM INT4 KV-Cache Task (`Blocks 8608448..8608508`)
Demonstrates live SQLite ledger hydration across restart, `0.97` exponential decay, standing-champion ratchet, persisted adversary cooldowns, and onboarding of the 5th LLM inference task (`int4_kv_cache_dequant`, Channel `4`):

- **Live `serve_axon` Refresh:** `UID 1` (`8608448-0005`), `UID 3` (`8608451-0005`), `UID 4` (`8608454-0006`)
- **15 Live Compact On-Chain Channel Commitments (`72 bytes <= 128B` Substrate `Raw` cap across Channels `0..4`):**
  - `UID 1` (`honest_v1`, channels `4, 0..3`): blocks `8608457`, `8608460`, `8608463`, `8608466`, `8608469`
  - `UID 3` (`honest_v2`, channels `4, 0..3`): blocks `8608472`, `8608475`, `8608478`, `8608481`, `8608484`
  - `UID 4` (`overfitter`, channels `4, 0..3`): blocks `8608487`, `8608490`, `8608493`, `8608496`, `8608499`
- **Block-Pinned Drand Quicknet Beacon (`commit_deadline_block = 8608501`):**
  - Round `34613646` (`source = drand_quicknet_pinned`, signature `b8b2aa9f89c140c3e1d12bf70ac7df6c6befc81be4abf6306afda0dfe4ba413026a8ccb20199f7d0305da518e999f012`)
- **Independent Dual-Validator Consensus (`UID 0` vs `UID 2` — BOTH Submitted in Same Reveal Round `34613693`):**
  - `cost_matrix_identical = true`, `weights_identical = true`, `advances_identical = true`, `w_burn_identical = true`
  - **2 live LLM INT4 KV-Cache advances** (`int4_kv_cache_dequant` Ch.4: `UID 1` `+1.531841`, `UID 3` algebraic zero-point hoisting incremental `+0.096812` -> `1.62865`)
  - **13 live rejections proving stagnation & adversary defense:** `UID 4` rejected by `tail_regression:-0.3775<-0.02` on Ch.4 and persisted `cooldown_active` on Ch.0..3 -> weight **`0.000000`**; `UID 1` rejected x4 by `champion_tail_regression` and `UID 3` rejected x4 by `below_frontier_or_tick` on already-solved Epoch 1 tasks (zero re-farming credit!)
  - **Exact Epoch 2 Consensus Weight Vector:** `UID 0 (burn) = 0.347796`, `UID 1 (honest_v1) = 0.514560`, `UID 2 (val1) = 0.000000`, `UID 3 (honest_v2) = 0.137644`, `UID 4 (overfitter) = 0.000000`
  - **Live `UID 0` (`cycletithe_owner`) `set_weights`:** Extrinsic `8608503-0005` (`block_hash`: `0xccfd1c141ba0d274b331d287bd01f5cda5b46d86409f04e6cee6807870101d25`, `reveal_round = 34613693`)
  - **Live `UID 2` (`cycletithe_val1`) `set_weights`:** Extrinsic `8608506-0006` (`block_hash`: `0x1c8f5d12b87d1a4dd100a55a8e76acc6205c2b28833932321b82c44857df5257`, `reveal_round = 34613693`)

## 4. Dedicated Testnet Wallets (Public SS58 Only — stored outside repository at `~/.bittensor/wallets/`)
| UID | Role / Strategy | Coldkey SS58 | Hotkey SS58 | Stake (`α₆₇₃`) | Permit |
|---|---|---|---|---|---|
| `0` | `cycletithe_owner` (owner validator + burn) | `5DCUfYZRNmVkZtdSu8xoKGaUrnEvY2aavp2yacdBpKRJbaJi` | `5ECa2JRiN7DztkwxjTpzEVcmy9qBAZdK6fUG3UX1Tt6HH84D` | `3,284.63` | `True` |
| `1` | `cycletithe_miner1` (`honest_v1`, `:8091`) | `5Dw53pAphCU5EPFcV2uFyXtBmag21Qd42GLbWf4sSGH71hFb` | `5DUd5iusjRrEPJr18FQnfBEXTGSASieHLyajN7RiQfY7tDHC` | `2,450.47` | `True` |
| `2` | `cycletithe_val1` (independent validator) | `5GvDsNHrTuGDHKQDSHbArAYncWXvEQWoC4tDuUjbp7LuYXVB` | `5EeEUjZdkc7H3nMU7iKQSNVp1JtrKBEcT9cKfcWcnR3fzsMR` | `60.70` | `True` |
| `3` | `cycletithe_miner2` (`honest_v2`, `:8093`) | `5DAiY3Qbrr8tFsDraeWNGzXF6R4THGymdeJEtbd5mhmGxaS8` | `5CHxAPJJCwU2yuMD52jMeDcxDAy6WtA5NW7qmZZCngAgbMy7` | `0.00` | `False` |
| `4` | `cycletithe_adversary` (`overfitter`, `:8094`) | `5CV1DFKqNii2cTZwC2g413SmsHVWkN1snGu6PjDPr1G3jgLE` | `5CcT4sKq4dzdAeZ33TZLLydKrGpvDvt2B276hw8YrWNTFixN` | `0.00` | `False` |
