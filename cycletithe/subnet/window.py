"""Unified write-once `(network, netuid, epoch, start, deadline)` scheduled window store and resolver.

Shared across the scheduled epoch runner (`scripts/sync_scheduled_epoch.py`), direct live runner
(`scripts/run_live_testnet_round.py`), validator daemon (`cycletithe/subnet/validator.py`),
live miner CLI (`cycletithe/subnet/miner.py`), and public explorer API (`web/app.py`).
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx


def _atomic_write_window_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with file + parent-directory fsync (crash-durable)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, sort_keys=True))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

FUTURE_WINDOW_LEAD_BLOCKS = 2
FUTURE_WINDOW_LEN_BLOCKS = 20
MAX_WINDOW_API_BYTES = 65_536
POLICY_OPEN_EXTERNAL = "isolated_worker_open_external"
POLICY_HOST_DEMO = "trusted_hotkeys_only_host_demo"
VALID_COMPILATION_POLICIES: frozenset[str] = frozenset({POLICY_OPEN_EXTERNAL, POLICY_HOST_DEMO})


def _extract_validated_window_policy(
    rec: dict[str, Any], *, label: str, required: bool = False
) -> tuple[bool, str] | None:
    """Validate optional/required `(open_external, compilation_policy)` fields fail-closed."""
    has_o = "open_external" in rec
    has_p = "compilation_policy" in rec
    if not has_o and not has_p:
        if required:
            raise RuntimeError(f"missing_window_policy:{label}")
        return None
    o_val: bool | None = None
    p_val: str | None = None
    if has_o:
        raw_o = rec["open_external"]
        if type(raw_o) is not bool:
            raise RuntimeError(f"corrupt_window_policy:{label}:open_external={raw_o!r}")
        o_val = raw_o
    if has_p:
        raw_p = rec["compilation_policy"]
        if not isinstance(raw_p, str) or raw_p not in VALID_COMPILATION_POLICIES:
            raise RuntimeError(f"corrupt_window_policy:{label}:compilation_policy={raw_p!r}")
        p_val = raw_p
    if o_val is not None and p_val is not None:
        if o_val != (p_val == POLICY_OPEN_EXTERNAL):
            raise RuntimeError(f"conflicting_window_policy:{label}:open_external={o_val!r}!=policy={p_val!r}")
        return o_val, p_val
    if o_val is not None:
        return o_val, (POLICY_OPEN_EXTERNAL if o_val else POLICY_HOST_DEMO)
    assert p_val is not None
    return (p_val == POLICY_OPEN_EXTERNAL), p_val


def _parse_validated_window_mirror(
    mirror_path: Path,
    *,
    expected_network: str,
    expected_netuid: int,
    expected_epoch: int | None = None,
) -> dict[str, Any]:
    """Read and validate a window mirror file ONCE fail-closed.

    Requires explicit `network` and `netuid` matching `(expected_network, expected_netuid)`,
    positive integer `epoch` (matching `expected_epoch` when specified), valid bounds and
    `announced_at_block` for the mirror's OWN epoch, and valid `open_external`/`compilation_policy`
    whenever present. Propagates `OSError` and corruption fail-closed!
    """
    raw_text = mirror_path.read_text(encoding="utf-8")
    try:
        loaded = json.loads(raw_text)
    except Exception as exc:
        raise RuntimeError(f"corrupt_window_mirror:{mirror_path}:{exc}") from exc
    if not isinstance(loaded, dict):
        raise RuntimeError(f"corrupt_window_mirror:{mirror_path}:not_dict")
    m_net = loaded.get("network")
    if not isinstance(m_net, str) or not m_net or m_net != str(expected_network):
        raise RuntimeError(
            f"window_mirror_identity_mismatch:{mirror_path}:network={m_net!r}!={expected_network!r}"
        )
    m_nuid = loaded.get("netuid")
    if type(m_nuid) is not int or m_nuid != int(expected_netuid):
        raise RuntimeError(
            f"window_mirror_identity_mismatch:{mirror_path}:netuid={m_nuid!r}!={expected_netuid}"
        )
    raw_ep = loaded.get("epoch")
    if type(raw_ep) is not int or raw_ep <= 0:
        raise RuntimeError(f"corrupt_window_mirror_epoch:{mirror_path}:{raw_ep!r}")
    if expected_epoch is not None and raw_ep != int(expected_epoch):
        raise RuntimeError(
            f"corrupt_per_epoch_window_mirror:{mirror_path}:epoch={raw_ep}!={expected_epoch}"
        )
    parse_same_epoch_persisted_window(
        loaded, target_ep=raw_ep, network=str(expected_network), netuid=int(expected_netuid)
    )
    _extract_validated_window_policy(loaded, label=str(mirror_path), required=False)
    return loaded


def validate_window_tuple(win: tuple[int, int], label: str) -> tuple[int, int]:
    st, dl = win
    if isinstance(st, bool) or not isinstance(st, int) or isinstance(dl, bool) or not isinstance(dl, int):
        raise RuntimeError(f"invalid_window_tuple:{label}:{win!r}")
    if int(st) <= 0 or int(dl) < int(st):
        raise RuntimeError(f"invalid_window_tuple:{label}:{win!r}")
    return int(st), int(dl)


def parse_same_epoch_persisted_window(
    persisted_window: dict[str, Any],
    *,
    target_ep: int,
    network: str | None = None,
    netuid: int | None = None,
) -> tuple[int, int, int] | None:
    """Validate a legacy/persisted window dictionary fail-closed.

    Returns `(start, deadline, announced_at)` if the dict targets `target_ep`, `None` if it
    legitimately describes a different epoch, and raises on ANY malformed or mismatched fields.
    """
    if not isinstance(persisted_window, dict):
        raise RuntimeError("corrupt_persisted_window:not_a_dict")
    raw_ep = persisted_window.get("epoch")
    if isinstance(raw_ep, bool) or not isinstance(raw_ep, int):
        raise RuntimeError(f"corrupt_persisted_window:invalid_epoch:{raw_ep!r}")
    if int(raw_ep) != int(target_ep):
        return None
    if network is not None and "network" in persisted_window and str(persisted_window["network"]) != str(network):
        raise RuntimeError(
            f"persisted_window_network_mismatch:{persisted_window['network']!r}!={network!r}"
        )
    if netuid is not None and "netuid" in persisted_window:
        rn = persisted_window["netuid"]
        if isinstance(rn, bool) or not isinstance(rn, int) or int(rn) != int(netuid):
            raise RuntimeError(f"persisted_window_netuid_mismatch:{rn!r}!={netuid!r}")
    raw_st = persisted_window.get("commit_start_block")
    raw_dl = persisted_window.get("commit_deadline_block")
    if (
        isinstance(raw_st, bool)
        or not isinstance(raw_st, int)
        or isinstance(raw_dl, bool)
        or not isinstance(raw_dl, int)
    ):
        raise RuntimeError(f"corrupt_persisted_window:epoch={target_ep}:bounds={(raw_st, raw_dl)!r}")
    st, dl = int(raw_st), int(raw_dl)
    if st <= 0 or dl < st:
        raise RuntimeError(f"corrupt_persisted_window:epoch={target_ep}:range={(st, dl)!r}")
    raw_ann = persisted_window.get("announced_at_block", 0)
    if raw_ann is None:
        ann = 0
    elif isinstance(raw_ann, bool) or not isinstance(raw_ann, int) or int(raw_ann) < 0:
        raise RuntimeError(f"corrupt_persisted_window:epoch={target_ep}:announced={raw_ann!r}")
    else:
        ann = int(raw_ann)
    return st, dl, ann


def select_scheduled_window(
    *,
    target_ep: int,
    is_recovery: bool,
    sealed_window: tuple[int, int] | None,
    persisted_window: dict[str, Any] | None,
    finalized_block: int,
    current_block: int,
    lead_blocks: int = FUTURE_WINDOW_LEAD_BLOCKS,
    window_blocks: int = FUTURE_WINDOW_LEN_BLOCKS,
    isolated_worker_configured: bool = False,
    recovered_open_external: bool | None = None,
    require_explicit_recovery_policy: bool = False,
    journal_window: tuple[int, int] | None = None,
    network: str | None = None,
    netuid: int | None = None,
) -> dict[str, Any]:
    """Select an epoch commit window fail-closed, rejecting any conflict or malformed same-epoch dict."""
    if recovered_open_external is not None and type(recovered_open_external) is not bool:
        raise TypeError(f"invalid_boolean_flag:recovered_open_external={recovered_open_external!r}")
    policy = POLICY_OPEN_EXTERNAL if isolated_worker_configured else POLICY_HOST_DEMO
    norm_sealed = validate_window_tuple(sealed_window, "sealed") if sealed_window is not None else None
    norm_journal = validate_window_tuple(journal_window, "journal") if journal_window is not None else None
    if norm_sealed is not None and norm_journal is not None and norm_sealed != norm_journal:
        raise RuntimeError(f"conflicting_window_records:sealed={norm_sealed}!=journal={norm_journal}")
    parsed_persisted = (
        parse_same_epoch_persisted_window(
            persisted_window, target_ep=target_ep, network=network, netuid=netuid
        )
        if persisted_window is not None
        else None
    )
    persisted_policy = (
        _extract_validated_window_policy(persisted_window, label="persisted_window", required=False)
        if (parsed_persisted is not None and persisted_window is not None)
        else None
    )
    if norm_sealed is None and norm_journal is None:
        persisted_policy = None
    if recovered_open_external is not None and persisted_policy is not None:
        if persisted_policy[0] != recovered_open_external:
            raise RuntimeError(
                f"conflicting_window_policy:persisted={persisted_policy[0]}!=recovered={recovered_open_external}"
            )
    if recovered_open_external is not None:
        eff_open_ext = recovered_open_external
        eff_policy = POLICY_OPEN_EXTERNAL if recovered_open_external else POLICY_HOST_DEMO
    elif require_explicit_recovery_policy and (is_recovery or norm_sealed is not None or norm_journal is not None):
        raise RuntimeError(f"recovery_missing_explicit_window_policy:epoch={target_ep}")
    else:
        eff_open_ext, eff_policy = bool(isolated_worker_configured), policy
    recovery_win = norm_sealed if norm_sealed is not None else norm_journal
    if recovery_win is not None and parsed_persisted is not None:
        if (parsed_persisted[0], parsed_persisted[1]) != recovery_win:
            raise RuntimeError(
                f"conflicting_window_records:persisted={(parsed_persisted[0], parsed_persisted[1])}!=recovery={recovery_win}"
            )
    if recovery_win is not None:
        return {
            "epoch": int(target_ep),
            "commit_start_block": int(recovery_win[0]),
            "commit_deadline_block": int(recovery_win[1]),
            "recovery": True,
            # Seals and journals attest bounds and policy, never the original publication height.
            "announced_at_block": 0,
            "open_external": eff_open_ext,
            "compilation_policy": eff_policy,
        }
    if parsed_persisted is not None and parsed_persisted[2] > 0:
        raise RuntimeError(f"unverified_window_mirror:epoch={target_ep}")
    if is_recovery:
        raise RuntimeError(f"recovery_window_unavailable_for_sealed_epoch:{target_ep}")
    start_blk = max(int(current_block), int(finalized_block)) + max(1, int(lead_blocks))
    deadline_blk = start_blk + max(6, int(window_blocks))
    return {
        "epoch": int(target_ep),
        "commit_start_block": start_blk,
        "commit_deadline_block": deadline_blk,
        "recovery": False,
        "announced_at_block": int(current_block),
        "open_external": bool(isolated_worker_configured),
        "compilation_policy": policy,
    }


def commit_or_load_scheduled_window(
    windows_db: Path,
    *,
    network: str,
    netuid: int,
    target_ep: int,
    is_recovery: bool,
    sealed_window: tuple[int, int] | None,
    journal_window: tuple[int, int] | None,
    finalized_block: int,
    current_block: int,
    isolated_worker_configured: bool,
    recovered_open_external: bool | None = None,
    require_explicit_recovery_policy: bool = False,
    legacy_window_file: Path | None = None,
    preloaded_legacy_window: dict[str, Any] | None = None,
    requested_window: tuple[int, int] | None = None,
    window_blocks: int = FUTURE_WINDOW_LEN_BLOCKS,
    refresh_heights: Callable[[], tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Serialize read-select-publish of one immutable window per `(network, netuid, epoch)` inside
    a SQLite `BEGIN IMMEDIATE` transaction (write-once PRIMARY KEY). Fails closed on corruption
    or any conflict between existing DB rows, recovery windows, legacy files, or caller requests.
    """
    if recovered_open_external is not None and type(recovered_open_external) is not bool:
        raise TypeError(f"invalid_boolean_flag:recovered_open_external={recovered_open_external!r}")
    if legacy_window_file is not None and preloaded_legacy_window is not None:
        raise ValueError("cannot_pass_both_legacy_window_file_and_preloaded_legacy_window")
    norm_req = validate_window_tuple(requested_window, "requested") if requested_window is not None else None
    windows_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(windows_db, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scheduled_windows (
                network TEXT NOT NULL,
                netuid INTEGER NOT NULL,
                epoch INTEGER NOT NULL,
                commit_start_block INTEGER NOT NULL,
                commit_deadline_block INTEGER NOT NULL,
                announced_at_block INTEGER NOT NULL,
                open_external INTEGER NOT NULL,
                compilation_policy TEXT NOT NULL,
                recovery INTEGER NOT NULL,
                PRIMARY KEY (network, netuid, epoch)
            )
            """
        )
        row = conn.execute(
            """
            SELECT commit_start_block, commit_deadline_block, announced_at_block,
                   open_external, compilation_policy, recovery
            FROM scheduled_windows
            WHERE network = ? AND netuid = ? AND epoch = ?
            """,
            (str(network), int(netuid), int(target_ep)),
        ).fetchone()
        if row is not None:
            st, dl, ann, oext, pol, rec_flag = row
            if int(st) <= 0 or int(dl) < int(st) or type(ann) is not int or ann < 0:
                raise RuntimeError(f"corrupt_scheduled_window_row:epoch={target_ep}")
            if type(oext) is not int or oext not in (0, 1) or pol not in VALID_COMPILATION_POLICIES or bool(oext) != (pol == POLICY_OPEN_EXTERNAL):
                raise RuntimeError(f"corrupt_scheduled_window_policy:epoch={target_ep}:oext={oext!r}:pol={pol!r}")
            if recovered_open_external is not None and bool(oext) != recovered_open_external:
                raise RuntimeError(
                    f"scheduled_window_policy_mismatch_with_recovery:db={bool(oext)}!=recovered={recovered_open_external}"
                )
            if norm_req is not None and norm_req != (int(st), int(dl)):
                raise RuntimeError(f"scheduled_window_override_mismatch:db=({st},{dl})!=requested={norm_req}")
            if sealed_window is not None:
                ns = validate_window_tuple(sealed_window, "sealed")
                if ns != (int(st), int(dl)):
                    raise RuntimeError(f"scheduled_window_mismatch_with_sealed:db=({st},{dl})!=sealed={ns}")
            if journal_window is not None:
                nj = validate_window_tuple(journal_window, "journal")
                if nj != (int(st), int(dl)):
                    raise RuntimeError(f"scheduled_window_mismatch_with_journal:db=({st},{dl})!=journal={nj}")
            leg_dict = preloaded_legacy_window
            if leg_dict is None and legacy_window_file is not None and legacy_window_file.exists():
                leg_dict = json.loads(legacy_window_file.read_text(encoding="utf-8"))
            if leg_dict is not None:
                parsed_leg = parse_same_epoch_persisted_window(
                    leg_dict, target_ep=target_ep, network=str(network), netuid=int(netuid)
                )
                if parsed_leg is not None:
                    if (parsed_leg[0], parsed_leg[1]) != (int(st), int(dl)):
                        raise RuntimeError(
                            f"scheduled_window_mismatch_with_legacy:db=({st},{dl})!=legacy={(parsed_leg[0], parsed_leg[1])}"
                        )
                    leg_pol = _extract_validated_window_policy(leg_dict, label="legacy_window", required=False)
                    if leg_pol is not None and leg_pol != (bool(oext), str(pol)):
                        raise RuntimeError(
                            f"scheduled_window_policy_mismatch_with_legacy:db={(bool(oext), str(pol))}!=legacy={leg_pol}"
                        )
            conn.execute("COMMIT")
            return {
                "network": str(network),
                "netuid": int(netuid),
                "epoch": int(target_ep),
                "commit_start_block": int(st),
                "commit_deadline_block": int(dl),
                "announced_at_block": int(ann),
                "open_external": bool(oext),
                "compilation_policy": str(pol),
                "recovery": bool(rec_flag or is_recovery),
            }

        persisted_win: dict[str, Any] | None = None
        if preloaded_legacy_window is not None:
            parse_same_epoch_persisted_window(
                preloaded_legacy_window, target_ep=target_ep, network=str(network), netuid=int(netuid)
            )
            persisted_win = preloaded_legacy_window
        elif legacy_window_file is not None and legacy_window_file.exists():
            loaded = json.loads(legacy_window_file.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise RuntimeError(f"corrupt_window_announcement_file:{legacy_window_file}")
            parse_same_epoch_persisted_window(
                loaded, target_ep=target_ep, network=str(network), netuid=int(netuid)
            )
            persisted_win = loaded

        parsed_p = (
            parse_same_epoch_persisted_window(
                persisted_win, target_ep=target_ep, network=str(network), netuid=int(netuid)
            )
            if persisted_win is not None
            else None
        )
        persisted_pol = (
            _extract_validated_window_policy(persisted_win, label="persisted_window", required=False)
            if (parsed_p is not None and persisted_win is not None)
            else None
        )
        has_verified_recovery = (
            (sealed_window is not None)
            or (journal_window is not None)
        )
        # Only first publication needs a live read. Both the publication
        # lock and SQLite write transaction may have delayed this call.
        if refresh_heights is not None and not has_verified_recovery:
            fresh_fin, fresh_cur = refresh_heights()
            if any(type(h) is not int or h < 0 for h in (fresh_fin, fresh_cur)):
                raise TypeError("invalid_refreshed_window_heights")
            if fresh_cur < max(fresh_fin, current_block, finalized_block):
                raise RuntimeError("inconsistent_refreshed_window_heights")
            finalized_block, current_block = fresh_fin, fresh_cur
        head_blk = max(int(current_block), int(finalized_block))

        if norm_req is not None:
            if sealed_window is not None and validate_window_tuple(sealed_window, "sealed") != norm_req:
                raise RuntimeError(f"conflicting_window_records:requested={norm_req}!=sealed={sealed_window}")
            if journal_window is not None and validate_window_tuple(journal_window, "journal") != norm_req:
                raise RuntimeError(f"conflicting_window_records:requested={norm_req}!=journal={journal_window}")
            if parsed_p is not None and (parsed_p[0], parsed_p[1]) != norm_req:
                raise RuntimeError(f"conflicting_window_records:requested={norm_req}!=persisted={(parsed_p[0], parsed_p[1])}")
            if recovered_open_external is not None and persisted_pol is not None and persisted_pol[0] != recovered_open_external:
                raise RuntimeError(
                    f"conflicting_window_policy:persisted={persisted_pol[0]}!=recovered={recovered_open_external}"
                )
            default_pol = POLICY_OPEN_EXTERNAL if isolated_worker_configured else POLICY_HOST_DEMO
            if recovered_open_external is not None:
                eff_open_ext = recovered_open_external
                eff_pol = POLICY_OPEN_EXTERNAL if recovered_open_external else POLICY_HOST_DEMO
            elif require_explicit_recovery_policy and (is_recovery or sealed_window is not None or journal_window is not None):
                raise RuntimeError(f"recovery_missing_explicit_window_policy:epoch={target_ep}")
            else:
                eff_open_ext, eff_pol = bool(isolated_worker_configured), default_pol
            chosen: dict[str, Any] = {
                "epoch": int(target_ep),
                "commit_start_block": int(norm_req[0]),
                "commit_deadline_block": int(norm_req[1]),
                "recovery": bool(is_recovery or has_verified_recovery),
                "announced_at_block": 0 if (is_recovery or has_verified_recovery) else int(current_block),
                "open_external": eff_open_ext,
                "compilation_policy": eff_pol,
            }
        else:
            chosen = select_scheduled_window(
                target_ep=target_ep,
                is_recovery=is_recovery,
                sealed_window=sealed_window,
                persisted_window=persisted_win,
                finalized_block=finalized_block,
                current_block=current_block,
                window_blocks=window_blocks,
                isolated_worker_configured=isolated_worker_configured,
                recovered_open_external=recovered_open_external,
                require_explicit_recovery_policy=require_explicit_recovery_policy,
                journal_window=journal_window,
                network=str(network),
                netuid=int(netuid),
            )
        # A published mirror cannot establish first publication, even with
        # an unknown height. A standalone legacy file may contain a draft.
        if parsed_p is not None and not has_verified_recovery and (
            preloaded_legacy_window is not None or parsed_p[2] > 0 or norm_req is not None
        ):
            raise RuntimeError(f"unverified_window_mirror:epoch={target_ep}")
        if require_explicit_recovery_policy and has_verified_recovery and recovered_open_external is None:
            raise RuntimeError(f"recovery_missing_explicit_window_policy:epoch={target_ep}")
        # Common pre-INSERT gate covering BOTH `requested_window` AND scheduler (`requested_window=None`):
        # first publication without verified recovery evidence MUST pre-announce strictly in the future
        # (`commit_start_block >= max(current_block, finalized_block) + FUTURE_WINDOW_LEAD_BLOCKS`)!
        min_future_start = head_blk + FUTURE_WINDOW_LEAD_BLOCKS
        if not has_verified_recovery and int(chosen["commit_start_block"]) < min_future_start:
            raise ValueError(
                f"first_window_publication_requires_future_start:"
                f"start={chosen['commit_start_block']}<min={min_future_start}"
            )
        chosen["network"] = str(network)
        chosen["netuid"] = int(netuid)
        if "announced_at_block" in chosen:
            ann_blk = int(chosen["announced_at_block"])
        else:
            ann_blk = 0 if chosen.get("recovery") else int(current_block)
        chosen["announced_at_block"] = ann_blk
        conn.execute(
            """
            INSERT INTO scheduled_windows (
                network, netuid, epoch, commit_start_block, commit_deadline_block,
                announced_at_block, open_external, compilation_policy, recovery
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(network),
                int(netuid),
                int(target_ep),
                int(chosen["commit_start_block"]),
                int(chosen["commit_deadline_block"]),
                ann_blk,
                int(bool(chosen["open_external"])),
                str(chosen["compilation_policy"]),
                int(bool(chosen["recovery"])),
            ),
        )
        conn.execute("COMMIT")
        return chosen
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def publish_or_load_live_epoch_window(
    state_dir: Path | str,
    *,
    network: str,
    netuid: int,
    target_ep: int,
    is_recovery: bool,
    sealed_window: tuple[int, int] | None,
    journal_window: tuple[int, int] | None,
    finalized_block: int,
    current_block: int,
    isolated_worker_configured: bool,
    recovered_open_external: bool | None = None,
    require_explicit_recovery_policy: bool = False,
    requested_window: tuple[int, int] | None = None,
    window_blocks: int = FUTURE_WINDOW_LEN_BLOCKS,
    refresh_heights: Callable[[], tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Single authoritative publication entry point shared by BOTH direct runner and scheduled sync.

    The SQLite window, per-epoch mirror and monotonic latest pointer are
    published under one lock. Bounds and policy stay immutable. Stale
    announcement heights are repaired from SQLite after validation.
    Read errors propagate so a newer pointer cannot regress.
    """
    sdir = Path(state_dir)
    sdir.mkdir(parents=True, exist_ok=True)
    windows_db = sdir / "scheduled_windows.db"
    latest_mirror = sdir / "sync_window.json"
    safe_net = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(network))
    ep_mirror = sdir / f"sync_window_{safe_net}_n{int(netuid)}_ep{int(target_ep)}.json"
    lock_file_path = sdir / "scheduled_windows.db.lock"

    with open(lock_file_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            # Read & validate existing mirrors ONCE under LOCK_EX (ZERO second read inside commit_or_load);
            # requires explicit (network, netuid), valid own-epoch bounds, and propagates ANY I/O/corruption error!
            ep_loaded: dict[str, Any] | None = None
            if ep_mirror.exists():
                ep_loaded = _parse_validated_window_mirror(
                    ep_mirror, expected_network=str(network), expected_netuid=int(netuid), expected_epoch=int(target_ep)
                )

            lat_loaded: dict[str, Any] | None = None
            latest_existing_ep = 0
            merged_same_ep: dict[str, Any] | None = None
            if latest_mirror.exists():
                lat_loaded = _parse_validated_window_mirror(
                    latest_mirror, expected_network=str(network), expected_netuid=int(netuid), expected_epoch=None
                )
                latest_existing_ep = int(lat_loaded["epoch"])
                if ep_loaded is not None and latest_existing_ep == int(target_ep):
                    if (
                        int(ep_loaded["commit_start_block"]),
                        int(ep_loaded["commit_deadline_block"]),
                    ) != (
                        int(lat_loaded["commit_start_block"]),
                        int(lat_loaded["commit_deadline_block"]),
                    ):
                        raise RuntimeError(
                            f"conflicting_window_mirrors:ep={(ep_loaded['commit_start_block'], ep_loaded['commit_deadline_block'])}"
                            f"!=latest={(lat_loaded['commit_start_block'], lat_loaded['commit_deadline_block'])}"
                        )
                    ep_pol = _extract_validated_window_policy(ep_loaded, label=str(ep_mirror), required=False)
                    lat_pol = _extract_validated_window_policy(lat_loaded, label=str(latest_mirror), required=False)
                    if ep_pol is not None and lat_pol is not None and ep_pol != lat_pol:
                        raise RuntimeError(f"conflicting_window_mirror_policies:ep={ep_pol}!=latest={lat_pol}")
                    merged_pol = ep_pol if ep_pol is not None else lat_pol
                    merged_same_ep = dict(ep_loaded)
                    if merged_pol is not None:
                        merged_same_ep["open_external"] = merged_pol[0]
                        merged_same_ep["compilation_policy"] = merged_pol[1]

            preloaded_legacy = (
                merged_same_ep
                if merged_same_ep is not None
                else (
                    ep_loaded
                    if ep_loaded is not None
                    else (lat_loaded if (lat_loaded is not None and latest_existing_ep == int(target_ep)) else None)
                )
            )
            committed = commit_or_load_scheduled_window(
                windows_db,
                network=network,
                netuid=netuid,
                target_ep=target_ep,
                is_recovery=is_recovery,
                sealed_window=sealed_window,
                journal_window=journal_window,
                finalized_block=finalized_block,
                current_block=current_block,
                isolated_worker_configured=isolated_worker_configured,
                recovered_open_external=recovered_open_external,
                require_explicit_recovery_policy=require_explicit_recovery_policy,
                legacy_window_file=None,
                preloaded_legacy_window=preloaded_legacy,
                requested_window=requested_window,
                window_blocks=window_blocks,
                refresh_heights=refresh_heights,
            )
            # Only after SQLite verifies bounds and policy can either copy be
            # repaired. A crash between writes may leave the heights different.
            height = committed["announced_at_block"]
            if ep_loaded is None:
                _atomic_write_window_json(ep_mirror, committed)
            elif ep_loaded.get("announced_at_block") != height:
                _atomic_write_window_json(ep_mirror, {**ep_loaded, "announced_at_block": height})

            # 2. Strictly monotonic latest-pointer update reusing the SINGLE validated `latest_existing_ep`
            db_max_ep = int(target_ep)
            with sqlite3.connect(windows_db) as conn:
                r_max = conn.execute(
                    "SELECT MAX(epoch) FROM scheduled_windows WHERE network = ? AND netuid = ?",
                    (str(network), int(netuid)),
                ).fetchone()
                if r_max and r_max[0] is not None:
                    db_max_ep = max(db_max_ep, int(r_max[0]))
            if int(committed["epoch"]) >= max(db_max_ep, latest_existing_ep):
                _atomic_write_window_json(latest_mirror, committed)
            elif (
                lat_loaded is not None and latest_existing_ep == int(target_ep)
                and lat_loaded.get("announced_at_block") != height
            ):
                _atomic_write_window_json(latest_mirror, {**lat_loaded, "announced_at_block": height})
            return committed
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def load_committed_epoch_window(
    *,
    network: str,
    netuid: int,
    epoch: int,
    window_db: Path | str | None = None,
    window_url: str | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Load and strictly verify a committed `(network, netuid, epoch, start, deadline)` window
    from either `scheduled_windows.db` or `GET /api/window`. Fails closed on any mismatch.
    """
    rec: dict[str, Any] | None = None
    if window_db is not None:
        db_p = Path(window_db)
        if not db_p.exists():
            raise RuntimeError(f"missing_scheduled_window_db:{db_p}")
        with sqlite3.connect(db_p) as conn:
            row = conn.execute(
                """
                SELECT network, netuid, epoch, commit_start_block, commit_deadline_block,
                       announced_at_block, open_external, compilation_policy, recovery
                FROM scheduled_windows
                WHERE network = ? AND netuid = ? AND epoch = ?
                """,
                (str(network), int(netuid), int(epoch)),
            ).fetchone()
        if row is None:
            raise RuntimeError(f"committed_window_not_found:network={network}:netuid={netuid}:epoch={epoch}")
        if type(row[6]) is not int or row[6] not in (0, 1):
            raise RuntimeError(f"corrupt_scheduled_window_policy:db={db_p}:epoch={epoch}:oext={row[6]!r}")
        rec = {
            "network": str(row[0]),
            "netuid": int(row[1]),
            "epoch": int(row[2]),
            "commit_start_block": int(row[3]),
            "commit_deadline_block": int(row[4]),
            "announced_at_block": int(row[5]),
            "open_external": bool(row[6]),
            "compilation_policy": str(row[7]),
            "recovery": bool(row[8]),
        }
    elif window_url is not None:
        parsed_u = urlparse(str(window_url))
        if parsed_u.scheme not in ("http", "https") or not parsed_u.hostname:
            raise ValueError(f"invalid_window_url_scheme:{window_url}")
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=float(timeout_s)) as hc:
            with hc.stream("GET", str(window_url), headers={"User-Agent": "CycleTithe/0.2", "Accept-Encoding": "identity"}) as resp:
                if int(resp.status_code) != 200:
                    raise RuntimeError(f"window_api_http_error:{resp.status_code}")
                buf = bytearray()
                for chunk in resp.iter_raw():
                    if len(buf) + len(chunk) > MAX_WINDOW_API_BYTES:
                        raise RuntimeError(f"window_api_response_too_large:{window_url}")
                    buf.extend(chunk)
        data = json.loads(buf.decode("utf-8"))
        if not isinstance(data, dict) or not data.get("announced"):
            raise RuntimeError(f"committed_window_unannounced:{window_url}")
        rec = data
    else:
        raise ValueError("load_committed_epoch_window_requires_db_or_url")

    r_net = rec.get("network")
    r_netuid = rec.get("netuid")
    r_ep = rec.get("epoch")
    r_st = rec.get("commit_start_block")
    r_dl = rec.get("commit_deadline_block")
    if (
        str(r_net) != str(network)
        or isinstance(r_netuid, bool)
        or not isinstance(r_netuid, int)
        or int(r_netuid) != int(netuid)
        or isinstance(r_ep, bool)
        or not isinstance(r_ep, int)
        or int(r_ep) != int(epoch)
        or isinstance(r_st, bool)
        or not isinstance(r_st, int)
        or isinstance(r_dl, bool)
        or not isinstance(r_dl, int)
        or int(r_st) <= 0
        or int(r_dl) < int(r_st)
    ):
        raise ValueError(f"committed_window_validation_failed:expected=({network},{netuid},{epoch}):got={rec}")
    pol_tuple = _extract_validated_window_policy(
        rec,
        label=str(window_db if window_db is not None else window_url),
        required=(window_db is not None),
    )
    res_out: dict[str, Any] = {
        "network": str(r_net),
        "netuid": int(r_netuid),
        "epoch": int(r_ep),
        "commit_start_block": int(r_st),
        "commit_deadline_block": int(r_dl),
    }
    if pol_tuple is not None:
        res_out["open_external"] = pol_tuple[0]
        res_out["compilation_policy"] = pol_tuple[1]
    if "announced_at_block" in rec and type(rec["announced_at_block"]) is int and rec["announced_at_block"] >= 0:
        res_out["announced_at_block"] = int(rec["announced_at_block"])
    if "recovery" in rec and isinstance(rec["recovery"], bool):
        res_out["recovery"] = rec["recovery"]
    return res_out


def list_committed_epoch_windows(
    window_db: Path | str,
    *,
    network: str,
    netuid: int,
    min_epoch: int = 1,
) -> list[dict[str, Any]]:
    """Return all committed `(network, netuid)` windows with `epoch >= min_epoch` ordered ascending,
    including validated `open_external` and `compilation_policy` admission metadata.
    """
    db_p = Path(window_db)
    if not db_p.exists():
        return []
    with sqlite3.connect(db_p) as conn:
        rows = conn.execute(
            """
            SELECT epoch, commit_start_block, commit_deadline_block,
                   announced_at_block, open_external, compilation_policy, recovery
            FROM scheduled_windows
            WHERE network = ? AND netuid = ? AND epoch >= ?
            ORDER BY epoch ASC
            """,
            (str(network), int(netuid), int(min_epoch)),
        ).fetchall()
    out: list[dict[str, Any]] = []
    for ep, st, dl, ann, oext, pol, rec_flag in rows:
        st_i, dl_i = validate_window_tuple((int(st), int(dl)), f"db_ep{ep}")
        if type(oext) is not int or oext not in (0, 1):
            raise RuntimeError(f"corrupt_scheduled_window_policy:db={db_p}:epoch={ep}:oext={oext!r}")
        pol_tuple = _extract_validated_window_policy(
            {"open_external": bool(oext), "compilation_policy": pol},
            label=f"{db_p}:ep{ep}",
            required=True,
        )
        assert pol_tuple is not None
        out.append(
            {
                "network": str(network),
                "netuid": int(netuid),
                "epoch": int(ep),
                "commit_start_block": st_i,
                "commit_deadline_block": dl_i,
                "announced_at_block": int(ann),
                "open_external": pol_tuple[0],
                "compilation_policy": pol_tuple[1],
                "recovery": bool(rec_flag),
            }
        )
    return out


def resolve_live_committed_window(
    *,
    network: str,
    netuid: int,
    epoch: int,
    default_window_db: Path,
    window_db: Path | str | None = None,
    window_url: str | None = None,
    override_start_block: int | None = None,
    override_deadline_block: int | None = None,
) -> dict[str, Any]:
    """Single authoritative live window resolver: consults explicit `--window-db`/`--window-url`
    or existing `default_window_db` FIRST, treating any explicit start/deadline arguments strictly
    as EQUALITY ASSERTIONS against the committed record (never overriding a committed window).
    """
    src_db = Path(window_db) if window_db is not None else (default_window_db if (window_url is None and default_window_db.exists()) else None)
    if src_db is None and window_url is None:
        raise ValueError(
            "live_participant_requires_committed_window:"
            f"network={network}:netuid={netuid}:epoch={epoch}"
        )
    win = load_committed_epoch_window(
        network=network,
        netuid=netuid,
        epoch=epoch,
        window_db=src_db,
        window_url=window_url,
    )
    if override_start_block is not None and int(override_start_block) != int(win["commit_start_block"]):
        raise ValueError(
            f"window_start_override_mismatch:arg={override_start_block}!=committed={win['commit_start_block']}"
        )
    if override_deadline_block is not None and int(override_deadline_block) != int(win["commit_deadline_block"]):
        raise ValueError(
            f"window_deadline_override_mismatch:arg={override_deadline_block}!=committed={win['commit_deadline_block']}"
        )
    return win
