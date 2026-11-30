"""Bounded PN532Killer firmware-only hardnested acquisition.

No host collector, solver, or hardware is imported/started by this module.
"""
import threading
import time

from pn532_enum import Command, MfcKeyType, Pn532KillerCommand


_MIN_BATCH_PAIRS = 257
_MAX_BATCH_PAIRS = 32767  # Vendor API doubles pairs into a 16-bit probe count.


def _clear_firmware_callback(unit):
    """Stop real transport workers before a fresh connection consumes frames."""
    device = getattr(unit.cmd, "device", None)
    if device is None:
        device = getattr(unit, "device_com", None)
    close = getattr(device, "close", None)
    reopen = getattr(device, "open", None)
    if callable(close) and callable(reopen):
        port = getattr(device, "port_string", None)
        if not port:
            raise RuntimeError("cannot reconnect firmware transport: missing port_string")
        # Capture workers because close() may replace its own worker list.
        workers = list(getattr(device, "_workers", ()))
        close()
        for worker in workers:
            if worker is not threading.current_thread():
                worker.join(timeout=0.5)
        workers += list(getattr(device, "_workers", ()))
        if any(worker.is_alive() for worker in workers):
            raise RuntimeError("firmware transport cleanup failed: old workers still alive")
        reopen(port)
        return
    # Workerless test transports have no concurrent receiver registration.
    if getattr(device, "_workers", ()):
        raise RuntimeError("firmware transport has workers but cannot reconnect")
    pending = getattr(device, "wait_response_map", None)
    if isinstance(pending, dict):
        pending.pop(Pn532KillerCommand.ReadUserDefData, None)


class _CardUidChanged(ValueError):
    """A different full UID is terminal, unlike a transient failed selection."""


def _reset_and_select(unit, uid):
    reset = getattr(unit, "reset_workmode", None)
    if reset is None:
        reset = unit.device_com.set_work_mode
    device = getattr(unit.cmd, "device", None)
    send = getattr(device, "send_cmd_sync", None)
    for _ in range(3):
        try:
            reset()
            time.sleep(0.5)
            if callable(send):
                # Restore normal CIU state after Nested/raw operations, as MTools does.
                send(Command.WriteRegister, bytes.fromhex("630280630380630D00633D00631100"))
            tags = unit.cmd.hf_14a_scan()
            # An ambiguous field is not a safe selection, even if one UID matches.
            if not isinstance(tags, list) or len(tags) != 1 or not isinstance(tags[0], dict):
                raise ValueError("expected exactly one card")
            selected_uid = tags[0].get("uid")
            if not isinstance(selected_uid, (bytes, bytearray)):
                raise ValueError("card selection did not contain a full UID")
            if selected_uid != uid:
                raise _CardUidChanged("card UID changed during firmware collection")
            return
        except _CardUidChanged:
            raise
        except Exception as exc:
            last_error = str(exc) or type(exc).__name__
    raise ValueError("same UID selection failed after 3 resets: " + last_error)


def collect_firmware(unit, uid: bytes, seed: tuple, sector: int, key_type: str,
                     progress=None, attempts=3, pair_count=1500) -> dict:
    """Collect and merge validated 9-byte PM3 pairs for one card/target.

    ``seed`` is ``(known_block, 'A'/'B', six_key_bytes)``. ``attempts`` bounds
    total firmware calls, including top-ups. A capture is complete only with
    at least ``pair_count`` unique pairs AND all 256 nonce first bytes (both
    nonces in each pair contribute). Records beyond the requested count are
    retained so coverage cannot be lost by truncation.

    ``progress(event)`` receives a dict with kind (state/progress/retry/result),
    attempt, max_attempts, pairs, target_pairs, coverage and reason. Progress
    includes ``verified_pairs`` and ``provisional``: vendor progress is capped
    below target until final full UID selection validates the session. Clean
    partials are topped up using only another firmware call on that connection;
    failures or target completion stop workers, reconnect and reselect. Each
    batch has a 180-second continuous-receive budget checked by vendor progress.
    Provisional counts may fall if a batch is rejected. Callback exceptions
    propagate to the caller after reader cleanup.
    Invalid arguments raise ValueError before any device access. Operational
    failures return a partial summary; trustworthy timeout/error partials may
    be merged, but a malformed batch or mismatching identity never is.
    """
    if not isinstance(uid, bytes) or len(uid) not in (4, 7, 10):
        raise ValueError("uid must be 4, 7 or 10 bytes")
    if not isinstance(seed, tuple) or len(seed) != 3:
        raise ValueError("seed must be (block, 'A'/'B', keybytes)")
    block, known_role, key = seed
    if type(block) is not int or not 0 <= block <= 255:
        raise ValueError("seed block must be between 0 and 255")
    if known_role not in ("A", "B") or key_type not in ("A", "B"):
        raise ValueError("key roles must be A or B")
    if not isinstance(key, bytes) or len(key) != 6:
        raise ValueError("seed key must be six bytes")
    if type(sector) is not int or not 0 <= sector < 40:
        raise ValueError("sector must be between 0 and 39")
    if type(attempts) is not int or attempts < 1:
        raise ValueError("attempts must be a positive integer")
    if type(pair_count) is not int or pair_count < 1:
        raise ValueError("pair_count must be a positive integer")
    known_type = MfcKeyType.A if known_role == "A" else MfcKeyType.B
    target_type = MfcKeyType.A if key_type == "A" else MfcKeyType.B
    target_block = sector * 4 + 3 if sector < 32 else 128 + (sector - 32) * 16 + 15
    records, seen, coverage, errors = [], set(), set(), []
    preflight_outcomes = []
    used = 0
    reason = "firmware collection not started"

    def emit(kind, **extra):
        if progress is not None:
            event = dict(kind=kind, attempt=used, max_attempts=attempts,
                         pairs=len(records), target_pairs=pair_count,
                         coverage=len(coverage), reason=reason,
                         verified_pairs=session_start if active else len(records),
                         provisional=False)
            event.update(extra)
            progress(event)

    active = False
    cleanup_failed = False
    card_changed = False
    session_start = 0

    def finish_session():
        nonlocal active, cleanup_failed, card_changed, reason
        if not active:
            return
        active = False
        try:
            _clear_firmware_callback(unit)
        except Exception as exc:
            cleanup_failed = True
            reason = str(exc) or type(exc).__name__
        if not cleanup_failed and not card_changed:
            try:
                _reset_and_select(unit, uid)
                return
            except _CardUidChanged as exc:
                card_changed = True
                reason = str(exc)
            except Exception as exc:
                reason = str(exc) or type(exc).__name__
        # The session's pairs are not trusted without the final full UID check.
        del records[session_start:]
        seen.clear()
        coverage.clear()
        for record in records:
            seen.add(record)
            coverage.update((record[0], record[4]))
        errors.append(dict(attempt=used, reason=reason))

    emit("state")
    try:
        for used in range(1, attempts + 1):
            failure = None
            callback_error = None

            def firmware_progress(done, _total):
                nonlocal callback_error
                if time.monotonic() - collection_started > 180:
                    raise TimeoutError("firmware collection exceeded 180 second batch budget")
                try:
                    provisional_pairs = min(pair_count - 1, len(records) + max(0, int(done)))
                    emit("progress", pairs=max(len(records), provisional_pairs),
                         provisional=True, stage="collecting",
                         reason="collecting firmware records; final UID verification pending")
                except Exception as exc:
                    callback_error = exc
                    raise

            try:
                if not active:
                    session_start = len(records)
                    active = True
                    _reset_and_select(unit, uid)
                    verify = getattr(unit, "_verify_recovery_candidate", None)
                    if verify is None:
                        verify = unit._verify_key
                    if not verify(uid, block, known_type, key):
                        raise ValueError("seed key authentication failed")
                    # Seed verification can leave authenticated PICC/CIU state.
                    # Recreate MTools' fresh reset/select before direct trailer auth.
                    # Never select/reset between this auth and the firmware request.
                    _reset_and_select(unit, uid)
                    time.sleep(0.02)  # Match MTools' select-to-auth settling delay.
                    accepted = bool(unit.cmd.mf1_auth_one_key_block(
                        target_block, target_type, key, uid))
                    preflight_outcomes.append(dict(attempt=used, accepted=accepted))
                    emit("state", stage="preflight", preflight_accepted=accepted,
                         reason="target trailer preflight auth " + ("accepted" if accepted else "rejected"))
                requested = min(_MAX_BATCH_PAIRS,
                                max(_MIN_BATCH_PAIRS, pair_count - len(records) + 1))
                # Successful top-ups stay on the same connection and PICC state.
                collection_started = time.monotonic()
                batch = unit.cmd.mf1_hardnested_collect_killer(
                    known_key=key, known_block=block, known_key_type=known_type,
                    target_block=target_block, target_key_type=target_type,
                    nonce_count=requested,
                    progress_cb=firmware_progress,
                    layout="v2-at-nt")
                if not isinstance(batch, (tuple, list)) or len(batch) != 5:
                    raise ValueError("invalid firmware result format")
                header_uid, header_block, header_role, raw_records, error = batch
                if header_uid is None and not raw_records and error:
                    raise ValueError("firmware: " + str(error))
                if header_uid != uid[-4:]:
                    raise ValueError("firmware header UID mismatch")
                if header_block != block:
                    raise ValueError("firmware header known block mismatch")
                if header_role not in ((0 if known_role == "A" else 1), int(known_type)):
                    raise ValueError("firmware header known key role mismatch")
                if not isinstance(raw_records, (list, tuple)):
                    raise ValueError("invalid firmware records format")
                if any(not isinstance(record, (bytes, bytearray)) or len(record) != 9
                       for record in raw_records):
                    raise ValueError("invalid firmware record: expected 9 bytes")
                for record in raw_records:
                    record = bytes(record)
                    if record not in seen:
                        seen.add(record)
                        records.append(record)
                        coverage.update((record[0], record[4]))
                if error:
                    failure = "firmware: " + str(error)
                elif not raw_records:
                    failure = "firmware returned no records"
            except _CardUidChanged as exc:
                card_changed = True
                failure = str(exc)
            except Exception as exc:
                failure = str(exc) or type(exc).__name__

            if callback_error is not None:
                raise callback_error
            complete = len(records) >= pair_count and len(coverage) == 256
            if failure:
                reason = failure
                errors.append(dict(attempt=used, reason=failure))
                finish_session()
                # A failed post-selection can roll back this whole session.
                # Recompute before deciding whether another attempt is needed.
                complete = len(records) >= pair_count and len(coverage) == 256
            elif complete:
                finish_session()
                # A clean full batch is complete only after full-UID postcheck.
                # Transient selection failure rolls back records and must retry.
                complete = len(records) >= pair_count and len(coverage) == 256
                if complete:
                    reason = "complete"
            else:
                reason = f"partial firmware capture: {len(records)}/{pair_count} pairs, {len(coverage)}/256 coverage"
            # Header-validated pairs remain provisional until the session ends.
            emit("progress", provisional=active,
                 pairs=min(len(records), pair_count - 1) if active else len(records),
                 verified_pairs=session_start if active else len(records))
            if complete or cleanup_failed or card_changed:
                break
            if used < attempts:
                emit("retry")
    finally:
        finish_session()

    complete = len(records) >= pair_count and len(coverage) == 256 and not cleanup_failed
    if complete:
        reason = "complete"
    elif not cleanup_failed and not card_changed:
        reason = f"attempt limit reached ({used}/{attempts}): {reason}"
    summary = dict(complete=complete, pairs=len(records), coverage=len(coverage),
                   attempts=used, reason=reason, records=records, errors=errors,
                   uid=uid.hex().upper(), sector=sector, target_block=target_block,
                   key_type=key_type, target_pairs=pair_count, source="firmware",
                   fatal_transport=cleanup_failed, preflight_outcomes=preflight_outcomes)
    emit("result")
    return summary
