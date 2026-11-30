"""Read-only key reuse and readable-trailer recovery; no nonce collection/solver.

A readable Key B is proven trailer data, not a B authentication credential.
Masked bytes (including zero A) are only candidates until real authentication
AND a readable trailer independently prove them. Existing keys are preserved.
"""
import time

from pn532_enum import Command, MfcKeyType
from rfid_firmware_collect import _CardUidChanged, _reset_and_select


def _trailer(sector):
    return sector * 4 + 3 if sector < 32 else 128 + (sector - 32) * 16 + 15


def _readable_b(raw):
    """Validate all access complements, then decode the trailer's C1/C2/C3."""
    b6, b7, b8 = raw[6:9]
    c1, c2, c3 = b7 >> 4, b8 & 15, b8 >> 4
    if b6 & 15 != c1 ^ 15 or b6 >> 4 != c2 ^ 15 or b7 & 15 != c3 ^ 15:
        return False
    return ((c1 >> 3) << 2 | (c2 >> 3) << 1 | c3 >> 3) <= 2


def recover_readable_keys(unit, uid, sector_keys, progress=None, attempts=3):
    """Update sector_keys and return newly proven {(sector, 'A'/'B'): bytes}.

    Every probe resets normal reader/CIU state, selects the complete UID, waits
    20ms, authenticates and reads the raw trailer without key substitution.
    A readable B requires two independent A-authenticated reads agreeing on B
    and its access bytes. Other candidates require target-role authentication
    and a readable trailer; B auth is not accepted when B is readable data.
    New keys are reused against every unresolved slot, without any card writes.
    At most 80 sectors/roles' distinct known keys enter that candidate pool.
    UID changes propagate immediately; ordinary failed auth/read is bounded.
    """
    if not isinstance(uid, bytes) or len(uid) not in (4, 7, 10):
        raise ValueError('uid must contain the complete 4, 7 or 10 bytes')
    if type(attempts) is not int or not 1 <= attempts <= 3:
        raise ValueError('attempts must be between one and three')
    if not isinstance(sector_keys, dict) or len(sector_keys) > 40:
        raise ValueError('sector_keys must be a mapping of at most 40 sectors')
    for sector, pair in sector_keys.items():
        if type(sector) is not int or not 0 <= sector < 40 or not isinstance(pair, dict):
            raise ValueError('invalid sector key mapping')
        for role in ('A', 'B'):
            key = pair.get(role)
            if key is not None and (not isinstance(key, bytes) or len(key) != 6):
                raise ValueError('known keys must be six bytes or None')

    recovered = {}
    tested_direct, tested_reuse = set(), set()

    def emit(kind, sector, known_role, wanted_role, outcome, used, **extra):
        if progress is not None:
            event = dict(kind=kind, sector=sector, known_role=known_role,
                         wanted_role=wanted_role, outcome=outcome, attempts=used)
            event.update(extra)
            progress(event)

    def read_with_key(sector, role, key):
        last = 'rejected'
        for used in range(1, attempts + 1):
            try:
                _reset_and_select(unit, uid)
                time.sleep(.02)
                role_value = MfcKeyType.A if role == 'A' else MfcKeyType.B
                if not unit.cmd.mf1_auth_one_key_block(_trailer(sector), role_value, key, uid):
                    last = 'rejected'
                    continue
                response = unit.cmd.device.send_cmd_sync(
                    Command.InDataExchange, bytes([1, 0x30, _trailer(sector)]))
                raw = getattr(response, 'data', None)
                if (response is not None and getattr(response, 'status', 0) == 0 and
                        isinstance(raw, (bytes, bytearray)) and len(raw) == 16):
                    return bytes(raw), used, 'readable'
                last = 'unreadable'
            except _CardUidChanged:
                raise
            except Exception as exc:
                if 'card changed' in str(exc).lower() or 'uid changed' in str(exc).lower():
                    raise _CardUidChanged(str(exc)) from exc
                last = 'unreadable'
        return None, attempts, last

    def accept(sector, role, key):
        sector_keys[sector][role] = key
        recovered[(sector, role)] = key

    changed = True
    while changed:
        changed = False
        # First try the opposite field using each already known credential.
        for sector in sorted(sector_keys):
            for known_role, wanted_role in (('A', 'B'), ('B', 'A')):
                known = sector_keys[sector].get(known_role)
                if not isinstance(known, bytes) or isinstance(sector_keys[sector].get(wanted_role), bytes):
                    continue
                identity = (sector, known_role, known)
                if identity in tested_direct:
                    continue
                tested_direct.add(identity)
                raw, used, outcome = read_with_key(sector, known_role, known)
                if raw is None:
                    emit('trailer', sector, known_role, wanted_role, outcome, used,
                         reason='masked_or_unreadable' if known_role == 'B' else outcome)
                    continue
                candidate = raw[:6] if wanted_role == 'A' else raw[10:16]
                if known_role == 'A' and wanted_role == 'B' and _readable_b(raw):
                    # Independent reads, same access bits and B data; no B-auth claim.
                    second, second_used, outcome = read_with_key(sector, known_role, known)
                    if (second is not None and _readable_b(second) and
                            second[6:16] == raw[6:16]):
                        accept(sector, wanted_role, candidate)
                        changed = True
                        emit('trailer', sector, known_role, wanted_role, 'readable_data',
                             used + second_used, proof='two_A_authenticated_reads',
                             method='trailer_data')
                    else:
                        emit('trailer', sector, known_role, wanted_role, 'unreadable', used + second_used)
                    continue
                proof, proof_used, outcome = read_with_key(sector, wanted_role, candidate)
                if proof is not None and not (wanted_role == 'B' and _readable_b(proof)):
                    accept(sector, wanted_role, candidate)
                    changed = True
                    emit('trailer', sector, known_role, wanted_role, 'recovered',
                         used + proof_used, proof='authentication_and_trailer',
                         method='authenticated_trailer')
                else:
                    emit('trailer', sector, known_role, wanted_role,
                         'masked' if candidate == bytes(6) else 'rejected', used + proof_used,
                         reason='masked_or_unreadable' if candidate == bytes(6) else outcome)

        pool = list(dict.fromkeys(key for pair in sector_keys.values() for role in ('A', 'B')
                                  for key in [pair.get(role)] if isinstance(key, bytes)))[:80]
        for sector in sorted(sector_keys):
            for wanted_role in ('A', 'B'):
                if isinstance(sector_keys[sector].get(wanted_role), bytes):
                    continue
                for candidate in pool:
                    identity = (sector, wanted_role, candidate)
                    if identity in tested_reuse:
                        continue
                    tested_reuse.add(identity)
                    raw, used, outcome = read_with_key(sector, wanted_role, candidate)
                    if raw is not None and not (wanted_role == 'B' and _readable_b(raw)):
                        accept(sector, wanted_role, candidate)
                        changed = True
                        emit('reuse', sector, '', wanted_role, 'recovered', used,
                             proof='authentication_and_trailer', method='key_reuse')
                        break
                    emit('reuse', sector, '', wanted_role, outcome if raw is None else 'rejected', used)
    emit('result', -1, '', '', 'recovered' if recovered else 'rejected', 0,
         keys_recovered=len(recovered))
    return recovered
