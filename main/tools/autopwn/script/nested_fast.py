"""Bounded ordinary Nested, with calibration and authenticated candidates.

Unknown-key probes return initial Nt, encrypted nested Nt and parity; the
old speculative plaintext from the acquisition helper is never used here.
"""
import re
import statistics
import subprocess
import time
from pathlib import Path


def recover(unit, args, uid, seed, sector_keys):
    from crapto1 import Crypto1State, nonce_distance, validate_prng_nonce
    from pn532_mfoc import acquire_nested_nonces
    from pn532_enum import MfcKeyType
    from unit.mifare_classic import get_block_index_by_sector

    started = time.monotonic()
    budget = max(1., min(120., float(getattr(args, 'nested_budget', 30.))))
    attempts = max(1, min(10, int(getattr(args, 'nested_attempts', 2))))
    from pn532_cli_unit import _helper_binary
    helper = _helper_binary('nested_window')
    if helper is None:
        return {}, 'Nested helper missing; run script/build_helpers.sh'
    block, label, key = seed
    kt = int(MfcKeyType.A if label == 'A' else MfcKeyType.B)
    cuid = int.from_bytes(uid[-4:], 'big')

    requested_source = getattr(args, 'nested_source', 'auto')
    from pn532_recovery import supports_native_staticnested
    native = requested_source != 'host' and supports_native_staticnested(unit.device_com)
    print(f"  Nested collector: {'device-side nonce pairs' if native else 'host CIU'}",flush=True)

    def collect(target, target_kt, count):
        nonlocal native
        samples = []
        for _ in range(count):
            if len(samples)>=count or time.monotonic()-started>=budget:
                break
            if native:
                from pn532_cli_unit import _safe_scan_uid
                before_uid = _safe_scan_uid(unit.cmd)
                if before_uid != uid:
                    raise RuntimeError('Card missing/changed before native Nested collection')
                session=unit.cmd.read_userdef_staticnested(
                    datakey=b'\x00\x00'+key,known_block=block,known_key_type=kt,
                    target_block=target,target_key_type=target_kt)
                if session is None:
                    if requested_source=='auto' and not samples:
                        native=False
                        print('  Native nonce-pair interface unavailable; using host CIU',flush=True)
                    else:
                        return []
                else:
                    if (session.get('identity_present', True) and session['uid'] not in (0,cuid)) or session['key_type']!=target_kt:
                        raise RuntimeError(
                            f"Native Nested UID/type mismatch: expected UID={cuid:08X} type={target_kt:02X}; "
                            f"received UID={session.get('uid')} type={session['key_type']:02X}; "
                            f"raw={session.get('raw_response','unavailable')}")
                    after_uid = _safe_scan_uid(unit.cmd)
                    if after_uid != uid:
                        raise RuntimeError('Card missing/changed after native Nested collection')
                    if not session.get('identity_present', True) or session['uid'] == 0:
                        print('  Native response has no UID; expected UID verified before/after collection',flush=True)
                    samples.extend([(session['nt0'],session['nte0'],[]),
                                    (session['nt1'],session['nte1'],[])])
                    continue
            samples.extend(acquire_nested_nonces(unit.device_com,key.hex(),block,kt,
                target,target_kt,probes=1,include_initial=True,expected_uid=uid))
        return samples[:count]

    # Try independent known-A sectors before giving up on host timing.
    seeds = [seed]
    for sector in sorted(sector_keys):
        candidate_key = sector_keys[sector].get('A')
        candidate_seed = (get_block_index_by_sector(sector), 'A', candidate_key)
        if isinstance(candidate_key,bytes) and candidate_seed not in seeds:
            seeds.append(candidate_seed)
    radius = 14
    for round_index, (block,label,key) in enumerate(seeds[:3]):
        kt = int(MfcKeyType.A if label=='A' else MfcKeyType.B)
        calibration = collect(block,kt,3)
        if len(calibration)<3:
            return {}, 'Insufficient calibration samples or budget exhausted; fallback to Hardnested'
        distances=[]
        for initial,encrypted,_ in calibration:
            crypto=Crypto1State(int.from_bytes(key,'big'))
            plain=encrypted ^ crypto.word(cuid ^ encrypted,1)
            if not validate_prng_nonce(initial) or not validate_prng_nonce(plain):
                return {}, 'Non-weak nonce; ordinary Nested skipped'
            distances.append(nonce_distance(initial,plain))
        if len(set(x[0] for x in calibration))==1:
            return {}, 'Static initial nonce; ordinary Nested skipped'
        center=int(statistics.median(distances))
        print(f'  Nested calibration {round_index+1}: seed block {block} key {label}, distances={distances}, window=±{radius}',flush=True)
        if max(distances)-min(distances)<=2*radius and radius<=center<=65535-radius:
            break
        print('  Calibration unstable; trying another known seed if budget permits',flush=True)
    else:
        return {}, 'Nonce distance unstable across available calibration seeds; fallback to Hardnested'

    recovered = {}
    for sector in sorted(sector_keys):
        # Test verified learned keys before more collection.
        target = get_block_index_by_sector(sector)
        for letter in ('A','B'):
            if (sector,letter) in recovered or isinstance(sector_keys[sector].get(letter),bytes):
                continue
            target_kt = MfcKeyType.A if letter=='A' else MfcKeyType.B
            for candidate in dict.fromkeys(recovered.values()):
                if unit._verify_key(uid,target,target_kt,candidate):
                    recovered[(sector,letter)] = candidate
                    break
            if (sector,letter) in recovered:
                continue
            for attempt in range(attempts):
                remaining = budget-(time.monotonic()-started)
                if remaining<=0:
                    return recovered, 'Nested time budget reached; remaining slots → Hardnested'
                samples = collect(target,int(target_kt),2)
                if len(samples)!=2 or samples[0][:2]==samples[1][:2]:
                    continue
                remaining = budget-(time.monotonic()-started)
                if remaining<=0:break
                print(f'  Nested sector {sector:02d} key {letter}, attempt {attempt+1}/{attempts}',flush=True)
                command=[str(helper),hex(cuid),hex(samples[0][0]),hex(samples[0][1]),
                         hex(samples[1][0]),hex(samples[1][1]),str(center),str(radius)]
                try:
                    result=subprocess.run(command,capture_output=True,text=True,timeout=remaining)
                except subprocess.TimeoutExpired:
                    return recovered, 'Nested solver budget reached; remaining slots → Hardnested'
                if result.returncode!=0:continue
                for text in re.findall(r'^CANDIDATE ([0-9A-F]{12})$',result.stdout,re.M):
                    if time.monotonic()-started>=budget:break
                    candidate=bytes.fromhex(text)
                    if unit._verify_key(uid,target,target_kt,candidate):
                        recovered[(sector,letter)] = candidate
                        print(f'  Nested authenticated sector {sector:02d} key {letter}',flush=True)
                        if letter == 'A' and sector_keys[sector].get('B') is None:
                            from pn532_cli_unit import _try_auth_read_trailer_with_uid
                            from unit.mifare_classic import get_block_size_by_sector
                            trailer = target + get_block_size_by_sector(sector)-1
                            data = _try_auth_read_trailer_with_uid(unit.cmd,trailer,candidate,MfcKeyType.A,uid)
                            # This verified access-bit configuration permits Key B reads.
                            if isinstance(data,bytes) and len(data)==16 and data[6:9]==bytes.fromhex('FF0780'):
                                recovered[(sector,'B')] = data[10:16]
                                print(f'  Nested sector {sector:02d} Key B read from permitted trailer',flush=True)
                        break
                if (sector,letter) in recovered:break
    return recovered, f'{len(recovered)} slots resolved (authenticated or permitted trailer read); remaining slots → Hardnested'
