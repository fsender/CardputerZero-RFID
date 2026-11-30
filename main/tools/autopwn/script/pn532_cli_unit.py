import binascii
import hashlib
import os
import re
import subprocess
import argparse
import timeit
import sys
import time
from datetime import datetime
from pn532_ports import reader_ports
from pn532_recovery import supports_native_staticnested, supports_native_hardnested, host_staticnested_session
import json
import threading
import struct
import shutil
from unit.calc import str_to_bytes
from unit.calc import is_hex
from unit.preset import FactoryPreset
from unit.mifare_classic import get_block_size_by_sector, get_block_index_by_sector, is_trailer_block
from multiprocessing import Pool, cpu_count
from typing import Optional, Union
from pathlib import Path
from platform import uname
from datetime import datetime
from pn532_enum import Command, MfcKeyType, MifareCommand, PN532KillerMode, PN532KillerTagType, Status

from pn532_utils import CLITree

from pn532_utils import ArgumentParserNoExit, ArgsParserError, CG, CR, C0, CY, CM
from pn532_progress import ProgressBar
from rfid_key_recovery import _readable_b


import pn532_com
import pn532_cmd
import pn532_dfu

# NXP IDs based on https://www.nxp.com/docs/en/application-note/AN10833.pdf
type_id_SAK_dict = {
    0x00: "MIFARE Ultralight Classic/C/EV1/Nano | NTAG 2xx",
    0x08: "MIFARE Classic 1K | Plus SE 1K | Plug S 2K | Plus X 2K",
    0x09: "MIFARE Mini 0.3k",
    0x10: "MIFARE Plus 2K",
    0x11: "MIFARE Plus 4K",
    0x18: "MIFARE Classic 4K | Plus S 4K | Plus X 4K",
    0x19: "MIFARE Classic 2K",
    0x20: "MIFARE Plus EV1/EV2 | DESFire EV1/EV2/EV3 | DESFire Light | NTAG 4xx | "
    "MIFARE Plus S 2/4K | MIFARE Plus X 2/4K | MIFARE Plus SE 1K",
    0x28: "SmartMX with MIFARE Classic 1K",
    0x38: "SmartMX with MIFARE Classic 4K",
}

block_size_dict = {
    0x08: 64,
    0x09: 20,
    0x18: 256,
    0x19: 128,
}

hf_tag_type_dict = {
    # 14A tags
    0x01: "NTAG 213",
    0x02: "NTAG 215",
    0x03: "NTAG 216",
    0x11: "MIFARE Classic 4B1K (ATQA: 0x0400, SAK: 0x08)",
    0x12: "MIFARE Classic 4B4K (ATQA: 0x0200, SAK: 0x18)",
    0x13: "MIFARE Classic 7B1K (ATQA: 0x4400, SAK: 0x08)",
    0x14: "MIFARE Classic 7B4K (ATQA: 0x4200, SAK: 0x18)",
    # 15 tags
    0x81: "ISO15693 (4 bytes/block)",
}
from pn532_resources import resource_root, hardnested_collector_command


default_cwd = Path(__file__).resolve().parent
tool_build_dir = resource_root() / "build"
legacy_mfkey_dir = tool_build_dir / "mfkey"


def _helper_binary(name: str) -> Union[Path, None]:
    suffix = ".exe" if os.name == "nt" else ""
    candidates = [
        tool_build_dir / f"{name}{suffix}",
        tool_build_dir / name,
        legacy_mfkey_dir / f"{name}{suffix}",
        legacy_mfkey_dir / name,
    ]
    for path in candidates:
        if path.exists():
            return path
    alt = shutil.which(f"{name}{suffix}")
    return Path(alt) if alt else None


def _run_mfkey(name: str, args: list[str], verbose: bool = False, log_cb=None):
    def _emit(message: str) -> None:
        if log_cb is not None:
            log_cb(message)
        else:
            print(message)

    tool_path = _helper_binary(name)
    if tool_path is None:
        _emit(
            f"{CR}Missing {name} binary. Run script/build_helpers.sh first to compile the helpers.{C0}"
        )
        return None, None
    env = os.environ.copy()
    env[f"{name.upper()}_VERBOSE"] = "1" if verbose else "0"
    try:
        completed = subprocess.run(
            [str(tool_path), *args], capture_output=True, text=True, check=False, env=env
        )
    except FileNotFoundError:
        _emit(
            f"{CR}Cannot execute {tool_path}. Rebuild helpers via script/build_helpers.sh.{C0}"
        )
        return None, None
    output = (completed.stdout or "") + (completed.stderr or "")
    key_match = re.search(r"Found Key:\s*\[([0-9a-fA-F]{12})\]", output)
    key_hex = key_match.group(1).upper() if key_match else None
    if completed.returncode != 0 and key_hex is None:
        _emit(f"{CR}{name} exited with code {completed.returncode}{C0}")
        if output:
            _emit(output.strip())
    return key_hex, output


def _save_emulator_dump_json(filename: str, slot: int, dump_type: str, key_name: str, dump_map: dict[int, bytes]):
    json_data = {
        "slot": slot,
        "type": dump_type,
        key_name: {index: block.hex().upper() for index, block in dump_map.items()},
    }
    with open(filename, "w") as f:
        json.dump(json_data, f, indent=2)


def _save_emulator_dump_bin(filename: str, dump_map: dict[int, bytes], item_count: int, item_size: int):
    with open(filename, "wb") as f:
        for index in range(item_count):
            f.write(dump_map.get(index, b"\x00" * item_size))


def _keytype_label(key_byte: int) -> str:
    return "A" if key_byte == 0x60 else "B"


def _fmt32(value: int) -> str:
    return f"{value:08X}"


def _format_status_code(code) -> str:
    if isinstance(code, int) and code >= 0:
        return f"0x{code:02X}"
    return str(code)


DEFAULT_MF_KEYS = [
    bytes.fromhex("FFFFFFFFFFFF"),
    bytes.fromhex("000000000000"),
    bytes.fromhex("A0A1A2A3A4A5"),
    bytes.fromhex("B0B1B2B3B4B5"),
    bytes.fromhex("4D3A99C351DD"),
    bytes.fromhex("1A982C7E459A"),
    bytes.fromhex("D3F7D3F7D3F7"),
    bytes.fromhex("AABBCCDDEEFF"),
    bytes.fromhex("714C5C886E97"),
    bytes.fromhex("587EE5F9350F"),
    bytes.fromhex("A0478CC39091"),
    bytes.fromhex("533CB6C723F6"),
    bytes.fromhex("8FD0A4F256E9"),
    bytes.fromhex("0004A5B7C909"),
    bytes.fromhex("B578F38A5C61"),
    bytes.fromhex("96A301BCE267"),
]

DEFAULT_MF_KEYS_FILE = (
    resource_root() / "third_party" / "mifare" / "dic" / "default.keys"
)


def _sector_count_from_sak(sak_byte: int) -> int:
    if sak_byte == 0x09:
        return 5
    if sak_byte == 0x08:
        return 16
    if sak_byte == 0x19:
        return 32
    if sak_byte == 0x18:
        return 40
    return 0


def _block_count_from_sector_count(sector_count: int) -> int:
    if sector_count <= 0:
        return 0
    block_count = 0
    for sector in range(sector_count):
        block_count += get_block_size_by_sector(sector)
    return block_count


def _sector_from_block(block: int) -> int:
    if block < 0:
        return -1
    if block < 128:
        return block // 4
    if block < 256:
        return 32 + ((block - 128) // 16)
    return -1


def _trailer_block_for_sector(sector: int) -> int:
    first = get_block_index_by_sector(sector)
    size = get_block_size_by_sector(sector)
    if size <= 0:
        return -1
    return first + size - 1


def _normalize_key_hex(key_hex: str) -> Union[bytes, None]:
    if not key_hex:
        return None
    key_hex = key_hex.strip().upper()
    if not re.fullmatch(r"[0-9A-F]{12}", key_hex):
        return None
    return bytes.fromhex(key_hex)


def _prepend_unique_keys(dst: list[bytes], keys: list[bytes]):
    seen = set(dst)
    for key in keys:
        if key in seen:
            continue
        dst.insert(0, key)
        seen.add(key)


def _load_keys_from_file_path(path: Path) -> list[bytes]:
    keys: list[bytes] = []
    try:
        with open(path, "r") as f:
            for line in f:
                key_bytes = _normalize_key_hex(line)
                if key_bytes and key_bytes not in keys:
                    keys.append(key_bytes)
    except Exception:
        return []
    return keys


def _build_key_pool(args: argparse.Namespace) -> list[bytes]:
    pool: list[bytes] = []
    key_file = getattr(args, "k", None)
    if not getattr(args, "no_default_keys", False):
        if key_file is None:
            file_keys = _load_keys_from_file_path(DEFAULT_MF_KEYS_FILE)
            if len(file_keys) > 0:
                pool.extend(dict.fromkeys([*DEFAULT_MF_KEYS, *file_keys]))
            else:
                pool.extend(DEFAULT_MF_KEYS)
        else:
            pool.extend(DEFAULT_MF_KEYS)

    manual_keys = getattr(args, "key", None) or []
    for key_hex in manual_keys:
        key_bytes = _normalize_key_hex(key_hex)
        if key_bytes is None:
            raise ArgsParserError(f"Invalid key format: {key_hex}")
        if key_bytes not in pool:
            pool.insert(0, key_bytes)

    if key_file:
        for line in key_file:
            key_bytes = _normalize_key_hex(line)
            if key_bytes and key_bytes not in pool:
                pool.append(key_bytes)
    return pool


def _try_auth_read_trailer(
    cmd: pn532_cmd.Pn532CMD, trailer_block: int, key: bytes, key_type: MfcKeyType
):
    try:
        resp = cmd.mf1_read_one_block(trailer_block, key_type, key)
    except Exception:
        return None
    if (
        resp
        and hasattr(resp, "parsed")
        and isinstance(resp.parsed, (bytes, bytearray))
        and len(resp.parsed) == 16
    ):
        return bytes(resp.parsed)
    return None


def _try_auth_with_uid(
    cmd: pn532_cmd.Pn532CMD,
    trailer_block: int,
    key: bytes,
    key_type: MfcKeyType,
    uid: bytes,
) -> bool:
    """Authenticate once after independently selecting the full expected UID."""
    try:
        # Re-select before each probe.  After a failed authentication the tag
        # is halted, so reusing the previous selection makes every following
        # key look wrong and was a major source of "the card cannot be
        # decrypted" reports.
        scan = cmd.hf_14a_scan()
        if not scan:
            return False
        current_uid = bytes(scan[0]["uid"])
        if current_uid != uid:
            return False
        # Give the tag a moment to settle after selection; PN532Killer can
        # otherwise NAK the first authentication after a re-select.
        time.sleep(0.02)
        return bool(cmd.mf1_auth_one_key_block(trailer_block, key_type, key, current_uid))
    except Exception:
        return False


def _try_auth_read_trailer_with_uid(
    cmd: pn532_cmd.Pn532CMD,
    trailer_block: int,
    key: bytes,
    key_type: MfcKeyType,
    uid: bytes,
    *,
    auth_result: Union[dict, None] = None,
):
    """Return trailer bytes/None, optionally retaining auth success if reading fails."""
    if auth_result is not None:
        auth_result["authenticated"] = False
    try:
        if not _try_auth_with_uid(cmd, trailer_block, key, key_type, uid):
            return None
        if auth_result is not None:
            auth_result["authenticated"] = True
        data = struct.pack("!BBB", 0x01, MifareCommand.MfReadBlock, trailer_block)
        resp = cmd.device.send_cmd_sync(Command.InDataExchange, data)
        if resp and len(resp.data) >= 16:
            parsed = bytes(resp.data[:16])
            if is_trailer_block(trailer_block) and key_type == MfcKeyType.A:
                parsed = key + parsed[6:]
            elif is_trailer_block(trailer_block):
                parsed = parsed[0:10] + key
            return parsed
        return None
    except Exception:
        return None


def _recover_staticnested_key(
    cmd: pn532_cmd.Pn532CMD,
    known_key: bytes,
    known_block: int,
    known_key_type: MfcKeyType,
    target_block: int,
    target_key_type: MfcKeyType,
    show_raw: bool = False,
    log_cb=None,
):
    expected_uid = _safe_scan_uid(cmd)
    if expected_uid is None:
        return None, "Static Nested: no card before collection"
    datakey = b"\x00\x00" + known_key
    if supports_native_staticnested(cmd.device):
        session = cmd.read_userdef_staticnested(
            datakey=datakey,
            known_block=known_block,
            known_key_type=int(known_key_type),
            target_block=target_block,
            target_key_type=int(target_key_type),
        )
    else:
        session = host_staticnested_session(
            cmd, known_key, known_block, known_key_type, target_block, target_key_type,
            expected_uid=expected_uid,
        )
    if not session:
        return None, None
    if _safe_scan_uid(cmd) != expected_uid:
        return None, "Static Nested: card changed during collection"
    cuid = int.from_bytes(expected_uid[-4:], "big")
    if session.get("identity_present", True) and session["uid"] not in (0, cuid):
        return None, "Static Nested: response UID mismatch"
    if session["key_type"] != int(target_key_type):
        return None, "Static Nested: response key type mismatch"
    print(f"  Static nonce: {session['nt0']:08X}; header={session.get('header_prefix','legacy')}")
    args_list = [
        "0x" + _fmt32(cuid),
        f"0x{session['key_type']:02X}",
        "0x" + _fmt32(session["nt0"]),
        "0x" + _fmt32(session["nte0"]),
        "0x" + _fmt32(session["nt1"]),
        "0x" + _fmt32(session["nte1"]),
    ]
    key_hex, output = _run_mfkey("staticnested", args_list, verbose=show_raw, log_cb=log_cb)
    # This bundled helper prints "Key N... HEX", not "Found Key: [HEX]".
    candidates = ([key_hex] if key_hex else []) + [
        text.upper().zfill(12) for text in re.findall(r"Key\s+\d+\.\.\.\s*([0-9a-fA-F]{1,12})\b", output or "")
    ]
    for candidate in dict.fromkeys(candidates):
        key = bytes.fromhex(candidate)
        if cmd.device.get_device_name() == "PN532Killer":
            cmd.device.set_work_mode()
            time.sleep(0.1)
        if _safe_scan_uid(cmd) != expected_uid:
            return None, "Static Nested: card changed before candidate authentication"
        time.sleep(0.02)
        if cmd.mf1_auth_one_key_block(target_block, target_key_type, key, expected_uid):
            return key, output
    return None, output


def _run_nestedattack_impl(cli_obj, args: argparse.Namespace, show_progress: bool = True):
    if not supports_native_staticnested(cli_obj.device_com) and cli_obj.device_com.get_device_name() != "RP2040":
        print(f"{CR}nestedattack requires native staticnested support or the RP2040 host collector.{C0}")
        return {}, ["staticnested collector unavailable"], False

    known_key = _normalize_key_hex(args.known_key)
    if known_key is None:
        raise ArgsParserError("--known-key must be exactly 12 hex characters")
    if args.known_block < 0 or args.known_block > 0xFF:
        raise ArgsParserError("--known-block must be between 0 and 255")

    known_type = MfcKeyType.B if args.known_key_type.upper() == "B" else MfcKeyType.A
    show_raw = getattr(args, "show_raw", False) or pn532_com.DEBUG

    scan = cli_obj.cmd.hf_14a_scan()
    if scan is None or len(scan) == 0:
        print("No tag found")
        return {}, ["no tag found"], False
    sak = int.from_bytes(scan[0]["sak"], "big")
    sector_count = _sector_count_from_sak(sak)
    if sector_count == 0:
        print(f"{CR}Not a supported MIFARE Classic card (SAK=0x{sak:02X}).{C0}")
        return {}, ["unsupported SAK"], False

    start_sector = max(0, args.start_sector)
    end_sector = (
        sector_count - 1
        if args.end_sector is None
        else min(args.end_sector, sector_count - 1)
    )
    if start_sector > end_sector:
        raise ArgsParserError("Invalid sector range")

    known_sector = _sector_from_block(args.known_block)
    if known_sector < 0 or known_sector >= sector_count:
        raise ArgsParserError("--known-block does not belong to this card size")

    known_pairs: dict[tuple[int, str], bytes] = {
        (known_sector, args.known_key_type.upper()): known_key
    }
    known_pairs.update(getattr(args, "existing_pairs", {}))
    failures: list[str] = []
    unsupported_static_nonce = False

    if args.target_key_type.lower() == "both":
        wanted_types = ["A", "B"]
    else:
        wanted_types = [args.target_key_type.upper()]

    print(f"UID: {scan[0]['uid'].hex().upper()} | sectors: {sector_count}")
    print(
        f"Known seed: sector {known_sector:02d} key {args.known_key_type.upper()} = {known_key.hex().upper()}"
    )

    targets = [
        (sector, target_letter)
        for sector in range(start_sector, end_sector + 1)
        for target_letter in wanted_types
        if (sector, target_letter) not in known_pairs
        and (getattr(args, "requested_slots", None) is None or (sector, target_letter) in args.requested_slots)
    ]
    bar = ProgressBar(len(targets), prefix="Static nested") if show_progress and targets else None
    attempted = 0

    for sector, target_letter in targets:
        target_block = _trailer_block_for_sector(sector)
        target_type = MfcKeyType.A if target_letter == "A" else MfcKeyType.B

        seed_items = list(known_pairs.items())
        recovered = None
        for (seed_sector, seed_letter), seed_key in seed_items:
            seed_block = _trailer_block_for_sector(seed_sector)
            seed_type = MfcKeyType.A if seed_letter == "A" else MfcKeyType.B
            if bar:
                bar.detail(
                    f"sector {sector:02d} Key{target_letter} "
                    f"seed {seed_sector:02d}{seed_letter}"
                )
            key_bytes, output = _recover_staticnested_key(
                cli_obj.cmd,
                known_key=seed_key,
                known_block=seed_block,
                known_key_type=seed_type,
                target_block=target_block,
                target_key_type=target_type,
                show_raw=show_raw,
                log_cb=bar.log if bar else None,
            )
            if show_raw and output:
                for line in output.strip().splitlines():
                    if bar:
                        bar.log(f"    {line}")
                    else:
                        print(f"    {line}")
            if output and "unsupported static tag nonce" in output.lower():
                unsupported_static_nonce = True
                message = (
                    "Card nonce is not compatible with staticnested helper. "
                    "Use hf mf mfoc / mfkey workflows for non-static PRNG tags."
                )
                if bar:
                    bar.log(f"{CR}{message}{C0}")
                else:
                    print(f"{CR}{message}{C0}")
                break
            if key_bytes:
                recovered = key_bytes
                break

        if unsupported_static_nonce:
            break

        attempted += 1
        if recovered:
            known_pairs[(sector, target_letter)] = recovered
            message = f"Sector {sector:02d} Key{target_letter}: {CG}{recovered.hex().upper()}{C0}"
            if bar:
                bar.set(attempted, detail=f"sector {sector:02d} Key{target_letter} found")
                bar.log(message)
            else:
                print(message)
        else:
            failures.append(f"sector {sector:02d} key {target_letter}")
            message = f"Sector {sector:02d} Key{target_letter}: {CR}not found{C0}"
            if bar:
                bar.set(attempted, detail=f"sector {sector:02d} Key{target_letter} not found")
                bar.log(message)
            else:
                print(message)
            if args.stop_on_fail:
                break

    if bar:
        bar.finish(f"{attempted}/{len(targets)} targets attempted, {len(failures)} failed")

    print("\nRecovered keys summary:")
    for sector in range(start_sector, end_sector + 1):
        key_a = known_pairs.get((sector, "A"))
        key_b = known_pairs.get((sector, "B"))
        ka = key_a.hex().upper() if key_a else "------------"
        kb = key_b.hex().upper() if key_b else "------------"
        print(f"  Sector {sector:02d} | A={ka} | B={kb}")

    if failures:
        print(f"{CY}Missing {len(failures)} key(s): {', '.join(failures)}{C0}")

    return known_pairs, failures, unsupported_static_nonce


def _card_profile_from_scan(scan):
    if scan is None or len(scan) == 0:
        return None
    uid = scan[0]["uid"]
    sak = int.from_bytes(scan[0]["sak"], "big")
    sector_count = _sector_count_from_sak(sak)
    if sector_count == 0:
        return None
    block_count = _block_count_from_sector_count(sector_count)
    return {
        "uid": uid,
        "sak": sak,
        "sector_count": sector_count,
        "block_count": block_count,
    }


def _is_real_pn532(device) -> bool:
    """True for a live Pn532Com; test doubles take the short probe path."""
    return isinstance(device, pn532_com.Pn532Com)


def _safe_scan_uid(cmd) -> Union[bytes, None]:
    """Return the UID from a scan only when the response has the expected shape.

    Keeping this defensive matters for the autopwn scheduler: a failed or
    mocked scan must turn into a skipped recovery path, not an AttributeError
    that aborts the whole dump.
    """
    try:
        scan = cmd.hf_14a_scan()
    except Exception:
        return None
    if not isinstance(scan, (list, tuple)) or not scan:
        return None
    first = scan[0]
    if not isinstance(first, dict) or "uid" not in first:
        return None
    try:
        return bytes(first["uid"])
    except (TypeError, ValueError):
        return None


def _require_mfc_profile(scan):
    """Return MIFARE Classic profile if card matches; otherwise print a clear hint and return None."""
    if scan is None or len(scan) == 0:
        print("No tag found")
        return None
    profile = _card_profile_from_scan(scan)
    if profile is not None:
        return profile

    sak = int.from_bytes(scan[0]["sak"], "big")
    atqa = scan[0]["atqa"].hex().upper()
    if sak == 0x00:
        print(
            f"{CR}Detected non-MIFARE Classic tag (SAK=0x00, ATQA={atqa}), likely Ultralight/NTAG.{C0}"
        )
        print(f"{CY}Try using: hf mfu rdbl / hf mfu dump{C0}")
    else:
        print(
            f"{CR}Detected ISO14443-A tag is not a supported MIFARE Classic card (SAK=0x{sak:02X}, ATQA={atqa}).{C0}"
        )
    return None


def _discover_sector_keys(
    cmd: pn532_cmd.Pn532CMD,
    key_pool: list[bytes],
    start_sector: int,
    end_sector: int,
    uid: Union[bytes, None] = None,
    print_progress: bool = True,
):
    sector_keys: dict[int, dict[str, Union[bytes, None]]] = {
        s: {"A": None, "B": None} for s in range(start_sector, end_sector + 1)
    }
    total_slots = max(0, (end_sector - start_sector + 1) * 2)
    bar = ProgressBar(total_slots, prefix="Dictionary") if print_progress else None

    def _slots_done() -> int:
        return sum(
            1
            for pair in sector_keys.values()
            for letter in ("A", "B")
            if isinstance(pair.get(letter), bytes)
        )

    def _reset_reader():
        # PN532Killer can stop answering data-exchange requests after a run of
        # failed authentications.  Re-entering reader mode per sector keeps the
        # following sector usable instead of marking every key wrong.
        try:
            if (
                isinstance(cmd.device, pn532_com.Pn532Com)
                and cmd.device.get_device_name() == "PN532Killer"
            ):
                cmd.device.set_work_mode()
                time.sleep(0.5)
        except Exception:
            pass

    def _read_trailer(sector, key, key_type, auth_result=None):
        trailer = _trailer_block_for_sector(sector)
        if uid is not None:
            if auth_result is not None:
                return _try_auth_read_trailer_with_uid(
                    cmd, trailer, key, key_type, uid, auth_result=auth_result
                )
            return _try_auth_read_trailer_with_uid(cmd, trailer, key, key_type, uid)
        return _try_auth_read_trailer(cmd, trailer, key, key_type)

    def _update_progress(sector):
        if bar:
            if hasattr(bar, "key_status"):
                bar.key_status(sector_keys)
            pair = sector_keys[sector]
            ka = pair["A"].hex().upper() if isinstance(pair["A"], bytes) else "------------"
            kb = pair["B"].hex().upper() if isinstance(pair["B"], bytes) else "------------"
            bar.set(_slots_done(), detail=f"sector {sector:02d} A={ka} B={kb}")

    # Finish all dictionary A trials before attempting dictionary authentication
    # with B. Keep the successful A read as the first readable-B proof.
    a_trailers = {}
    for sector in sector_keys:
        _reset_reader()
        for index, key in enumerate(key_pool, start=1):
            if bar:
                bar.detail(
                    f"sector {sector:02d} KeyA try {index}/{len(key_pool)} {key.hex().upper()}"
                )
            trailer_a = _read_trailer(sector, key, MfcKeyType.A)
            if trailer_a:
                sector_keys[sector]["A"] = key
                a_trailers[sector] = trailer_a
                _prepend_unique_keys(key_pool, [key])
                _update_progress(sector)
                break

    # B can be data rather than an authentication credential. Accept it only
    # when valid access bits permit reading B and a separate A-authenticated
    # read agrees on both the access bytes and B data (including an all-zero B).
    for sector, trailer_a in a_trailers.items():
        if len(trailer_a) != 16 or not _readable_b(trailer_a):
            continue
        _reset_reader()
        second = _read_trailer(sector, sector_keys[sector]["A"], MfcKeyType.A)
        if (second is not None and len(second) == 16 and _readable_b(second)
                and second[6:16] == trailer_a[6:16]):
            key_b = trailer_a[10:16]
            sector_keys[sector]["B"] = key_b
            _prepend_unique_keys(key_pool, [key_b])
            _update_progress(sector)

    for sector in sector_keys:
        if sector_keys[sector]["B"] is None:
            _reset_reader()
            for index, key in enumerate(key_pool, start=1):
                if bar:
                    bar.detail(
                        f"sector {sector:02d} KeyB try {index}/{len(key_pool)} {key.hex().upper()}"
                    )
                auth_result = {}
                trailer_b = _read_trailer(sector, key, MfcKeyType.B, auth_result)
                # A valid B credential need not permit reading the trailer.
                # Confirm an auth-only hit once on a fresh full-UID selection;
                # never repeat the dictionary or accept a failed first auth.
                confirmed_auth = (
                    not trailer_b
                    and uid is not None
                    and auth_result.get("authenticated", False)
                    and _try_auth_with_uid(
                        cmd, _trailer_block_for_sector(sector), key, MfcKeyType.B, uid
                    )
                )
                if trailer_b or confirmed_auth:
                    sector_keys[sector]["B"] = key
                    # Trailer A bytes are masked on genuine cards. They must
                    # never become an A key without independent A auth.
                    _prepend_unique_keys(key_pool, [key])
                    _update_progress(sector)
                    break

        if print_progress:
            ka = sector_keys[sector]["A"]
            kb = sector_keys[sector]["B"]
            ka_text = ka.hex().upper() if isinstance(ka, bytes) else "------------"
            kb_text = kb.hex().upper() if isinstance(kb, bytes) else "------------"
            message = f"Sector {sector:02d} keys: A={ka_text} B={kb_text}"
            if bar:
                bar.set(
                    _slots_done(),
                    detail=f"sector {sector:02d} A={ka_text} B={kb_text}",
                )
                bar.log(message)
            else:
                print(message)

    if bar:
        done = _slots_done()
        bar.finish(f"{done}/{total_slots} key slots found")
    return sector_keys


def _pick_seed_from_sector_keys(sector_keys: dict[int, dict[str, Union[bytes, None]]]):
    for sector in sorted(sector_keys.keys()):
        key_a = sector_keys[sector].get("A")
        if isinstance(key_a, bytes):
            return _trailer_block_for_sector(sector), "A", key_a
        key_b = sector_keys[sector].get("B")
        if isinstance(key_b, bytes):
            return _trailer_block_for_sector(sector), "B", key_b
    return None


def _dump_with_sector_keys(
    cmd: pn532_cmd.Pn532CMD,
    uid: bytes,
    block_count: int,
    sector_keys: dict[int, dict[str, Union[bytes, None]]],
    key_pool: list[bytes],
    verbose: bool = True,
    progress_cb=None,
    block_cb=None,
):
    dump_blocks: dict[int, Union[bytes, None]] = {}
    missing_blocks: list[int] = []
    bar = ProgressBar(block_count, prefix="Reading") if verbose and block_count else None

    for block in range(block_count):
        sector = _sector_from_block(block)
        candidates = []
        key_a = sector_keys.get(sector, {}).get("A")
        key_b = sector_keys.get(sector, {}).get("B")
        if isinstance(key_a, bytes):
            candidates.append((MfcKeyType.A, key_a))
        if isinstance(key_b, bytes):
            candidates.append((MfcKeyType.B, key_b))

        block_data = None
        # Do not retry the whole dictionary for every block of a sector whose
        # trailer already failed: those keys were just tried and rejected.
        for attempt in range(2):
            for key_type, key in candidates:
                # Reuse the settled select/auth/read path used by dictionary
                # probes, checking the expected UID before every authentication.
                data = _try_auth_read_trailer_with_uid(cmd, block, key, key_type, uid)
                if isinstance(data, bytes) and len(data) == 16:
                    block_data = data
                    break
            if block_data is not None or not candidates:
                break
            if attempt == 0:
                # Recover once from stale firmware/RF state, then reselect and
                # authenticate again. Never continue an old Crypto1 session.
                device = getattr(cmd, "device", None)
                if device is not None and device.get_device_name() == "PN532Killer":
                    if verbose:
                        print(f"  Block {block:03d}: resetting reader mode and retrying")
                    device.set_work_mode()
                    time.sleep(0.5)
                else:
                    break

        dump_blocks[block] = block_data
        if block_cb is not None:
            block_cb(block, block_data)
        if progress_cb is not None:
            try:
                progress_cb(block + 1, block_count)
            except Exception:
                pass
        if block_data is None:
            missing_blocks.append(block)
            message = f"{block:03d}: {CR}<unreadable>{C0}"
        else:
            line = block_data.hex().upper()
            if block == 0:
                if len(uid) == 7:
                    message = f"{block:03d}: {CY}{line[0:14]}{C0}{line[14:]}{C0}"
                else:
                    message = (
                        f"{block:03d}: {CY}{line[0:8]}{CR}{line[8:10]}{CG}{line[10:12]}"
                        f"{CY}{line[12:16]}{C0}{line[16:]}{C0}"
                    )
            elif is_trailer_block(block):
                message = f"{block:03d}: {CG}{line[0:12]}{CR}{line[12:20]}{CG}{line[20:]}{C0}"
            else:
                message = f"{block:03d}: {line}"

        if verbose:
            if bar:
                bar.set(
                    block + 1,
                    detail=f"block {block:03d} " + ("missing" if block_data is None else "ok"),
                )
                bar.log(message)
            else:
                print(message)

    if bar:
        bar.finish(f"{block_count - len(missing_blocks)}/{block_count} blocks read")
    return dump_blocks, missing_blocks


def _dump_export_bytes(
    dump_blocks: dict[int, Union[bytes, None]],
    sector_keys: dict[int, dict[str, Union[bytes, None]]],
    block_count: int,
) -> bytes:
    """Serialize a dump, restoring recovered A/B keys into trailer blocks.

    Reads never return the key used for authentication, so the raw dump has
    masked key bytes in trailers.  The exported image is meant to be a usable
    backup, so put known keys back instead of writing zeros.
    """
    out = bytearray()
    for block in range(block_count):
        data = dump_blocks.get(block)
        if not isinstance(data, bytes) or len(data) != 16:
            out += b"\x00" * 16
            continue
        if is_trailer_block(block):
            sector = _sector_from_block(block)
            key_a = sector_keys.get(sector, {}).get("A")
            key_b = sector_keys.get(sector, {}).get("B")
            data = bytearray(data)
            if isinstance(key_a, bytes) and len(key_a) == 6:
                data[0:6] = key_a
            if isinstance(key_b, bytes) and len(key_b) == 6:
                data[10:16] = key_b
            data = bytes(data)
        out += data
    return bytes(out)


def check_tools():
    tools = ["staticnested", "mfkey32v2", "mfkey64", "hardnested", "nonce2key"]
    missing_tools = [tool for tool in tools if _helper_binary(tool) is None]
    if len(missing_tools) > 0:
        print(
            f'{CR}Warning, tools {", ".join(missing_tools)} not found. '
            f"Run script/build_helpers.sh; corresponding commands will not work as intended.{C0}"
        )


root = CLITree(root=True)
hw = root.subgroup("hw", "Hardware-related commands")
hw_led = hw.subgroup("led", "LED control commands")
hw_mode = hw.subgroup("mode", "Mode-related commands")
hf = root.subgroup("hf", "High-frequency commands")
hf_14a = hf.subgroup("14a", "ISO 14443-A commands")
hf_mf = hf.subgroup("mf", "MIFARE Classic commands")
hf_mf_sniffer = hf_mf.subgroup("sniffer", "MIFARE Classic sniffer helper commands")
hf_mfu = hf.subgroup("mfu", "MIFARE Ultralight commands")

hf_14b = hf.subgroup("14b", "ISO 14443-B commands")
hf_15 = hf.subgroup("15", "ISO 15693 commands")

lf = root.subgroup("lf", "Low Frequency commands")
lf_em = lf.subgroup("em", "EM commands")
lf_em_410x = lf_em.subgroup("410x", "EM410x commands")

ntag = root.subgroup("ntag", "NTAG commands")


class BaseCLIUnit:
    def __init__(self):
        # new a device command transfer and receiver instance(Send cmd and receive response)
        self._device_com: Union[pn532_com.Pn532Com, None] = None
        self._device_cmd: Union[pn532_cmd.Pn532CMD, None] = None

    @property
    def device_com(self) -> pn532_com.Pn532Com:
        assert self._device_com is not None
        return self._device_com

    @device_com.setter
    def device_com(self, com):
        self._device_com = com
        self._device_cmd = pn532_cmd.Pn532CMD(self._device_com)

    @property
    def cmd(self) -> pn532_cmd.Pn532CMD:
        assert self._device_cmd is not None
        return self._device_cmd

    def args_parser(self) -> ArgumentParserNoExit:
        """
            CMD unit args.

        :return:
        """
        raise NotImplementedError("Please implement this")

    def before_exec(self, args: argparse.Namespace):
        return True

    def on_exec(self, args: argparse.Namespace):
        """
            Call a function on cmd match.

        :return: function references
        """
        raise NotImplementedError("Please implement this")

    def after_exec(self, args: argparse.Namespace):
        """
            Call a function after exec cmd.

        :return: function references
        """
        return True

    @staticmethod
    def sub_process(cmd, cwd=default_cwd):
        class ShadowProcess:
            def __init__(self):
                self.output = ""
                self.time_start = timeit.default_timer()
                self._process = subprocess.Popen(
                    cmd,
                    cwd=cwd,
                    shell=True,
                    stderr=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
                threading.Thread(target=self.thread_read_output).start()

            def thread_read_output(self):
                while self._process.poll() is None:
                    assert self._process.stdout is not None
                    data = self._process.stdout.read(1024)
                    if len(data) > 0:
                        self.output += data.decode(encoding="utf-8")

            def get_time_distance(self, ms=True):
                if ms:
                    return round((timeit.default_timer() - self.time_start) * 1000, 2)
                else:
                    return round(timeit.default_timer() - self.time_start, 2)

            def is_running(self):
                return self._process.poll() is None

            def is_timeout(self, timeout_ms):
                time_distance = self.get_time_distance()
                if time_distance > timeout_ms:
                    return True
                return False

            def get_output_sync(self):
                return self.output

            def get_ret_code(self):
                return self._process.poll()

            def stop_process(self):
                # noinspection PyBroadException
                try:
                    self._process.kill()
                except Exception:
                    pass

            def get_process(self):
                return self._process

            def wait_process(self):
                return self._process.wait()

        return ShadowProcess()


class DeviceRequiredUnit(BaseCLIUnit):
    """
    Make sure of device online
    """

    def before_exec(self, args: argparse.Namespace):
        ret = self.device_com.isOpen()
        if not ret:
            last_port = getattr(self.device_com, "port_string", None)
            if last_port:
                try:
                    print(f"{CY}Device offline, trying auto reconnect: {last_port}{C0}")
                    self.device_com.open(last_port)
                    ret = self.device_com.isOpen()
                    if ret:
                        print(f"{CG}Auto reconnect success.{C0}")
                except Exception as e:
                    print(f"{CR}Auto reconnect failed: {e}{C0}")
                    ret = False

        if not ret:
            # Fallback: try the same auto-detect logic as `hw connect` when no last port is available.
            try:
                print(f"{CY}Device offline, trying auto connect...{C0}")
                connector_cls = globals().get("HWConnect")
                if connector_cls is not None:
                    connector = connector_cls()
                    connector.device_com = self.device_com
                    connector.on_exec(argparse.Namespace(port=None))
                    ret = self.device_com.isOpen()
                    if ret:
                        print(f"{CG}Auto connect success.{C0}")
            except Exception as e:
                print(f"{CR}Auto connect failed: {e}{C0}")
                ret = False

        if ret:
            if not self.device_com.is_support_cmd(self.__class__.__name__):
                print(
                    f"{CR}{self.__class__.__name__} not support by {self.device_com.get_device_name()}{C0}"
                )
                return False
            return True

        print("Please connect to pn532 device first(use 'hw connect').")
        return False


class MF1AuthArgsUnit(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.add_argument(
            "--blk",
            "--block",
            type=int,
            required=False,
            default=0,
            metavar="<dec>",
            help="The block where the key of the card is known",
        )
        type_group = parser.add_mutually_exclusive_group()
        type_group.add_argument(
            "-a", action="store_true", help="Known key is A key (default)"
        )
        type_group.add_argument("-b", action="store_true", help="Known key is B key")
        parser.add_argument(
            "-k",
            "--key",
            type=str,
            required=False,
            default="FFFFFFFFFFFF",
            metavar="<hex>",
            help="Mifare Sector key (12 HEX symbols)",
        )
        return parser

    def get_param(self, args):
        class Param:
            def __init__(self):
                self.block = args.blk
                self.type = MfcKeyType.B if args.b else MfcKeyType.A
                key: str = args.key
                if not re.match(r"^[a-fA-F0-9]{12}$", key):
                    raise ArgsParserError("key must include 12 HEX symbols")
                self.key: bytearray = bytearray.fromhex(key)

        return Param()


class MF1WriteBlockArgsUnit(MF1AuthArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.add_argument(
            "-d", "--data", type=str, required=False, help="32 HEX symbols to write"
        )
        return parser

    def get_param(self, args):
        param = super().get_param(args)
        param.data = bytearray.fromhex(args.data)
        return param


@root.command("clear")
class RootClear(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Clear screen"
        return parser

    def on_exec(self, args: argparse.Namespace):
        os.system("clear" if os.name == "posix" else "cls")


@root.command("debug")
class RootDebug(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Toggle debug logging (debug on|off)."
        # Accept on/off (case-insensitive)
        def to_lower(v: str) -> str:
            return v.lower()
        parser.add_argument(
            "state",
            nargs="?",
            type=to_lower,
            choices=["on", "off"],
            help="Enable (on) or disable (off) debug output",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if getattr(args, "state", None) is None:
            print(f"Debug is currently: {CG if pn532_com.DEBUG else CR}{'ON' if pn532_com.DEBUG else 'OFF'}{C0}")
            return
        if args.state == "on":
            pn532_com.DEBUG = True
            print(f"Debug switched {CG}ON{C0}")
        elif args.state == "off":
            pn532_com.DEBUG = False
            print(f"Debug switched {CR}OFF{C0}")


@hw_mode.command("r")
class HWModeReader(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set device to reader mode"
        return parser

    def on_exec(self, args: argparse.Namespace):
        self.device_com.set_work_mode()
        print("Switch to {  Reader  } mode successfully.")


@hw_mode.command("e")
class HWModeEmulator(DeviceRequiredUnit):
    # support -type Mifare Classic, MIFARE Ultralight, 15693, EM4100 and -slot 1-8
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set device to emulator mode"
        parser.add_argument(
            "-t",
            "--type",
            default=1,
            type=int,
            required=False,
            help="1 - MFC, 2 - MFU, 3 - 15693, 4 - EM4100",
        )
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        type = args.type
        slot = args.slot
        is_mfc_mode = type == 1
        is_mfu_mode = type == 2
        is_iso15693_mode = type == 3
        self.device_com.set_work_mode(PN532KillerMode.EMULATOR, type, slot - 1)
        print("Switch to {  Emulator  } mode successfully.")
        time.sleep(0.05)
        
        # Get emulator block 0 data and tag type
        emulator_data = self.cmd.get_emulator_block0_and_type(type=type, slot=slot - 1)
        if emulator_data is not None:
            tag_type = emulator_data.get('tag_type')
            tag_type_name = emulator_data['tag_type_name']
            print(f"\n{CG}{tag_type_name} Slot {slot}:{C0}")
            
            # For MIFARE Classic types, parse block 0 info
            if tag_type in [0x11, 0x12, 0x13, 0x14] or is_mfc_mode:
                block0_bytes = emulator_data['block0']
                if not isinstance(block0_bytes, (bytes, bytearray)) or len(block0_bytes) < 8:
                    print(f"  {CR}Insufficient block 0 data (len={len(block0_bytes) if isinstance(block0_bytes, (bytes, bytearray)) else 0}){C0}")
                    print(f"  {CY}Tip: run 'hf mf eRead -s {slot}' to verify slot dump and retry hw mode e.{C0}")
                    return
                uid = block0_bytes[:4].hex().upper()
                bcc = block0_bytes[4]
                sak = block0_bytes[5]
                atqa = block0_bytes[6:8].hex().upper()
                print(f"  UID:  {CY}{uid}{C0}")
                print(f"  BCC:  {bcc:02X}")
                print(f"  SAK:  {sak:02X}")
                print(f"  ATQA: {atqa}")
            elif is_iso15693_mode or tag_type == 0x81:
                system_pages = emulator_data.get('system_pages', {})
                if system_pages:
                    uid_raw = system_pages.get("FE", b"")
                    if isinstance(uid_raw, (bytes, bytearray)) and len(uid_raw) >= 8:
                        print(f"  UID: {CY}{uid_raw[::-1].hex().upper()}{C0}")
            elif is_mfu_mode:
                uid_pages = emulator_data.get('uid_pages', {})
                p0 = uid_pages.get(0, b"\x00\x00\x00\x00")
                p1 = uid_pages.get(1, b"\x00\x00\x00\x00")

                uid7 = bytes(p0[:3] + p1[:4])
                print(f"  UID: {CY}{uid7.hex().upper()}{C0}")
        else:
            print(f"{CR}Failed to read emulator data{C0}")


@hw_mode.command("s")
class HWModeSniffer(DeviceRequiredUnit):
    # support -type for 14a with tag, 14a without tag, 15
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set device to sniffer mode"
        parser.add_argument(
            "-t",
            "--type",
            default=0,
            type=int,
            required=False,
            help="0 - Without tag, 1 - With tag",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        self.device_com.set_work_mode(PN532KillerMode.SNIFFER, PN532KillerTagType.MFC, args.type)
        print("Switch to {  Sniffer  } mode successfully.")


@hw.command("raw")
class HWRaw(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Send raw data to device"
        parser.add_argument(
            "-d",
            "--data",
            type=str,
            required=False,
            help="Hex data to send",
            default="00",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.data is None:
            print("usage: hw raw [-h] [-d DATA]")
            print("hw raw: error: the following arguments are required: -d")
            return
        data = args.data
        if not re.match(r"^[0-9a-fA-F]+$", data):
            print("Data must be a HEX string")
            return
        if len(data) % 2 != 0:
            data = "0" + data
        data_bytes = bytes.fromhex(data)
        # 如果用户输入的是完整帧 (以 0000FF 开头) 或 唤醒序列(55000...)，直接发送不封装
        if data_bytes.startswith(b"\x00\x00\xFF") or data_bytes.startswith(b"\x55\x00"):
            self.device_com.send_raw_frame(data_bytes)
            print("Frame sent (raw, no wrapping)")
            return
        # 否则按命令格式: 第一个字节是cmd，其余是data
        resp = self.device_com.send_raw(data_bytes)
        print(f"Response: {' '.join(f'{byte:02X}' for byte in resp)}")


@hf_14a.command("scan")
class HF14AScan(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan 14a tag, and print basic information"
        return parser

    def sak_info(self, data_tag):
        int_sak = data_tag["sak"]
        if int_sak in type_id_SAK_dict:
            print(f"- Guessed type(s) from SAK: {type_id_SAK_dict[int_sak]}")

    def scan(self):
        resp = self.cmd.hf_14a_scan()
        if resp is not None and len(resp) > 0:
            for data_tag in resp:
                print(f"- UID: {data_tag['uid'].hex().upper()}")
                print(
                    f"- ATQA: {data_tag['atqa'].hex().upper()} "
                    f"(0x{int.from_bytes(data_tag['atqa'], byteorder='little'):04x})"
                )
                print(f"- SAK: {data_tag['sak'].hex().upper()}")
                self.sak_info(data_tag)
                if "ats" in data_tag and len(data_tag["ats"]) > 0:
                    print(f"- ATS: {data_tag['ats'].hex().upper()}")
        else:
            print("ISO14443-A Tag not found")

    def on_exec(self, args: argparse.Namespace):
        self.scan()


@hf_14a.command("raw")
class HF14ARaw(DeviceRequiredUnit):
    def bool_to_bit(self, value):
        return 1 if value else 0

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "Send iso1444a raw command"
        parser.add_argument(
            "-a",
            "--activate-rf",
            help="Active signal field ON without select",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-s",
            "--select-tag",
            help="Active signal field ON with select",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-d", type=str, metavar="<hex>", required=False, help="Hex data to be sent"
        )
        parser.add_argument(
            "-b",
            type=int,
            metavar="<dec>",
            help="Number of bits to send. Useful for send partial byte",
        )
        parser.add_argument(
            "-c",
            "--crc",
            help="Calculate and append CRC",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-r",
            "--no-response",
            help="Do not read response",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-cc",
            "--crc-clear",
            help="Verify and clear CRC of received data",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-k",
            "--keep-rf",
            help="Keep signal field ON after receive",
            action="store_true",
            default=False,
        )
        parser.add_argument(
            "-t", type=int, metavar="<dec>", help="Timeout in ms", default=100
        )
        parser.epilog = (
            parser.epilog
        ) = """
examples/notes:
  hf 14a raw -a -k -b 7 -d 40
  hf 14a raw -d 43 -k
  hf 14a raw -d 3000 -c
  hf 14a raw -sc -d 6000
"""
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.d is None:
            print("usage: hf 14a raw [-h] -d <hex> [-c] [-sc] [-r]")
            print("hf 14a raw: error: the following arguments are required: -d")
            return
        options = {
            "activate_rf_field": self.bool_to_bit(args.activate_rf),
            "wait_response": self.bool_to_bit(not args.no_response),
            "append_crc": self.bool_to_bit(args.crc),
            "auto_select": self.bool_to_bit(args.select_tag),
            "keep_rf_field": self.bool_to_bit(args.keep_rf),
            "check_response_crc": self.bool_to_bit(args.crc_clear),
            # 'auto_type3_select': self.bool_to_bit(args.type3-select-tag),
        }
        data: str = args.d
        if data is not None:
            data = data.replace(" ", "")
            if re.match(r"^[0-9a-fA-F]+$", data):
                if len(data) % 2 != 0:
                    print(
                        f" [!] {CR}The length of the data must be an integer multiple of 2.{C0}"
                    )
                    return
                else:
                    data_bytes = bytes.fromhex(data)
            else:
                print(f" [!] {CR}The data must be a HEX string{C0}")
                return
        else:
            data_bytes = []
        if args.b is not None and args.crc:
            print(f" [!] {CR}--bits and --crc are mutually exclusive{C0}")
            return
        resp = self.cmd.hf14a_raw(options, args.t, data_bytes, args.b)
        if len(resp) > 0:
            print(
                " - "
                + " ".join(
                    [hex(byte).replace("0x", "").rjust(2, "0").upper() for byte in resp]
                )
            )
        else:
            print(f" [*] {CY}No response{C0}")


@hf_15.command("scan")
class HF15Scan(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan ISO15693 tag, and print basic information"
        return parser

    def scan(self):
        resp = self.cmd.hf_15_scan()
        if resp is not None:
            for data_tag in resp:
                print(f"- UID: {data_tag['uid'].upper()}")
        else:
            print("ISO15693 Tag no found")

    def on_exec(self, args: argparse.Namespace):
        self.scan()


@hf_15.command("info")
class HF15Info(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get ISO15693 tag information"
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.hf_15_scan()
        if resp is None:
            print("ISO15693 Tag no found")
            return
        resp = self.cmd.hf_15_info()
        if resp is not None:
            print(f"UID: {resp['uid'].hex().upper()}")
            print(f"AFI: 0x{resp['afi']:02X}")
            print(f"DSFID: 0x{resp['dsfid']:02X}")
            print(f"IC Reference: 0x{resp['ic_reference']:02X}")
            print(f"Block size: {resp['block_size']}")
            generation = self.cmd.hf_15_get_generation(resp)
            print(f"Tag generation: {generation or 'Unknown'}")
        else:
            print("Get ISO15693 tag information failed")


@hf_15.command("rdbl")
class HF15Rdbl(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read block data from ISO15693 tag"
        parser.add_argument(
            "-b",
            "--blk",
            dest="blk",
            type=int,
            required=False,
            default=0,
            metavar="<dec>",
            help="Block to read",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.hf_15_scan()
        if resp is None:
            print("ISO15693 Tag no found")
            return
        block = args.blk
        resp = self.cmd.hf_15_read_block(block)
        if resp is not None:
            decode_str = ""
            for byte in resp:
                if 32 <= byte <= 126:
                    decode_str += chr(byte)
                else:
                    decode_str += " "
            print(f"{block:>2}: {resp.hex().upper()}    |    {decode_str}")
        else:
            print(f"Read block {block} failed")


@hf_15.command("wrbl")
class HF15Wrbl(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write block data to ISO15693 tag"
        parser.add_argument(
            "-b",
            "--block",
            type=int,
            required=False,
            default=0,
            metavar="<dec>",
            help="Block to write",
        )
        parser.add_argument(
            "-d",
            "--data",
            type=str,
            required=False,
            default="00000000",
            metavar="<hex>",
            help="Data to write (4 bytes)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.hf_15_scan()
        if resp is None:
            print("ISO15693 Tag no found")
            return
        block = args.block
        data = args.data
        if not re.match(r"^[a-fA-F0-9]{8}$", data):
            print("Data must be 4 bytes hex")
            return
        resp = self.cmd.hf_15_write_block(block, bytes.fromhex(data))
        print(f"Write block {block} {CY}{'Success' if resp else 'Fail'}{C0}")

# scan, get info, and read block. if add --json, save as json, if add --bin, save as bin
@hf_15.command("dump")
class HF15Dump(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Dump ISO15693 tag data"
        parser.add_argument(
            "--json", action="store_true", help="Save to json file"
        )
        parser.add_argument(
            "--bin", action="store_true", help="Save to bin file"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.hf_15_scan()
        if resp is None:
            print("ISO15693 Tag no found")
            return
        resp_info = self.cmd.hf_15_info()
        if resp_info is None:
            print("Get ISO15693 tag information failed")
            return
        else:
            print(f"UID: {resp_info['uid'].hex().upper()}")
            print(f"AFI: 0x{resp_info['afi']:02X}")
            print(f"DSFID: 0x{resp_info['dsfid']:02X}")
            print(f"IC Reference: 0x{resp_info['ic_reference']:02X}")
            print(f"Block size: {resp_info['block_size']}")
            
        data = {}
        for block in range(0, resp_info["block_size"]):
            resp = self.cmd.hf_15_read_block(block)
            if resp is not None:
                data[block] = resp.hex().upper()
                decode_str = "".join(chr(byte) if 32 <= byte <= 126 else " " for byte in resp)
                print(f"{block:>2}: {data[block]}    |    {decode_str}")
            else:
                print(f"{block:>2}: Failed to read")
                
        if args.json:
            dump_data = {}
            dump_data["Card"] = resp_info
            dump_data["blocks"] = data
            file_name = "hf_15_" + resp_info['uid'].hex().upper() + ".json"
            with open(file_name, "w") as f:
                json.dump(dump_data, f)
            print("Dump saved to " + file_name)
        
        if args.bin:
            file_name = "hf_15_" + resp_info['uid'].hex().upper() + ".bin"
            with open(file_name, "wb") as f:
                for block in range(0, len(data)):
                    if block in data:
                        f.write(data[block].encode())
                    else:
                        f.write(b'\x00\x00\x00\x00')
            print("Dump saved to " + file_name)
        

@hf_15.command("raw")
class HF15Raw(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "Send iso15693 raw command"
        parser.add_argument(
            "-d", type=str, metavar="<hex>", required=False, help="Hex data to be sent"
        )
        # add crc
        parser.add_argument(
            "-c",
            "--crc",
            help="Calculate and append CRC",
            action="store_true",
            default=False,
        ),
        parser.add_argument(
            "-r",
            "--no-response",
            help="Do not read response",
            action="store_true",
            default=True,
        ),
        # add select_tag
        parser.add_argument(
            "-sc",
            "--select-tag",
            help="Active signal field ON with select",
            action="store_true",
            default=False,
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.d is None:
            print("usage: hf 15 raw [-h] -d <hex> [-c] [-sc] [-r]")
            print("hf 15 raw: error: the following arguments are required: -d")
            return
        data: str = args.d
        if data is not None:
            data = data.replace(" ", "")
            if re.match(r"^[0-9a-fA-F]+$", data):
                if len(data) % 2 != 0:
                    print(
                        f" [!] {CR}The length of the data must be an integer multiple of 2.{C0}"
                    )
                    return
                else:
                    data_bytes = bytes.fromhex(data)
            else:
                print(f" [!] {CR}The data must be a HEX string{C0}")
                return
        else:
            data_bytes = []
        options = {"append_crc": 0, "no_check_response": 0}
        if args.select_tag:
            options["select_tag"] = 1
        if args.crc:
            options["append_crc"] = 1
        if args.no_response:
            options["no_check_response"] = 1
        resp = self.cmd.hf_15_raw(options, data=data_bytes)
        if args.no_response:
            print(f" [*] {CY}No response{C0}")
        else:
            print(
                " - "
                + " ".join(
                    [
                        hex(byte).replace("0x", "").rjust(2, "0").upper()
                        for byte in resp.data
                    ]
                )
            )


@hf_15.command("gen1uid")
class HF15Gen1Uid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set UID of Gen1 Magic ISO15693 tag"
        parser.add_argument(
            "-u",
            type=str,
            required=False,
            help="UID to set (8 bytes, start with E0)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.u is None:
            print("usage: hf 15 gen1uid [-h] -u <hex>")
            print("hf 15 gen1uid: error: the following arguments are required: -u")
            return
        uid = args.u
        if not re.match(r"^[a-fA-F0-9]{16}$", uid):
            print("UID must be 8 bytes hex")
            return
        if uid[0:2].lower() != "e0":
            print("UID must start with E0")
            return
        resp_scan = self.cmd.hf_15_scan()
        if resp_scan is None:
            print("ISO15693 Tag no found")
            return
        resp_info = self.cmd.hf_15_info()
        block_size = resp_info["block_size"]
        resp = self.cmd.hf_15_set_gen1_uid(bytes.fromhex(uid), block_size)
        print(f"Set UID to {uid} {CY}{'Success' if resp else 'Fail'}{C0}")


@hf_15.command("gen2uid")
class HF15Gen2Uid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set UID of Gen2 Magic ISO15693 tag"
        parser.add_argument(
            "-u",
            type=str,
            required=False,
            help="UID to set (8 bytes, start with E0)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.u is None:
            print("usage: hf 15 gen2uid [-h] -u <hex>")
            print("hf 15 gen2uid: error: the following arguments are required: -u")
            return
        uid = args.u
        if not re.match(r"^[a-fA-F0-9]{16}$", uid):
            print("UID must be 8 bytes hex")
            return
        if uid[0:2].lower() != "e0":
            print("UID must start with E0")
            return
        try:
            self.cmd.hf_15_set_gen2_uid(bytes.fromhex(uid))
        except (ValueError, RuntimeError) as error:
            print(f"{CR}Gen2 UID stopped: {error}{C0}")
            return
        print(f"UID: {CY}{uid.upper()}{C0}  {CG}Write OK | Verified OK{C0}")


@hf_15.command("gen3uid")
class HF15Gen3Uid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set UID of an unlocked 79/80-block Gen3 tag; locks only with --lock"
        parser.add_argument("-u", type=str, required=True, metavar="<hex>",
                            help="UID to set (8 bytes, starting with E0)")
        parser.add_argument("--lock", action="store_true",
                            help="Commit/lock UID after verification (treat as irreversible)")
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not re.fullmatch(r"[a-fA-F0-9]{16}", args.u):
            print(f"{CR}Invalid UID: enter exactly 16 hex characters (8 bytes).{C0}")
            return
        if not args.u.lower().startswith("e0"):
            print(f"{CR}Invalid UID: must start with E0.{C0}")
            return
        try:
            self.cmd.hf_15_set_gen3_uid(bytes.fromhex(args.u), lock=args.lock)
        except (ValueError, RuntimeError) as error:
            print(f"{CR}Gen3 UID stopped: {error}{C0}")
            return
        lock_hint = "lock sent" if args.lock else "not locked"
        print(f"UID: {CY}{args.u.upper()} ({lock_hint}){C0}  {CG}Write OK | Verified OK{C0}")
        if args.lock:
            print("UID commit mapping verified; permanent lock not independently tested.")


@hf_15.command("gen3config")
class HF15Gen3Config(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Configure 79/80-block Gen3 SIG/AFI/DSFID; lock flags are opt-in"
        parser.add_argument("--sig", metavar="<64hex>", help="32-byte SIG (unlocked tags only)")
        parser.add_argument("-a", "--afi", metavar="<2hex>", help="AFI byte; omitted means unchanged")
        parser.add_argument("-d", "--dsfid", metavar="<2hex>", help="DSFID byte; omitted means unchanged")
        parser.add_argument("--lock-afi", action="store_true", help="Lock AFI after writes (irreversible)")
        parser.add_argument("--lock-dsfid", action="store_true", help="Lock DSFID after writes (irreversible)")
        parser.add_argument("--password", metavar="<8hex>",
                            help="Authenticate write-password 02 with B2/B3; does not change password")
        parser.add_argument("--locked", action="store_true",
                            help="Tag UID already committed: allow AFI/DSFID only without config fingerprint")
        return parser

    def on_exec(self, args: argparse.Namespace):
        values = {}
        for name, size in (("sig", 32), ("afi", 1), ("dsfid", 1), ("password", 4)):
            value = getattr(args, name)
            if value is not None:
                if not re.fullmatch(r"[a-fA-F0-9]{%d}" % (size * 2), value):
                    print(f"{name.upper()} must be {size} bytes hex")
                    return
                data = bytes.fromhex(value)
                values[name] = data[0] if size == 1 else data
        try:
            completed = self.cmd.hf_15_set_gen3_config(
                **values, lock_afi=args.lock_afi, lock_dsfid=args.lock_dsfid,
                locked=args.locked,
            )
        except (ValueError, RuntimeError) as error:
            print(f"{CR}Gen3 config stopped: {error}{C0}")
            return
        for operation in completed:
            print(operation)


@hf_15.command("gen2config")
class HF15Gen2Config(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set reported block count and fields of Gen2 Magic ISO15693 tag"
        parser.add_argument(
            "-s",
            "--size",
            default=64,
            type=int,
            required=True,
            metavar="<dec>",
            help="Reported block count to set (1-256); register base is detected separately",
        )
        parser.add_argument(
            "-a",
            "--afi",
            default="00",
            type=str,
            required=False,
            metavar="<hex>",
            help="AFI on hex value",
        )
        parser.add_argument(
            "-d",
            "--dsfid",
            default="00",
            type=str,
            required=False,
            metavar="<hex>",
            help="DSFID on hex value",
        )
        parser.add_argument(
            "-i",
            "--ic",
            default="00",
            type=str,
            required=False,
            metavar="<hex>",
            help="IC on hex value",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.size < 1 or args.size > 256:
            print("Block count must be between 1 and 256")
            return
        if args.afi is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.afi):
                print("AFI must be 1 byte hex")
                return

        args.afi = int(args.afi, 16) if args.afi is not None else 0
        if args.dsfid is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.dsfid):
                print("DSFID must be 1 byte hex")
                return

        args.dsfid = int(args.dsfid, 16) if args.dsfid is not None else 0
        if args.ic is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.ic):
                print("IC must be 1 byte hex")
                return

        args.ic = int(args.ic, 16) if args.ic is not None else 0

        try:
            self.cmd.hf_15_set_gen2_config(args.size, args.afi, args.dsfid, args.ic)
        except (ValueError, RuntimeError) as error:
            print(f"{CR}Gen2 config stopped: {error}{C0}")
            return
        print(f"{CG}Gen2 configuration verified{C0}")


@hf_15.command("eRead")
class HF15Eread(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read ISO15693 emulator dump"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "-c", "--count", default=256, type=int, help="Block count to read (default 256)"
        )
        parser.add_argument(
            "--json", action="store_true", help="Save to json file"
        )
        parser.add_argument(
            "--bin", action="store_true", help="Save to bin file"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.count <= 0:
            print("Block count must be greater than 0")
            return

        self.device_com.set_work_mode(PN532KillerMode.EMULATOR, PN532KillerTagType.ISO15693, args.slot - 1)

        print(f"Reading ISO15693 emulator from slot {args.slot}...")
        dump_map = self.cmd.hf_15_eread(args.slot, args.count)
        system_pages = self.cmd.hf_15_read_system_pages(args.slot)
        if dump_map is None or len(dump_map) == 0:
            print(f"{CR}Failed to read emulator data{C0}")
            return

        uid_raw = system_pages.get("FE", b"")
        if isinstance(uid_raw, (bytes, bytearray)) and len(uid_raw) >= 8:
            print(f"  UID: {CY}{uid_raw[::-1].hex().upper()}{C0}")

        filename_base = f"hf15_eread_slot{args.slot}"

        if args.json:
            json_file = f"{filename_base}.json"
            json_data = {
                "slot": args.slot,
                "type": "ISO15693",
                "system_pages": {k: v.hex().upper() for k, v in system_pages.items()},
                "uid": uid_raw[::-1].hex().upper() if isinstance(uid_raw, (bytes, bytearray)) and len(uid_raw) >= 8 else "",
                "blocks": {index: block.hex().upper() for index, block in dump_map.items()},
            }
            with open(json_file, "w") as f:
                json.dump(json_data, f, indent=2)
            print(f"{CG}Saved to {json_file}{C0}")

        if args.bin:
            bin_file = f"{filename_base}.bin"
            _save_emulator_dump_bin(bin_file, dump_map, item_count=args.count, item_size=4)
            print(f"{CG}Saved to {bin_file}{C0}")

        if not args.json and not args.bin:
            print(f"{CG}Read {len(dump_map)} blocks from slot {args.slot}{C0}")


@hf_15.command("eSetUid")
class HF15ESetUid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set UID of ISO15693 Emulation"
        parser.add_argument(
            "-u",
            type=str,
            metavar="<hex>",
            required=False,
            help="UID to set (8 bytes)",
        )
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.u is None:
            print("usage: hf 15 eSetUid [-h] -u <hex> [-s SLOT]")
            print("hf 15 eSetUid: error: the following arguments are required: -u")
            return
        uid = args.u
        if not re.match(r"^[a-fA-F0-9]{16}$", uid):
            print("UID must be 8 bytes hex")
            return
        # if not start with e0 or E0
        if uid[0:2].lower() != "e0":
            print("UID must start with E0")
            return
        resp = self.cmd.hf_15_eset_uid(args.slot - 1, bytes.fromhex(uid))
        print(
            f"Set Slot {args.slot} UID to {uid} {CY}{'Success' if resp else 'Fail'}{C0}"
        )


@hf_15.command("eSetBlock")
class HF15ESetBlock(DeviceRequiredUnit):
    # add parameter -b <hex> to set block data(4 bytes)
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set block data of ISO15693 Emulation"
        parser.add_argument(
            "-b",
            type=int,
            metavar="<dec>",
            help="Block to set",
        )
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        # add data block
        parser.add_argument(
            "-d",
            "--data",
            metavar="<hex>",
            type=str,
            required=False,
            help="Data block (4 bytes)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        block = args.data
        if not re.match(r"^[a-fA-F0-9]{8}$", block):
            print("Block must be 4 bytes hex")
            return
        resp = self.cmd.hf_15_eset_block(args.slot - 1, args.b, bytes.fromhex(block))
        print(
            f"Set Slot {args.slot} block {args.b} to {block} {CY}{'Success' if resp else 'Fail'}{C0}"
        )

@hf_15.command("eSetDump")
class HF15ESetDump(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set dump data of ISO15693 Emulation"
        parser.add_argument(
            "--json",
            type=str,
            required=False,
            metavar="<file>",
            help="JSON file to load dump data",
        )
        parser.add_argument(
            "--bin",
            type=str,
            required=False,
            metavar="<file>",
            help="BIN file to load dump data",
        )
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.json and not args.bin:
            print("Please choose either json file or bin file")
            return

        data = b""
        if args.json:
            if not os.path.exists(args.json):
                print(f"File {args.json} not exists")
                return
            with open(args.json, "r") as f:
                dump_data = json.load(f)
                if "blocks" in dump_data:
                    for block in range(len(dump_data["blocks"])):
                        if str(block) in dump_data["blocks"]:
                            data += bytes.fromhex(dump_data["blocks"][str(block)])
                        else:
                            data += b'\x00\x00\x00\x00'
        elif args.bin:
            if not os.path.exists(args.bin):
                print(f"File {args.bin} not exists")
                return
            with open(args.bin, "rb") as f:
                data = f.read()

        resp = self.cmd.hf_15_eset_dump(args.slot - 1, data)
        print(
            f"Set Slot {args.slot} dump data {CY}{'Success' if resp else 'Fail'}{C0}"
        )
        
@hf_15.command("eSetwriteprotect")
class HF15ESetWriteProtect(DeviceRequiredUnit):
    # add parameter -b <hex> to set block data(4 bytes)
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set write protect of ISO15693 Emulation"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "-w",
            "--write",
            action="store_true",
            help="Enable write protect",
            default=False,
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.hf_15_eset_write_protect(
            args.slot - 1, b"\x01" if args.write else b"\x00"
        )
        print(
            f"Set Slot {args.slot} write protect to {args.write} {CY}{'Success' if resp else 'Fail'}{C0}"
        )


@hf_15.command("eSetResvEasAfiDsfid")
class HF15ESetResvEasAfiDsfid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set Resv, EAS, AFI, DSFID of ISO15693 Emulation"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "-r",
            "--resv",
            type=str,
            metavar="<hex>",
            help="Resv",
        )
        parser.add_argument(
            "-e",
            "--eas",
            type=str,
            metavar="<hex>",
            help="EAS",
        )
        parser.add_argument(
            "-a",
            "--afi",
            type=str,
            metavar="<hex>",
            help="AFI",
        )
        parser.add_argument(
            "-d",
            "--dsfid",
            type=str,
            metavar="<hex>",
            help="DSFID",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        # pack resv, eas, afi, dsfid
        data = b""
        if args.resv is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.resv):
                print("Resv must be 1 byte hex")
                return
            data += bytes.fromhex(args.resv)
        else:
            data += b"\x00"
        if args.eas is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.eas):
                print("EAS must be 1 byte hex")
                return
            data += bytes.fromhex(args.eas)
        else:
            data += b"\x00"
        if args.afi is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.afi):
                print("AFI must be 1 byte hex")
                return
            data += bytes.fromhex(args.afi)
        else:
            data += b"\x00"
        if args.dsfid is not None:
            if not re.match(r"^[a-fA-F0-9]{2}$", args.dsfid):
                print("DSFID must be 1 byte hex")
                return
            data += bytes.fromhex(args.dsfid)
        else:
            data += b"\x00"
        resp = self.cmd.hf_15_eset_resv_eas_afi_dsfid(args.slot - 1, data)
        print(
            f"Set Slot {args.slot} Resv, EAS, AFI, DSFID {CY}{'Success' if resp else 'Fail'}{C0}"
        )


@root.command("exit")
class RootExit(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Exit client"
        return parser

    def on_exec(self, args: argparse.Namespace):
        print("Bye, thank you.  ^.^ ")
        self.device_com.close()
        sys.exit(996)


@hw.command("wakeup")
class HWWakeUp(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Wake up device"
        return parser

    def on_exec(self, args: argparse.Namespace):
        self.device_com.set_normal_mode()
        print("Device wake up")


@hw.command("connect")
class HWConnect(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Connect to pn532 by serial port, TCP or UDP"
        parser.add_argument("-p", "--port", type=str, required=False, 
                          help="Connection string: /dev/ttyUSB0, COM3, tcp:192.168.1.100:1234, udp:192.168.1.100:2345")
        return parser

    def on_exec(self, args: argparse.Namespace):
        connected = False
        try:
            if args.port is None:  # PN532 auto-detect if no port is supplied
                platform_name = uname().release
                if "Microsoft" in platform_name:
                    path = os.environ["PATH"].split(os.pathsep)
                    path.append("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/")
                    powershell_path = None
                    for prefix in path:
                        fn = os.path.join(prefix, "powershell.exe")
                        if not os.path.isdir(fn) and os.access(fn, os.X_OK):
                            powershell_path = fn
                            break
                    if powershell_path:
                        process = subprocess.Popen(
                            [
                                powershell_path,
                                "Get-PnPDevice -Class Ports -PresentOnly |"
                                " where {$_.DeviceID -like '*VID_6868&PID_8686*'} |"
                                " Select-Object -First 1 FriendlyName |"
                                " % FriendlyName |"
                                " select-string COM\\d+ |"
                                "% { $_.matches.value }",
                            ],
                            stdout=subprocess.PIPE,
                        )
                        res = process.communicate()[0]
                        _comport = res.decode("utf-8").strip()
                        if _comport:
                            args.port = _comport.replace("COM", "/dev/ttyS")
                else:
                    # USB metadata selects candidates; open() verifies firmware.
                    for port in reader_ports():
                        print(f"Connecting to device on serial port: {port.device}")
                        try:
                            self.device_com.open(port.device)
                        except Exception as error:
                            print(f"{CY}Skipping {port.device}: {error}{C0}")
                            self.device_com.close()
                            continue
                        args.port = port.device
                        connected = True
                        break
                if args.port is None:  # If no pn532 was found, exit
                    print(
                        "PN532 not found, please connect the device or try connecting manually with the -p flag."
                    )
                    print("Examples:")
                    print("  hw connect -p /dev/ttyUSB0        # Serial connection")
                    print("  hw connect -p COM3               # Windows serial connection")
                    print("  hw connect -p tcp:192.168.1.100:1234  # TCP connection")
                    print("  hw connect -p udp:192.168.1.100:2345  # UDP connection")
                    return
                # print connecting to device name
            
            if not connected:
                if args.port.startswith('tcp:'):
                    print(f"Connecting to device via TCP: {args.port[4:]}")
                elif args.port.startswith('udp:'):
                    print(f"Connecting to device via UDP: {args.port[4:]}")
                else:
                    print(f"Connecting to device on serial port: {args.port}")
                self.device_com.open(args.port)
            label = self.device_com.get_device_name()
            if getattr(self.device_com, "reader_profile", None) == "GroveNFC":
                label = "RP2040 (GroveNFC)"
            print("Device:", label)
            print("Connection:", self.device_com.get_connection_info())
        except Exception as e:
            print(f"{CR}PN532 Connect fail: {str(e)}{C0}")
            self.device_com.close()


@hw.command("version")
class HWVersion(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Get firmware version"
        return parser

    def on_exec(self, args: argparse.Namespace):
        version = self.cmd.get_firmware_version()
        if version is not None:
            print(f"Version: {version}")
        else:
            print("Failed to get firmware version")


@hw.command("fw")
class HwFirmwareUpgrade(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Upgrade PN532Killer firmware from .bin file"
        parser.add_argument("--bin", required=True, help="Path to firmware .bin file")
        return parser

    def before_exec(self, args: argparse.Namespace):
        # Bypass capability filtering; this is PN532Killer-only but not a core PN532 command
        # Force mode doesn't require device to be connected first
        return True

    def on_exec(self, args: argparse.Namespace):
        from unit.ad15_firmware_util import DeviceInitInfo
        
        bin_path = Path(args.bin)
        if not bin_path.exists():
            print(f"Firmware file not found: {bin_path}")
            return

        firmware_data = bin_path.read_bytes()
        if not firmware_data:
            print("Firmware file is empty.")
            return

        # Always use force mode in CLI
        port = getattr(self.device_com, "port_string", None)
        if not port:
            print(f"{CR}Please connect to device first with: hw connect -p <port>{C0}")
            print("Example: hw connect -p /dev/cu.wchusbserial000000011")
            return
        
        print(f"\n{'='*60}")
        print(f"{CY}DFU Mode - Firmware Update{C0}")
        print(f"{'='*60}")
        print(f"1. HOLD the button on the device")
        print(f"2. While holding, PLUG IN the USB cable")
        print(f"3. Release the button after USB is connected")
        print(f"4. The device should now be in DFU mode")
        print(f"5. Press ENTER to start firmware update")
        print(f"{'='*60}\n")
        
        try:
            input("Press ENTER when device is in DFU mode...")
        except KeyboardInterrupt:
            print(f"\n{CR}Upgrade cancelled.{C0}")
            return

        print(f"Using port: {port}")
        print(f"Firmware size: {len(firmware_data)} bytes")

        # Close CLI communication threads before taking over the port for DFU
        if self.device_com.isOpen():
            self.device_com.close()

        # Check if debug mode is enabled
        from pn532_com import DEBUG
        verbose = DEBUG
        
        dfu = pn532_dfu.Pn532KillerDfu(port, verbose=verbose)
        try:
            # Force mode: open directly in DFU mode and wake up bootloader
            print(f"Opening port at 921600 baud...")
            dfu.open(dfu_mode=True)
            
            if dfu.serial:
                # Clear buffers
                dfu.serial.reset_input_buffer()
                dfu.serial.reset_output_buffer()
                
                # Wake up bootloader
                if verbose:
                    print("[DFU] Triggering bootloader wake-up...")
                dfu.serial.rts = True
                dfu.serial.dtr = True
                time.sleep(0.2)
                dfu.serial.rts = False
                time.sleep(0.5)
                
                # Clear buffers again
                dfu.serial.reset_input_buffer()
                dfu.serial.reset_output_buffer()
            
            print("Bootloader wake-up complete")
            time.sleep(0.3)

            # Get device info
            print("Getting device info...")
            init_info = dfu.get_device_init_info()
            
            if init_info is None:
                print(f"{CY}Could not get device info, using default values{C0}")
                init_info = DeviceInitInfo(
                    status=0,
                    zone_addr=0x100,
                    upgrade_len=0,
                    flash_eoffset_size=0x0,
                    erase_unit_size=4096
                )
                print(f"Using defaults: zone=0x{init_info.zone_addr:X}, offset=0x{init_info.flash_eoffset_size:X}, erase={init_info.erase_unit_size}")
            else:
                print(f"Init -> zone=0x{init_info.zone_addr:X}, offset=0x{init_info.flash_eoffset_size:X}, erase={init_info.erase_unit_size}")
                
                check_info = dfu.get_device_check_info()
                if check_info:
                    print(f"Check -> VID=0x{check_info.vid:04X}, PID=0x{check_info.pid:X}, SDK=0x{check_info.sdk_id:X}")

            # Validate firmware
            if len(firmware_data) <= init_info.zone_addr:
                print(f"{CR}Firmware file is smaller than zone address; aborting.{C0}")
                return

            # Calculate blocks
            file_size = len(firmware_data) - init_info.zone_addr
            block_count = (file_size + init_info.erase_unit_size - 1) // init_info.erase_unit_size
            aligned_size = block_count * init_info.erase_unit_size
            
            if aligned_size != file_size:
                print(f"Padding firmware: {file_size} -> {aligned_size} bytes")
                firmware_data += bytes([0xFF]) * (aligned_size - file_size)

            file_buf = firmware_data[init_info.zone_addr : init_info.zone_addr + aligned_size]
            file_crc_list = pn532_dfu.Pn532KillerDfu.get_buffer_crc_list(
                file_buf, block_count, init_info.erase_unit_size
            )

            # Always update all blocks (no CRC comparison)
            upgrade_addr = init_info.flash_eoffset_size
            blocks_updated = 0
            
            def print_progress(current, total, prefix="Progress", suffix="", length=40):
                """Print progress bar with colors"""
                percent = current / total
                filled = int(length * percent)
                bar = '█' * filled + '-' * (length - filled)
                print(f'\r{prefix} {CG}|{bar}|{C0} {percent*100:.1f}% {suffix}', end='', flush=True)
            
            print(f"\nUpdating {block_count} blocks...")
            for idx in range(block_count):
                off = idx * init_info.erase_unit_size
                
                # Erase block
                print_progress(idx * 2, block_count * 2, prefix="Erasing", suffix=f"Block {idx+1}/{block_count}")
                if not dfu.erase_flash(upgrade_addr + off, init_info.erase_unit_size):
                    print(f"\n{CR}Erase failed at block {idx+1}{C0}")
                    return
                
                # Write block
                print_progress(idx * 2 + 1, block_count * 2, prefix="Writing", suffix=f"Block {idx+1}/{block_count}")
                chunk = file_buf[off : off + init_info.erase_unit_size]
                if not dfu.write_flash(chunk, upgrade_addr + off, init_info.erase_unit_size, erase_unit=4096):
                    print(f"\n{CR}Write failed at block {idx+1}{C0}")
                    return
                blocks_updated += 1

            # Complete progress bar
            print_progress(block_count * 2, block_count * 2, prefix="Complete", suffix=f"{blocks_updated}/{block_count} blocks")
            print(f"\n{CG}Updated {blocks_updated}/{block_count} blocks{C0}")

            # Verify
            print("Verifying firmware...")
            new_chip_crc_list = dfu.get_chip_crc_list(
                init_info.flash_eoffset_size, block_count, init_info.erase_unit_size
            )
            
            if new_chip_crc_list == file_crc_list:
                print(f"{CG}✓ Firmware update successful!{C0}")
                print("Rebooting device...")
                dfu.dfu_reboot()
            else:
                print(f"{CR}✗ Firmware verification failed!{C0}")
                print("Device will NOT be rebooted.")
        except KeyboardInterrupt:
            print(f"\n{CR}Upgrade interrupted by user{C0}")
        except Exception as e:
            print(f"{CR}Upgrade failed: {e}{C0}")
        finally:
            dfu.close()
            print("Port closed")


@hw_led.command("on")
class HWLedOn(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Turn on PN532Killer LED"
        return parser

    def on_exec(self, args: argparse.Namespace):
        if self.device_com.get_device_name() != "PN532Killer":
            print("LED control is only supported on PN532Killer.")
            return
        resp = self.cmd.led_on()
        ok = resp.parsed if hasattr(resp, "parsed") else (resp.status == Status.SUCCESS)
        print(f"LED on: {'Success' if ok else 'Fail'}")


@hw_led.command("off")
class HWLedOff(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Turn off PN532Killer LED"
        return parser

    def on_exec(self, args: argparse.Namespace):
        if self.device_com.get_device_name() != "PN532Killer":
            print("LED control is only supported on PN532Killer.")
            return
        resp = self.cmd.led_off()
        ok = resp.parsed if hasattr(resp, "parsed") else (resp.status == Status.SUCCESS)
        print(f"LED off: {'Success' if ok else 'Fail'}")


@hf_mf_sniffer.command("setuid")
class HfSniffSetUid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set UID of sniffer slot"
        parser.add_argument(
            "-u",
            type=str,
            required=False,
            help="UID to set (4 bytes)",
            default="11223344",
        )
        # add block0
        parser.add_argument(
            "--blk0",
            metavar="<hex>",
            type=str,
            required=False,
            help="Block 0 (16 bytes)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        uid = args.u
        if not re.match(r"^[a-fA-F0-9]{8}$", uid) and len(uid) != 8:
            print("UID must be 4 bytes hex")
            return
        if args.blk0 is not None:
            if not re.match(r"^[a-fA-F0-9]{32}$", args.blk0):
                print("Block0 must be 16 bytes hex")
                return
            block0 = bytes.fromhex(args.blk0)
        else:
            block0 = self.get_block0(bytes.fromhex(uid), args)
        if not is_hex(block0, 16):
            print("Invalid block")
            return
        self.cmd.hf_sniff_set_uid(block0)

    def get_block0(self, uid, args):
        sak = 0x08
        atqa = 0x0400
        factory_info = 0xAABBCCDDEEFFFFFF
        block0 = args.blk0
        if block0 == None:
            if len(uid) != 4 and len(uid) != 7:
                print(f"{CR}UID needs to be 4 bytes or 7 bytes{C0}")
                return
            bcc = 0
            if len(uid) == 4:
                bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
            uid_hex = "".join(format(x, "02x") for x in uid)
            block0 = f"{uid_hex}{format(bcc, '02x')}{format(sak, '02x')}{format(atqa, '04x')}{format(factory_info, '016x')}"
        else:
            if is_hex(block0) == False:
                print(f"{CR}Block0 needs to be hex{C0}")
                return
            if len(block0) != 32:
                print(f"{CR}Block0 needs to be 16 bytes{C0}")
                return

            uid = str_to_bytes(block0[0:8])
            bcc = 0
            bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
            # check if bcc is valid on the block0
            if block0[8:10] != format(bcc, "02x"):
                print(f"{CR}Invalid BCC{C0}")
                return
        return str_to_bytes(block0)

@hf_mf.command("setuid")
class HfMfSetUid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "Set UID of magic Mifare classic with UID or block0."
        parser.add_argument(
            "-u",
            type=str,
            metavar="<hex>",
            required=False,
            help="UID to set (Default 11223344)",
            default="11223344",
        )
        # add block data, 16 bytes
        parser.add_argument(
            "--blk0",
            metavar="<hex>",
            type=str,
            required=False,
            help="Block 0 (16 bytes)",
        )
        parser.add_argument(
            "-g",
            type=int,
            metavar="<dec>",
            required=False,
            help="Generation: 1 => Gen1A (Default), 2 => cuid, 3 => Gen3, 4 => Gen4",
            default=1,
        )
        parser.add_argument(
            "-k",
            metavar="<hex>",
            type=str,
            required=False,
            default="ffffffffffff",
            help="Mifare Key (6 bytes)",
        )
        parser.add_argument(
            "-b",
            action="store_true",
            default=False,
            help="Set Gen2 use keyB (Default keyA)",
        )
        parser.add_argument(
            "--lock",
            action="store_true",
            help="Lock Gen3 UID forever",
            default=False,
        )
        parser.add_argument(
            "-p",
            type=str,
            metavar="<hex>",
            default="00000000",
            required=False,
            help="Set Gen4 Password (Default 00000000)",
        )
        parser.epilog = (
            parser.epilog
        ) = """
examples:
  hf mf setuid -u 11223344
  hf mf setuid -u 11223344 -g 2
  hf mf setuid -u 11223344556677 -g 3
  hf mf setuid -u 11223344556677 --blk0 11223344556677084400120111003912 -g 3
  hf mf setuid --blk0 1122334444080400aabbccddeeff1122 -g 4 --pwd 00000000
"""
        return parser

    def get_block0(self, uid, args):
        block0 = args.blk0
        if block0 == None:
            if len(uid) != 4 and len(uid) != 7:
                print(f"{CR}UID needs to be 4 bytes or 7 bytes{C0}")
                return
            bcc = 0
            if len(uid) == 4:
                sak = 0x08
                atqa = 0x0400
                factory_info = 0xAABBCCDDEEFFFFFF
                bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
                uid_hex = "".join(format(x, "02x") for x in uid)
                block0 = f"{uid_hex}{format(bcc, '02x')}{format(sak, '02x')}{format(atqa, '04x')}{format(factory_info, '016x')}"
            elif len(uid) == 7:
                sak = 0x18
                atqa = 0x4200
                factory_info = 0xAABBCCDDEEFF
                uid_hex = "".join(format(x, "02x") for x in uid)
                block0 = f"{uid_hex}{format(sak, '02x')}{format(atqa, '04x')}{format(factory_info, '012x')}"
        else:
            if is_hex(block0) == False:
                print(f"{CR}Block0 needs to be hex{C0}")
                return
            if len(block0) != 32:
                print(f"{CR}Block0 needs to be 16 bytes{C0}")
                return

            if not (block0[16:20].lower() == "4400" or block0[16:20].lower() == "4200"):
                uid = str_to_bytes(block0[0:8])
                bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
                # check if bcc is valid on the block0
                if int(block0[8:10], 16) != bcc:
                    print(f"{CR}Invalid BCC{C0}")
                    return
        return str_to_bytes(block0)

    def gen1a_set_block0(self, block0: bytes):
        tag_info = {}
        resp = self.cmd.hf_14a_scan()
        self.device_com.halt()
        if resp == None:
            print("No tag found")
            return resp
        # print("Tag found", resp)
        tag_info["uid"] = resp[0]["uid"].hex()
        tag_info["atqa"] = resp[0]["atqa"].hex()
        tag_info["sak"] = resp[0]["sak"].hex()
        tag_info["data"] = []

        if self.cmd.isGen1a():
            print("Found Gen1A:", f"{tag_info['uid'].upper()}")
            options = {
                "activate_rf_field": 0,
                "wait_response": 1,
                "append_crc": 1,
                "auto_select": 0,
                "keep_rf_field": 1,
                "check_response_crc": 0,
            }
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=1000,
                data=[MifareCommand.MfWriteBlock, 0],
            )
            print(f"Writing block 0: {block0.hex().upper()}")
            options["keep_rf_field"] = 0
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=1000,
                data=block0,
            )
            print(f" - {CG}Write done.{C0}")
        else:
            print(f"{CR}Tag is not Gen1A{C0}")

    def gen2_set_block0(self, block0: bytes, key: bytes, use_key_b: bool = False):
        tag_info = {}
        resp = self.cmd.hf_14a_scan()
        if resp == None:
            print("No tag found")
            return resp
        # print("Tag found", resp)
        tag_info["uid"] = resp[0]["uid"].hex()
        tag_info["atqa"] = resp[0]["atqa"].hex()
        tag_info["sak"] = resp[0]["sak"].hex()
        tag_info["data"] = []
        print(f"Write block 0: {block0.hex().upper()}")
        resp = self.cmd.mf1_write_one_block(
            resp[0]["uid"], 0, MfcKeyType.B if use_key_b else MfcKeyType.A, key, block0
        )
        if resp:
            print(f" - {CG}Write done.{C0}")
        else:
            print(f" - {CR}Write failed.{C0}")

    def gen3_set_block0(self, uid: bytes, block0: bytes, lock: bool = False):
        isGen3 = self.cmd.isGen3()
        if not isGen3:
            print(f"{CR}Tag is not Gen3{C0}")
            return
        print("Found Gen3 Tag")
        resp1 = self.cmd.setGen3Uid(uid)
        print(
            f"Set UID to {uid.hex().upper()}: {CG}Success{C0}"
            if resp1
            else f"Set UID to {uid.hex().upper()}: {CR}Failed{C0}"
        )
        resp2 = self.cmd.setGen3Block0(block0)
        print(
            f"Set block0 to {block0.hex().upper()}: {CG}Success{C0}"
            if resp2
            else f"Set block0 to {block0.hex().upper()}: {CR}Failed{C0}"
        )
        if lock:
            resp3 = self.cmd.lockGen3Uid()
            print(
                f"Lock UID: {CG}Success{C0}" if resp3 else f"Lock UID: {CR}Failed{C0}"
            )

    def gen4_set_block0(self, uid: bytes, block0: bytes, pwd="00000000"):
        tag_info = {}
        resp = self.cmd.hf_14a_scan()
        if resp == None:
            print("No tag found")
            return resp
        # print("Tag found", resp)
        tag_info["uid"] = resp[0]["uid"].hex()
        tag_info["atqa"] = resp[0]["atqa"].hex()
        tag_info["sak"] = resp[0]["sak"].hex()
        tag_info["data"] = []

        if self.cmd.isGen4():
            print("Found Gen4:", f"{tag_info['uid'].upper()}")
            options = {
                "activate_rf_field": 0,
                "wait_response": 1,
                "append_crc": 1,
                "auto_select": 0,
                "keep_rf_field": 1,
                "check_response_crc": 0,
            }
            uid_length_symbol = "01" if len(uid) == 7 else "00"
            set_uid_length_command = f"CF{pwd}68{uid_length_symbol}"
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=1000,
                data=bytes.fromhex(set_uid_length_command),
            )
            atqa = "0400" if len(uid) == 4 else "4400"
            sak = "08" if len(uid) == 4 else "18"
            set_atqa_sak_command = f"CF{pwd}35{atqa}{sak}"
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=1000,
                data=bytes.fromhex(set_atqa_sak_command),
            )
            print(f"Writing block 0: {block0.hex().upper()}")
            options["keep_rf_field"] = 0
            resp = self.cmd.hf14a_raw(
                options=options,
                resp_timeout_ms=1000,
                data=bytes.fromhex(f"CF{pwd}CD00{block0.hex()}"),
            )
            print(f" - {CG}Write done.{C0}")
        else:
            print(f" - {CR}Tag is not Gen4 or wrong pwd.{C0}")

    def on_exec(self, args: argparse.Namespace):
        uid = str_to_bytes(args.u)
        block0 = self.get_block0(uid, args)
        if block0 == None:
            return
        self.device_com.set_normal_mode()
        gen = args.g
        if gen == 1:
            self.gen1a_set_block0(block0)
        elif gen == 2:
            key = str_to_bytes(args.k)
            self.gen2_set_block0(block0, key, args.b)
        elif gen == 3:
            self.gen3_set_block0(uid, block0, args.lock)
        elif gen == 4:
            self.gen4_set_block0(uid, block0, pwd=args.p)


@hf_mf.command("rdbl")
class HfMfRdbl(MF1AuthArgsUnit):
    def on_exec(self, args: argparse.Namespace):
        block = args.blk
        key_type = MfcKeyType.B if args.b else MfcKeyType.A
        key: str = args.key
        if not re.match(r"^[a-fA-F0-9]{12}$", key):
            raise ArgsParserError("key must include 12 HEX symbols")

        scan = self.cmd.hf_14a_scan()
        if _require_mfc_profile(scan) is None:
            return

        resp = self.cmd.mf1_read_one_block(block, key_type, bytes.fromhex(key))

        if resp is not None:
            if resp.parsed is not None:
                print(f"Block {block}: {resp.parsed.hex().upper()}")
            else:
                print(f"Block {block} Failed to read")


def _add_gdm_wakeup_args(
    parser: ArgumentParserNoExit, allow_magic_auth: bool = False
) -> None:
    wakeup = parser.add_mutually_exclusive_group()
    wakeup.add_argument(
        "--gdm",
        action="store_true",
        help=(
            "Force GDM alternate wakeup 20(7)/23"
            if allow_magic_auth
            else "Use GDM alternate wakeup 20(7)/23 (default)"
        ),
    )
    wakeup.add_argument(
        "--gen1a",
        action="store_true",
        help="Use Gen1a wakeup 40(7)/43",
    )
    if allow_magic_auth:
        wakeup.add_argument(
            "--wupa",
            action="store_true",
            help="Select the tag and use GDM 0x80 hardware Crypto1 authentication",
        )
        parser.add_argument(
            "-k",
            "--key",
            default="000000000000",
            metavar="<hex>",
            help="6-byte GDM magic-auth key (default 000000000000)",
        )


def _gdm_mode(args: argparse.Namespace) -> str:
    if getattr(args, "wupa", False):
        return "wupa"
    return "gen1a" if getattr(args, "gen1a", False) else "gdm"


def _gdm_key(args: argparse.Namespace) -> bytes:
    key = getattr(args, "key", "000000000000")
    if not re.fullmatch(r"[a-fA-F0-9]{12}", key or ""):
        raise ArgsParserError("GDM magic-auth key must include exactly 12 HEX symbols")
    return bytes.fromhex(key)


def _gdm_read_with_fallback(
    cmd: pn532_cmd.Pn532CMD,
    command: int,
    block: int,
    args: argparse.Namespace,
) -> tuple[bytes, str]:
    explicit_mode = any(
        getattr(args, name, False) for name in ("gdm", "gen1a", "wupa")
    )
    modes = [_gdm_mode(args)] if explicit_mode else ["wupa", "gdm", "gen1a"]
    failures = []
    for mode in modes:
        try:
            return cmd.hf_mf_gdm_read(
                command, block, mode, key=_gdm_key(args)
            ), mode
        except RuntimeError as error:
            failures.append(f"{mode}: {error}")
    raise RuntimeError("; ".join(failures))


def _gdm_data(value: str) -> bytes:
    if not re.fullmatch(r"[a-fA-F0-9]{32}", value or ""):
        raise ArgsParserError("data must include exactly 32 HEX symbols")
    return bytes.fromhex(value)


def _print_gdm_failure(error: RuntimeError) -> None:
    print(f"{CR}GDM operation failed: {error}{C0}")


def _print_gdm_config(config: bytes) -> None:
    parsed = pn532_cmd.Pn532CMD.parse_gdm_config(config)
    print(f"Config: {CG}{config.hex().upper()}{C0}")
    print(
        " Magic wakeup: "
        + ("enabled" if parsed["magic_wakeup_enabled"] else "disabled")
        + (" (config access enabled)" if parsed["config_access_enabled"] else "")
    )
    print(f" Wakeup style: {parsed['wakeup_style']} | SAK: {parsed['sak']:02X}")
    print(
        " CUID: {cuid} | Personalization: {pers} | Shadow: {shadow}".format(
            cuid="enabled" if parsed["cuid"] else "disabled",
            pers=parsed["personalization_name"],
            shadow="enabled" if parsed["shadow"] else "disabled",
        )
    )
    print(
        " Magic auth: {auth} | Static encrypted nonce: {nonce} | Signature: {sig}".format(
            auth="enabled" if parsed["magic_auth"] else "disabled",
            nonce="enabled" if parsed["static_encrypted_nonce"] else "disabled",
            sig="enabled" if parsed["signature_sector"] else "disabled",
        )
    )


@hf_mf.command("info")
class HfMfInfo(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Read-only identification of MIFARE Classic and common magic-card generations"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        result = self.cmd.hf_mf_info()
        if result is None:
            print(f"{CR}No ISO14443-A tag found.{C0}")
            return
        tag = result["tag"]
        print(f"UID: {CG}{bytes(tag['uid']).hex().upper()}{C0}")
        print(f"ATQA: {bytes(tag['atqa']).hex().upper()}")
        print(f"SAK: {bytes(tag['sak']).hex().upper()}")
        ats = bytes(tag.get("ats", b""))
        if ats:
            print(f"ATS: {ats.hex().upper()}")
        print(f"Card type: {CG}{result['type']}{C0}")
        for capability in result["capabilities"]:
            print(f" Capability: {capability}")
        if result["config"] is not None:
            _print_gdm_config(result["config"])
        for limitation in result["limitations"]:
            print(f" {CY}Note: {limitation}{C0}")


@hf_mf.command("gdmparsecfg")
class HfMfGdmParseCfg(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Parse a 16-byte GDM/USCUID configuration block"
        parser.add_argument("-d", "--data", required=True, metavar="<hex>")
        return parser

    def on_exec(self, args: argparse.Namespace):
        _print_gdm_config(_gdm_data(args.data))


@hf_mf.command("gdmgetcfg")
class HfMfGdmGetCfg(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Read and parse the GDM/USCUID configuration block; "
            "auto-detect access mode when none is specified"
        )
        _add_gdm_wakeup_args(parser, allow_magic_auth=True)
        return parser

    def on_exec(self, args: argparse.Namespace):
        try:
            config, mode = _gdm_read_with_fallback(self.cmd, 0xE0, 0, args)
        except RuntimeError as error:
            _print_gdm_failure(error)
            return
        print(f"Access mode: {CG}{mode}{C0}")
        _print_gdm_config(config)


@hf_mf.command("gdmcfg")
class HfMfGdmCfg(HfMfGdmGetCfg):
    """Compatibility alias used by older Proxmark3 documentation."""

    pass


class HfMfGdmReadBlockBase(DeviceRequiredUnit):
    hidden = False

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Read a hidden GDM block; auto-detect access mode"
            if self.hidden
            else "Read a public GDM block; auto-detect access mode"
        )
        parser.add_argument("--blk", type=int, required=True, metavar="<dec>")
        _add_gdm_wakeup_args(parser, allow_magic_auth=True)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not 0 <= args.blk <= 255:
            raise ArgsParserError("block must be in range 0-255")
        command = 0x38 if self.hidden else 0x30
        try:
            data, mode = _gdm_read_with_fallback(
                self.cmd, command, args.blk, args
            )
        except RuntimeError as error:
            _print_gdm_failure(error)
            return
        label = "Hidden block" if self.hidden else "Block"
        print(f"{label} {args.blk}: {data.hex().upper()} ({mode})")


@hf_mf.command("gdmgetblk")
class HfMfGdmGetBlk(HfMfGdmReadBlockBase):
    pass


@hf_mf.command("gdmgethidblk")
class HfMfGdmGetHidBlk(HfMfGdmReadBlockBase):
    hidden = True


class HfMfGdmWriteBlockBase(DeviceRequiredUnit):
    command = 0xA0
    hidden = False

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Write and verify a hidden GDM block"
            if self.hidden
            else "Write and verify a public GDM block"
        )
        parser.add_argument("--blk", type=int, required=True, metavar="<dec>")
        parser.add_argument("-d", "--data", required=True, metavar="<hex>")
        parser.add_argument(
            "--force", action="store_true", help="Allow dangerous block writes"
        )
        _add_gdm_wakeup_args(parser, allow_magic_auth=not self.hidden)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not 0 <= args.blk <= 255:
            raise ArgsParserError("block must be in range 0-255")
        if self.hidden and not args.force:
            raise ArgsParserError("hidden block writes require --force")
        dangerous_public_block = args.blk == 0 or is_trailer_block(args.blk)
        if not self.hidden and dangerous_public_block and not args.force:
            raise ArgsParserError("block 0 and sector trailer writes require --force")
        data = _gdm_data(args.data)
        try:
            if not self.hidden and _gdm_mode(args) == "wupa":
                self.cmd.hf_mf_gdm_write_public_magic(
                    args.blk, data, key=_gdm_key(args)
                )
            else:
                self.cmd.hf_mf_gdm_write(
                    self.command, args.blk, data, _gdm_mode(args)
                )
        except RuntimeError as error:
            _print_gdm_failure(error)
            return
        print(f"{CG}Write verified for block {args.blk}.{C0}")


@hf_mf.command("gdmsetblk")
class HfMfGdmSetBlk(HfMfGdmWriteBlockBase):
    pass


@hf_mf.command("gdmsethidblk")
class HfMfGdmSetHidBlk(HfMfGdmWriteBlockBase):
    command = 0xA8
    hidden = True


@hf_mf.command("gdmsetcfg")
class HfMfGdmSetCfg(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write and verify the 16-byte GDM configuration block"
        parser.add_argument("-d", "--data", required=True, metavar="<hex>")
        parser.add_argument(
            "--force", action="store_true", help="Confirm configuration write risk"
        )
        _add_gdm_wakeup_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.force:
            raise ArgsParserError("configuration writes require --force")
        data = _gdm_data(args.data)
        try:
            self.cmd.hf_mf_gdm_write(0xE1, 0, data, _gdm_mode(args))
        except RuntimeError as error:
            _print_gdm_failure(error)
            return
        print(f"{CG}Configuration write verified.{C0}")
        _print_gdm_config(data)


@hf_mf.command("gdmsetuid")
class HfMfGdmSetUid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Set a 4- or 7-byte UID on a magic-auth-only GDM card and switch its "
            "personalization mode; temporarily enables the configured magic wakeup"
        )
        parser.add_argument("-u", "--uid", required=True, metavar="<hex>")
        parser.add_argument(
            "-k",
            "--key",
            default="000000000000",
            metavar="<hex>",
            help="6-byte GDM magic-auth key (default 000000000000)",
        )
        parser.add_argument(
            "--wupa",
            action="store_true",
            help="Use WUPA + 0x80 magic authentication (currently required)",
        )
        parser.add_argument(
            "--force", action="store_true", help="Confirm UID and config writes"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.force:
            raise ArgsParserError("GDM UID changes require --force")
        if not re.fullmatch(r"(?:[a-fA-F0-9]{8}|[a-fA-F0-9]{14})", args.uid or ""):
            raise ArgsParserError("GDM UID must include exactly 8 or 14 HEX symbols")
        try:
            result = self.cmd.hf_mf_gdm_set_uid(
                bytes.fromhex(args.uid), key=_gdm_key(args)
            )
        except RuntimeError as error:
            _print_gdm_failure(error)
            return
        print(f"{CG}GDM UID changed and verified: {result['uid'].hex().upper()}{C0}")
        print(f"Public block 0: {result['public_block'].hex().upper()}")
        print(f"Config restored: {result['config'].hex().upper()}")


@hf_mf.command("wrbl")
class HfMfWrbl(MF1WriteBlockArgsUnit):
    def on_exec(self, args: argparse.Namespace):
        if args.data is None:
            print("usage: hf mf wrbl [-h] -b <dec> -k <hex> -d <hex>")
            print("hf mf wrbl: error: the following arguments are required: -d")
            return
        key_type = MfcKeyType.B if args.b else MfcKeyType.A
        key: str = args.key
        data = args.data
        if not re.match(r"^[a-fA-F0-9]{12}$", key):
            raise ArgsParserError("key must include 12 HEX symbols")
        if not re.match(r"^[a-fA-F0-9]{32}$", data):
            raise ArgsParserError("data must include 32 HEX symbols")
        scan = self.cmd.hf_14a_scan()
        profile = _require_mfc_profile(scan)
        if profile is None:
            return
        uid = profile["uid"]
        resp = self.cmd.mf1_write_one_block(
            uid, args.blk, key_type, bytes.fromhex(key), bytes.fromhex(data)
        )
        print(f" - {CG}Write done.{C0}" if resp else f" - {CR}Write fail.{C0}")


@hf_mf.command("cview")
class HfMfCview(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "View Gen1a dump"
        # add parser arguments f for save to file, bool type
        parser.add_argument("--file", action="store_true", help="Save to json file")
        parser.add_argument("--bin", action="store_true", help="Save to bin file")
        return parser

    def on_exec(self, args: argparse.Namespace):
        start_time = time.perf_counter()
        result = self.cmd.hfmf_cview()
        if result is None:
            return
        uid = result["uid"]
        # check args if file is set
        if args.file:
            # convert dict to json string
            jsonString = json.dumps(result)
            # save to file hf-mf-uid.json
            fileName = f"hf-mf-{uid}-dump"
            # check if file exists, if exists, add -x after dump, x can be 1, 2, 3, ...
            fileIndex = 1
            while os.path.exists(f"{fileName}.json"):
                fileName = f"hf-mf-{uid}-dump-{fileIndex}"
                fileIndex += 1
            with open(f"{fileName}.json", "w") as f:
                f.write(jsonString)
                print(f"Dump saved to {fileName}.json")

        if args.bin:
            if len(result["blocks"]) != 64:
                print("The dump is not complete. It should contain 64 blocks.")
                return
            fileName = f"hf-mf-{uid}-dump"
            fileIndex = 1
            while os.path.exists(f"{fileName}.bin"):
                fileName = f"hf-mf-{uid}-dump-{fileIndex}"
                fileIndex += 1
            with open(f"{fileName}.bin", "wb") as f:
                for block in result["blocks"].values():
                    f.write(bytes.fromhex(block))
                print(f"Dump saved to {fileName}.bin")

        elapsed = time.perf_counter() - start_time
        print(f"Read time: {elapsed:.2f}s")

@hf_mf.command("dump")
class HfMfDump(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Dump Mifare Classic card"
        # add key file
        parser.add_argument(
            "-k",
            metavar="<file>",
            type=argparse.FileType("r"),
            required=False,
            help="Mifare Key file",
        )
        parser.add_argument(
            "--file", action="store_true", help="Save to json file"
        )
        parser.add_argument(
            "--bin", action="store_true", help="Save to bin file"
        )
        return parser
    
    def sak_info(self, data_tag):
        int_sak = data_tag["sak"][0]
        if int_sak in type_id_SAK_dict:
            print(f"Type: {type_id_SAK_dict[int_sak]}")

    def on_exec(self, args: argparse.Namespace):
        start_time = time.perf_counter()
        valid_keys = [k.hex().upper() for k in _build_key_pool(args)]

        print(f"Total keys: {CR}{len(valid_keys)}{C0}")
        resp = self.cmd.hf_14a_scan()
        if resp == None:
            print("No tag found")
            elapsed = time.perf_counter() - start_time
            print(f"Read time: {elapsed:.2f}s")
            return resp
        uid = resp[0]["uid"]
        print(f"UID: {uid.hex().upper()}")
        print(f"ATQA: {resp[0]['atqa'].hex().upper()}")
        print(f"SAK: {resp[0]['sak'].hex().upper()}")
        self.sak_info(resp[0])
        # print key of block_size_dict
        
        if int.from_bytes(resp[0]['sak'], 'big') in block_size_dict:
            block_size = block_size_dict[int.from_bytes(resp[0]['sak'], 'big')]
            print(f"Block Size: {block_size}")
            time.sleep(0.5)
            dump_map = {}
            for block in range(block_size):
                for key in valid_keys:
                    resp = self.cmd.mf1_read_block(block, bytes.fromhex(key))
                    if resp and resp.parsed:
                        # print line with space * 60
                        print(f"\r{' '*60}", end="\r")
                        dump_map[block] = resp.parsed.hex().upper()
                        if(len(dump_map[block])):
                            block_data = dump_map[block]
                            if block == 0:
                                if len(uid) == 7:
                                    print(
                                        f"{block:02d}: {CY}{block_data[0:14].upper()}{C0}{block_data[14:].upper()}{C0}"
                                    )
                                else:
                                    print(
                                        f"{block:02d}: {CY}{block_data[0:8].upper()}{CR}{block_data[8:10].upper()}{CG}{block_data[10:12].upper()}{CY}{block_data[12:16].upper()}{C0}{block_data[16:].upper()}{C0}"
                                    )
                            elif is_trailer_block(block):
                                print(
                                    f"{block:02d}: {CG}{block_data[0:12].upper()}{CR}{block_data[12:20].upper()}{CG}{block_data[20:].upper()}{C0}"
                                )
                            else:
                                print(f"{block:02d}: {block_data.upper()}")
                            valid_keys.insert(0, valid_keys.pop(valid_keys.index(key)))
                        break
                    else:
                        print(f"\rAuth block {block} with key {key} ({valid_keys.index(key) + 1}/{len(valid_keys)})", end="\r")
            if args.file:
                with open(f"mf_dump_{uid.hex().upper()}.json", "w") as json_file:
                    json.dump({"blocks": dump_map}, json_file)
            if args.bin:
                with open(f"mf_dump_{uid.hex().upper()}.bin", "wb") as bin_file:
                    for block_index, block_data in dump_map.items():
                        bin_file.write(bytes.fromhex(block_data))
        else:
            print(f"{CR}Not MiFare Classic{C0}")

        elapsed = time.perf_counter() - start_time
        print(f"Read time: {elapsed:.2f}s")

@hf_mf.command("eRead")
class HfMfEread(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read Mifare Classic emulator dump"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "--json", action="store_true", help="Save to json file"
        )
        parser.add_argument(
            "--bin", action="store_true", help="Save to bin file"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        slot = args.slot

        self.device_com.set_work_mode(PN532KillerMode.EMULATOR, 1, slot - 1)

        print(f"Reading Mifare Classic 1K emulator from slot {args.slot}...")
        dump_map = self.cmd.hf_mf_eread(slot)

        if dump_map is None or len(dump_map) == 0:
            print(f"{CR}Failed to read emulator data{C0}")
            return

        filename_base = f"mf_eread_slot{args.slot}"

        if args.json:
            json_file = f"{filename_base}.json"
            _save_emulator_dump_json(json_file, args.slot, "MIFARE Classic 1K", "blocks", dump_map)
            print(f"{CG}Saved to {json_file}{C0}")

        if args.bin:
            bin_file = f"{filename_base}.bin"
            _save_emulator_dump_bin(bin_file, dump_map, item_count=64, item_size=16)
            print(f"{CG}Saved to {bin_file}{C0}")

        if not args.json and not args.bin:
            print(f"{CG}Read {len(dump_map)} blocks from slot {args.slot}{C0}")


@hf_mfu.command("eRead")
class HfMfuEread(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read Mifare Ultralight emulator dump"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "--json", action="store_true", help="Save to json file"
        )
        parser.add_argument(
            "--bin", action="store_true", help="Save to bin file"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        self.device_com.set_work_mode(PN532KillerMode.EMULATOR, PN532KillerTagType.MFU, args.slot - 1)

        print(f"Reading Mifare Ultralight emulator from slot {args.slot}...")
        dump_map = self.cmd.hf_mfu_eread(args.slot)
        if dump_map is None or len(dump_map) == 0:
            print(f"{CR}Failed to read emulator data{C0}")
            return

        filename_base = f"mfu_eread_slot{args.slot}"
        item_count = max(dump_map.keys()) + 1

        if args.json:
            json_file = f"{filename_base}.json"
            _save_emulator_dump_json(json_file, args.slot, "MIFARE Ultralight", "pages", dump_map)
            print(f"{CG}Saved to {json_file}{C0}")

        if args.bin:
            bin_file = f"{filename_base}.bin"
            _save_emulator_dump_bin(bin_file, dump_map, item_count=item_count, item_size=4)
            print(f"{CG}Saved to {bin_file}{C0}")

        if not args.json and not args.bin:
            print(f"{CG}Read {len(dump_map)} pages from slot {args.slot}{C0}")

@hf_mf.command("staticnested")
class HfMfStaticnested(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Run a static-nested attack via PN532Killer helpers."
        parser.add_argument(
            "--known-key",
            required=True,
            metavar="<hex>",
            help="Known 6-byte key for the reference block (12 hex characters)",
        )
        parser.add_argument(
            "--known-block",
            type=int,
            required=True,
            metavar="<dec>",
            help="Reference block that uses the known key",
        )
        parser.add_argument(
            "--known-key-type",
            choices=["A", "a", "B", "b"],
            default="A",
            help="Reference key type (default: A)",
        )
        parser.add_argument(
            "--target-block",
            type=int,
            required=True,
            metavar="<dec>",
            help="Target block to recover",
        )
        parser.add_argument(
            "--target-key-type",
            choices=["A", "a", "B", "b"],
            default="B",
            help="Target key type (default: B)",
        )
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Print collected nonce/keystream pairs and tool output",
        )
        parser.epilog = "PN532Killer expects an 8-byte datakey field (0x0000||known-key); the CLI fills this automatically."
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not re.fullmatch(r"[0-9a-fA-F]{12}", args.known_key):
            raise ArgsParserError("--known-key must be exactly 12 hex characters")
        key_bytes = bytes.fromhex(args.known_key)
        datakey = b"\x00\x00" + key_bytes
        known_block = args.known_block
        target_block = args.target_block
        if not (0 <= known_block <= 0xFF and 0 <= target_block <= 0xFF):
            raise ArgsParserError("Block numbers must be between 0 and 255")
        known_type = MfcKeyType.B if args.known_key_type.upper() == "B" else MfcKeyType.A
        target_type = MfcKeyType.B if args.target_key_type.upper() == "B" else MfcKeyType.A

        scan = self.cmd.hf_14a_scan()
        if scan is None or len(scan) == 0:
            print("No tag found")
            return
        real_uid = bytes(scan[0]["uid"])  # real card UID for verification

        if supports_native_staticnested(self.device_com):
            session = self.cmd.read_userdef_staticnested(
                datakey, known_block, int(known_type), target_block, int(target_type),
            )
        else:
            print("Static Nested collector: host nonce pairs")
            session = host_staticnested_session(
                self.cmd, key_bytes, known_block, known_type, target_block, target_type,
                expected_uid=real_uid,
            )
        if not session:
            print(
                f"{CR}Static-nested helper did not return nonce data. Ensure the card is static and the known key/block are correct.{C0}"
            )
            return

        if _safe_scan_uid(self.cmd) != real_uid:
            print(f"{CR}Static Nested: card changed during collection{C0}")
            return
        cuid = int.from_bytes(real_uid[-4:], "big")
        if session.get("identity_present", True) and session["uid"] not in (0, cuid):
            print(f"{CR}Static Nested: response UID mismatch{C0}")
            return
        if session["key_type"] != int(target_type):
            print(f"{CR}Static Nested: response key type mismatch{C0}")
            return

        show_details = args.show_raw or pn532_com.DEBUG
        uid_fmt = _fmt32(cuid)
        target_label = _keytype_label(session["key_type"])
        print(f"UID: {uid_fmt}")
        print(f"Target block {target_block} key {target_label}")
        print(
            f"Nonce #0 -> NT={_fmt32(session['nt0'])} NTE={_fmt32(session['nte0'])}"
        )
        print(
            f"Nonce #1 -> NT={_fmt32(session['nt1'])} NTE={_fmt32(session['nte1'])}"
        )

        args_list = [
            f"0x{uid_fmt}",
            f"0x{session['key_type']:02X}",
            f"0x{_fmt32(session['nt0'])}",
            f"0x{_fmt32(session['nte0'])}",
            f"0x{_fmt32(session['nt1'])}",
            f"0x{_fmt32(session['nte1'])}",
        ]
        t_start = time.time()
        key_hex, output = _run_mfkey("staticnested", args_list, verbose=show_details)
        if key_hex is None and output is None:
            return

        # Parse all candidates and verify against the card
        found_key = None
        all_keys = list(dict.fromkeys(
            ([key_hex.upper()] if key_hex else []) + [
                candidate.upper().zfill(12)
                for candidate in re.findall(r"\bKey\s+\d+\.\.\.\s*([0-9a-fA-F]{1,12})\b", output or "")
            ]
        ))
        verified = 0
        for kh in all_keys:
            if found_key:
                break
            verified += 1
            try:
                key_bytes = bytes.fromhex(kh)
                if len(key_bytes) != 6:
                    continue
                if self.device_com.get_device_name() == "PN532Killer":
                    self.device_com.set_work_mode()
                    time.sleep(0.1)
                if _safe_scan_uid(self.cmd) != real_uid:
                    print(f"{CR}Static Nested: card changed before candidate authentication{C0}")
                    return
                if self.cmd.mf1_auth_one_key_block(target_block, MfcKeyType(int(target_type)), key_bytes, real_uid):
                    found_key = kh.upper()
                    break
            except Exception:
                continue

        if found_key:
            print(f"Recovered key: {found_key} (verified, tried {verified})")
        elif all_keys:
            print(f"{CR}{len(all_keys)} candidates, none verified against card{C0}")
        else:
            print(f"{CR}staticnested did not find a key{C0}")
        elapsed = time.time() - t_start
        print(f"[{elapsed:.2f}s]")
        if show_details and output:
            for line in output.strip().splitlines()[:20]:
                print(f"    {line}")
            if len(output.strip().splitlines()) > 20:
                print(f"    ... ({len(output.strip().splitlines())} lines total)")

@hf_mf.command("mfkey64")
class HfMfMfkey64(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Use PN532Killer sniff data to run mfkey64 (card present sessions)."
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Display captured nonce tuples and mfkey logs (auto when debug on)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        entries = self.cmd.hf_sniff_get_mfkey_entries(with_card=True)
        if not entries:
            print(
                f"{CR}No card-present sniff data found. Put PN532Killer into sniffer mode, capture an auth, then retry.{C0}"
            )
            return
        show_details = args.show_raw or pn532_com.DEBUG
        unique_entries = []
        seen_chunks = set()
        for entry in entries:
            chunk = (entry["uid"], entry["nt"], entry["nr"], entry["ar"], entry["at"])
            if chunk in seen_chunks:
                continue
            seen_chunks.add(chunk)
            unique_entries.append(entry)
        print(f"Found {len(unique_entries)} captured authentication(s).")
        print(f"{'#':<2} {'UID':<8} {'Sec':<3} {'Key':<3} {'Result':<12}")
        for idx, entry in enumerate(unique_entries, start=1):
            args_list = [
                _fmt32(entry["uid"]),
                _fmt32(entry["nt"]),
                _fmt32(entry["nr"]),
                _fmt32(entry["ar"]),
                _fmt32(entry["at"]),
            ]
            key_hex, output = _run_mfkey("mfkey64", args_list, verbose=show_details)
            if key_hex is None and output is None:
                return
            key_display = key_hex or "(not found)"
            print(
                f"{idx:<2} {_fmt32(entry['uid'])} {entry['sector']:02d} {_keytype_label(entry['key_type'])} {key_display}"
            )
            if show_details:
                print(
                    f"    NT={_fmt32(entry['nt'])} NR={_fmt32(entry['nr'])} AR={_fmt32(entry['ar'])} AT={_fmt32(entry['at'])}"
                )
                output_str = (output or "").strip()
                if output_str:
                    for line in output_str.splitlines():
                        print(f"    {line}")


@hf_mf.command("mfkey32v2")
class HfMfMfkey32v2(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Use PN532Killer no-card sniff data to run mfkey32v2 (needs nonce pairs)."
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Display captured nonce tuples used for each calculation",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        entries = self.cmd.hf_sniff_get_mfkey_entries(with_card=False)
        if len(entries) < 2:
            print(
                f"{CR}Need at least 2 sniff entries before running mfkey32v2.{C0}"
            )
            return
        groups = {}
        for entry in entries:
            key = (entry["uid"], entry["sector"], entry["key_type"])
            groups.setdefault(key, [])
            # avoid duplicates
            if any(
                existing["nt"] == entry["nt"]
                and existing["nr"] == entry["nr"]
                and existing["ar"] == entry["ar"]
                for existing in groups[key]
            ):
                continue
            groups[key].append(entry)
        print(f"Captured nonce sets for {len(groups)} sector/key slot(s).")
        print(f"{'#':<2} {'UID':<8} {'Sec':<3} {'Key':<3} {'Result':<12}")
        idx = 1
        for (uid, sector, key_type), captures in groups.items():
            if len(captures) < 2:
                print(
                    f"{idx:<2} {_fmt32(uid)} {sector:02d} {_keytype_label(key_type)} (need another nonce)"
                )
                idx += 1
                continue
            key_hex = None
            chosen_pair = None
            for i in range(len(captures)):
                for j in range(i + 1, len(captures)):
                    if captures[i]["nt"] == captures[j]["nt"]:
                        continue
                    args_list = [
                        _fmt32(uid),
                        _fmt32(captures[i]["nt"]),
                        _fmt32(captures[i]["nr"]),
                        _fmt32(captures[i]["ar"]),
                        _fmt32(captures[j]["nt"]),
                        _fmt32(captures[j]["nr"]),
                        _fmt32(captures[j]["ar"]),
                    ]
                    key_hex, output = _run_mfkey(
                        "mfkey32v2",
                        args_list,
                        verbose=(args.show_raw or pn532_com.DEBUG),
                    )
                    if key_hex is None and output is None:
                        return
                    chosen_pair = (captures[i], captures[j])
                    if key_hex:
                        break
                if key_hex:
                    break
            key_display = key_hex or "(not found)"
            print(f"{idx:<2} {_fmt32(uid)} {sector:02d} {_keytype_label(key_type)} {key_display}")
            if args.show_raw and chosen_pair:
                a, b = chosen_pair
                print(
                    f"    Pair A: NT={_fmt32(a['nt'])} NR={_fmt32(a['nr'])} AR={_fmt32(a['ar'])}\n"
                    f"    Pair B: NT={_fmt32(b['nt'])} NR={_fmt32(b['nr'])} AR={_fmt32(b['ar'])}"
                )
            idx += 1


@hf_mf.command("chk")
class HfMfChk(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Check MIFARE Classic sector keys using dictionary candidates."
        parser.add_argument(
            "-k",
            metavar="<file>",
            type=argparse.FileType("r"),
            required=False,
            help="Optional key dictionary file (one 12-hex key per line)",
        )
        parser.add_argument(
            "--key",
            action="append",
            default=[],
            metavar="<hex>",
            help="Add a known key (can be repeated)",
        )
        parser.add_argument(
            "--no-default-keys",
            action="store_true",
            help="Disable built-in default key dictionary",
        )
        parser.add_argument(
            "--start-sector",
            type=int,
            default=0,
            help="Start sector for key checking",
        )
        parser.add_argument(
            "--end-sector",
            type=int,
            default=None,
            help="End sector for key checking (default: card max)",
        )
        parser.add_argument(
            "--dump-keys",
            metavar="<file>",
            help="Save discovered sector keys to a text file",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        _run_chk_workflow(self, args)


def _run_chk_workflow(
    cli_obj: DeviceRequiredUnit,
    args: argparse.Namespace,
    alias_name: Union[str, None] = None,
):
    if alias_name:
        print(
            f"{CY}hf mf {alias_name} is kept for PM3 compatibility and currently maps to hf mf chk.{C0}"
        )

    key_pool = _build_key_pool(args)
    if len(key_pool) == 0:
        raise ArgsParserError("No candidate keys available")

    scan = cli_obj.cmd.hf_14a_scan()
    profile = _card_profile_from_scan(scan)
    if profile is None:
        print("No supported MIFARE Classic tag found")
        return

    sector_count = profile["sector_count"]
    start_sector = max(0, args.start_sector)
    end_sector = sector_count - 1 if args.end_sector is None else min(args.end_sector, sector_count - 1)
    if start_sector > end_sector:
        raise ArgsParserError("Invalid sector range")

    print(f"UID: {profile['uid'].hex().upper()} | sectors: {sector_count}")
    print(f"Candidate keys: {len(key_pool)}")
    sector_keys = _discover_sector_keys(
        cli_obj.cmd,
        key_pool,
        start_sector,
        end_sector,
        uid=profile["uid"],
        print_progress=True,
    )

    missing = []
    print("\nKey check summary:")
    for sector in range(start_sector, end_sector + 1):
        key_a = sector_keys[sector]["A"]
        key_b = sector_keys[sector]["B"]
        ka = key_a.hex().upper() if isinstance(key_a, bytes) else "------------"
        kb = key_b.hex().upper() if isinstance(key_b, bytes) else "------------"
        print(f"  Sector {sector:02d} | A={ka} | B={kb}")
        if not isinstance(key_a, bytes) or not isinstance(key_b, bytes):
            missing.append(sector)

    if args.dump_keys:
        out_path = Path(args.dump_keys).expanduser()
        with open(out_path, "w") as f:
            for sector in range(start_sector, end_sector + 1):
                key_a = sector_keys[sector]["A"]
                key_b = sector_keys[sector]["B"]
                ka = key_a.hex().upper() if isinstance(key_a, bytes) else "------------"
                kb = key_b.hex().upper() if isinstance(key_b, bytes) else "------------"
                f.write(f"{sector:02d} A {ka}\n")
                f.write(f"{sector:02d} B {kb}\n")
        print(f"{CG}Key report saved to {out_path}{C0}")

    if missing:
        print(f"{CY}Sectors with missing key(s): {', '.join(str(s) for s in missing)}{C0}")
    else:
        print(f"{CG}All keys found for selected range.{C0}")


@hf_mf.command("fchk")
class HfMfFchk(HfMfChk):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.description = "PM3-compatible alias of hf mf chk."
        return parser

    def on_exec(self, args: argparse.Namespace):
        _run_chk_workflow(self, args, alias_name="fchk")


@hf_mf.command("autopwn")
class HfMfAutopwn(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Automatic key recovery and dump workflow for MIFARE Classic."
        parser.add_argument(
            "-k",
            metavar="<file>",
            type=argparse.FileType("r"),
            required=False,
            help="Optional key dictionary file (one 12-hex key per line)",
        )
        parser.add_argument(
            "--key",
            action="append",
            default=[],
            metavar="<hex>",
            help="Add a known key (can be repeated)",
        )
        parser.add_argument(
            "--no-default-keys",
            action="store_true",
            help="Disable built-in default key dictionary",
        )
        parser.add_argument(
            "-O",
            "--output",
            dest="output_path",
            metavar="<file>",
            help="Save dump to binary file (.mfd/.bin)",
        )
        parser.add_argument(
            "--show-missing",
            action="store_true",
            help="Print unreadable blocks and missing key slots at the end",
        )
        parser.add_argument(
            "--known-key",
            metavar="<hex>",
            help="Optional seed key for nested/hardnested stages (12 hex)",
        )
        parser.add_argument(
            "--known-block",
            type=int,
            default=0,
            help="Block that uses --known-key (default: 0)",
        )
        parser.add_argument(
            "--known-key-type",
            choices=["A", "a", "B", "b"],
            default="A",
            help="Seed key type (default: A)",
        )
        parser.add_argument(
            "--skip-nested",
            action="store_true",
            help="Skip ordinary Nested and static-nested recovery",
        )
        parser.add_argument(
            "--skip-darkside",
            action="store_true",
            help="Skip darkside seed recovery",
        )
        parser.add_argument(
            "--darkside-source",
            choices=["auto", "native", "host"],
            default="auto",
            help="Darkside collector: native firmware first, host CIU, or auto (default: auto)",
        )
        parser.add_argument(
            "--darkside-first",
            action="store_true",
            help="Run darkside even when a seed key is already known (default: hardnested first)",
        )
        parser.add_argument(
            "--skip-hardnested",
            action="store_true",
            help="Skip hardnested recovery",
        )
        parser.add_argument(
            "--darkside-timeout",
            type=float,
            default=30.0,
            metavar="<sec>",
            help="Native darkside acquisition timeout per attempt (default: 30)",
        )
        parser.add_argument(
            "--darkside-attempts",
            type=int,
            default=1,
            metavar="<n>",
            help="Native darkside acquisition attempts (default: 1)",
        )
        parser.add_argument(
            "--host-darkside-attempts",
            type=int,
            default=1200,
            metavar="<n>",
            help="Host-side darkside probe attempts (default: 1200)",
        )
        parser.add_argument(
            "--hardnested-source",
            choices=["auto", "native", "host"],
            default="auto",
            help="Hardnested collector: native firmware first, host CIU, or auto (default: auto)",
        )
        parser.add_argument(
            "--nonce-count",
            type=int,
            default=1500,
            metavar="<n>",
            help="Hardnested records per target (default: 1500)",
        )
        parser.add_argument(
            "--verify",
            action="store_true",
            default=True,
            help="Read the whole card a second time and compare every block",
        )
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Show raw darkside/nested helper output",
        )
        parser.add_argument("--no-verify", dest="verify", action="store_false",
                            help="Skip independent reread (enabled by default)")
        parser.add_argument("--nested-only", action="store_true",
                            help="Stop after Nested; do not run Hardnested, read or export a dump")
        parser.add_argument("--nested-source", choices=["auto", "native", "host"], default="auto",
                            help="Nested nonce pairs: device-side first, or force native/host")
        parser.add_argument("--nested-attempts", type=int, default=2,
                            help="Ordinary Nested attempts per missing slot (1-10, default: 2)")
        parser.add_argument("--nested-budget", type=float, default=30.,
                            help="Ordinary Nested total budget in seconds (default: 30)")
        parser.add_argument("--verbose", action="store_true", help="Show full stage, helper and block output")
        return parser

    def on_exec(self, args: argparse.Namespace):
        """Execute dictionary, Darkside seed recovery, bounded Nested, then Hardnested.

        Darkside is used to obtain one seed key when the dictionary cannot
        authenticate any key in a target sector.  Once a seed exists,
        hardnested is used for the remaining key slots.  Every candidate is
        authenticated against the card before it is accepted; a missing block
        is partial output, never a successful full dump.
        """
        from autopwn_flow import AutopwnFlow
        import contextlib
        import tempfile
        from autopwn_output import CompactOutput
        detailed = getattr(args, "verbose", False) or getattr(args, "show_raw", False) or pn532_com.DEBUG
        # Programmatic callers lacking this CLI flag retain their previous output.
        compact = hasattr(args, "verbose") and not detailed
        console = sys.stdout
        flow = AutopwnFlow(compact=compact, stream=console)
        transcript = None
        try:
            if compact:
                transcript = tempfile.NamedTemporaryFile(mode="w", prefix="pn532-autopwn-", suffix=".log", delete=False)
                flow.transcript = transcript
                sink = CompactOutput(console, transcript)
                flow.progress_output = sink
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    self._execute_flow(args, flow)
                    sink.flush()
            else:
                self._execute_flow(args, flow)
        except Exception as exc:
            flow.fail_active(str(exc))
            raise
        finally:
            flow.finish()
            if transcript:
                transcript.close()
                print(f"Details: {transcript.name}", file=console)

    @staticmethod
    def _missing_key_slots(sector_keys):
        missing = []
        for sector in sorted(sector_keys):
            for key_type in ("A", "B"):
                if not isinstance(sector_keys[sector].get(key_type), bytes):
                    missing.append((sector, key_type))
        return missing

    @staticmethod
    def _apply_recovered_keys(sector_keys, key_pool, recovered):
        for (sector, key_type), key in recovered.items():
            if sector not in sector_keys or not isinstance(key, bytes):
                continue
            sector_keys[sector][key_type] = key
            _prepend_unique_keys(key_pool, [key])

    def _select_seed(self, args, sector_keys):
        known_key_hex = getattr(args, "known_key", None)
        if known_key_hex:
            key = _normalize_key_hex(known_key_hex)
            if key is None:
                raise ArgsParserError("--known-key must be exactly 12 hex characters")
            block = int(getattr(args, "known_block", 0))
            if not 0 <= block <= 0xFF:
                raise ArgsParserError("--known-block must be between 0 and 255")
            return block, str(getattr(args, "known_key_type", "A")).upper(), key
        # Prefer A in a fully known sector over B from a partially known one.
        # In particular avoid using sector 0 B to recover sector 0 A by default.
        for sector in sorted(sector_keys):
            key = sector_keys[sector].get("A")
            if isinstance(key, bytes):
                return get_block_index_by_sector(sector), "A", key
        return _pick_seed_from_sector_keys(sector_keys)

    def _verify_key(self, uid: bytes, block: int, key_type: MfcKeyType, key: bytes) -> bool:
        """Authenticate a candidate on the real card, after re-selecting it."""
        current_uid = _safe_scan_uid(self.cmd)
        if current_uid is None:
            return False
        if current_uid != uid:
            print(f"{CR}Card changed before candidate verification; stopping.{C0}")
            return False
        try:
            time.sleep(0.02)
            return bool(self.cmd.mf1_auth_one_key_block(block, key_type, key, current_uid))
        except Exception:
            return False

    def _verify_recovery_candidate(self, uid, block, key_type, key):
        """Reestablish reader state after native/raw collection before rejection."""
        for attempt in range(2):
            if self.device_com.get_device_name() == "PN532Killer":
                self.device_com.set_work_mode()
                time.sleep(0.1 if attempt == 0 else 0.5)
            if self._verify_key(uid, block, key_type, key):
                return True
            if attempt == 0:
                print(f"  Candidate block {block}: retry authentication after reader reset")
        return False

    def _first_verified_candidate(self, uid, block, key_type, candidates):
        for key_hex in candidates:
            try:
                key = bytes.fromhex(key_hex)
            except ValueError:
                continue
            if self._verify_key(uid, block, key_type, key):
                return key
        return None

    def _try_darkside_key(self, args, uid, block: int, key_type: MfcKeyType):
        """Try native PN532Killer darkside, then the host-side CIU collector."""
        device = self.device_com
        cmd = self.cmd
        show_raw = bool(getattr(args, "show_raw", False))
        timeout = max(1.0, float(getattr(args, "darkside_timeout", 30.0)))
        attempts = max(1, int(getattr(args, "darkside_attempts", 1)))
        is_killer = device.get_device_name() == "PN532Killer"
        darkside_source = str(getattr(args, "darkside_source", "auto")).lower()
        use_native = is_killer and darkside_source in ("auto", "native")
        allow_host = darkside_source in ("auto", "host")

        if _safe_scan_uid(cmd) is None:
            print(f"{CY}  Darkside skipped: no readable card response.{C0}")
            return None

        if use_native:
            native_results = []
            for attempt in range(1, attempts + 1):
                print(f"{CY}  DarkSide native {attempt}/{attempts}: block {block}, key {_keytype_label(int(key_type))}{C0}")
                # PN532Killer needs reader mode after a previous darkside run.
                try:
                    reset = device.set_work_mode()
                    if reset is not None and getattr(reset, "status", Status.SUCCESS) != Status.SUCCESS:
                        print(f"{CY}  Reader-mode reset was not acknowledged; continuing.{C0}")
                except Exception:
                    pass
                current_uid = _safe_scan_uid(cmd)
                if current_uid is None:
                    print(f"{CY}  No readable card before native darkside; trying host-side path.{C0}")
                    break
                if current_uid != uid:
                    print(f"{CR}  Card changed or missing before darkside; stopping.{C0}")
                    break

                native_bar = ProgressBar(
                    100,
                    prefix=f"Darkside native blk{block} key{_keytype_label(int(key_type))}",
                )

                def _native_progress(frames, status, elapsed, _bar=native_bar):
                    pct = min(99, int(max(0.0, elapsed) * 100.0 / timeout))
                    status_text = "waiting" if status is None else f"0x{status:02X}"
                    _bar.set(
                        pct,
                        detail=f"{elapsed:4.1f}s/{timeout:g}s frames={frames} status={status_text}",
                    )

                try:
                    result = cmd.hf_mf_darkside(
                        target_block=block,
                        target_type=key_type,
                        data_first=0x01,
                        timeout_seconds=timeout,
                        progress_cb=_native_progress,
                    )
                except Exception as exc:
                    native_bar.abort()
                    print(f"{CR}  Native darkside failed: {exc}{C0}")
                    break
                if not isinstance(result, dict) or "error" in result:
                    native_bar.abort()
                    error = result.get("error") if isinstance(result, dict) else result
                    code = result.get("code", 0) if isinstance(result, dict) else 0
                    print(f"{CY}  Native darkside attempt failed: {error} ({_format_status_code(code)}){C0}")
                    if code != -1:
                        break
                    continue
                native_bar.finish("sample acquired")
                native_results.append(result)
                if show_raw:
                    print(
                        f"    Nt={result.get('nt', b'').hex().upper()} "
                        f"par={result.get('par', b'').hex().upper()} "
                        f"ks={result.get('ks_list', b'').hex().upper()}"
                    )
                candidates = cmd.darkside_candidates(native_results)
                key = self._first_verified_candidate(uid, block, key_type, candidates)
                if key:
                    return key

        # Host-side collector.  This is the path that still works when the
        # firmware-native darkside returns 0x41/0x2B or no complete sample.
        if not allow_host:
            return None
        print(f"{CY}  DarkSide host-side CIU collection: block {block}, key {_keytype_label(int(key_type))}{C0}")
        host_attempts = max(16, int(getattr(args, "host_darkside_attempts", 1200)))
        if not _is_real_pn532(device):
            host_attempts = 1
        host_bar = ProgressBar(
            host_attempts,
            prefix=f"Darkside host blk{block} key{_keytype_label(int(key_type))}",
        )

        def _host_progress(done, total, sample, status):
            best = getattr(sample, "count", 0) if sample is not None else 0
            detail = f"best={best}/8"
            if status and not str(status).startswith("best"):
                detail += f" {status}"
            host_bar.set(done, detail=detail)

        try:
            sample, error = _acquire_host_darkside_sample(
                device,
                block,
                int(key_type),
                max_attempts=host_attempts,
                field_off_ms=max(0, int(getattr(args, "field_off_ms", 6))),
                field_settle_ms=max(0, int(getattr(args, "field_settle_ms", 6))),
                verbose=show_raw,
                progress_cb=_host_progress,
            )
        except Exception as exc:
            host_bar.abort()
            print(f"{CR}  Host-side darkside failed: {exc}{C0}")
            return None
        if sample is None:
            host_bar.abort()
            print(f"{CY}  Host-side darkside: {error or 'no complete sample'}{C0}")
            return None
        host_bar.finish("complete sample")
        result = {
            "uid": int(sample.uid).to_bytes(4, "big"),
            "nt": int(sample.nt).to_bytes(4, "big"),
            "par": bytes(sample.par_list),
            "ks_list": bytes(sample.ks_list),
            "nr_ar": int(sample.nr).to_bytes(4, "big") + int(sample.ar).to_bytes(4, "big"),
        }
        candidates = cmd.darkside_candidates([result])
        key = self._first_verified_candidate(uid, block, key_type, candidates)
        if key is None and candidates:
            print(f"{CY}  {len(candidates)} darkside candidate(s) did not authenticate target block {block}.{C0}")
        return key

    def _recover_with_darkside(self, args, uid, missing_slots):
        recovered = {}
        for sector, key_type_label in missing_slots:
            block = _trailer_block_for_sector(sector)
            key_type = MfcKeyType.A if key_type_label == "A" else MfcKeyType.B
            print(
                f"{CY}Darkside seed attempt: sector {sector:02d} key {key_type_label} "
                f"(block {block}){C0}"
            )
            key = self._try_darkside_key(args, uid, block, key_type)
            if not key:
                continue
            recovered[(sector, key_type_label)] = key
            print(f"{CG}  Darkside recovered sector {sector:02d} key {key_type_label}: {key.hex().upper()}{C0}")
            # One authenticated seed unlocks hardnested for every other slot.
            break
        return recovered

    def _direct_trailer_key(self, uid, sector, wanted_label, sector_keys):
        """Derive the opposite trailer key if this sector already has one."""
        trailer = _trailer_block_for_sector(sector)
        other_label = "B" if wanted_label == "A" else "A"
        other_key = _try_auth_read_trailer_with_uid(
            self.cmd, trailer, sector_keys[sector][other_label],
            MfcKeyType.A if other_label == "A" else MfcKeyType.B, uid
        )
        if not isinstance(other_key, bytes) or len(other_key) < 16:
            return None
        if wanted_label == "A":
            candidate = other_key[0:6]
        else:
            candidate = other_key[10:16]
        if candidate == b"\x00" * 6:
            return None
        return candidate

    def _recover_with_hardnested(self, args, uid, missing_slots, seed, sector_keys):
        seed_block, seed_label, seed_key = seed
        recovered = {}
        source = str(getattr(args, "hardnested_source", "auto")).lower()
        device_name = self.device_com.get_device_name()
        nonce_count = max(200, int(getattr(args, "nonce_count", 1500)))
        out_dir = Path(getattr(args, "hardnested_dir", "autopwn-nonces")).expanduser()
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            out_dir = out_dir.resolve()
        except Exception:
            out_dir = Path.cwd()

        hardnested = HfMfHardnested()
        hardnested._device_com = self.device_com
        hardnested._device_cmd = self.cmd

        for sector, key_type_label in missing_slots:
            if isinstance(sector_keys.get(sector, {}).get(key_type_label), bytes):
                continue
            target_block = _trailer_block_for_sector(sector)

            # Reading a trailer with the opposite key reveals this key without
            # another cryptographic attack.
            if sector in sector_keys:
                other = "B" if key_type_label == "A" else "A"
                if isinstance(sector_keys[sector].get(other), bytes):
                    direct = self._direct_trailer_key(uid, sector, key_type_label, sector_keys)
                    if isinstance(direct, bytes) and self._verify_key(
                        uid, target_block, MfcKeyType.A if key_type_label == "A" else MfcKeyType.B, direct
                    ):
                        recovered[(sector, key_type_label)] = direct
                        sector_keys[sector][key_type_label] = direct
                        print(
                            f"{CG}  Sector {sector:02d} key {key_type_label} read from trailer: "
                            f"{direct.hex().upper()}{C0}"
                        )
                        continue

            reused = None
            for candidate in dict.fromkeys(recovered.values()):
                if self._verify_key(
                    uid, target_block,
                    MfcKeyType.A if key_type_label == "A" else MfcKeyType.B, candidate
                ):
                    reused = candidate
                    break
            if reused is not None:
                recovered[(sector, key_type_label)] = reused
                sector_keys[sector][key_type_label] = reused
                print(f"  Sector {sector:02d} key {key_type_label}: reused verified key")
                continue

            print(
                f"{CY}Hardnested: sector {sector:02d} key {key_type_label} "
                f"(target block {target_block}, seed block {seed_block} key {seed_label}){C0}"
            )
            target_key_type = "A" if key_type_label == "A" else "B"
            attempt_sources = []
            native_supported = supports_native_hardnested(self.device_com)
            if source in ("auto", "native") and native_supported:
                attempt_sources.append(False)
            if source in ("auto", "host"):
                attempt_sources.append(True)
            if not attempt_sources:
                print(f"{CY}  Firmware-native Hardnested is unavailable on {device_name}; --hardnested-source native forbids host fallback.{C0}")
                continue
            if source == "auto" and not native_supported:
                print(f"{CY}  {device_name} firmware has no native Hardnested collector; using host acquisition.{C0}")

            key_hex = None
            target_key_type_val = MfcKeyType.A if key_type_label == "A" else MfcKeyType.B
            for host_side in attempt_sources:
                out_path = out_dir / f"autopwn_s{sector:02d}_{key_type_label}.bin"
                hard_args = argparse.Namespace(
                    known_key=seed_key.hex().upper(),
                    known_block=seed_block,
                    known_key_type=seed_label,
                    target_block=None,
                    target_key_type=target_key_type,
                    target_raw=None,
                    start_sector=sector,
                    end_sector=sector,
                    nonce_count=nonce_count,
                    collect_retries=1,
                    firmware_native=False,
                    host_side=host_side,
                    output_path=str(out_path),
                    pm3_client_dir=None,
                    pm3_nonces_bin=None,
                    recover_file=None,
                    batch_size=max(1, int(getattr(args, "batch_size", 8))),
                    field_off_ms=max(0, int(getattr(args, "field_off_ms", 6))),
                    field_settle_ms=max(0, int(getattr(args, "field_settle_ms", 6))),
                    no_solve=False,
                    stop_on_fail=True,
                    solver_max_attempts=2 if source == "auto" and not host_side else None,
                    solver_attempt_timeout=60 if source == "auto" and not host_side else 300,
                )
                try:
                    solved = hardnested.on_exec(hard_args)
                except Exception as exc:
                    print(f"{CY}  Hardnested {('host' if host_side else 'native')} failed: {exc}{C0}")
                    continue

                candidate = None
                if isinstance(solved, dict):
                    candidate = solved.get(f"{target_block}_{key_type_label}")
                if not isinstance(solved, dict) and not isinstance(candidate, bytes) and out_path.is_file():
                    # Older on_exec implementations did not return keys; solve
                    # the freshly written nonces file ourselves.
                    try:
                        candidate_hex, _ = _run_hardnested_solver(
                            out_path, _hardnested_tables_dir(),
                            variants=[("autopwn", out_path)], verbose=False,
                        )
                    except Exception:
                        candidate_hex = None
                    if candidate_hex:
                        try:
                            candidate = bytes.fromhex(candidate_hex)
                        except ValueError:
                            candidate = None

                if not isinstance(candidate, bytes):
                    continue
                if self._verify_recovery_candidate(uid, target_block, target_key_type_val, candidate):
                    key_hex = candidate.hex().upper()
                    break
                # A native candidate that does not authenticate must not stop
                # the host-side fallback from running.
                print(
                    f"{CY}  {('Host' if host_side else 'Native')} hardnested candidate "
                    f"{candidate.hex().upper()} did not authenticate; trying next collector.{C0}"
                )

            if not key_hex:
                continue
            key = bytes.fromhex(key_hex)
            key_type = MfcKeyType.A if key_type_label == "A" else MfcKeyType.B
            recovered[(sector, key_type_label)] = key
            sector_keys[sector][key_type_label] = key
            print(f"{CG}  Hardnested verified sector {sector:02d} key {key_type_label}: {key_hex}{C0}")
        return recovered

    def _execute_flow(self, args: argparse.Namespace, flow):
        flow.set("prepare", "RUN", "Build candidate dictionary")
        key_pool = _build_key_pool(args)
        if len(key_pool) == 0:
            raise ArgsParserError("No candidate keys available")

        flow.set("prepare", "PASS", f"{len(key_pool)} candidate keys")
        flow.set("scan", "RUN", "Identify MIFARE Classic card")
        scan = self.cmd.hf_14a_scan()
        profile = _card_profile_from_scan(scan)
        if profile is None:
            flow.set("scan", "FAIL", "No supported MIFARE Classic tag found")
            return

        uid = profile["uid"]
        sector_count = profile["sector_count"]
        block_count = profile["block_count"]

        print(f"UID: {uid.hex().upper()} | sectors: {sector_count} | blocks: {block_count}")
        print(f"Candidate keys: {len(key_pool)}")

        flow.set("scan", "PASS", f"UID {uid.hex().upper()}, {sector_count} sectors")
        device_name = self.device_com.get_device_name()
        if device_name == "PN532Killer" and _is_real_pn532(self.device_com):
            # A previous darkside/sniff session can leave the firmware outside
            # reader mode.  Reset once before the long dictionary pass; the
            # same sequence is used before darkside acquisition.
            print(f"{CY}Resetting PN532Killer reader mode before dictionary authentication...{C0}")
            try:
                self.device_com.set_work_mode()
                time.sleep(0.5)
                current = _safe_scan_uid(self.cmd)
                if current is not None and current[-4:] != uid[-4:]:
                    flow.set("dictionary", "FAIL", "Card changed after reader-mode reset")
                    return
            except Exception as exc:
                print(f"{CY}Reader-mode reset failed, continuing: {exc}{C0}")

        flow.set("dictionary", "RUN", "Authenticate candidate keys on each sector A/B")
        sector_keys = _discover_sector_keys(
            self.cmd,
            key_pool,
            0,
            sector_count - 1,
            uid=uid,
            print_progress=True,
        )

        # Recheck only learned keys first; do not repeat the entire exhausted dictionary.
        # A transient failed selection/read must not send a default key to the solver.
        learned_keys = list(dict.fromkeys(
            key for pair in sector_keys.values() for key in pair.values()
            if isinstance(key, bytes)
        ))
        for sector, letter in self._missing_key_slots(sector_keys):
            for key in learned_keys:
                if self._verify_key(uid, _trailer_block_for_sector(sector),
                                    MfcKeyType.A if letter == "A" else MfcKeyType.B, key):
                    sector_keys[sector][letter] = key
                    print(f"  Dictionary recheck authenticated sector {sector:02d} key {letter}")
                    break

        missing_key_slots = self._missing_key_slots(sector_keys)
        found_slots = sector_count * 2 - len(missing_key_slots)
        flow.set(
            "dictionary",
            "PASS" if not missing_key_slots else "PARTIAL",
            f"{found_slots}/{sector_count * 2} key slots found"
            + (f"; missing: {', '.join(f'{s}{t}' for s, t in missing_key_slots)}" if missing_key_slots else ""),
        )

        seed = self._select_seed(args, sector_keys)

        # ── Darkside: obtain one seed, then let hardnested do the rest ──────
        if not missing_key_slots:
            flow.set("darkside", "SKIP", "All key slots already found")
        elif getattr(args, "skip_darkside", False):
            flow.set("darkside", "SKIP", "Requested by --skip-darkside")
        elif seed is not None and not getattr(args, "darkside_first", False):
            flow.set(
                "darkside",
                "SKIP",
                "Seed key already known; Nested runs before Hardnested "
                "(use --darkside-first to override)",
            )
        elif device_name not in ("PN532Killer", "PN532", "RP2040"):
            flow.set("darkside", "SKIP", f"{device_name} does not support darkside acquisition")
        else:
            flow.set("darkside", "RUN", f"Recover one seed key for {len(missing_key_slots)} missing slot(s)")
            recovered = self._recover_with_darkside(args, uid, missing_key_slots)
            self._apply_recovered_keys(sector_keys, key_pool, recovered)
            missing_key_slots = self._missing_key_slots(sector_keys)
            if recovered:
                seed = self._select_seed(args, sector_keys)
                flow.set("darkside", "PASS", f"{len(recovered)} seed key(s) recovered")
            else:
                flow.set(
                    "darkside",
                    "PARTIAL",
                    "No complete sample/candidate authenticated; keeping dictionary keys",
                )

        if seed is None:
            seed = self._select_seed(args, sector_keys)

        # ── Static nested: only useful for static-nonce cards ───────────────
        if getattr(args, "nested_only", False):
            flow.set("staticnested", "SKIP", "--nested-only isolates ordinary Nested")
        elif not missing_key_slots:
            flow.set("staticnested", "SKIP", "All key slots already found")
        elif getattr(args, "skip_nested", False):
            flow.set("staticnested", "SKIP", "Requested by --skip-nested")
        elif not supports_native_staticnested(self.device_com) and device_name != "RP2040":
            flow.set("staticnested", "SKIP", "No staticnested collector available")
        elif seed is None:
            flow.set("staticnested", "SKIP", "No seed key; provide --known-key/--known-block")
        else:
            seed_block, seed_key_type, seed_key = seed
            print(
                f"{CY}Running static-nested stage from block {seed_block} key "
                f"{seed_key_type}={seed_key.hex().upper()}{C0}"
            )
            nested_args = argparse.Namespace(
                known_key=seed_key.hex().upper(),
                known_block=seed_block,
                known_key_type=seed_key_type,
                target_key_type="both",
                existing_pairs={(s,k):v for s,pair in sector_keys.items() for k,v in pair.items() if isinstance(v,bytes)},
                requested_slots=set(missing_key_slots),
                start_sector=0,
                end_sector=sector_count - 1,
                stop_on_fail=False,
                show_raw=bool(getattr(args, "show_raw", False)),
            )
            flow.set("staticnested", "RUN", f"Seed block {seed_block}, key {seed_key_type}")
            try:
                known_pairs, _, _ = _run_nestedattack_impl(self, nested_args)
            except Exception as exc:
                print(f"{CY}Static-nested stage did not complete: {exc}{C0}")
                known_pairs = {}
            static_recovered = {}
            for (sector, letter), key in known_pairs.items():
                if (sector, letter) not in missing_key_slots or not isinstance(key, bytes):
                    continue
                key_type = MfcKeyType.A if letter == "A" else MfcKeyType.B
                if self._verify_recovery_candidate(uid, _trailer_block_for_sector(sector), key_type, key):
                    static_recovered[(sector, letter)] = key
            self._apply_recovered_keys(sector_keys, key_pool, static_recovered)
            missing_key_slots = self._missing_key_slots(sector_keys)
            if not missing_key_slots:
                flow.set("staticnested", "PASS", "All key slots recovered")
            elif static_recovered:
                flow.set("staticnested", "PARTIAL", f"{len(missing_key_slots)} key slots still missing")
            else:
                flow.set("staticnested", "PARTIAL", "No key recovered; card nonce is not static or no seed match")


        # Ordinary Nested is distinct from the static-nonce helper below.
        if not missing_key_slots:
            flow.set("nested", "SKIP", "All key slots already found")
        elif getattr(args, "skip_nested", False):
            flow.set("nested", "SKIP", "Requested by --skip-nested")
        elif seed is None:
            flow.set("nested", "SKIP", "No authenticated seed")
        else:
            flow.set("nested", "RUN", "Calibrate weak nonce distance; bounded recovery before Hardnested")
            from nested_fast import recover
            try:
                recovered, reason = recover(self, args, uid, seed, sector_keys)
            except Exception as exc:
                recovered, reason = {}, f"Nested unavailable: {exc}; fallback to Hardnested"
            finally:
                if device_name == "PN532Killer":
                    self.device_com.set_work_mode()
                    time.sleep(0.5)
            self._apply_recovered_keys(sector_keys, key_pool, recovered)
            missing_key_slots = self._missing_key_slots(sector_keys)
            flow.set("nested", "PASS" if not missing_key_slots else "PARTIAL", reason)

        if getattr(args, "nested_only", False):
            for stage in ("hardnested", "dump", "verify", "export"):
                flow.set(stage, "SKIP", "Diagnostic --nested-only: stop after Nested; no dump written")
            return

        # ── Hardnested: recover every remaining slot from one seed ──────────
        if not missing_key_slots:
            flow.set("hardnested", "SKIP", "All key slots already found")
        elif getattr(args, "skip_hardnested", False):
            flow.set("hardnested", "SKIP", "Requested by --skip-hardnested")
        elif seed is None:
            flow.set("hardnested", "SKIP", "No seed key; darkside must recover one first")
        else:
            flow.set("hardnested", "RUN", f"Recover {len(missing_key_slots)} missing key slot(s) from a known seed")
            recovered = self._recover_with_hardnested(
                args, uid, missing_key_slots, seed, sector_keys
            )
            self._apply_recovered_keys(sector_keys, key_pool, recovered)
            missing_key_slots = self._missing_key_slots(sector_keys)
            if not missing_key_slots:
                flow.set("hardnested", "PASS", f"{len(recovered)} key slots resolved (target-authenticated or trailer-derived)")
            elif recovered:
                flow.set("hardnested", "PARTIAL", f"{len(recovered)} recovered; {len(missing_key_slots)} still missing")
            else:
                flow.set("hardnested", "PARTIAL", "No candidate authenticated the target key slots")

        if seed is None:
            seed = self._select_seed(args, sector_keys)

        # ── Dump ─────────────────────────────────────────────────────────────
        flow.set("dump", "RUN", "Read blocks using available keys")
        read_bar = ProgressBar(block_count, prefix="Reading")
        dump_blocks, missing_blocks = _dump_with_sector_keys(
            self.cmd,
            uid,
            block_count,
            sector_keys,
            key_pool,
            verbose=False,
            progress_cb=lambda done, total: read_bar.set(done),
        )
        read_bar.finish(f"{block_count - len(missing_blocks)}/{block_count} blocks read")
        flow.set("dump", "PARTIAL" if missing_blocks else "PASS", f"{block_count - len(missing_blocks)}/{block_count} blocks read")

        from autopwn_dump import render_dump
        render_dump(
            _dump_export_bytes(dump_blocks, sector_keys, block_count),
            missing=missing_blocks, stream=flow.stream, transcript=flow.transcript,
        )

        # ── Optional independent reread ─────────────────────────────────────
        verification_ok = False
        if getattr(args, "verify", True):
            flow.set("verify", "RUN", "Read the card again and compare every block")
            verify_bar = ProgressBar(block_count, prefix="Verify")
            second_blocks, second_missing = _dump_with_sector_keys(
                self.cmd,
                uid,
                block_count,
                sector_keys,
                key_pool,
                verbose=False,
                progress_cb=lambda done, total: verify_bar.set(done),
            )
            verify_bar.finish(f"{block_count - len(second_missing)}/{block_count} blocks read")
            mismatched = [
                block for block in range(block_count)
                if dump_blocks.get(block) != second_blocks.get(block)
            ]
            if missing_blocks or second_missing or mismatched:
                flow.set(
                    "verify",
                    "PARTIAL",
                    f"{len(mismatched)} block mismatch(es), {len(second_missing)} unreadable on second pass",
                )
            else:
                verification_ok = True
                flow.set("verify", "PASS", f"Second read matched all {block_count} blocks")
        else:
            flow.set("verify", "SKIP", "Independent second read not requested (use --verify)")

        # ── Export: fill recovered keys into trailer blocks ─────────────────
        output_path = getattr(args, "output_path", None)
        if output_path:
            flow.set("export", "RUN", "Write binary dump")
            out_path = Path(output_path).expanduser().resolve()
            payload = _dump_export_bytes(dump_blocks, sector_keys, block_count)
            temporary = out_path.with_name(out_path.name + ".tmp")
            try:
                with open(temporary, "wb") as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temporary, out_path)
            finally:
                temporary.unlink(missing_ok=True)
            print(f"  Export: {len(payload)} bytes | SHA256 {hashlib.sha256(payload).hexdigest()}")
            print(f"  Verification: {'matched' if verification_ok else 'NOT VERIFIED'}")
            flow.set(
                "export",
                "PARTIAL" if missing_blocks or not verification_ok else "PASS",
                f"{out_path}; unreadable blocks padded with zeros" if missing_blocks else str(out_path),
            )
        else:
            flow.set("export", "SKIP", "No --output path")

        if missing_blocks:
            print(f"{CY}Unreadable blocks: {len(missing_blocks)}/{block_count}{C0}")
            if getattr(args, "show_missing", False):
                print("Missing block indexes:", ", ".join(str(i) for i in missing_blocks))
        else:
            print(f"{CG}All blocks read successfully.{C0}")
        if getattr(args, "show_missing", False) and missing_key_slots:
            print(
                "Missing key slots:",
                ", ".join(f"sector {s:02d} key {t}" for s, t in missing_key_slots),
            )


def _acquire_host_darkside_sample(device, block, key_type, max_attempts=1200,
                                  field_off_ms=6, field_settle_ms=6, verbose=False,
                                  progress_cb=None):
    """Host-side CIU darkside collector, kept as a patchable seam."""
    from darkside_collect import acquire_darkside_sample
    return acquire_darkside_sample(
        device,
        block=block,
        key_type=key_type,
        max_attempts=max_attempts,
        field_off_ms=field_off_ms,
        field_settle_ms=field_settle_ms,
        verbose=verbose,
        progress_cb=progress_cb,
    )


@hf_mf.command("darkside")
class HfMfDarkside(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "DarkSide nonce acquisition (native on PN532Killer, with host-side CIU fallback)."
        parser.add_argument(
            "--block",
            type=int,
            required=True,
            metavar="<dec>",
            help="Target block (0-0xFF)",
        )
        parser.add_argument(
            "--key-type",
            choices=["A", "a", "B", "b"],
            default="A",
            help="Key type (default: A)",
        )
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Display raw acquired data",
        )
        parser.add_argument("--timeout", type=float, default=180,
                            help="Acquisition timeout per attempt in seconds (default: 180)")
        parser.add_argument("--attempts", type=int, default=2,
                            help="Maximum acquisition attempts (default: 2)")
        return parser

    def _host_side_fallback(self, args, target_block, key_type_val, key_label, expected_uid):
        """Collect one sample through the host CIU path and verify candidates."""
        print(f"{CY}Native darkside did not produce a key; trying host-side CIU collection...{C0}")
        host_attempts = 1200 if _is_real_pn532(self.device_com) else 1
        host_bar = ProgressBar(
            host_attempts,
            prefix=f"Darkside host blk{target_block} key{key_label}",
        )

        def _host_progress(done, total, sample, status):
            best = getattr(sample, "count", 0) if sample is not None else 0
            detail = f"best={best}/8"
            if status and not str(status).startswith("best"):
                detail += f" {status}"
            host_bar.set(done, detail=detail)

        try:
            sample, error = _acquire_host_darkside_sample(
                self.device_com,
                target_block,
                int(key_type_val),
                max_attempts=host_attempts,
                field_off_ms=6,
                field_settle_ms=6,
                verbose=bool(getattr(args, "show_raw", False)),
                progress_cb=_host_progress,
            )
        except Exception as exc:
            host_bar.abort()
            print(f"{CR}Host-side darkside failed: {exc}{C0}")
            return False
        if sample is None:
            host_bar.abort()
            print(f"{CY}Host-side darkside: {error or 'no complete sample'}{C0}")
            return False
        host_bar.finish("complete sample")
        result = {
            "uid": int(sample.uid).to_bytes(4, "big"),
            "nt": int(sample.nt).to_bytes(4, "big"),
            "par": bytes(sample.par_list),
            "ks_list": bytes(sample.ks_list),
            "nr_ar": int(sample.nr).to_bytes(4, "big") + int(sample.ar).to_bytes(4, "big"),
        }
        try:
            candidates = self.cmd.darkside_candidates([result])
        except Exception as exc:
            print(f"{CR}Darkside solver failed: {exc}{C0}")
            return False
        for key_hex in candidates:
            try:
                key = bytes.fromhex(key_hex)
            except ValueError:
                continue
            current_uid = _safe_scan_uid(self.cmd)
            if current_uid is None or current_uid[-4:] != expected_uid[-4:]:
                print(f"{CR}Card changed or missing; stopping verification.{C0}")
                return False
            if self.cmd.mf1_auth_one_key_block(target_block, key_type_val, key, current_uid):
                print(f"{CG}Key verified on block {target_block} {key_label}: {key_hex}{C0}")
                return True
        if candidates:
            print(f"{CY}Host-side darkside produced {len(candidates)} unverified candidate(s).{C0}")
        return False

    def on_exec(self, args: argparse.Namespace):
        is_killer = self.device_com.get_device_name() == "PN532Killer"
        if not is_killer:
            print(f"{CY}Trying no-card nonce path (mfkey32v2)...{C0}")
            unit32 = HfMfMfkey32v2()
            unit32.device_com = self.device_com
            before = len(self.cmd.hf_sniff_get_mfkey_entries(with_card=False))
            unit32.on_exec(argparse.Namespace(show_raw=args.show_raw))
            after = len(self.cmd.hf_sniff_get_mfkey_entries(with_card=False))
            if before >= 2 or after >= 2:
                return
            print(f"{CY}No sufficient no-card tuples, trying card-present path (mfkey64)...{C0}")
            unit64 = HfMfMfkey64()
            unit64.device_com = self.device_com
            unit64.on_exec(argparse.Namespace(show_raw=args.show_raw))
            print(
                f"{CY}Note: native darkside not available on this device; used mfkey pipeline instead.{C0}"
            )
            return

        key_type_val = MfcKeyType.A if args.key_type.upper() == "A" else MfcKeyType.B
        target_block = args.block & 0xFF
        key_label = args.key_type.upper()
        if not 0 <= args.block <= 255 or args.timeout <= 0 or args.attempts < 1:
            raise ArgsParserError("Invalid block, timeout, or attempts")
        scan = self.cmd.hf_14a_scan()
        if not scan:
            print("No card found")
            return
        expected_uid = bytes(scan[0]["uid"])
        max_attempts = args.attempts
        collected = []

        for attempt in range(1, max_attempts + 1):
            print(f"{CY}DarkSide acquisition {attempt}/{max_attempts} - block {target_block}, key {key_label}...{C0}")

            print(f"{CY}  Setting PN532Killer reader mode before acquisition...{C0}")
            reset = self.device_com.set_work_mode()
            if reset is None or reset.status != Status.SUCCESS:
                print(f"{CR}Reader-mode reset failed; native acquisition cannot start.{C0}")
                if self._host_side_fallback(args, target_block, key_type_val, key_label, expected_uid):
                    return
                return
            scan = self.cmd.hf_14a_scan()
            if not scan or bytes(scan[0]["uid"]) != expected_uid:
                print(f"{CR}Card changed or missing before acquisition; stopping.{C0}")
                return

            native_bar = ProgressBar(
                100,
                prefix=f"Darkside native blk{target_block} key{key_label}",
            )

            def _native_progress(frames, status, elapsed, _bar=native_bar):
                pct = min(99, int(max(0.0, elapsed) * 100.0 / max(0.001, args.timeout)))
                status_text = "waiting" if status is None else f"0x{status:02X}"
                _bar.set(
                    pct,
                    detail=f"{elapsed:4.1f}s/{args.timeout:g}s frames={frames} status={status_text}",
                )

            r = self.cmd.hf_mf_darkside(
                target_block=target_block,
                target_type=key_type_val,
                data_first=0x01,
                timeout_seconds=args.timeout,
                progress_cb=_native_progress,
            )

            if "error" in r:
                native_bar.abort()
                err = r["error"]
                code = r.get("code", 0)
                print(f"{CY}  Attempt {attempt} failed: {err} ({_format_status_code(code)}){C0}")
                if code == 0x31:
                    print(f"{CR}  Firmware could not stabilize Nt in this attempt.{C0}")
                    if self._host_side_fallback(args, target_block, key_type_val, key_label, expected_uid):
                        return
                    return
                if code == 0x32:
                    print(f"{CR}  Cannot get encrypted NAK from the native path.{C0}")
                    if self._host_side_fallback(args, target_block, key_type_val, key_label, expected_uid):
                        return
                    return
                # Retry acquisition timeouts only; an unknown protocol status
                # (e.g. 0x2B) needs the host-side path instead of repeating the
                # same firmware request.
                if code != -1:
                    if self._host_side_fallback(args, target_block, key_type_val, key_label, expected_uid):
                        return
                    return
                if r.get("last_status") is not None:
                    print(f"  Last progress: 0x{r['last_status']:02X}; frames: {r.get('frames', 0)}")
                continue

            if r["uid"] != expected_uid[-4:]:
                native_bar.abort()
                print(f"{CR}Card changed or response UID mismatch; stopping.{C0}")
                return
            native_bar.finish("sample acquired")
            collected.append(r)

            if args.show_raw:
                print(f"\n{CG}--- Attempt {attempt} result ---{C0}")
                print(f"  UID:        {r['uid'].hex().upper()}")
                print(f"  Type:       0x{r['target_type']:02X}")
                print(f"  Block:      {r['target_block']}")
                print(f"  Nt:         {r['nt'].hex().upper()}")
                print(f"  Par:        {r['par'].hex().upper()}")
                print(f"  KS list:    {r['ks_list'].hex().upper()}")
                print(f"  NR AR:      {r['nr_ar'].hex().upper()}")

            candidates = self.cmd.darkside_candidates(collected)
            for key in candidates:
                scan = self.cmd.hf_14a_scan()
                if not scan or bytes(scan[0]["uid"]) != expected_uid:
                    print(f"{CR}Card changed or missing; stopping verification.{C0}")
                    return
                if self.cmd.mf1_auth_one_key_block(
                    target_block, key_type_val, bytes.fromhex(key), expected_uid,
                ):
                    print(f"{CG}Key verified on block {target_block} {key_label}: {key}{C0}")
                    return
            if candidates:
                print(f"{CY}Rejected {len(candidates)} unverified candidates; collecting again.{C0}")

        print(f"{CR}Key not found after {max_attempts} attempts.{C0}")
        if self._host_side_fallback(args, target_block, key_type_val, key_label, expected_uid):
            return
        if collected:
            print(f"{CY}Tried {len(collected)} nonces, none yielded a recoverable key. "
                  f"Reconnect the card and try again for a different nonce.{C0}")


def _hardnested_tables_dir() -> str:
    """Return the hardnested bitflip tables directory."""
    candidates = [
        resource_root() / "third_party" / "hardnested" / "tables",
        Path(__file__).resolve().parent / "third_party" / "hardnested" / "tables",
    ]
    for p in candidates:
        if p.is_dir():
            return str(p)
    return str(candidates[0])


HARDNESTED_CANONICAL_SUMS = {
    0, 32, 56, 64, 80, 96, 104, 112, 120, 128,
    136, 144, 152, 160, 168, 176, 192, 200, 224, 256,
}


def _hardnested_evenparity32(x: int) -> int:
    x ^= x >> 16
    x ^= x >> 8
    x ^= x >> 4
    return (0x6996 >> (x & 0xF)) & 1


def _hardnested_records_from_file(path: Path):
    raw = path.read_bytes()
    if len(raw) < 6:
        return []
    records = []
    for off in range(6, len(raw), 9):
        if off + 9 > len(raw):
            break
        nt1, nt2 = struct.unpack_from(">II", raw, off)
        records.append((nt1, nt2, raw[off + 8]))
    return records


def _hardnested_first_byte_sum(records):
    # Match PM3 combined-pool logic used for First_Byte_Sum.
    pool = {}  # fb -> parity bit used in evenparity32(... | bit<<3)
    nt1_entries = 0
    nt2_entries = 0
    for nt1, nt2, par in records:
        fb1 = (nt1 >> 24) & 0xFF
        if fb1 not in pool:
            pool[fb1] = (par >> 7) & 1
            nt1_entries += 1

        fb2 = (nt2 >> 24) & 0xFF
        if fb2 not in pool:
            pool[fb2] = (par >> 3) & 1
            nt2_entries += 1

    total = sum(_hardnested_evenparity32((fb << 24) | (bit << 3)) for fb, bit in pool.items())
    return total, len(pool), nt1_entries, nt2_entries


def _hardnested_majority_reorder_nonces(nonces: list, use_nt2: bool = True):
    """
    Keep global record order and only swap within each first-byte group,
    so the first sample of that group carries the majority parity bit.
    """
    from collections import Counter

    records = []
    for rec in nonces:
        b = bytes(rec[:9])
        if len(b) >= 9:
            records.append(bytearray(b))

    if use_nt2:
        fb_of = lambda r: r[4]
        bit_of = lambda r: (r[8] >> 3) & 1
    else:
        fb_of = lambda r: r[0]
        bit_of = lambda r: (r[8] >> 7) & 1

    groups = {}
    for idx, rec in enumerate(records):
        groups.setdefault(fb_of(rec), []).append(idx)

    moved_groups = 0
    for idxs in groups.values():
        if len(idxs) < 2:
            continue
        bits = [bit_of(records[i]) for i in idxs]
        maj = Counter(bits).most_common(1)[0][0]
        first_idx = idxs[0]
        if bit_of(records[first_idx]) == maj:
            continue
        swap_idx = next((i for i in idxs[1:] if bit_of(records[i]) == maj), None)
        if swap_idx is None:
            continue
        records[first_idx], records[swap_idx] = records[swap_idx], records[first_idx]
        moved_groups += 1

    return [bytes(r) for r in records], moved_groups


def _hardnested_filter_by_majority_confidence(
    nonces: list,
    min_ratio: float = 0.60,
    use_nt2: bool = True,
):
    """Drop whole first-byte groups whose parity majority confidence is too low."""
    from collections import Counter

    records = []
    for rec in nonces:
        b = bytes(rec[:9])
        if len(b) >= 9:
            records.append(b)

    if use_nt2:
        fb_of = lambda r: r[4]
        bit_of = lambda r: (r[8] >> 3) & 1
    else:
        fb_of = lambda r: r[0]
        bit_of = lambda r: (r[8] >> 7) & 1

    groups = {}
    for rec in records:
        groups.setdefault(fb_of(rec), []).append(rec)

    keep_fbs = set()
    for fb, recs in groups.items():
        bits = Counter(bit_of(r) for r in recs)
        maj_count = bits.most_common(1)[0][1]
        ratio = maj_count / len(recs)
        if ratio >= min_ratio:
            keep_fbs.add(fb)

    filtered = [r for r in records if fb_of(r) in keep_fbs]
    dropped_groups = len(groups) - len(keep_fbs)
    dropped_records = len(records) - len(filtered)
    return filtered, dropped_groups, dropped_records


def _hardnested_build_canonical_variants(nonces: list, max_targets: int = 2):
    """
    Build up to max_targets variants by minimally flipping first-touch parity bits,
    forcing First_Byte_Sum to nearby canonical values.
    """
    from collections import Counter

    records = []
    for rec in nonces:
        b = bytes(rec[:9])
        if len(b) >= 9:
            records.append(bytearray(b))
    if not records:
        return []

    nt1_bits = {}
    nt2_bits = {}
    for rec in records:
        nt1_bits.setdefault(rec[0], []).append((rec[8] >> 7) & 1)
        nt2_bits.setdefault(rec[4], []).append((rec[8] >> 3) & 1)

    def _conf(bits):
        c = Counter(bits)
        return c.most_common(1)[0][1] / len(bits)

    nt1_conf = {fb: _conf(bits) for fb, bits in nt1_bits.items()}
    nt2_conf = {fb: _conf(bits) for fb, bits in nt2_bits.items()}

    first_touch = {}  # fb -> (idx, lane)
    for idx, rec in enumerate(records):
        fb1 = rec[0]
        if fb1 not in first_touch:
            first_touch[fb1] = (idx, "nt1")
        fb2 = rec[4]
        if fb2 not in first_touch:
            first_touch[fb2] = (idx, "nt2")

    if not first_touch:
        return []

    contrib = {}
    for fb, (idx, lane) in first_touch.items():
        p = records[idx][8]
        bit = ((p >> 7) & 1) if lane == "nt1" else ((p >> 3) & 1)
        contrib[fb] = _hardnested_evenparity32((fb << 24) | (bit << 3))

    current_sum = sum(contrib.values())
    target_candidates = [
        s for s in sorted(HARDNESTED_CANONICAL_SUMS, key=lambda x: (abs(x - current_sum), x)) if s != current_sum
    ][:max_targets]

    variants = []
    for target_sum in target_candidates:
        delta = target_sum - current_sum
        if delta == 0:
            continue

        if delta > 0:
            fb_candidates = [fb for fb, c in contrib.items() if c == 0]
        else:
            fb_candidates = [fb for fb, c in contrib.items() if c == 1]

        if len(fb_candidates) < abs(delta):
            continue

        def _score(fb):
            idx, lane = first_touch[fb]
            if lane == "nt1":
                return (nt1_conf.get(fb, 1.0), fb)
            return (nt2_conf.get(fb, 1.0), fb)

        chosen = sorted(fb_candidates, key=_score)[:abs(delta)]
        out = [bytearray(r) for r in records]
        flips = 0
        for fb in chosen:
            idx, lane = first_touch[fb]
            if lane == "nt1":
                out[idx][8] ^= 0x80
            else:
                out[idx][8] ^= 0x08
            flips += 1

        variants.append((
            f"canon{target_sum}",
            [bytes(r) for r in out],
            flips,
            current_sum,
            target_sum,
        ))

    return variants


def _run_hardnested_solver(
    nonces_bin: Path,
    tables_dir: str,
    variants: Optional[list[tuple[str, Path]]] = None,
    verbose: bool = True,
    show_progress: Optional[bool] = None,
    max_attempts: Optional[int] = None,
    attempt_timeout: float = 300,
):
    if show_progress is None:
        show_progress = sys.stdout.isatty()
    """
    Run build/hardnested on one or more nonces.bin variants.
    For each variant, also tries an XOR-0x88 parity fallback.
    Returns (found_key_hex_or_none, attempt_reports).
    """
    hardnested_bin = _helper_binary("hardnested")
    if hardnested_bin is None:
        print(f"{CR}Missing hardnested binary. Run script/build_helpers.sh first.{C0}")
        return None, []

    env = os.environ.copy()
    env["HARDNESTED_TABLES_DIR"] = tables_dir

    base_variants = variants if variants else [("as-is", nonces_bin)]
    attempts: list[tuple[str, Path]] = []
    reports: list[dict] = []

    for tag, path in base_variants:
        attempts.append((tag, path))
        # Generate XOR-0x88 variant (covers parity bit-3 alignment differences)
        try:
            raw = path.read_bytes()
            alt = bytearray(raw)
            for off in range(6, len(alt), 9):
                if off + 8 >= len(alt):
                    break
                alt[off + 8] ^= 0x88
            safe_tag = re.sub(r"[^A-Za-z0-9_-]", "_", tag)
            alt_bin = path.with_name(f"{path.stem}_{safe_tag}_xor88{path.suffix}")
            alt_bin.write_bytes(bytes(alt))
            attempts.append((f"{tag}+xor88", alt_bin))
        except Exception:
            pass

    if max_attempts is not None:
        attempts = attempts[:max(1, max_attempts)]

    for tag, path in attempts:
        local_diag = ""
        local_sum = None
        pool_count = None
        record_count = None
        nt1_entries = None
        nt2_entries = None
        try:
            records = _hardnested_records_from_file(path)
            local_sum, pool_count, nt1_entries, nt2_entries = _hardnested_first_byte_sum(records)
            record_count = len(records)
            local_diag = (
                f" local_sum={local_sum} pool={pool_count} "
                f"recs={record_count} nt1={nt1_entries} nt2={nt2_entries}"
            )
        except Exception:
            pass

        if not verbose:
            print(
                f"  Running hardnested solver ({record_count or '?'} records, {tag})...",
                flush=True,
            )

        spinner_stop = threading.Event()
        spinner_thread = None
        if show_progress:
            def _solver_tick(_tag=tag, _stop=spinner_stop):
                started = time.perf_counter()
                while not _stop.wait(1.0):
                    elapsed = time.perf_counter() - started
                    print(
                        f"\r  hardnested solving {_tag} ... {elapsed:5.0f}s",
                        end="",
                        flush=True,
                    )

            spinner_thread = threading.Thread(target=_solver_tick, daemon=True)
            spinner_thread.start()

        def _stop_solver_spinner():
            spinner_stop.set()
            if spinner_thread is not None:
                spinner_thread.join(timeout=0.5)
            if show_progress:
                print("\r" + " " * 72 + "\r", end="", flush=True)

        try:
            result = subprocess.run(
                [str(hardnested_bin), str(path)],
                env=env,
                capture_output=True,
                text=True,
                timeout=attempt_timeout,
            )
            output = result.stdout + result.stderr
            _stop_solver_spinner()

            # The bundled helper prints "Key found: <hex>" and
            # "Apply Sum property. Sum(a0) = N"; older wrapper builds used
            # "KEY:" / "First_Byte_Sum (N)".  Accept both.
            m_sum = re.search(r"First_Byte_Sum \((\d+)\)", output)
            if m_sum is None:
                m_sum = re.search(r"Sum\(a0\)\s*=\s*(\d+)", output)
            m_rc = re.search(r"hardnested failed \(rc=([-0-9]+)\)", output)
            m = re.search(r"KEY:\s*([0-9A-Fa-f]{12})", output, re.MULTILINE)
            if m is None:
                m = re.search(r"Key found:\s*([0-9A-Fa-f]{12})", output, re.IGNORECASE)
            solver_sum = int(m_sum.group(1)) if m_sum else None
            rc_value = m_rc.group(1) if m_rc else ("0" if m else "?")
            sum_mark = "*" if solver_sum in HARDNESTED_CANONICAL_SUMS else ""
            key = m.group(1).upper() if m else None

            report = {
                "tag": tag,
                "path": str(path),
                "solver_sum": solver_sum,
                "rc": rc_value,
                "local_sum": local_sum,
                "pool": pool_count,
                "recs": record_count,
                "nt1": nt1_entries,
                "nt2": nt2_entries,
                "key": key,
            }
            reports.append(report)

            if verbose:
                if solver_sum is None:
                    print(f"  [{tag}] solver_sum=? rc={rc_value}{local_diag}")
                else:
                    print(f"  [{tag}] solver_sum={solver_sum}{sum_mark} rc={rc_value}{local_diag}")

            if key:
                if verbose:
                    print(f"  [{tag} solved]")
                return key, reports
        except subprocess.TimeoutExpired:
            _stop_solver_spinner()
            if verbose:
                print(f"{CR}hardnested solver timed out ({tag}){C0}")
            reports.append({
                "tag": tag,
                "path": str(path),
                "solver_sum": None,
                "rc": "timeout",
                "local_sum": local_sum,
                "pool": pool_count,
                "recs": record_count,
                "nt1": nt1_entries,
                "nt2": nt2_entries,
                "key": None,
            })
        except Exception as e:
            _stop_solver_spinner()
            if verbose:
                print(f"{CR}hardnested solver error ({tag}): {e}{C0}")
            reports.append({
                "tag": tag,
                "path": str(path),
                "solver_sum": None,
                "rc": "error",
                "local_sum": local_sum,
                "pool": pool_count,
                "recs": record_count,
                "nt1": nt1_entries,
                "nt2": nt2_entries,
                "key": None,
            })
    return None, reports


def _format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _render_hardnested_progress(done: int, total: int, start_time: float, prefix: str = "") -> str:
    total = max(1, total)
    done = min(max(0, done), total)
    elapsed = max(time.perf_counter() - start_time, 0.001)
    rate = done / elapsed
    eta = _format_duration((total - done) / rate) if rate > 0 and done < total else "00:00"
    pct = done * 100 / total
    width = 30
    filled = min(width, int(width * done / total))
    bar = "=" * filled + "." * (width - filled)
    return f"\r  {prefix}[{bar}] {done:4d}/{total} {pct:5.1f}%  {rate:5.1f} rec/s  ETA {eta}"


def _hardnested_attempt_rank(report: dict):
    key_found = 1 if report.get("key") else 0
    rc = str(report.get("rc", "?"))
    rc_rank = {
        "0": 4,
        "-21": 3,
        "-10": 2,
        "timeout": 1,
        "error": 0,
        "?": 0,
    }.get(rc, 0)
    sum_value = report.get("solver_sum")
    local_sum = report.get("local_sum")
    canonical_rank = 1 if (sum_value in HARDNESTED_CANONICAL_SUMS or local_sum in HARDNESTED_CANONICAL_SUMS) else 0
    recs = int(report.get("recs") or 0)
    return (key_found, rc_rank, canonical_rank, recs)


def _export_hardnested_reports(export_dir: Path, reports: list[dict], meta: dict):
    if not reports:
        return None

    export_dir.mkdir(parents=True, exist_ok=True)
    ranked = sorted(reports, key=_hardnested_attempt_rank, reverse=True)
    best = ranked[0]
    best_src = Path(best["path"])
    if not best_src.is_file():
        return None

    shutil.copyfile(best_src, export_dir / "nonces.bin")

    exported_variants = []
    for idx, report in enumerate(ranked[:4], start=1):
        src = Path(report["path"])
        if not src.is_file():
            continue
        safe_tag = re.sub(r"[^A-Za-z0-9_-]", "_", str(report.get("tag", f"variant_{idx}")))
        dst_name = f"nonces_{idx:02d}_{safe_tag}.bin"
        shutil.copyfile(src, export_dir / dst_name)
        exported_variants.append({
            "rank": idx,
            "file": dst_name,
            **report,
        })

    manifest = {
        **meta,
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "selected": best,
        "variants": exported_variants,
    }
    manifest_path = export_dir / "nonces_manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return best, manifest_path


def _export_hardnested_nonces_file(dest: Path, reports: list[dict], meta: dict):
    if not reports:
        return None
    ranked = sorted(reports, key=_hardnested_attempt_rank, reverse=True)
    best = ranked[0]
    src = Path(best["path"])
    if not src.is_file():
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    manifest_path = dest.with_name(f"{dest.stem}_manifest.json")
    manifest = {
        **meta,
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "selected": best,
        "file": dest.name,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return best, manifest_path


def _write_hardnested_nonces_bin(
    dest: Path,
    uid_bytes: bytes,
    target_block: int,
    target_kt_raw: int,  # 0=A, 1=B
    nonces: list,        # list of 9-byte records
):
    """Write PM3-compatible hardnested nonces.bin."""
    uid_int = int.from_bytes(uid_bytes, "big")
    with open(dest, "wb") as f:
        f.write(struct.pack(">IBB", uid_int, target_block, target_kt_raw))
        for rec in nonces:
            f.write(bytes(rec[:9]))


@hf_mf.command("hardnested")
class HfMfHardnested(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Hardnested attack: collect nonces and solve with the built-in hardnested solver.\n"
            "PN532Killer defaults to its firmware-native ReadUserDefData(type=2) fast protocol."
        )
        parser.add_argument(
            "--known-key",
            required=False,
            metavar="<hex>",
            help="Known 6-byte key for the reference block (12 hex chars)",
        )
        parser.add_argument(
            "--known-block",
            required=False,
            type=int,
            metavar="<dec>",
            help="Block number that uses --known-key",
        )
        parser.add_argument(
            "--known-key-type",
            choices=["A", "a", "B", "b"],
            default="A",
            help="Key type for --known-block (default: A)",
        )
        parser.add_argument(
            "--target-block",
            type=int,
            default=None,
            metavar="<dec>",
            help="Target block to recover key for (PN532Killer mode; default: known-block+4)",
        )
        parser.add_argument(
            "--target-key-type",
            choices=["A", "a", "B", "b", "both"],
            default="both",
            help="Target key type to recover (default: both; runs A then B)",
        )
        parser.add_argument(
            "--target-raw",
            type=lambda x: int(x, 0),
            default=None,
            metavar="<byte>",
            help="Deprecated compatibility option; PN532Killer V1.0 uses 0x60/0x61 target type in the native request.",
        )
        parser.add_argument(
            "--start-sector",
            type=int,
            default=None,
            help="Start sector for multi-sector attack (overrides --target-block)",
        )
        parser.add_argument(
            "--end-sector",
            type=int,
            default=None,
            help="End sector for multi-sector attack",
        )
        parser.add_argument(
            "--nonce-count",
            type=int,
            default=2500,
            metavar="<n>",
            help="Number of PM3 hardnested records to collect (default: 2500; min recommended: 1500)",
        )
        parser.add_argument(
            "--collect-retries",
            type=int,
            default=2,
            metavar="<n>",
            help="Retry collection this many times per raw variant when firmware returns an error (default: 2)",
        )
        parser.add_argument(
            "--firmware-native",
            action="store_true",
            help="Deprecated compatibility flag; PN532Killer already uses firmware-native collection by default.",
        )
        parser.add_argument(
            "--host-side",
            action="store_true",
            help="Use host-side CIU/libnfc-style collection instead of the PN532Killer firmware-native fast protocol.",
        )
        parser.add_argument(
            "--output",
            dest="output_path",
            metavar="<file>",
            default=None,
            help="Save nonces.bin to this path (default: hardnested_nonces.bin in cwd)",
        )
        parser.add_argument(
            "--pm3-client-dir",
            metavar="<dir>",
            default=None,
            help="Export the best 1-4 nonce variants to this Proxmark3 client dir as nonces.bin + manifest.",
        )
        parser.add_argument(
            "--pm3-nonces-bin",
            metavar="<file>",
            default=None,
            help="Export the selected PM3-compatible nonces.bin directly to this file path.",
        )
        parser.add_argument(
            "-r",
            "--recover-file",
            metavar="<file>",
            default=None,
            help="Read an existing PM3 nonces.bin and recover the key with the built-in hardnested solver.",
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=8,
            metavar="<n>",
            help="Host-side collector probe batch size for progress updates (default: 8).",
        )
        parser.add_argument(
            "--field-off-ms",
            type=int,
            default=6,
            metavar="<ms>",
            help="Host-side collector RF field-off delay before each probe (default: 6).",
        )
        parser.add_argument(
            "--field-settle-ms",
            type=int,
            default=6,
            metavar="<ms>",
            help="Host-side collector RF field settle delay before each probe (default: 6).",
        )
        parser.add_argument(
            "--no-solve",
            action="store_true",
            help="Only collect nonces and export file, skip solver",
        )
        parser.add_argument(
            "--stop-on-fail",
            action="store_true",
            help="Stop immediately when one target key fails",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if getattr(args, "recover_file", None):
            return True
        return super().before_exec(args)

    def on_exec(self, args: argparse.Namespace):
        if getattr(args, "recover_file", None):
            self._recover_pm3_nonces(args)
            return

        if not args.known_key:
            raise ArgsParserError("--known-key is required unless using -r/--recover-file")
        if args.known_block is None:
            raise ArgsParserError("--known-block is required unless using -r/--recover-file")

        native_supported = supports_native_hardnested(self.device_com)

        if not native_supported:
            print(
                f"{CY}{self.device_com.get_device_name()} firmware has no native Hardnested collector; using host-side collection.{C0}"
            )
            return self._run_host_side_hardnested(args)

        if getattr(args, "host_side", False):
            return self._run_host_side_hardnested(args)

        # ---- PN532Killer firmware-native hardnested path ----
        known_key = _normalize_key_hex(args.known_key)
        if known_key is None:
            raise ArgsParserError("--known-key must be exactly 12 hex characters")

        known_kt = MfcKeyType.A if args.known_key_type.upper() == "A" else MfcKeyType.B
        known_block: int = args.known_block

        # Build target list
        target_kts: list[MfcKeyType]
        if not args.target_key_type or args.target_key_type.lower() == "both":
            target_kts = [MfcKeyType.A, MfcKeyType.B]
        else:
            target_kts = [MfcKeyType.A if args.target_key_type.upper() == "A" else MfcKeyType.B]

        # Build target block list
        if args.start_sector is not None:
            end_sector = args.end_sector if args.end_sector is not None else args.start_sector
            target_blocks = [
                _trailer_block_for_sector(s)
                for s in range(args.start_sector, end_sector + 1)
            ]
        elif args.target_block is not None:
            target_blocks = [args.target_block]
        else:
            # Default: trailer of the sector adjacent to known_block's sector
            known_sector = _sector_from_block(known_block)
            default_sector = max(0, known_sector - 1) if known_sector > 0 else known_sector + 1
            target_blocks = [_trailer_block_for_sector(default_sector)]

        tables_dir = _hardnested_tables_dir()
        nonce_count: int = args.nonce_count
        collect_retries = max(0, int(args.collect_retries))
        output_base = Path(args.output_path) if args.output_path else Path("hardnested_nonces.bin")
        show_debug = pn532_com.DEBUG

        recovered: dict[str, Union[bytes, None]] = {}  # "blk_A" / "blk_B" → key bytes
        direct_targets = 0
        total_targets = max(1, len(target_blocks) * len(target_kts))
        target_index = 0
        failed_targets = 0
        saved_targets = 0
        run_started = time.perf_counter()
        index_width = len(str(total_targets))
        block_width = max(2, max(len(str(block)) for block in target_blocks))

        if not show_debug:
            kt_names = "/".join("A" if kt == MfcKeyType.A else "B" for kt in target_kts)
            block_names = (
                f"{target_blocks[0]}"
                if len(target_blocks) == 1
                else ",".join(str(block) for block in target_blocks)
                if len(target_blocks) <= 4
                else f"{target_blocks[0]}..{target_blocks[-1]} ({len(target_blocks)} blocks)"
            )
            print(
                f"\n{CY}Hardnested · PN532Killer native{C0}\n"
                f"  Known: block {known_block} key{'A' if known_kt == MfcKeyType.A else 'B'} {known_key.hex().upper()}\n"
                f"  Targets: block {block_names} key{kt_names} · {nonce_count} records each"
            )

        for tgt_block in target_blocks:
            for tgt_kt in target_kts:
                target_index += 1
                kt_label = "A" if tgt_kt == MfcKeyType.A else "B"
                label = f"block {tgt_block} key{kt_label}"
                all_reports: list[dict] = []
                target_error: Optional[str] = None

                target_started = time.perf_counter()
                line_started = False

                def _begin_target_line():
                    nonlocal line_started
                    if show_debug or line_started:
                        return
                    print(
                        f"  [{target_index:>{index_width}}/{total_targets}] "
                        f"Block {tgt_block:>{block_width}} Key{kt_label} ... ",
                        end="",
                        flush=True,
                    )
                    line_started = True

                def _candidate_keys_for_target(key_type: MfcKeyType) -> list[bytes]:
                    target_sector = _sector_from_block(tgt_block)
                    known_sector = _sector_from_block(known_block)
                    kt_letter = "A" if key_type == MfcKeyType.A else "B"
                    candidates: list[bytes] = []

                    def _add_candidate(candidate: Union[bytes, None]):
                        if isinstance(candidate, bytes) and candidate not in candidates:
                            candidates.append(candidate)

                    if known_kt == key_type and known_sector == target_sector:
                        _add_candidate(known_key)
                    direct_key = recovered.get(f"{tgt_block}_{kt_letter}")
                    _add_candidate(direct_key)
                    for recovered_tag, recovered_key in recovered.items():
                        if not isinstance(recovered_key, bytes) or not recovered_tag.endswith(f"_{kt_letter}"):
                            continue
                        try:
                            recovered_block = int(recovered_tag.split("_", 1)[0])
                        except ValueError:
                            continue
                        if _sector_from_block(recovered_block) == target_sector:
                            _add_candidate(recovered_key)
                    if known_kt == key_type:
                        _add_candidate(known_key)
                    for recovered_tag, recovered_key in recovered.items():
                        if isinstance(recovered_key, bytes) and recovered_tag.endswith(f"_{kt_letter}"):
                            _add_candidate(recovered_key)
                    return candidates

                direct_done = False
                if not args.no_solve and is_trailer_block(tgt_block):
                    for known_target_key in _candidate_keys_for_target(tgt_kt):
                        _begin_target_line()
                        trailer_data = _try_auth_read_trailer(self.cmd, tgt_block, known_target_key, tgt_kt)
                        if trailer_data and len(trailer_data) >= 16:
                            recovered[f"{tgt_block}_{kt_label}"] = known_target_key
                            direct_targets += 1
                            elapsed = max(time.perf_counter() - target_started, 0.001)
                            if show_debug:
                                print(
                                    f"\n{CY}Hardnested {label} · PN532Killer native{C0}\n"
                                    f"  Key{kt_label}: {CG}{known_target_key.hex().upper()}{C0} "
                                    f"verified by direct trailer auth ({_format_duration(elapsed)})"
                                )
                            else:
                                print(f"{CG}FOUND{C0} {known_target_key.hex().upper()} {_format_duration(elapsed)}")
                            direct_done = True
                            break
                        if show_debug:
                            print(f"  Candidate Key{kt_label} {known_target_key.hex().upper()} did not authenticate target trailer.")
                    if direct_done:
                        continue
                    if show_debug:
                        print(f"  No direct Key{kt_label} candidate authenticated target trailer; falling back to hardnested.")

                if tgt_kt == MfcKeyType.B and not args.no_solve and is_trailer_block(tgt_block):
                    for known_key_a in _candidate_keys_for_target(MfcKeyType.A):
                        _begin_target_line()
                        trailer_data = _try_auth_read_trailer(self.cmd, tgt_block, known_key_a, MfcKeyType.A)
                        if trailer_data and len(trailer_data) >= 16:
                            derived_key_b = trailer_data[10:16]
                            if derived_key_b != b"\x00" * 6:
                                recovered[f"{tgt_block}_B"] = derived_key_b
                                direct_targets += 1
                                elapsed = max(time.perf_counter() - target_started, 0.001)
                                if show_debug:
                                    print(
                                        f"\n{CY}Hardnested {label} · PN532Killer native{C0}\n"
                                        f"  KeyB: {CG}{derived_key_b.hex().upper()}{C0} "
                                        f"read from trailer with KeyA {known_key_a.hex().upper()} "
                                        f"({_format_duration(elapsed)})"
                                    )
                                else:
                                    print(f"{CG}FOUND{C0} {derived_key_b.hex().upper()} {_format_duration(elapsed)}")
                                direct_done = True
                                break
                        if show_debug:
                            print(f"  KeyB not readable with KeyA candidate {known_key_a.hex().upper()}.")
                    if direct_done:
                        continue
                    if show_debug:
                        print(f"  KeyB not readable from trailer; falling back to hardnested.")

                raw_candidates = [0]
                if args.target_raw is not None:
                    print(
                        f"{CY}  Note: --target-raw is ignored by PN532Killer firmware-native "
                        f"hardnested protocol V1.0.{C0}"
                    )

                solved_this_target = False
                for target_raw in raw_candidates:
                    if show_debug:
                        print(
                            f"\n{CY}Hardnested {label} · PN532Killer native{C0}\n"
                            f"  Known: block {known_block} key{'A' if known_kt == MfcKeyType.A else 'B'} "
                            f"{known_key.hex().upper()}\n"
                            f"  Target: {nonce_count} records"
                        )
                    else:
                        _begin_target_line()

                    collected = 0
                    collect_started = time.perf_counter()
                    retry_count = 0
                    partial_reads = 0
                    progress_drawn = False
                    last_progress_print = 0.0

                    def _progress(n, total):
                        nonlocal collected, progress_drawn, last_progress_print
                        collected = min(nonce_count, len(nonces) + n)
                        now = time.perf_counter()
                        if collected < nonce_count and now - last_progress_print < 0.1:
                            return
                        last_progress_print = now
                        label = f"[{target_index}/{total_targets}] blk{tgt_block} {kt_label} "
                        print(
                            _render_hardnested_progress(
                                collected, nonce_count, collect_started, prefix=label
                            ),
                            end="",
                            flush=True,
                        )
                        progress_drawn = True

                    def _finish_progress_line():
                        nonlocal progress_drawn
                        if progress_drawn:
                            print()
                            progress_drawn = False

                    result = None
                    uid_bytes = None
                    nonces = []
                    err = None
                    short_reads = 0
                    max_short_reads = max(2, collect_retries + 1)

                    while len(nonces) < nonce_count:
                        remaining_before = nonce_count - len(nonces)
                        if nonces:
                            requested_now = min(0xFFFF, max(2, remaining_before + 1))
                        else:
                            requested_now = remaining_before
                        batch_nonces = []
                        err = None

                        for attempt in range(collect_retries + 1):
                            result = None
                            batch_nonces = []
                            err = None
                            result = self.cmd.mf1_hardnested_collect_killer(
                                known_key=known_key,
                                known_block=known_block,
                                known_key_type=known_kt,
                                target_block=tgt_block,
                                target_key_type=tgt_kt,
                                target_kt_raw_override=None,
                                nonce_count=requested_now,
                                progress_cb=_progress if not show_debug else None,
                                layout="v2-at-nt",
                            )

                            if result is None:
                                err = "no response from firmware"
                            else:
                                uid_part, rsp_blk_part, rsp_kt_raw_part, batch_nonces, err = result
                                if uid_part is not None:
                                    if uid_bytes is not None and uid_part != uid_bytes:
                                        err = f"UID mismatch between batches: {uid_part.hex()} != {uid_bytes.hex()}"
                                    else:
                                        uid_bytes = uid_part
                                if rsp_blk_part != known_block:
                                    err = f"Known block mismatch: {rsp_blk_part} != {known_block}"
                                if rsp_kt_raw_part != (0 if known_kt == MfcKeyType.A else 1):
                                    err = f"Known key type mismatch: {rsp_kt_raw_part} != {0 if known_kt == MfcKeyType.A else 1}"

                            if not err:
                                break

                            if attempt < collect_retries:
                                retry_count += 1
                                if show_debug:
                                    print(f"{CY}  Retry {attempt + 1}/{collect_retries}: {err}{C0}")
                            else:
                                if show_debug:
                                    print(f"{CR}  Collection error: {err}{C0}")

                        if err:
                            break

                        if batch_nonces:
                            nonces.extend(batch_nonces)
                            if len(nonces) > nonce_count:
                                nonces = nonces[:nonce_count]
                            short_reads = 0

                        if len(nonces) >= nonce_count:
                            break

                        if not batch_nonces:
                            err = (
                                f"firmware returned 0 records while {nonce_count - len(nonces)} "
                                f"more were requested"
                            )
                            if show_debug:
                                print(f"{CR}  Collection error: {err}{C0}")
                            break

                        short_reads += 1
                        partial_reads += 1
                        remaining = nonce_count - len(nonces)
                        if show_debug:
                            print(f"{CY}  Partial read: {len(nonces)}/{nonce_count} records, requesting {remaining} more.{C0}")
                        if short_reads >= max_short_reads:
                            err = (
                                f"firmware stopped early after {len(nonces)} / {nonce_count} records"
                            )
                            if show_debug:
                                print(f"{CR}  Collection error: {err}{C0}")
                            break

                    _finish_progress_line()
                    if err:
                        target_error = err
                        break

                    collect_elapsed = max(time.perf_counter() - collect_started, 0.001)
                    if show_debug:
                        print(
                            f"  Collection: {CG}{len(nonces)}/{nonce_count} records{C0} "
                            f"in {_format_duration(collect_elapsed)}"
                        )
                        print(
                            f"  Debug: rate={len(nonces) / collect_elapsed:.1f} rec/s, "
                            f"retries={retry_count}, partial={partial_reads}"
                        )

                    if len(nonces) < 200:
                        target_error = f"only {len(nonces)} records"
                        if show_debug:
                            print(
                                f"{CR}  Too few nonces ({len(nonces)}); hardnested requires >=200 (recommend >=1500).{C0}"
                            )
                        break

                    # Determine output path for this target/raw variant
                    if len(target_blocks) > 1 or len(target_kts) > 1 or len(raw_candidates) > 1:
                        out_path = output_base.with_stem(
                            f"{output_base.stem}_blk{tgt_block}_key{kt_label}_raw{target_raw:02X}"
                        )
                    else:
                        out_path = output_base

                    # A capture needs a real UID; never export a fabricated fallback.
                    if isinstance(uid_bytes, str):
                        uid_bytes = bytes.fromhex(uid_bytes)
                    if uid_bytes is None or len(uid_bytes) < 4:
                        uid_bytes = _safe_scan_uid(self.cmd)
                    if uid_bytes is None or len(uid_bytes) < 4:
                        target_error = "card UID unavailable after collection"
                        break

                    _write_hardnested_nonces_bin(
                        out_path,
                        uid_bytes[:4],
                        tgt_block,
                        0 if tgt_kt == MfcKeyType.A else 1,
                        nonces,
                    )

                    raw_records = _hardnested_records_from_file(out_path)
                    raw_local_sum, raw_pool_count, raw_nt1_entries, raw_nt2_entries = _hardnested_first_byte_sum(raw_records)
                    if show_debug:
                        print(
                            f"  Capture: {out_path} "
                            f"({len(raw_records)} records, pool={raw_pool_count}/256, sum={raw_local_sum})"
                        )
                    all_reports.append({
                        "tag": f"raw{target_raw:02X}",
                        "path": str(out_path),
                        "solver_sum": None,
                        "rc": "collected" if args.no_solve else None,
                        "local_sum": raw_local_sum,
                        "pool": raw_pool_count,
                        "recs": len(raw_records),
                        "nt1": raw_nt1_entries,
                        "nt2": raw_nt2_entries,
                        "key": None,
                    })

                    if args.no_solve:
                        total_elapsed = max(time.perf_counter() - target_started, 0.001)
                        saved_targets += 1
                        if not show_debug:
                            print(f"{CG}SAVED{C0} {len(nonces)} records {_format_duration(total_elapsed)}")
                        export_meta = {
                            "target_block": tgt_block,
                            "target_key_type": kt_label,
                            "known_block": known_block,
                            "known_key_type": "A" if known_kt == MfcKeyType.A else "B",
                            "known_key": known_key.hex().upper(),
                            "nonce_count": nonce_count,
                            "collector": "firmware-native",
                        }
                        if args.pm3_client_dir:
                            export_result = _export_hardnested_reports(Path(args.pm3_client_dir), all_reports, export_meta)
                            if export_result is not None:
                                best_report, manifest_path = export_result
                                if show_debug:
                                    print(f"  Export: {Path(args.pm3_client_dir) / 'nonces.bin'} (manifest: {manifest_path})")
                                else:
                                    print(f"  Export: {Path(args.pm3_client_dir) / 'nonces.bin'}")
                        if args.pm3_nonces_bin:
                            export_result = _export_hardnested_nonces_file(Path(args.pm3_nonces_bin), all_reports, export_meta)
                            if export_result is not None:
                                best_report, manifest_path = export_result
                                if show_debug:
                                    print(f"  Export: {Path(args.pm3_nonces_bin)} (manifest: {manifest_path})")
                                else:
                                    print(f"  Export: {Path(args.pm3_nonces_bin)}")
                        continue

                    # Build low-risk variants that keep global order while nudging parity consistency.
                    variant_paths: list[tuple[str, Path]] = [(f"raw{target_raw:02X}", out_path)]
                    variant_notes: list[str] = []

                    reordered_nt2, moved_nt2 = _hardnested_majority_reorder_nonces(nonces, use_nt2=True)
                    if moved_nt2 > 0:
                        reordered_nt2_path = out_path.with_stem(f"{out_path.stem}_majority_nt2")
                        _write_hardnested_nonces_bin(
                            reordered_nt2_path,
                            uid_bytes[:4],
                            tgt_block,
                            0 if tgt_kt == MfcKeyType.A else 1,
                            reordered_nt2,
                        )
                        variant_paths.append((f"raw{target_raw:02X}+majority_nt2", reordered_nt2_path))
                        variant_notes.append(f"majority_nt2 moved {moved_nt2}")

                    reordered_nt1, moved_nt1 = _hardnested_majority_reorder_nonces(nonces, use_nt2=False)
                    if moved_nt1 > 0:
                        reordered_nt1_path = out_path.with_stem(f"{out_path.stem}_majority_nt1")
                        _write_hardnested_nonces_bin(
                            reordered_nt1_path,
                            uid_bytes[:4],
                            tgt_block,
                            0 if tgt_kt == MfcKeyType.A else 1,
                            reordered_nt1,
                        )
                        variant_paths.append((f"raw{target_raw:02X}+majority_nt1", reordered_nt1_path))
                        variant_notes.append(f"majority_nt1 moved {moved_nt1}")

                    strict_nt2, dropped_groups, dropped_records = _hardnested_filter_by_majority_confidence(
                        nonces,
                        min_ratio=0.60,
                        use_nt2=True,
                    )
                    if dropped_records > 0 and len(strict_nt2) >= 200:
                        strict_nt2_path = out_path.with_stem(f"{out_path.stem}_strict60_nt2")
                        _write_hardnested_nonces_bin(
                            strict_nt2_path,
                            uid_bytes[:4],
                            tgt_block,
                            0 if tgt_kt == MfcKeyType.A else 1,
                            strict_nt2,
                        )
                        variant_paths.append((f"raw{target_raw:02X}+strict60_nt2", strict_nt2_path))
                        variant_notes.append(f"strict60_nt2 dropped {dropped_records}")

                    canonical_variants = _hardnested_build_canonical_variants(nonces, max_targets=2)
                    for canon_tag, canon_nonces, flips, cur_sum, tgt_sum in canonical_variants:
                        if len(canon_nonces) < 200:
                            continue
                        canon_path = out_path.with_stem(f"{out_path.stem}_{canon_tag}")
                        _write_hardnested_nonces_bin(
                            canon_path,
                            uid_bytes[:4],
                            tgt_block,
                            0 if tgt_kt == MfcKeyType.A else 1,
                            canon_nonces,
                        )
                        variant_paths.append((f"raw{target_raw:02X}+{canon_tag}", canon_path))
                        variant_notes.append(f"{canon_tag} {cur_sum}->{tgt_sum}, flips {flips}")

                    if len(variant_paths) > 1:
                        if show_debug:
                            print(f"  Solver: testing {len(variant_paths)} variants ({'; '.join(variant_notes[:2])}{'...' if len(variant_notes) > 2 else ''})")
                    else:
                        if show_debug:
                            print("  Solving...")
                    solver_started = time.perf_counter()
                    key_hex, reports = _run_hardnested_solver(
                        out_path,
                        tables_dir,
                        variants=variant_paths,
                        verbose=False,
                        max_attempts=getattr(args, "solver_max_attempts", None),
                        attempt_timeout=getattr(args, "solver_attempt_timeout", 300),
                    )
                    solver_elapsed = max(time.perf_counter() - solver_started, 0.001)
                    all_reports = reports
                    if key_hex:
                        key_bytes = bytes.fromhex(key_hex)
                        recovered[f"{tgt_block}_{kt_label}"] = key_bytes
                        solved_report = next((r for r in reports if r.get("key") == key_hex), None)
                        solved_tag = solved_report.get("tag") if solved_report else "unknown"
                        solved_sum = solved_report.get("local_sum") if solved_report else raw_local_sum
                        total_elapsed = max(time.perf_counter() - target_started, 0.001)
                        if show_debug:
                            print(
                                f"  Solver: {CG}KEY {key_hex}{C0} "
                                f"({solved_tag}, sum={solved_sum}, {_format_duration(solver_elapsed)})"
                            )
                        if show_debug:
                            print(
                                f"  Result: {CG}Block {tgt_block} Key{kt_label} = {key_hex}{C0} "
                                f"(total {_format_duration(total_elapsed)})"
                            )
                        else:
                            print(f"{CY}CANDIDATE (authentication pending){C0} {key_hex} {_format_duration(total_elapsed)}")
                        solved_this_target = True
                        break

                    if show_debug:
                        print(f"{CY}  Solver: no key found in {_format_duration(solver_elapsed)}{C0}")

                if args.no_solve:
                    if target_error:
                        failed_targets += 1
                        if not show_debug:
                            print(f"{CR}FAIL{C0} {target_error}")
                        if args.stop_on_fail:
                            return
                    continue

                if args.pm3_client_dir and all_reports:
                    export_meta = {
                        "target_block": tgt_block,
                        "target_key_type": kt_label,
                        "known_block": known_block,
                        "known_key_type": "A" if known_kt == MfcKeyType.A else "B",
                        "known_key": known_key.hex().upper(),
                        "nonce_count": nonce_count,
                    }
                    export_result = _export_hardnested_reports(Path(args.pm3_client_dir), all_reports, export_meta)
                    if export_result is not None:
                        best_report, manifest_path = export_result
                        if show_debug:
                            print(
                                f"  Export: {Path(args.pm3_client_dir) / 'nonces.bin'} "
                                f"({best_report.get('tag')}, manifest: {manifest_path})"
                            )
                        else:
                            print(f"  Export: {Path(args.pm3_client_dir) / 'nonces.bin'}")

                if args.pm3_nonces_bin and all_reports:
                    export_meta = {
                        "target_block": tgt_block,
                        "target_key_type": kt_label,
                        "known_block": known_block,
                        "known_key_type": "A" if known_kt == MfcKeyType.A else "B",
                        "known_key": known_key.hex().upper(),
                        "nonce_count": nonce_count,
                    }
                    export_result = _export_hardnested_nonces_file(Path(args.pm3_nonces_bin), all_reports, export_meta)
                    if export_result is not None:
                        best_report, manifest_path = export_result
                        if show_debug:
                            print(
                                f"  Export: {Path(args.pm3_nonces_bin)} "
                                f"({best_report.get('tag')}, manifest: {manifest_path})"
                            )
                        else:
                            print(f"  Export: {Path(args.pm3_nonces_bin)}")

                if not solved_this_target:
                    failed_targets += 1
                    if not show_debug:
                        print(f"{CR}FAIL{C0} {target_error or 'no key'}")
                    else:
                        print(
                            f"{CR}  Solver did not find the key for {label}. "
                            f"Try more nonces (--nonce-count 6000) or re-collect.{C0}"
                        )
                    if args.stop_on_fail:
                        return

        total_elapsed = max(time.perf_counter() - run_started, 0.001)
        if show_debug:
            if recovered:
                print(f"\n{CG}Recovered keys{C0}")
                for tag, key in recovered.items():
                    parts = tag.split("_")
                    print(f"  Block {parts[0]} Key{parts[1]}: {key.hex().upper()}")
        else:
            if args.no_solve:
                print(
                    f"\n{CG}Done:{C0} {saved_targets}/{total_targets} captures saved "
                    f"in {_format_duration(total_elapsed)}"
                    + (f" ({failed_targets} failed)" if failed_targets else "")
                )
            else:
                print(
                    f"\n{CG}Done:{C0} {len(recovered)}/{total_targets} candidate keys found (target authentication required) "
                    f"in {_format_duration(total_elapsed)}"
                    + (f" ({direct_targets} direct)" if direct_targets else "")
                    + (f" ({failed_targets} failed)" if failed_targets else "")
                )
        return recovered

    def _run_host_side_hardnested(self, args: argparse.Namespace):
        known_key = _normalize_key_hex(args.known_key)
        if known_key is None:
            raise ArgsParserError("--known-key must be exactly 12 hex characters")

        known_kt_label = args.known_key_type.upper()
        known_block: int = args.known_block

        if args.target_key_type.lower() == "both":
            target_kt_labels = ["A", "B"]
        else:
            target_kt_labels = [args.target_key_type.upper()]

        if args.start_sector is not None:
            end_sector = args.end_sector if args.end_sector is not None else args.start_sector
            target_blocks = [
                _trailer_block_for_sector(s)
                for s in range(args.start_sector, end_sector + 1)
            ]
        elif args.target_block is not None:
            target_blocks = [args.target_block]
        else:
            known_sector = _sector_from_block(known_block)
            default_sector = max(0, known_sector - 1) if known_sector > 0 else known_sector + 1
            target_blocks = [_trailer_block_for_sector(default_sector)]

        port = getattr(self.device_com, "port_string", None)
        if not port:
            print(f"{CR}Cannot determine current PN532 port for host-side collection.{C0}")
            return

        tables_dir = _hardnested_tables_dir()
        output_base = Path(args.output_path) if args.output_path else Path("hardnested_nonces.bin")
        collector_command = hardnested_collector_command()
        collector = Path(collector_command[-1])
        if not collector.is_file():
            print(f"{CR}Missing host-side collector: {collector}{C0}")
            return
        recovered: dict[str, bytes] = {}
        direct_targets = 0

        for tgt_block in target_blocks:
            for target_kt_label in target_kt_labels:
                label = f"block {tgt_block} key{target_kt_label}"
                if len(target_blocks) > 1 or len(target_kt_labels) > 1:
                    out_path = output_base.with_stem(
                        f"{output_base.stem}_blk{tgt_block}_key{target_kt_label}"
                    )
                else:
                    out_path = output_base

                def _candidate_host_keys(key_label: str) -> list[bytes]:
                    target_sector = _sector_from_block(tgt_block)
                    candidates: list[bytes] = []

                    def _add_candidate(candidate: Union[bytes, None]):
                        if isinstance(candidate, bytes) and candidate not in candidates:
                            candidates.append(candidate)

                    if known_kt_label == key_label and _sector_from_block(known_block) == target_sector:
                        _add_candidate(known_key)
                    _add_candidate(recovered.get(f"{tgt_block}_{key_label}"))
                    for recovered_tag, recovered_key in recovered.items():
                        if not isinstance(recovered_key, bytes) or not recovered_tag.endswith(f"_{key_label}"):
                            continue
                        try:
                            recovered_block = int(recovered_tag.split("_", 1)[0])
                        except ValueError:
                            continue
                        if _sector_from_block(recovered_block) == target_sector:
                            _add_candidate(recovered_key)
                    if known_kt_label == key_label:
                        _add_candidate(known_key)
                    for recovered_tag, recovered_key in recovered.items():
                        if isinstance(recovered_key, bytes) and recovered_tag.endswith(f"_{key_label}"):
                            _add_candidate(recovered_key)
                    return candidates

                direct_done = False
                if not args.no_solve and is_trailer_block(tgt_block):
                    target_type = MfcKeyType.A if target_kt_label == "A" else MfcKeyType.B
                    for known_target_key in _candidate_host_keys(target_kt_label):
                        started = time.perf_counter()
                        trailer_data = _try_auth_read_trailer(self.cmd, tgt_block, known_target_key, target_type)
                        if trailer_data and len(trailer_data) >= 16:
                            recovered[f"{tgt_block}_{target_kt_label}"] = known_target_key
                            direct_targets += 1
                            print(
                                f"{CG}  Key found: {known_target_key.hex().upper()}  "
                                f"({label}, direct auth, {_format_duration(time.perf_counter() - started)}){C0}"
                            )
                            direct_done = True
                            break
                    if direct_done:
                        continue

                if target_kt_label == "B" and not args.no_solve and is_trailer_block(tgt_block):
                    for known_key_a in _candidate_host_keys("A"):
                        started = time.perf_counter()
                        trailer_data = _try_auth_read_trailer(self.cmd, tgt_block, known_key_a, MfcKeyType.A)
                        if trailer_data and len(trailer_data) >= 16:
                            derived_key_b = trailer_data[10:16]
                            if derived_key_b != b"\x00" * 6:
                                recovered[f"{tgt_block}_B"] = derived_key_b
                                direct_targets += 1
                                print(
                                    f"{CG}  Key found: {derived_key_b.hex().upper()}  "
                                    f"({label}, read from trailer, {_format_duration(time.perf_counter() - started)}){C0}"
                                )
                                direct_done = True
                                break
                    if direct_done:
                        continue

                print(
                    f"\n{CY}[hardnested] Host-side PN532 collection for {label} "
                    f"(known: block {known_block} key{known_kt_label} {known_key.hex().upper()})...{C0}"
                )

                # hardnested_collect.py writes PM3 records; each record carries two
                # encrypted tag nonces.  Keep --nonce-count as PM3 record/pair count,
                # matching the firmware-native path.
                collector_nonce_count = max(2, int(args.nonce_count))

                was_open = self.device_com.isOpen()
                if was_open:
                    self.device_com.close()
                    time.sleep(0.2)

                cmd = [
                    *collector_command,
                    str(port),
                    known_key.hex().upper(),
                    str(known_block),
                    known_kt_label,
                    str(tgt_block),
                    target_kt_label,
                    str(collector_nonce_count),
                    str(out_path),
                    "--batch-size",
                    str(max(1, int(args.batch_size))),
                    "--field-off-ms",
                    str(max(0, int(args.field_off_ms))),
                    "--field-settle-ms",
                    str(max(0, int(args.field_settle_ms))),
                ]
                try:
                    if getattr(sys.stdout, "autopwn_compact", False):
                        # Forward child progress through the compact output filter.
                        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                                text=True, bufsize=1)
                        try:
                            for line in proc.stdout:
                                print(line, end="", flush=True)
                            proc.wait()
                        finally:
                            proc.stdout.close()
                            if proc.poll() is None:
                                proc.terminate()
                                proc.wait()
                    else:
                        proc = subprocess.run(cmd, text=True, check=False)
                finally:
                    try:
                        self.device_com.open(port)
                    except Exception as exc:
                        print(f"{CY}  Warning: failed to reopen PN532 device after collection: {exc}{C0}")

                if proc.returncode != 0:
                    print(f"{CR}  Host-side collection failed for {label} (rc={proc.returncode}).{C0}")
                    if args.stop_on_fail:
                        return
                    continue

                if not out_path.is_file():
                    print(f"{CR}  Host-side collector did not create {out_path}.{C0}")
                    if args.stop_on_fail:
                        return
                    continue

                records = _hardnested_records_from_file(out_path)
                local_sum, pool_count, nt1_entries, nt2_entries = _hardnested_first_byte_sum(records)
                print(
                    f"  Nonces saved → {out_path} "
                    f"(records={len(records)}, local_sum={local_sum}, pool={pool_count}, "
                    f"nt1={nt1_entries}, nt2={nt2_entries})"
                )

                reports: list[dict] = [{
                    "tag": "host-side",
                    "path": str(out_path),
                    "solver_sum": None,
                    "rc": "collected" if args.no_solve else None,
                    "local_sum": local_sum,
                    "pool": pool_count,
                    "recs": len(records),
                    "nt1": nt1_entries,
                    "nt2": nt2_entries,
                    "key": None,
                }]

                if args.no_solve:
                    export_meta = {
                        "target_block": tgt_block,
                        "target_key_type": target_kt_label,
                        "known_block": known_block,
                        "known_key_type": known_kt_label,
                        "known_key": known_key.hex().upper(),
                        "nonce_count": int(args.nonce_count),
                        "collector": "host-side",
                    }
                    if args.pm3_client_dir:
                        export_result = _export_hardnested_reports(Path(args.pm3_client_dir), reports, export_meta)
                        if export_result is not None:
                            best_report, manifest_path = export_result
                            print(f"  Exported nonces.bin → {Path(args.pm3_client_dir) / 'nonces.bin'}")
                            print(f"  Export manifest → {manifest_path}")
                    if args.pm3_nonces_bin:
                        export_result = _export_hardnested_nonces_file(Path(args.pm3_nonces_bin), reports, export_meta)
                        if export_result is not None:
                            best_report, manifest_path = export_result
                            print(f"  Exported nonces.bin → {Path(args.pm3_nonces_bin)}")
                            print(f"  Export manifest → {manifest_path}")
                    continue

                print("  Running hardnested solver...")
                key_hex, solver_reports = _run_hardnested_solver(out_path, tables_dir, variants=[("host-side", out_path)])
                reports = solver_reports or reports
                if key_hex:
                    key_bytes = bytes.fromhex(key_hex)
                    recovered[f"{tgt_block}_{target_kt_label}"] = key_bytes
                    print(f"{CG}  Key found: {key_hex}  ({label}){C0}")
                else:
                    print(f"{CR}  Solver did not find the key for {label}.{C0}")

                if args.pm3_client_dir and reports:
                    export_meta = {
                        "target_block": tgt_block,
                        "target_key_type": target_kt_label,
                        "known_block": known_block,
                        "known_key_type": known_kt_label,
                        "known_key": known_key.hex().upper(),
                        "nonce_count": int(args.nonce_count),
                        "collector": "host-side",
                    }
                    export_result = _export_hardnested_reports(Path(args.pm3_client_dir), reports, export_meta)
                    if export_result is not None:
                        best_report, manifest_path = export_result
                        print(
                            f"  Exported best candidate → {Path(args.pm3_client_dir) / 'nonces.bin'} "
                            f"(tag={best_report.get('tag')}, rc={best_report.get('rc')}, "
                            f"local_sum={best_report.get('local_sum')})"
                        )
                        print(f"  Export manifest → {manifest_path}")

                if args.pm3_nonces_bin and reports:
                    export_meta = {
                        "target_block": tgt_block,
                        "target_key_type": target_kt_label,
                        "known_block": known_block,
                        "known_key_type": known_kt_label,
                        "known_key": known_key.hex().upper(),
                        "nonce_count": int(args.nonce_count),
                        "collector": "host-side",
                    }
                    export_result = _export_hardnested_nonces_file(Path(args.pm3_nonces_bin), reports, export_meta)
                    if export_result is not None:
                        best_report, manifest_path = export_result
                        print(
                            f"  Exported nonces.bin → {Path(args.pm3_nonces_bin)} "
                            f"(tag={best_report.get('tag')}, rc={best_report.get('rc')}, "
                            f"local_sum={best_report.get('local_sum')})"
                        )
                        print(f"  Export manifest → {manifest_path}")

                if key_hex is None and args.stop_on_fail:
                    return recovered

        if recovered:
            print(f"\n{CG}--- Recovered keys ---{C0}")
            for tag, key in recovered.items():
                parts = tag.split("_")
                print(f"  Block {parts[0]} Key{parts[1]}: {key.hex().upper()}")
            if direct_targets:
                print(f"  ({direct_targets} key(s) read directly from trailer)")
        return recovered

    def _recover_pm3_nonces(self, args: argparse.Namespace):
        nonces_path = Path(args.recover_file)
        if not nonces_path.is_file():
            print(f"{CR}PM3 nonces.bin not found: {nonces_path}{C0}")
            return

        raw = nonces_path.read_bytes()
        if len(raw) < 6 or (len(raw) - 6) % 9 != 0:
            print(f"{CR}Invalid PM3 hardnested nonces.bin size: {len(raw)} bytes{C0}")
            return

        uid, target_block, target_key_type = struct.unpack(">IBB", raw[:6])
        records = _hardnested_records_from_file(nonces_path)
        local_sum, pool_count, nt1_entries, nt2_entries = _hardnested_first_byte_sum(records)
        kt_label = "A" if target_key_type == 0 else "B"
        print(
            f"[hardnested] nonces.bin: {nonces_path} uid={uid:08X} "
            f"target=block {target_block} key{kt_label} records={len(records)} nonces={len(records) * 2}"
        )
        print(
            f"[hardnested] local First_Byte_Sum={local_sum} pool={pool_count}/256 "
            f"nt1={nt1_entries} nt2={nt2_entries}"
        )
        key_hex, _reports = _run_hardnested_solver(
            nonces_path,
            _hardnested_tables_dir(),
            variants=[("pm3", nonces_path)],
        )
        if key_hex:
            print(f"{CG}KEY: {key_hex}  (block {target_block} key{kt_label}){C0}")
        else:
            print(f"{CR}No key recovered from {nonces_path}.{C0}")


@hf_mf.command("mfoc")
class HfMfMfoc(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Project-built mfoc-like key recovery + dump (no external mfoc binary)."
        parser.add_argument(
            "-k",
            metavar="<file>",
            type=argparse.FileType("r"),
            required=False,
            help="Optional key dictionary file (one 12-hex key per line)",
        )
        parser.add_argument(
            "--key",
            action="append",
            default=[],
            metavar="<hex>",
            help="Add a known key (can be repeated)",
        )
        parser.add_argument(
            "--no-default-keys",
            action="store_true",
            help="Disable built-in default key dictionary",
        )
        parser.add_argument(
            "-O",
            "--output",
            dest="output_path",
            metavar="<file>",
            help="Save dump to binary file (.mfd/.bin)",
        )
        parser.add_argument(
            "--show-missing",
            action="store_true",
            help="Print unreadable blocks at the end",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        key_pool = _build_key_pool(args)
        if len(key_pool) == 0:
            raise ArgsParserError("No candidate keys available")

        scan = self.cmd.hf_14a_scan()
        if scan is None or len(scan) == 0:
            print("No tag found")
            return

        uid = scan[0]["uid"]
        sak = int.from_bytes(scan[0]["sak"], "big")
        sector_count = _sector_count_from_sak(sak)
        if sector_count == 0:
            print(f"{CR}Not a supported MIFARE Classic card (SAK=0x{sak:02X}).{C0}")
            return
        block_count = _block_count_from_sector_count(sector_count)

        print(f"UID: {uid.hex().upper()} | sectors: {sector_count} | blocks: {block_count}")
        print(f"Candidate keys: {len(key_pool)}")

        sector_keys = _discover_sector_keys(
            self.cmd,
            key_pool,
            0,
            sector_count - 1,
            uid=uid,
            print_progress=True,
        )
        print("\nDumping card blocks:")
        dump_blocks, missing_blocks = _dump_with_sector_keys(
            self.cmd,
            uid,
            block_count,
            sector_keys,
            key_pool,
        )

        if args.output_path:
            out_path = Path(args.output_path).expanduser()
            with open(out_path, "wb") as f:
                f.write(_dump_export_bytes(dump_blocks, sector_keys, block_count))
            print(f"{CG}Dump saved to {out_path}{C0}")

        if missing_blocks:
            print(f"{CY}Unreadable blocks: {len(missing_blocks)}/{block_count}{C0}")
            if args.show_missing:
                print("Missing block indexes:", ", ".join(str(i) for i in missing_blocks))
        else:
            print(f"{CG}All blocks read successfully.{C0}")


@hf_mf.command("nestedattack")
class HfMfNestedattack(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Run static-nested attack recursively to recover multiple sector keys."
        parser.add_argument(
            "--known-key",
            required=True,
            metavar="<hex>",
            help="Known 6-byte key for a reference block",
        )
        parser.add_argument(
            "--known-block",
            required=True,
            type=int,
            metavar="<dec>",
            help="Reference block that uses --known-key",
        )
        parser.add_argument(
            "--known-key-type",
            choices=["A", "a", "B", "b"],
            default="A",
            help="Reference key type (default: A)",
        )
        parser.add_argument(
            "--target-key-type",
            choices=["A", "a", "B", "b", "both"],
            default="both",
            help="Key type to recover (default: both)",
        )
        parser.add_argument(
            "--start-sector",
            type=int,
            default=0,
            help="Start sector for attack range",
        )
        parser.add_argument(
            "--end-sector",
            type=int,
            default=None,
            help="End sector for attack range (default: card max)",
        )
        parser.add_argument(
            "--stop-on-fail",
            action="store_true",
            help="Stop immediately when one target key fails",
        )
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Print staticnested helper output",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        _run_nestedattack_impl(self, args)


@hf_mf.command("nested")
class HfMfNested(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Compat command: run built-in nestedattack flow (no external mfoc)."
        parser.add_argument("card", type=str, help="Card size flag (0/1/2/4 or 'o' for one-sector mode)")
        parser.add_argument("block", type=str, help="Known block index or '*' for auto search")
        parser.add_argument("key_type", type=str, choices=["A", "a", "B", "b"], help="Known key type")
        parser.add_argument("key", type=str, help="Known 6-byte key (12 hex chars)")
        parser.add_argument(
            "flags",
            nargs="?",
            default="",
            help="Optional flags: d (dump), t (emulator transfer unsupported), s/ss (slow)"
        )
        parser.add_argument(
            "--show-raw",
            action="store_true",
            help="Print staticnested helper output"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.block in ("*", "auto"):
            raise ArgsParserError("hf mf nested now requires a known block index; use hf mf mfoc for dictionary-based probing")
        try:
            known_block = int(args.block, 10)
        except ValueError as exc:
            raise ArgsParserError("block must be decimal") from exc

        compat_args = argparse.Namespace(
            known_key=args.key,
            known_block=known_block,
            known_key_type=args.key_type,
            target_key_type="both",
            start_sector=0,
            end_sector=None,
            stop_on_fail=("s" in (args.flags or "").lower()),
            show_raw=args.show_raw,
        )
        _run_nestedattack_impl(self, compat_args)

@hf_mf.command("wipe")
class HfMfWipe(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Wipe Mifare Classic card"
        parser.add_argument(
            "-k",
            metavar="<file>",
            type=argparse.FileType("r"),
            required=True,
            help="Mifare Key file",
        )
        return parser

    def sak_info(self, data_tag):
        int_sak = data_tag["sak"][0]
        if int_sak in type_id_SAK_dict:
            print(f"- Guessed type(s) from SAK: {type_id_SAK_dict[int_sak]}")

    def on_exec(self, args: argparse.Namespace):
        valid_keys = []
        with open(args.k.name, "r") as key_file:
            for line in key_file:
                mifare_key = line.strip()
                if re.match(r"^[a-fA-F0-9]{12}$", mifare_key):
                    valid_keys.append(mifare_key)

        if len(valid_keys) == 0:
            print("No valid keys found in the file.")
            return

        print(f"Total keys: {CR}{len(valid_keys)}{C0}")
        print(f"{CR}Warning: Wiping the card will erase all data on the card.{C0}")
        print(f"{CR}Warning: This operation is irreversible.{C0}")
        resp = self.cmd.hf_14a_scan()
        if resp == None:
            print("No tag found")
            return resp

        print(f"UID:  {resp[0]['uid'].hex().upper()}")
        print(f"ATQA: {resp[0]['atqa'].hex().upper()}")
        print(f"SAK:  {resp[0]['sak'].hex().upper()}")

        self.sak_info(resp[0])

        if resp[0]["sak"] in block_size_dict:
            block_size = block_size_dict[resp[0]["sak"]]
            print(f"Block size: {block_size} bytes")
            if self.cmd.isGen1a():
                print(f"{CR}Gen1A detected.{C0}")
                # no key required for Gen1A
                for block in range(64):
                    blockData = ""
                    if(block == 0):
                        if len(resp[0]["uid"]) == 7:
                            blockData = FactoryPreset.mf7bBlock0
                        else:
                            blockData = FactoryPreset.mf4bBlock0
                    elif(is_trailer_block(block)):
                        blockData = FactoryPreset.mfTrailerBlock
                    else:
                        blockData = "00" * 16
                    options = {
                        "activate_rf_field": 0,
                        "wait_response": 1,
                        "append_crc": 1,
                        "auto_select": 0,
                        "keep_rf_field": 1,
                        "check_response_crc": 0,
                    }
                    resp = self.cmd.hf14a_raw(
                        options=options,
                        resp_timeout_ms=1000,
                        data=[MifareCommand.MfWriteBlock, block],
                    )
                    options["keep_rf_field"] = 0
                    resp = self.cmd.hf14a_raw(
                        options=options,
                        resp_timeout_ms=1000,
                        data=blockData,
                    )
                    if resp.length > 0 and resp[0] == 0x00:
                        print(f"Write {blockData} to block {block}: {CG}Success{C0}")
                    else:
                        print(f"Write failed on block {block}")
            elif self.cmd.isGen4():
                print(f"{CR}Gen4 detected.{C0}")
            else:
                print(f"{CR}Try to wipe tag with keys from file{C0}")
                for block in range(block_size):
                    blockData = ""
                    if block == 0:
                        if len(resp[0]["uid"]) == 7:
                            blockData = FactoryPreset.mf7bBlock0
                        else:
                            blockData = FactoryPreset.mf4bBlock0
                    elif is_trailer_block(block):
                        blockData = FactoryPreset.mfTrailerBlock
                    else:
                        blockData = "00" * 16
                    for key in valid_keys:
                        resp = self.cmd.mf1_write_block(
                            resp[0]["uid"],
                            block,
                            bytes.fromhex(key),
                            bytes.fromhex(blockData),
                        )
                        if resp:
                            print(f"Write {blockData} to block {block} with key {key}")
                            valid_keys.insert(0, valid_keys.pop(valid_keys.index(key)))
                            break
                        else:
                            print(f"Auth Failed on block {block} with key {key}")
        else:
            print(f"{CR}Not MiFare Classic{C0}")

@hf_mf.command("restore")
class HfMfRestore(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "Restore Mifare Classic card from dump file"
        parser.add_argument(
            "-f",
            metavar="<file>",
            type=str,
            required=False,
            help="Mifare dump file (mfd or bin)",
        )
        parser.add_argument(
            "-g",
            type=int,
            metavar="<dec>",
            required=False,
            default=0,
            help="Generation: 0 => Normal (Default), 1 => Gen1A, 2 => Gen2, 3 => Gen3, 4 => Gen4",
        )
        return parser

    def sak_info(self, data_tag):
        int_sak = data_tag["sak"][0]
        if int_sak in type_id_SAK_dict:
            print(f"- Guessed type(s) from SAK: {type_id_SAK_dict[int_sak]}")

    def on_exec(self, args: argparse.Namespace):
        if not args.f:
            print("usage: hf mf restore [-h] -f <file> [-g <dec>]")
            print("hf mf restore: error: the following arguments are required: -f")
            return
        dump_data = {}
        if args.f.endswith('.mfd'):
            with open(args.f, 'r') as f:
                for line in f:
                    if ':' in line:
                        block_num, data = line.strip().split(':')
                        dump_data[int(block_num)] = data.strip()
        elif args.f.endswith('.bin'):
            with open(args.f, 'rb') as f:
                data = f.read()
                if len(data) != 1024:  # 1KB
                    print(f"{CR}Error: Bin file must be 1KB{C0}")
                    return
                for i in range(64):  # 64 blocks
                    dump_data[i] = data[i*16:(i+1)*16].hex()
        else:
            print(f"{CR}Error: Unsupported file format{C0}")
            return

        # 扫描卡片
        resp = self.cmd.hf_14a_scan()
        if resp is None:
            print("No tag found")
            return

        self.sak_info(resp[0])
        uid = resp[0]["uid"]

        gen = args.g
        if gen == 1:  # Gen1A
            if not self.cmd.isGen1a():
                print(f"{CR}Tag is not Gen1A{C0}")
                return
            print("Found Gen1A:", f"{uid.hex().upper()}")
            for block, block_data in dump_data.items():
                options = {
                    "activate_rf_field": 0,
                    "wait_response": 1,
                    "append_crc": 1,
                    "auto_select": 0,
                    "keep_rf_field": 1,
                    "check_response_crc": 0,
                }
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=1000,
                    data=[MifareCommand.MfWriteBlock, block],
                )
                blk_bytes = bytes.fromhex(block_data)
                print(f"Writing block {block}: {blk_bytes.hex().upper()}")
                options["keep_rf_field"] = 0
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=1000,
                    data=blk_bytes,
                )
                if resp and len(resp) > 0 and resp[0] == 0x00:
                    print(f"Write {block_data} to block {block}: {CG}Success{C0}")
                else:
                    print(f"Write failed on block {block}")
        elif gen == 2:  # Gen2
            for block, block_data in dump_data.items():
                resp = self.cmd.mf1_write_block(
                    uid,
                    block,
                    bytes.fromhex("ffffffffffff"),
                    bytes.fromhex(block_data),
                )
                if resp:
                    print(f"Write block {block}: {CG}Success{C0}")
                else:
                    print(f"Write block {block}: {CR}Failed{C0}")

        elif gen == 3:  # Gen3
            if not self.cmd.isGen3():
                print(f"{CR}Tag is not Gen3{C0}")
                return
            print("Found Gen3 Tag")
            # Set UID
            resp1 = self.cmd.setGen3Uid(uid)
            print(f"Set UID to {uid.hex().upper()}: {CG}Success{C0}" if resp1 else f"Set UID to {uid.hex().upper()}: {CR}Failed{C0}")
            # Set Block0
            resp2 = self.cmd.setGen3Block0(bytes.fromhex(dump_data[0]))
            print(f"Set block0: {CG}Success{C0}" if resp2 else f"Set block0: {CR}Failed{C0}")
            # Write other blocks
            for block, block_data in dump_data.items():
                if block == 0:
                    continue
                resp = self.cmd.mf1_write_block(
                    uid,
                    block,
                    bytes.fromhex("ffffffffffff"),
                    bytes.fromhex(block_data),
                )
                if resp:
                    print(f"Write block {block}: {CG}Success{C0}")
                else:
                    print(f"Write block {block}: {CR}Failed{C0}")

        elif gen == 4:  # Gen4
            if not self.cmd.isGen4("00000000"):
                print(f"{CR}Tag is not Gen4{C0}")
                return
            print("Found Gen4:", f"{uid.hex().upper()}")
            for block, block_data in dump_data.items():
                options = {
                    "activate_rf_field": 0,
                    "wait_response": 1,
                    "append_crc": 1,
                    "auto_select": 0,
                    "keep_rf_field": 1,
                    "check_response_crc": 0,
                }
                resp = self.cmd.hf14a_raw(
                    options=options,
                    resp_timeout_ms=1000,
                    data=bytes.fromhex(f"CF00000000CD{block:02x}{block_data}"),
                )
                if resp and len(resp) > 0 and resp[0] == 0x00:
                    print(f"Write block {block}: {CG}Success{C0}")
                else:
                    print(f"Write block {block}: {CR}Failed{C0}")

        else:  # Normal card
            for block, block_data in dump_data.items():
                if block == 0:
                    print(f"{CR}Skip Block 0.{C0}")
                    continue
                resp = self.cmd.mf1_write_block(
                    uid,
                    block,
                    bytes.fromhex("ffffffffffff"),
                    bytes.fromhex(block_data),
                )
                if resp:
                    print(f"Write block {block}: {CG}Success{C0}")
                else:
                    print(f"Write block {block}: {CR}Failed{C0}")

@hf_mf.command("eSetUid")
class HfMfESetUid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set 4 bytes or 7 bytes UID of PN532Killer Mifare 1K emulator"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "-u",
            type=str,
            metavar="<hex>",
            required=False,
            help="UID to set (4 or 7 bytes)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.u is None:
            print("usage: hf mf eSetUid [-h] -u <hex>")
            print("hf mf eSetUid: error: the following arguments are required: -u")
            return
        uid = bytes.fromhex(args.u)
        if len(uid) not in [4, 7]:
            print("UID length must be 4 or 7 bytes")
            return
        self.cmd.hf_mf_esetuid(args.slot - 1, uid)
        print(f"Set Slot {args.slot} UID to {args.u} {CY}Success{C0}")

@hf_mf.command("eLoad")
class HfMfEload(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.description = "Load Mifare Classic Dump to PN532Killer Slot"
        parser.add_argument(
            "-s", "--slot", default=1, type=int, help="Emulator slot(1-8)"
        )
        parser.add_argument(
            "--bin",
            type=str,
            required=False,
            help="MF 1k bin dump file",
        )
        parser.add_argument(
            "--json",
            type=str,
            required=False,
            help="MF 1k json dump file",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        if not args.bin and not args.json:
            print("Please choose either bin file or json file")
            return
        dump_map = {}
        if args.bin:
            #   read bytes from bin, each block 16 bytes, map like "0":"11223344556677889900AABBCCDDEEFF"
            with open(args.bin, "rb") as bin_file:
                block_index = 0
                while True:
                    block = bin_file.read(16)
                    if not block:
                        break
                    dump_map[str(block_index)] = block.hex().upper()
                    block_index += 1
        elif args.json:
            with open(args.json, "r") as json_file:
                file_dump = json.load(json_file)
                if "blocks" in file_dump:
                    dump_map = file_dump["blocks"]

        # if dump_map key count is not 64, return
        if len(dump_map) != 64:
            print("Invalid dump file")
            return
        for block_index, block_data in dump_map.items():
            if not is_hex(block_data, 32):
                print(f"Invalid block {block_index}")
                return
        self.cmd.hf_mf_load(dump_map, args.slot)


@hf_mfu.command("rdbl")
class HfMfuRdbl(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read Mifare Ultralight block"
        parser.add_argument(
            "-b", "--blk",
            dest="blk",
            type=int,
            metavar="<dec>",
            required=False,
            default=0,
            help="Block to read (default 0)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        block = args.blk
        resp = self.cmd.hf_14a_scan()
        if resp is None or len(resp) == 0:
            print("No tag found")
            return
        resp = self.cmd.mf0_read_one_block(block)

        if resp is not None:
            if resp.parsed is not None:
                # if length of parsed data is 16, only 4 bytes
                if len(resp.parsed) == 16:
                    first_block_data = resp.parsed[:4]
                    decode_str = ""
                    for j in range(4):
                        byte = int(first_block_data[j:j + 1].hex(), 16)
                        if 32 <= byte <= 126:
                            decode_str += chr(byte)
                        else:
                            decode_str += " "
                    print(f"{block:>2}: {first_block_data.hex().upper()}    |    {decode_str}")
            else:
                print(f"Block {block} Failed to read")

@hf_mfu.command("wrbl")
class HfMfuWrbl(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write Mifare Ultralight block (blocks 0-2 are blocked to avoid soft-brick)"
        parser.add_argument(
            "-b", "--blk",
            dest="blk",
            type=int,
            metavar="<dec>",
            required=True,
            help="Block to write",
        )
        parser.add_argument(
            "-d",
            type=str,
            metavar="<hex>",
            required=True,
            help="Data to write (4 bytes)",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        block = args.blk
        data = args.d
        if not re.match(r"^[a-fA-F0-9]{8}$", data):
            print("Data must be 4 bytes hex")
            return
        if block in (0, 1, 2):
            print(f"{CR}Blocked single write to reserved page {block} (0/1/2): this would corrupt the BCC and can soft-brick the tag; recovery may require specialized tools.{C0}")
            print(f"{CY}Recommendation: only update the first 3 pages as a whole using the proper procedure/device, and only if you fully understand the process.{C0}")
            return
        resp = self.cmd.hf_14a_scan()
        if resp is None or len(resp) == 0:
            print("No tag found")
            return
        resp = self.cmd.mf0_write_one_block(block, bytes.fromhex(data))
        if resp:
            print(f"Write block {block} with data {data}: {CG}Success{C0}")
        else:
            print(f"Write block {block} with data {data}: {CR}Failed{C0}")

@hf_mfu.command("dump")
class HfMfuDump(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Dump Mifare Ultralight card"
        parser.add_argument(
            "--file", action="store_true", help="Save to json file"
        )
        parser.add_argument(
            "--bin", action="store_true", help="Save to bin file"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        start_time = time.perf_counter()
        resp = self.cmd.hf_14a_scan()
        if resp is None or len(resp) == 0:
            print("No tag found")
            return

        uid = resp[0]["uid"]
        print(f" UID: {uid.hex().upper()}")
        print(f" ATQA: {resp[0]['atqa'].hex().upper()}")
        print(f" SAK: {resp[0]['sak'].hex().upper()}")

        dump_map = {}
        max_block = 4
        block = 0
        while block < max_block:
            resp = self.cmd.mf0_read_one_block(block)
            if block == 0 and resp and resp.parsed and len(resp.parsed) == 16:
                max_block = resp.parsed[14] * 2 + 9
                print(f" Max block: {max_block}\n")
            if resp and resp.parsed and len(resp.parsed) == 16:
                for i in range(4):
                    block_index = block + i
                    dump_map[block_index] = resp.parsed[i * 4 : i * 4 + 4].hex().upper()
                    if block_index == 0:
                        print(
                            f"{block_index:>2}: {CR}{dump_map[block_index][:6]}{CY}{dump_map[block_index][6:]}{C0}"
                        )
                    elif block_index == 1:
                        print(f"{block_index:>2}: {CR}{dump_map[block_index]}{C0}")
                    elif block_index == 2:
                        print(
                            f"{block_index:>2}: {CY}{dump_map[block_index][:2]}{C0}{dump_map[block_index][2:]}{C0}"
                        )
                    elif block_index == 3:
                        print(
                            f"{block_index:>2}: {C0}{dump_map[block_index][:4]}{CM}{dump_map[block_index][4:6]}{C0}{dump_map[block_index][6:]}{C0}"
                        )
                    elif block_index == max_block + 1 or block_index == max_block + 2:
                        print(
                            f"{block_index:>2}: {CR}{dump_map[block_index]}{C0}"
                        )
                    else:
                        decode_str = ""
                        for j in range(4):
                            byte = int(dump_map[block_index][j * 2 : j * 2 + 2], 16)
                            if 32 <= byte <= 126:
                                decode_str += chr(byte)
                            else:
                                decode_str += " "
                        print(f"{block_index:>2}: {dump_map[block + i]}    |    {decode_str}")                        
            else:
                print(f"Block {block} Failed to read")
            block += 4

        elapsed = time.perf_counter() - start_time
        print(f"Read time: {elapsed:.2f}s")

@hf_14a.command("gen4pwd")
class Hf14aGen4Pwd(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Brute force Gen4 password"
        parser.add_argument(
            "--start",
            type=str,
            metavar="<hex>",
            default="00000000",
            help="Start password (8 bytes)",
        )
        return parser
    
    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.hf_14a_scan()
        options = {
                "activate_rf_field": 0,
                "wait_response": 1,
                "append_crc": 1,
                "auto_select": 1,
                "keep_rf_field": 1,
                "check_response_crc": 0,
            }
        
        password = bytes.fromhex(args.start)
        start_time = time.time()
        for i in range(16**8):
            resp = self.cmd.hf14a_raw(
            options=options,
            resp_timeout_ms=1000,
            data=bytes.fromhex(f"CF{password.hex()}C6"),
            )
            elapsed_time = time.time() - start_time
            speed = (i + 1) / elapsed_time
            print(f"\rTrying password: {password.hex().upper()} | Speed: {speed:.2f} pwd/s", end="")
            if len(resp) >= 30 and resp[0] == 0x00:
                print(f"\nFound password: {password.hex().upper()}")
                print(f"Elapsed time: {elapsed_time:.2f} seconds")
                break
            
            password = (int.from_bytes(password, 'big') + 1).to_bytes(4, 'big')
        else:
            print("\nPassword not found")
             
@hf_mfu.command("setuid")
class HfMfuSetUid(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set UID of DirectWrite Mifare Ultralight Tag"
        parser.add_argument(
            "-u",
            type=str,
            metavar="<hex>",
            help="UID to set (7 bytes)",
        )
        # add example
        parser.epilog = (
            parser.epilog
        ) = """
examples:
    hf mfu setuid -u 11223344556677
"""
        return parser

    # UID0 ^ UID1 ^ UID2 ^ 0x88
    def get_bcc0(self, uid):
        bcc0 = uid[0] ^ uid[1] ^ uid[2] ^ 0x88
        return bcc0

    def get_bcc1(self, uid):
        bcc1 = uid[3] ^ uid[4] ^ uid[5] ^ uid[6]
        return bcc1

    def get_first3_pages(self, uid):
        bcc0 = self.get_bcc0(uid)
        bcc1 = self.get_bcc1(uid)
        pages = []
        pages.append(uid[0:3] + bytes([bcc0]))
        pages.append(uid[3:7])
        pages.append(bytes([bcc1]) + bytes([0x00, 0x00, 0x00]))
        return pages

    def on_exec(self, args: argparse.Namespace):
        if args.u is None or not re.match(r"^[a-fA-F0-9]{14}$", args.u):
            print("UID must be 7 bytes hex")
            return
        uid = args.u
        uid = bytes.fromhex(uid)
        pages = self.get_first3_pages(uid)
        resp = self.cmd.hf_14a_scan()
        if resp == None:
            print("No tag found")
        if  resp[0]["sak"] != bytes([0x00]):
            print("Not Ultralight tag")
            return
        print(f"Original UID: {CG}{resp[0]['uid'].hex().upper()}{C0}")
        resp = self.cmd.mf0_read_one_block(0)
        if resp is not None:
            if resp.parsed is not None:
                page2 = bytearray(pages[2])
                page2[1] = resp.parsed[9]
                pages[2] = bytes(page2)

                for i in range(3):
                    self.cmd.mf0_write_one_block(i, pages[i])
                print(f"Updated  UID: {CG}{uid.hex().upper()}{C0}")
            else:
                print("Failed to read original Block0")


@hf_mfu.command("recover")
class HfMfuRecover(DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Recover invalid UID BCC on a DirectWrite 7-byte Type 2 tag"
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Inspect the tag and show repaired pages without writing",
        )
        parser.epilog = """
examples:
    hf mfu recover --dry-run
    hf mfu recover
"""
        return parser

    def on_exec(self, args: argparse.Namespace):
        print(f"{CY}Raw-selecting the tag without BCC validation...{C0}")
        try:
            result = self.cmd.hf_mfu_recover_uid(dry_run=args.dry_run)
        except RuntimeError as error:
            print(f"{CR}Recovery failed: {error}{C0}")
            return

        print(f" UID: {result['uid'].hex().upper()}")
        print(
            " BCC: "
            f"CL1 {'valid' if result['bcc0_valid'] else 'invalid'}, "
            f"CL2 {'valid' if result['bcc1_valid'] else 'invalid'}"
        )
        for page, (before, after) in enumerate(
            zip(result["pages_before"], result["pages_after"])
        ):
            marker = " -> " if before != after else "    "
            suffix = after.hex().upper() if before != after else ""
            print(f" page {page}: {before.hex().upper()}{marker}{suffix}")

        if not result["needs_recovery"]:
            print(f"{CG}UID BCC is already correct; nothing was written.{C0}")
        elif args.dry_run:
            print(f"{CY}Dry run only; nothing was written.{C0}")
        elif result["verified"]:
            print(f"{CG}UID BCC recovered and verified by normal ISO14443-A scan.{C0}")
