"""Collect hardnested nonces and write a Proxmark3-compatible nonces.bin."""

from __future__ import annotations

import struct
import sys
import time
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pn532_com
from pn532_cmd import Pn532CMD
from pn532_mfoc import acquire_nested_nonces


def _format_eta(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _render_progress(records: int, record_count: int, first_bytes: int, failed: int, elapsed: float) -> str:
    total = max(1, record_count)
    progress = min(records / total, 1.0)
    width = 28
    filled = min(width, int(progress * width))
    bar = "=" * filled + "." * (width - filled)
    rate = records / max(elapsed, 0.001)
    eta = _format_eta((record_count - records) / rate) if rate > 0 and records < record_count else "00:00"
    return (
        f"\r[hardnested] [{bar}] {records:4d}/{record_count} {progress * 100:5.1f}% "
        f"fb={first_bytes:3d}/256 failed={failed:4d} rate={rate:4.2f} rec/s eta={eta}"
    )


def _kt(value: str) -> int:
    text = value.upper()
    if text in ("A", "60", "0X60"):
        return 0x60
    if text in ("B", "61", "0X61"):
        return 0x61
    raise SystemExit(f"bad key type: {value}")


def _nibble(parity_bits: list[int], invert_msb: bool) -> int:
    if len(parity_bits) < 4:
        raise ValueError("need four parity bits")
    bit3 = parity_bits[0] & 1
    if invert_msb:
        bit3 ^= 1
    return (
        (bit3 << 3)
        | ((parity_bits[1] & 1) << 2)
        | ((parity_bits[2] & 1) << 1)
        | (parity_bits[3] & 1)
    )


def _first_byte_sum(records: list[bytes]) -> tuple[int, int]:
    def evenparity32(value: int) -> int:
        value ^= value >> 16
        value ^= value >> 8
        value ^= value >> 4
        return (0x6996 >> (value & 0xF)) & 1

    pool: dict[int, int] = {}
    for rec in records:
        nt1, nt2 = struct.unpack_from(">II", rec, 0)
        par = rec[8]
        fb1 = (nt1 >> 24) & 0xFF
        if fb1 not in pool:
            pool[fb1] = (par >> 7) & 1
        fb2 = (nt2 >> 24) & 0xFF
        if fb2 not in pool:
            pool[fb2] = (par >> 3) & 1
    return sum(evenparity32((fb << 24) | (bit << 3)) for fb, bit in pool.items()), len(pool)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("known_key_hex")
    parser.add_argument("known_block", type=int)
    parser.add_argument("known_kt")
    parser.add_argument("target_block", type=int)
    parser.add_argument("target_kt")
    parser.add_argument("record_count", type=int, nargs="?", default=2500)
    parser.add_argument("out_bin", nargs="?", default="hardnested_nonces.bin")
    parser.add_argument("--batch-size", type=int, default=8, help="Number of probes per progress batch (default: 8)")
    parser.add_argument("--field-off-ms", type=int, default=6, help="RF field-off delay before each probe (default: 6)")
    parser.add_argument("--field-settle-ms", type=int, default=6, help="RF field settle delay before each probe (default: 6)")
    args = parser.parse_args()

    port = args.port
    known_key = args.known_key_hex.upper()
    known_block = args.known_block
    known_kt = _kt(args.known_kt)
    target_block = args.target_block
    target_kt = _kt(args.target_kt)
    record_count = args.record_count
    out_path = Path(args.out_bin)

    dev = pn532_com.Pn532Com()
    dev.open(port)
    time.sleep(0.2)
    cmd = Pn532CMD(dev)

    scan = cmd.hf_14a_scan()
    if not scan:
        print("[!] no card detected")
        dev.close()
        return 1

    uid = bytes(scan[0]["uid"])
    if len(uid) < 4:
        print(f"[!] unsupported UID len={len(uid)}")
        dev.close()
        return 1

    cuid = int.from_bytes(uid[-4:], "big")
    target_kt_file = 0 if target_kt == 0x60 else 1
    is_killer = dev.get_device_name() == "PN532Killer"
    invert_msb = not is_killer

    print(f"[hardnested] port={port} device={dev.get_device_name()} cuid={cuid:08X}")
    print(f"[hardnested] known: block={known_block} kt={'A' if known_kt == 0x60 else 'B'} key={known_key}")
    print(f"[hardnested] target: block={target_block} kt={'A' if target_kt == 0x60 else 'B'}")
    print(f"[hardnested] target records: {record_count} output: {out_path}")
    print(f"[hardnested] parity mode: {'raw PN532Killer' if is_killer else 'PN532 bit3-inverted'}")

    records: list[bytes] = []
    first_bytes: set[int] = set()
    coverage_target = 256 if record_count >= 512 else 0
    pending: tuple[int, list[int]] | None = None
    failed = 0
    batch_size = max(1, int(args.batch_size))
    field_off_ms = max(0, int(args.field_off_ms))
    field_settle_ms = max(0, int(args.field_settle_ms))
    hard_cap = max(record_count * 8, 12000)
    attempts = 0
    t0 = time.perf_counter()
    last_print = t0
    progress_drawn = False

    try:
        while len(records) < record_count or len(first_bytes) < coverage_target:
            if attempts >= hard_cap:
                if progress_drawn:
                    print()
                    progress_drawn = False
                print(f"[hardnested] hit hard cap {hard_cap} with records={len(records)} fb={len(first_bytes)}/256")
                break

            nonces = acquire_nested_nonces(
                dev,
                known_key,
                known_block,
                known_kt,
                target_block,
                target_kt,
                probes=batch_size,
                verbose=False,
                field_off_ms=field_off_ms,
                field_settle_ms=field_settle_ms,
            )
            attempts += batch_size
            failed += batch_size - len(nonces)

            for _nt_plain, nt_enc, parity_bits in nonces:
                if pending is None:
                    pending = (nt_enc, parity_bits)
                    continue
                nt1, par1 = pending
                pending = None
                par = (_nibble(par1, invert_msb) << 4) | _nibble(parity_bits, invert_msb)
                rec = struct.pack(">II", nt1, nt_enc) + bytes([par & 0xFF])
                records.append(rec)
                first_bytes.add((nt1 >> 24) & 0xFF)
                first_bytes.add((nt_enc >> 24) & 0xFF)
                if len(records) >= record_count and len(first_bytes) >= coverage_target:
                    break

            now = time.perf_counter()
            if now - last_print >= 1.0:
                elapsed = max(now - t0, 0.001)
                print(
                    _render_progress(len(records), record_count, len(first_bytes), failed, elapsed),
                    end="",
                    flush=True,
                )
                last_print = now
                progress_drawn = True
    except KeyboardInterrupt:
        if progress_drawn:
            print()
        print("[hardnested] interrupted, flushing collected records")

    dev.close()

    if progress_drawn:
        print()

    out_path.write_bytes(struct.pack(">IBB", cuid, target_block, target_kt_file) + b"".join(records))
    local_sum, pool_count = _first_byte_sum(records)
    elapsed = max(time.perf_counter() - t0, 0.001)
    print(f"[hardnested] done: records={len(records)} nonces={len(records) * 2} elapsed={elapsed:.1f}s")
    print(f"[hardnested] local First_Byte_Sum={local_sum} pool={pool_count}/256")
    print(f"[hardnested] file: {out_path} ({out_path.stat().st_size} bytes)")
    return 0 if len(records) >= record_count else 1


if __name__ == "__main__":
    raise SystemExit(main())
