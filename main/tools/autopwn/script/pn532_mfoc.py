"""Host-side MIFARE Classic nested nonce acquisition for PN532/PN532Killer."""

from __future__ import annotations

import time
from dataclasses import dataclass

from crapto1 import Crypto1State, parity8, prng_successor
from pn532_enum import Command, Status
from unit.calc import crc16A

CIU_TxMode = (0x63, 0x02)
CIU_RxMode = (0x63, 0x03)
CIU_ManualRCV = (0x63, 0x0D)
CIU_Command = (0x63, 0x11)
CIU_FIFOData = (0x63, 0x19)
CIU_FIFOLevel = (0x63, 0x1A)
CIU_BitFraming = (0x63, 0x3D)

DEBUG = False


def _filter_parity(state: Crypto1State) -> int:
    odd = state._p.contents.odd  # type: ignore[attr-defined]
    value = 0
    value |= 0xF22C0 >> (odd & 0xF) & 0x10
    value |= 0x6C9C0 >> ((odd >> 4) & 0xF) & 0x08
    value |= 0x3C8B0 >> ((odd >> 8) & 0xF) & 0x04
    value |= 0x1E458 >> ((odd >> 12) & 0xF) & 0x02
    value |= 0x0D938 >> ((odd >> 16) & 0xF) & 0x01
    return (0xEC57E80A >> value) & 1


def _wr(*triples) -> bytes:
    out = bytearray()
    for hi, lo, value in triples:
        out += bytes([hi, lo, value & 0xFF])
    return bytes(out)


def _pack_bits_lsb(bits: list[int]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for index, bit in enumerate(bits):
        out[index >> 3] |= (bit & 1) << (index & 7)
    return bytes(out)


def _bytes_to_bitstream_with_parity(data: bytes, parity_bits: list[int]) -> tuple[bytes, int]:
    if len(parity_bits) != len(data):
        raise ValueError("parity_bits length must match data length")
    bits: list[int] = []
    for byte, parity_bit in zip(data, parity_bits):
        for bit_index in range(8):
            bits.append((byte >> bit_index) & 1)
        bits.append(parity_bit & 1)
    return _pack_bits_lsb(bits), len(bits)


def _unpack_bitstream(packed: bytes, bitlen: int) -> list[int]:
    return [(packed[index >> 3] >> (index & 7)) & 1 for index in range(bitlen)]


def _extract_data_and_parity(packed: bytes, bitlen: int) -> tuple[bytes, list[int]]:
    bits = _unpack_bitstream(packed, bitlen)
    data = bytearray()
    parity_bits: list[int] = []
    offset = 0
    while offset + 9 <= len(bits):
        value = 0
        for bit_index in range(8):
            value |= bits[offset + bit_index] << bit_index
        data.append(value)
        parity_bits.append(bits[offset + 8] & 1)
        offset += 9
    return bytes(data), parity_bits


def _config_raw_mode(dev) -> None:
    dev.set_register(_wr(
        (CIU_TxMode[0], CIU_TxMode[1], 0x00),
        (CIU_RxMode[0], CIU_RxMode[1], 0x08),
        (CIU_ManualRCV[0], CIU_ManualRCV[1], 0x10),
    ))


def _config_normal_mode(dev) -> None:
    dev.set_register(_wr(
        (CIU_TxMode[0], CIU_TxMode[1], 0x80),
        (CIU_RxMode[0], CIU_RxMode[1], 0x80),
        (CIU_ManualRCV[0], CIU_ManualRCV[1], 0x00),
        (CIU_BitFraming[0], CIU_BitFraming[1], 0x00),
        (CIU_Command[0], CIU_Command[1], 0x00),
    ))


def _field_cycle(dev, off_ms: int = 6, settle_ms: int = 6) -> None:
    dev.send_cmd_sync(Command.RFConfiguration, b"\x01\x00", timeout=1.0)
    time.sleep(off_ms / 1000.0)
    dev.send_cmd_sync(Command.RFConfiguration, b"\x01\x01", timeout=1.0)
    time.sleep(settle_ms / 1000.0)


def _select_passive_target(dev) -> bytes | None:
    resp = dev.send_cmd_sync(Command.InListPassiveTarget, b"\x01\x00", timeout=2.0)
    if resp.status != Status.SUCCESS or not resp.data or resp.data[0] == 0:
        return None
    if len(resp.data) < 7:
        return None
    uid_len = resp.data[5]
    if uid_len < 4 or 6 + uid_len > len(resp.data):
        return None
    return bytes(resp.data[6: 6 + uid_len])


@dataclass
class AuthState:
    uid: bytes
    authuid: int
    nt: int
    nr: int
    crypto: Crypto1State


def _ciu_transceive_bits(dev, tx_bits_packed: bytes, tx_bitlen: int, rx_timeout_ms: int = 50) -> tuple[bytes | None, int]:
    last_bits = tx_bitlen % 8
    dev.set_register(_wr((CIU_BitFraming[0], CIU_BitFraming[1], last_bits & 0x07)))
    resp = dev.send_cmd_sync(
        Command.InCommunicateThru,
        tx_bits_packed,
        timeout=max(0.2, rx_timeout_ms / 1000.0 + 0.1),
    )
    if DEBUG:
        print(f"[ciu] tx={tx_bits_packed.hex()} bitlen={tx_bitlen} status={resp.status:#x} data={resp.data.hex() if resp.data else None}")
    if int(resp.status) != 0 or not resp.data:
        return None, 0
    payload = bytes(resp.data)
    return payload, len(payload) * 8


def _auth_first(dev, uid: bytes, block: int, key_type: int, key: int) -> AuthState | None:
    authuid = int.from_bytes(uid[-4:], "big")

    _config_raw_mode(dev)
    cmd = bytes([key_type, block])
    frame = cmd + crc16A(cmd)
    tx_bits, tx_bitlen = _bytes_to_bitstream_with_parity(frame, [parity8(byte) for byte in frame])
    rx, rx_bitlen = _ciu_transceive_bits(dev, tx_bits, tx_bitlen, rx_timeout_ms=80)
    if rx is None or rx_bitlen < 36:
        if DEBUG:
            print(f"[auth] Nt receive failed rx={rx.hex() if rx else None} bits={rx_bitlen}")
        return None
    rx_data, _ = _extract_data_and_parity(rx, rx_bitlen)
    if len(rx_data) < 4:
        if DEBUG:
            print(f"[auth] Nt unpack failed data={rx_data.hex()} bits={rx_bitlen}")
        return None
    nt = int.from_bytes(rx_data[:4], "big")
    if DEBUG:
        print(f"[auth] nt={nt:08x} uid={authuid:08x}")

    crypto = Crypto1State(key)
    crypto.word(nt ^ authuid, 0)

    return _finish_auth(dev, uid, authuid, nt, crypto)


def _finish_auth(dev, uid: bytes, authuid: int, nt: int,
                 crypto: Crypto1State) -> AuthState | None:
    """Complete and verify authentication using the newly initialized cipher."""
    nr = 0xCAFEBABE
    nr_bytes = nr.to_bytes(4, "big")
    ar_bytes = prng_successor(nt, 64).to_bytes(4, "big")
    cipher = bytearray(8)
    parity_bits = [0] * 8

    for index in range(4):
        ks = crypto.byte(nr_bytes[index], 0)
        cipher[index] = ks ^ nr_bytes[index]
        parity_bits[index] = _filter_parity(crypto) ^ parity8(nr_bytes[index])
    for index in range(4):
        ks = crypto.byte(0, 0)
        cipher[4 + index] = ks ^ ar_bytes[index]
        parity_bits[4 + index] = _filter_parity(crypto) ^ parity8(ar_bytes[index])

    tx_bits, tx_bitlen = _bytes_to_bitstream_with_parity(bytes(cipher), parity_bits)
    if DEBUG:
        print(f"[auth] nr={nr:08x} ar={int.from_bytes(ar_bytes, 'big'):08x} cipher={bytes(cipher).hex()} par={parity_bits}")
    rx, rx_bitlen = _ciu_transceive_bits(dev, tx_bits, tx_bitlen, rx_timeout_ms=50)
    if DEBUG:
        print(f"[auth] at-rx={rx.hex() if rx else None} bits={rx_bitlen}")
    if rx is None or rx_bitlen < 36:
        return None
    rx_data, _ = _extract_data_and_parity(rx, rx_bitlen)
    if len(rx_data) < 4:
        return None

    at_enc = int.from_bytes(rx_data[:4], "big")
    ks_at = crypto.word(0, 0)
    expected = prng_successor(nt, 96) & 0xFFFFFFFF
    if (at_enc ^ ks_at) != expected:
        return None

    return AuthState(uid=uid, authuid=authuid, nt=nt, nr=nr, crypto=crypto)


def _nested_probe(auth: AuthState, dev, target_block: int, target_key_type: int) -> tuple[int, int, list[int]] | None:
    crypto = auth.crypto
    plain = bytes([target_key_type, target_block])
    plain += crc16A(plain)

    cipher = bytearray(4)
    parity_bits = [0] * 4
    for index in range(4):
        ks = crypto.byte(0, 0)
        cipher[index] = ks ^ plain[index]
        parity_bits[index] = _filter_parity(crypto) ^ parity8(plain[index])

    tx_bits, tx_bitlen = _bytes_to_bitstream_with_parity(bytes(cipher), parity_bits)
    rx, rx_bitlen = _ciu_transceive_bits(dev, tx_bits, tx_bitlen, rx_timeout_ms=200)
    if rx is None or rx_bitlen < 36:
        return None
    rx_data, rx_parity = _extract_data_and_parity(rx, rx_bitlen)
    if len(rx_data) < 4:
        return None

    nt_enc = int.from_bytes(rx_data[:4], "big")
    ks_word = crypto.word(0, 0)
    nt_plain = nt_enc ^ ks_word
    return nt_plain, nt_enc, rx_parity[:4]


def acquire_nested_nonces(
    dev,
    known_key_hex: str,
    known_block: int,
    known_key_type: int,
    target_block: int,
    target_key_type: int,
    probes: int = 16,
    verbose: bool = False,
    field_off_ms: int = 6,
    field_settle_ms: int = 6,
    include_initial: bool = False,
    expected_uid: bytes | None = None,
) -> list[tuple[int, int, list[int]]]:
    key48 = int(known_key_hex, 16)
    out: list[tuple[int, int, list[int]]] = []

    for probe_index in range(probes):
        try:
            _config_normal_mode(dev)
        except Exception:
            pass
        _field_cycle(dev, off_ms=field_off_ms, settle_ms=field_settle_ms)
        uid = _select_passive_target(dev)
        if uid is None:
            if verbose:
                print(f"  probe {probe_index:02d}: select failed")
            continue

        if expected_uid is not None and uid != expected_uid:
            raise RuntimeError("Card changed during nested collection")
        _config_raw_mode(dev)
        auth = _auth_first(dev, uid, known_block, known_key_type, key48)
        if auth is None:
            _config_normal_mode(dev)
            if verbose:
                print(f"  probe {probe_index:02d}: first-auth failed")
            continue

        result = _nested_probe(auth, dev, target_block, target_key_type)
        _config_normal_mode(dev)
        if result is None:
            if verbose:
                print(f"  probe {probe_index:02d}: nested probe failed (Nt0={auth.nt:08x})")
            continue

        nt_plain, nt_enc, parity_bits = result
        out.append((auth.nt if include_initial else nt_plain, nt_enc, parity_bits))
        if verbose:
            print(f"  probe {probe_index:02d}: Nt2_plain={nt_plain:08x} NtEnc={nt_enc:08x} par={parity_bits}")

    return out


def _auth_nested_known(auth, dev, block, key_type, key):
    """Complete another authentication with a known key, retaining RF state."""
    probe = _nested_probe(auth, dev, block, key_type)
    if probe is None:
        return None
    encrypted_nt = probe[1]
    crypto = Crypto1State(key)
    nt = encrypted_nt ^ crypto.word(auth.authuid ^ encrypted_nt, 1)
    return _finish_auth(dev, auth.uid, auth.authuid, nt, crypto)


def acquire_staticnested_nonces(dev, known_key_hex, known_block, known_key_type,
                                target_block, target_key_type, expected_uid=None):
    """Collect the solver's 160/320-clock traces without fabricating progression.

    Each trace starts with a fresh RF reset. The second completes one additional
    known-key authentication before collecting the unknown target's nonce.
    """
    key = int(known_key_hex, 16)
    output = []
    first_uid = expected_uid
    for depth in (0, 1):
        try:
            _config_normal_mode(dev)
            _field_cycle(dev, off_ms=6, settle_ms=6)
            uid = _select_passive_target(dev)
            if uid is None:
                return []
            if first_uid is None:
                first_uid = uid
            if uid != first_uid:
                raise RuntimeError("Card changed during staticnested collection")
            _config_raw_mode(dev)
            auth = _auth_first(dev, uid, known_block, known_key_type, key)
            if auth is None:
                return []
            initial = auth.nt
            if output and initial != output[0][0]:
                return []
            if depth:
                auth = _auth_nested_known(auth, dev, known_block, known_key_type, key)
                if auth is None:
                    return []
            probe = _nested_probe(auth, dev, target_block, target_key_type)
            if probe is None:
                return []
            output.append((initial, probe[1], probe[2]))
        finally:
            _config_normal_mode(dev)
    return output


__all__ = ["acquire_nested_nonces", "acquire_staticnested_nonces"]
