"""ctypes wrapper around the bundled libcrapto1 (Proxmark3 lineage)."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path


def _lib_candidates() -> list[Path]:
    here = Path(__file__).resolve().parent
    root = here.parent
    if sys.platform == "darwin":
        name = "libcrapto1.dylib"
    elif sys.platform.startswith("win"):
        name = "libcrapto1.dll"
    else:
        name = "libcrapto1.so"

    return [
        root / "build" / name,
        here / "build" / name,
        here / name,
    ]


def _load() -> ctypes.CDLL:
    for candidate in _lib_candidates():
        if candidate.is_file():
            return ctypes.CDLL(str(candidate))
    raise RuntimeError("libcrapto1 shared library not found; run script/build_helpers.sh")


_lib = _load()


class _State(ctypes.Structure):
    _fields_ = [("odd", ctypes.c_uint32), ("even", ctypes.c_uint32)]


_lib.crypto1_create.restype = ctypes.POINTER(_State)
_lib.crypto1_create.argtypes = [ctypes.c_uint64]
_lib.crypto1_destroy.restype = None
_lib.crypto1_destroy.argtypes = [ctypes.POINTER(_State)]
_lib.crypto1_byte.restype = ctypes.c_uint8
_lib.crypto1_byte.argtypes = [ctypes.POINTER(_State), ctypes.c_uint8, ctypes.c_int]
_lib.crypto1_word.restype = ctypes.c_uint32
_lib.crypto1_word.argtypes = [ctypes.POINTER(_State), ctypes.c_uint32, ctypes.c_int]
_lib.crypto1_bit.restype = ctypes.c_uint8
_lib.crypto1_bit.argtypes = [ctypes.POINTER(_State), ctypes.c_uint8, ctypes.c_int]
_lib.prng_successor.restype = ctypes.c_uint32
_lib.prng_successor.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
_lib.nonce_distance.restype = ctypes.c_int
_lib.nonce_distance.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
_lib.validate_prng_nonce.restype = ctypes.c_bool
_lib.validate_prng_nonce.argtypes = [ctypes.c_uint32]


class Crypto1State:
    """Lightweight RAII handle around the C state."""

    __slots__ = ("_p",)

    def __init__(self, key48: int):
        self._p = _lib.crypto1_create(ctypes.c_uint64(int(key48) & 0xFFFFFFFFFFFF))
        if not self._p:
            raise MemoryError("crypto1_create returned NULL")

    def __del__(self):
        if getattr(self, "_p", None):
            _lib.crypto1_destroy(self._p)
            self._p = None

    def byte(self, in_byte: int = 0, is_encrypted: int = 0) -> int:
        return int(_lib.crypto1_byte(self._p, int(in_byte) & 0xFF, int(is_encrypted)))

    def word(self, in_word: int = 0, is_encrypted: int = 0) -> int:
        return int(_lib.crypto1_word(self._p, int(in_word) & 0xFFFFFFFF, int(is_encrypted)))

    def bit(self, in_bit: int = 0, is_encrypted: int = 0) -> int:
        return int(_lib.crypto1_bit(self._p, int(in_bit) & 0x1, int(is_encrypted)))


def filter_par(state: Crypto1State) -> int:
    odd = state._p.contents.odd
    filt = 0
    filt |= (0xF22C0 >> (odd & 0xF)) & 0x10
    filt |= (0x6C9C0 >> ((odd >> 4) & 0xF)) & 0x08
    filt |= (0x3C8F0 >> ((odd >> 8) & 0xF)) & 0x04
    filt |= (0x1E47C >> ((odd >> 12) & 0xF)) & 0x02
    filt |= (0xD938 >> ((odd >> 16) & 0xF)) & 0x01
    return (0xEC57E80A >> filt) & 1


def prng_successor(x: int, n: int) -> int:
    return int(_lib.prng_successor(int(x) & 0xFFFFFFFF, int(n)))


def nonce_distance(from_nt: int, to_nt: int) -> int:
    return int(_lib.nonce_distance(int(from_nt) & 0xFFFFFFFF, int(to_nt) & 0xFFFFFFFF))


def validate_prng_nonce(nonce: int) -> bool:
    """Return True for a weak-PRNG tag nonce (a PRNG successor of a 16-bit state)."""
    return bool(_lib.validate_prng_nonce(int(nonce) & 0xFFFFFFFF))


def parity8(b: int) -> int:
    b &= 0xFF
    b ^= b >> 4
    b ^= b >> 2
    b ^= b >> 1
    return (b & 1) ^ 1


def bytes_to_num_be(buf: bytes) -> int:
    value = 0
    for item in buf:
        value = (value << 8) | (item & 0xFF)
    return value


def num_to_bytes_be(n: int, length: int) -> bytes:
    return int(n).to_bytes(length, "big")


__all__ = [
    "Crypto1State",
    "filter_par",
    "prng_successor",
    "nonce_distance",
    "validate_prng_nonce",
    "parity8",
    "bytes_to_num_be",
    "num_to_bytes_be",
]
