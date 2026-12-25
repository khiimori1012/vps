"""Dual-runtime cryptography utilities for Notify Hub.

Uses native ``cryptography`` (Fernet + AES-256-CBC) and ``hashlib.scrypt`` when
available (Debian 12 production and Python 3.12+), with RFC-exact pure-Python
fallbacks for environments without ``cryptography`` or OpenSSL scrypt (such as
local macOS Python 3.9 LibreSSL test runners).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    from cryptography.fernet import Fernet as _NativeFernet
    from cryptography.fernet import InvalidToken as _NativeInvalidToken
    from cryptography.hazmat.primitives.ciphers import Cipher as _NativeCipher
    from cryptography.hazmat.primitives.ciphers import algorithms as _NativeAlgorithms
    from cryptography.hazmat.primitives.ciphers import modes as _NativeModes

    HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - depends on runtime
    _NativeFernet = None  # type: ignore[assignment]
    _NativeInvalidToken = Exception  # type: ignore[assignment]
    _NativeCipher = None  # type: ignore[assignment]
    _NativeAlgorithms = None  # type: ignore[assignment]
    _NativeModes = None  # type: ignore[assignment]
    HAS_CRYPTOGRAPHY = False

try:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt as _NativeCryptoScrypt

    HAS_CRYPTO_SCRYPT = True
except Exception:  # pragma: no cover - depends on runtime
    _NativeCryptoScrypt = None  # type: ignore[assignment]
    HAS_CRYPTO_SCRYPT = False

HAS_NATIVE_SCRYPT = hasattr(hashlib, "scrypt")
HAS_FAST_SCRYPT = HAS_NATIVE_SCRYPT or HAS_CRYPTO_SCRYPT


class InvalidToken(Exception):
    """Raised when a Fernet token or signed payload cannot be verified."""


# ---------------------------------------------------------------------------
# PKCS#7 Padding (16-byte standard & 32-byte WeCom WXBizMsgCrypt)
# ---------------------------------------------------------------------------


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    if not (1 <= block_size <= 255):
        raise ValueError("invalid block_size")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not (1 <= block_size <= 255):
        raise ValueError("invalid block_size")
    if not data or (len(data) % block_size) != 0:
        raise InvalidToken("invalid padded length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or pad_len > len(data):
        raise InvalidToken("invalid padding byte")
    expected = bytes([pad_len]) * pad_len
    if not hmac.compare_digest(data[-pad_len:], expected):
        raise InvalidToken("corrupted padding")
    return data[:-pad_len]


# ---------------------------------------------------------------------------
# Pure-Python FIPS-197 AES (AES-128 & AES-256 CBC)
# ---------------------------------------------------------------------------

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_INV_SBOX = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


_MUL2 = tuple(_gmul(i, 2) for i in range(256))
_MUL3 = tuple(_gmul(i, 3) for i in range(256))
_MUL9 = tuple(_gmul(i, 9) for i in range(256))
_MUL11 = tuple(_gmul(i, 11) for i in range(256))
_MUL13 = tuple(_gmul(i, 13) for i in range(256))
_MUL14 = tuple(_gmul(i, 14) for i in range(256))


def _expand_key(key: bytes) -> List[bytes]:
    key_len = len(key)
    if key_len == 16:
        nk, nr = 4, 10
    elif key_len == 24:
        nk, nr = 6, 12
    elif key_len == 32:
        nk, nr = 8, 14
    else:
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    words: List[List[int]] = [list(key[i : i + 4]) for i in range(0, key_len, 4)]
    total_words = 4 * (nr + 1)
    for i in range(nk, total_words):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // nk], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        prev = words[i - nk]
        words.append([prev[0] ^ temp[0], prev[1] ^ temp[1], prev[2] ^ temp[2], prev[3] ^ temp[3]])

    round_keys: List[bytes] = []
    for r in range(nr + 1):
        rk = bytearray(16)
        for c in range(4):
            w = words[r * 4 + c]
            rk[c * 4 : c * 4 + 4] = w
        round_keys.append(bytes(rk))
    return round_keys


def _aes_encrypt_block(block: bytes, round_keys: List[bytes]) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    nr = len(round_keys) - 1
    sbox = _SBOX
    m2, m3 = _MUL2, _MUL3

    for r in range(1, nr):
        # SubBytes + ShiftRows
        t0, t1, t2, t3 = sbox[s[0]], sbox[s[5]], sbox[s[10]], sbox[s[15]]
        t4, t5, t6, t7 = sbox[s[4]], sbox[s[9]], sbox[s[14]], sbox[s[3]]
        t8, t9, t10, t11 = sbox[s[8]], sbox[s[13]], sbox[s[2]], sbox[s[7]]
        t12, t13, t14, t15 = sbox[s[12]], sbox[s[1]], sbox[s[6]], sbox[s[11]]
        rk = round_keys[r]
        # MixColumns + AddRoundKey
        s = [
            m2[t0] ^ m3[t1] ^ t2 ^ t3 ^ rk[0],
            t0 ^ m2[t1] ^ m3[t2] ^ t3 ^ rk[1],
            t0 ^ t1 ^ m2[t2] ^ m3[t3] ^ rk[2],
            m3[t0] ^ t1 ^ t2 ^ m2[t3] ^ rk[3],
            m2[t4] ^ m3[t5] ^ t6 ^ t7 ^ rk[4],
            t4 ^ m2[t5] ^ m3[t6] ^ t7 ^ rk[5],
            t4 ^ t5 ^ m2[t6] ^ m3[t7] ^ rk[6],
            m3[t4] ^ t5 ^ t6 ^ m2[t7] ^ rk[7],
            m2[t8] ^ m3[t9] ^ t10 ^ t11 ^ rk[8],
            t8 ^ m2[t9] ^ m3[t10] ^ t11 ^ rk[9],
            t8 ^ t9 ^ m2[t10] ^ m3[t11] ^ rk[10],
            m3[t8] ^ t9 ^ t10 ^ m2[t11] ^ rk[11],
            m2[t12] ^ m3[t13] ^ t14 ^ t15 ^ rk[12],
            t12 ^ m2[t13] ^ m3[t14] ^ t15 ^ rk[13],
            t12 ^ t13 ^ m2[t14] ^ m3[t15] ^ rk[14],
            m3[t12] ^ t13 ^ t14 ^ m2[t15] ^ rk[15],
        ]

    rk = round_keys[nr]
    return bytes([
        sbox[s[0]] ^ rk[0], sbox[s[5]] ^ rk[1], sbox[s[10]] ^ rk[2], sbox[s[15]] ^ rk[3],
        sbox[s[4]] ^ rk[4], sbox[s[9]] ^ rk[5], sbox[s[14]] ^ rk[6], sbox[s[3]] ^ rk[7],
        sbox[s[8]] ^ rk[8], sbox[s[13]] ^ rk[9], sbox[s[2]] ^ rk[10], sbox[s[7]] ^ rk[11],
        sbox[s[12]] ^ rk[12], sbox[s[1]] ^ rk[13], sbox[s[6]] ^ rk[14], sbox[s[11]] ^ rk[15],
    ])


def _aes_decrypt_block(block: bytes, round_keys: List[bytes]) -> bytes:
    nr = len(round_keys) - 1
    rk = round_keys[nr]
    s = [block[i] ^ rk[i] for i in range(16)]
    isbox = _INV_SBOX
    m9, m11, m13, m14 = _MUL9, _MUL11, _MUL13, _MUL14

    for r in range(nr - 1, 0, -1):
        # InvShiftRows + InvSubBytes + AddRoundKey
        rk = round_keys[r]
        t0 = isbox[s[0]] ^ rk[0]
        t1 = isbox[s[13]] ^ rk[1]
        t2 = isbox[s[10]] ^ rk[2]
        t3 = isbox[s[7]] ^ rk[3]
        t4 = isbox[s[4]] ^ rk[4]
        t5 = isbox[s[1]] ^ rk[5]
        t6 = isbox[s[14]] ^ rk[6]
        t7 = isbox[s[11]] ^ rk[7]
        t8 = isbox[s[8]] ^ rk[8]
        t9 = isbox[s[5]] ^ rk[9]
        t10 = isbox[s[2]] ^ rk[10]
        t11 = isbox[s[15]] ^ rk[11]
        t12 = isbox[s[12]] ^ rk[12]
        t13 = isbox[s[9]] ^ rk[13]
        t14 = isbox[s[6]] ^ rk[14]
        t15 = isbox[s[3]] ^ rk[15]
        # InvMixColumns
        s = [
            m14[t0] ^ m11[t1] ^ m13[t2] ^ m9[t3],
            m9[t0] ^ m14[t1] ^ m11[t2] ^ m13[t3],
            m13[t0] ^ m9[t1] ^ m14[t2] ^ m11[t3],
            m11[t0] ^ m13[t1] ^ m9[t2] ^ m14[t3],
            m14[t4] ^ m11[t5] ^ m13[t6] ^ m9[t7],
            m9[t4] ^ m14[t5] ^ m11[t6] ^ m13[t7],
            m13[t4] ^ m9[t5] ^ m14[t6] ^ m11[t7],
            m11[t4] ^ m13[t5] ^ m9[t6] ^ m14[t7],
            m14[t8] ^ m11[t9] ^ m13[t10] ^ m9[t11],
            m9[t8] ^ m14[t9] ^ m11[t10] ^ m13[t11],
            m13[t8] ^ m9[t9] ^ m14[t10] ^ m11[t11],
            m11[t8] ^ m13[t9] ^ m9[t10] ^ m14[t11],
            m14[t12] ^ m11[t13] ^ m13[t14] ^ m9[t15],
            m9[t12] ^ m14[t13] ^ m11[t14] ^ m13[t15],
            m13[t12] ^ m9[t13] ^ m14[t14] ^ m11[t15],
            m11[t12] ^ m13[t13] ^ m9[t14] ^ m14[t15],
        ]

    rk = round_keys[0]
    return bytes([
        isbox[s[0]] ^ rk[0], isbox[s[13]] ^ rk[1], isbox[s[10]] ^ rk[2], isbox[s[7]] ^ rk[3],
        isbox[s[4]] ^ rk[4], isbox[s[1]] ^ rk[5], isbox[s[14]] ^ rk[6], isbox[s[11]] ^ rk[7],
        isbox[s[8]] ^ rk[8], isbox[s[5]] ^ rk[9], isbox[s[2]] ^ rk[10], isbox[s[15]] ^ rk[11],
        isbox[s[12]] ^ rk[12], isbox[s[9]] ^ rk[13], isbox[s[6]] ^ rk[14], isbox[s[3]] ^ rk[15],
    ])


def pure_aes_cbc_encrypt(key: bytes, iv: bytes, padded_data: bytes) -> bytes:
    if len(iv) != 16 or not padded_data or (len(padded_data) % 16) != 0:
        raise ValueError("invalid AES-CBC input length")
    round_keys = _expand_key(key)
    out = bytearray()
    prev = iv
    for offset in range(0, len(padded_data), 16):
        chunk = padded_data[offset : offset + 16]
        xored = bytes(chunk[i] ^ prev[i] for i in range(16))
        enc = _aes_encrypt_block(xored, round_keys)
        out.extend(enc)
        prev = enc
    return bytes(out)


def pure_aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16 or not ciphertext or (len(ciphertext) % 16) != 0:
        raise InvalidToken("invalid AES-CBC ciphertext length")
    round_keys = _expand_key(key)
    out = bytearray()
    prev = iv
    for offset in range(0, len(ciphertext), 16):
        chunk = ciphertext[offset : offset + 16]
        dec = _aes_decrypt_block(chunk, round_keys)
        out.extend(dec[i] ^ prev[i] for i in range(16))
        prev = chunk
    return bytes(out)


def aes_cbc_encrypt(key: bytes, iv: bytes, padded_data: bytes) -> bytes:
    """Encrypt already-padded data using AES-CBC (native when available)."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if len(iv) != 16 or not padded_data or (len(padded_data) % 16) != 0:
        raise ValueError("invalid AES-CBC input length")
    if HAS_CRYPTOGRAPHY and _NativeCipher is not None:
        cipher = _NativeCipher(_NativeAlgorithms.AES(key), _NativeModes.CBC(iv))
        enc = cipher.encryptor()
        return enc.update(padded_data) + enc.finalize()
    return pure_aes_cbc_encrypt(key, iv, padded_data)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-CBC ciphertext without removing padding."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if len(iv) != 16 or not ciphertext or (len(ciphertext) % 16) != 0:
        raise InvalidToken("invalid AES-CBC ciphertext length")
    if HAS_CRYPTOGRAPHY and _NativeCipher is not None:
        cipher = _NativeCipher(_NativeAlgorithms.AES(key), _NativeModes.CBC(iv))
        dec = cipher.decryptor()
        return dec.update(ciphertext) + dec.finalize()
    return pure_aes_cbc_decrypt(key, iv, ciphertext)


# ---------------------------------------------------------------------------
# RFC-exact Fernet v0x80 Pure-Python Implementation
# ---------------------------------------------------------------------------


class PureFernet:
    """Wire-compatible implementation of Fernet v0x80 (AES-128-CBC + HMAC-SHA256)."""

    MAX_CLOCK_SKEW = 60

    def __init__(self, key: bytes | str) -> None:
        key_bytes = key.encode("ascii") if isinstance(key, str) else key
        try:
            raw = base64.urlsafe_b64decode(key_bytes)
        except Exception as exc:
            raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes") from exc
        if len(raw) != 32:
            raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes")
        self._signing_key = raw[:16]
        self._encryption_key = raw[16:]

    @classmethod
    def generate_key(cls) -> bytes:
        return base64.urlsafe_b64encode(os.urandom(32))

    def encrypt(self, data: bytes) -> bytes:
        return self.encrypt_at_time(data, int(time.time()))

    def encrypt_at_time(self, data: bytes, current_time: int) -> bytes:
        iv = os.urandom(16)
        return self._encrypt_from_parts(data, current_time, iv)

    def _encrypt_from_parts(self, data: bytes, current_time: int, iv: bytes) -> bytes:
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        padded = pkcs7_pad(data, 16)
        ciphertext = pure_aes_cbc_encrypt(self._encryption_key, iv, padded)
        basic_parts = b"\x80" + struct.pack(">Q", current_time) + iv + ciphertext
        mac = hmac.new(self._signing_key, basic_parts, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(basic_parts + mac)

    def decrypt(self, token: bytes | str, ttl: Optional[int] = None) -> bytes:
        return self.decrypt_at_time(token, ttl=ttl, current_time=int(time.time()))

    def decrypt_at_time(
        self, token: bytes | str, ttl: Optional[int], current_time: int
    ) -> bytes:
        tok_bytes = token.encode("ascii") if isinstance(token, str) else token
        try:
            raw = base64.urlsafe_b64decode(tok_bytes)
        except Exception as exc:
            raise InvalidToken("invalid base64 token") from exc
        if len(raw) < 73 or raw[0] != 0x80:
            raise InvalidToken("invalid Fernet token header")
        basic_parts = raw[:-32]
        mac = raw[-32:]
        expected_mac = hmac.new(self._signing_key, basic_parts, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise InvalidToken("invalid HMAC")
        timestamp = struct.unpack(">Q", raw[1:9])[0]
        if ttl is not None:
            if timestamp + ttl < current_time:
                raise InvalidToken("token expired")
            if current_time + self.MAX_CLOCK_SKEW < timestamp:
                raise InvalidToken("token timestamp in future")
        iv = raw[9:25]
        ciphertext = raw[25:-32]
        if not ciphertext or (len(ciphertext) % 16) != 0:
            raise InvalidToken("invalid ciphertext length")
        padded = pure_aes_cbc_decrypt(self._encryption_key, iv, ciphertext)
        return pkcs7_unpad(padded, 16)


# ---------------------------------------------------------------------------
# Pure-Python RFC 7914 scrypt fallback (for macOS LibreSSL Python 3.9)
# ---------------------------------------------------------------------------


def _salsa20_8(b: List[int]) -> List[int]:
    x = list(b)
    for _ in range(4):
        # Column rounds
        t = (x[0] + x[12]) & 0xFFFFFFFF
        x[4] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[4] + x[0]) & 0xFFFFFFFF
        x[8] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[8] + x[4]) & 0xFFFFFFFF
        x[12] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[12] + x[8]) & 0xFFFFFFFF
        x[0] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        t = (x[5] + x[1]) & 0xFFFFFFFF
        x[9] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[9] + x[5]) & 0xFFFFFFFF
        x[13] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[13] + x[9]) & 0xFFFFFFFF
        x[1] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[1] + x[13]) & 0xFFFFFFFF
        x[5] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        t = (x[10] + x[6]) & 0xFFFFFFFF
        x[14] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[14] + x[10]) & 0xFFFFFFFF
        x[2] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[2] + x[14]) & 0xFFFFFFFF
        x[6] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[6] + x[2]) & 0xFFFFFFFF
        x[10] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        t = (x[15] + x[11]) & 0xFFFFFFFF
        x[3] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[3] + x[15]) & 0xFFFFFFFF
        x[7] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[7] + x[3]) & 0xFFFFFFFF
        x[11] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[11] + x[7]) & 0xFFFFFFFF
        x[15] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        # Row rounds
        t = (x[0] + x[3]) & 0xFFFFFFFF
        x[1] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[1] + x[0]) & 0xFFFFFFFF
        x[2] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[2] + x[1]) & 0xFFFFFFFF
        x[3] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[3] + x[2]) & 0xFFFFFFFF
        x[0] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        t = (x[5] + x[4]) & 0xFFFFFFFF
        x[6] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[6] + x[5]) & 0xFFFFFFFF
        x[7] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[7] + x[6]) & 0xFFFFFFFF
        x[4] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[4] + x[7]) & 0xFFFFFFFF
        x[5] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        t = (x[10] + x[9]) & 0xFFFFFFFF
        x[11] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[11] + x[10]) & 0xFFFFFFFF
        x[8] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[8] + x[11]) & 0xFFFFFFFF
        x[9] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[9] + x[8]) & 0xFFFFFFFF
        x[10] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

        t = (x[15] + x[14]) & 0xFFFFFFFF
        x[12] ^= ((t << 7) | (t >> 25)) & 0xFFFFFFFF
        t = (x[12] + x[15]) & 0xFFFFFFFF
        x[13] ^= ((t << 9) | (t >> 23)) & 0xFFFFFFFF
        t = (x[13] + x[12]) & 0xFFFFFFFF
        x[14] ^= ((t << 13) | (t >> 19)) & 0xFFFFFFFF
        t = (x[14] + x[13]) & 0xFFFFFFFF
        x[15] ^= ((t << 18) | (t >> 14)) & 0xFFFFFFFF

    return [(x[i] + b[i]) & 0xFFFFFFFF for i in range(16)]


def _scrypt_block_mix(words: List[int], r: int) -> List[int]:
    n_blocks = 2 * r
    x = words[(n_blocks - 1) * 16 : n_blocks * 16]
    even: List[int] = []
    odd: List[int] = []
    for i in range(n_blocks):
        blk = words[i * 16 : (i + 1) * 16]
        t = [x[j] ^ blk[j] for j in range(16)]
        x = _salsa20_8(t)
        if i % 2 == 0:
            even.extend(x)
        else:
            odd.extend(x)
    return even + odd


def _scrypt_romix(block: bytes, n: int, r: int) -> bytes:
    wcount = 32 * r
    fmt = f"<{wcount}I"
    x = list(struct.unpack(fmt, block))
    v: List[List[int]] = []
    for _ in range(n):
        v.append(x)
        x = _scrypt_block_mix(x, r)
    mask = n - 1
    idx_word = (2 * r - 1) * 16
    for _ in range(n):
        j = x[idx_word] & mask
        vj = v[j]
        x = _scrypt_block_mix([x[k] ^ vj[k] for k in range(wcount)], r)
    return struct.pack(fmt, *x)


def pure_scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int = 32) -> bytes:
    """RFC 7914 scrypt implemented in pure Python + stdlib PBKDF2-HMAC-SHA256."""
    if n < 2 or (n & (n - 1)) != 0:
        raise ValueError("n must be a power of 2 >= 2")
    block_size = 128 * r
    b = hashlib.pbkdf2_hmac("sha256", password, salt, 1, dklen=p * block_size)
    mixed = bytearray()
    for i in range(p):
        chunk = b[i * block_size : (i + 1) * block_size]
        mixed.extend(_scrypt_romix(chunk, n, r))
    return hashlib.pbkdf2_hmac("sha256", password, bytes(mixed), 1, dklen=dklen)


def derive_scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int = 32) -> bytes:
    """Derive a key with OpenSSL/cryptography C scrypt when available, else pure-Python RFC 7914 scrypt."""
    if HAS_NATIVE_SCRYPT:
        maxmem = max(32 * 1024 * 1024, 256 * n * r)
        return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=dklen)
    if HAS_CRYPTO_SCRYPT and _NativeCryptoScrypt is not None:
        return _NativeCryptoScrypt(salt=salt, length=dklen, n=n, r=r, p=p).derive(password)
    return pure_scrypt(password, salt=salt, n=n, r=r, p=p, dklen=dklen)


# ---------------------------------------------------------------------------
# High-level SecretBox (Fernet at rest + HMAC signed URL/OAuth tokens)
# ---------------------------------------------------------------------------


def generate_master_key() -> str:
    """Generate a new URL-safe base64 32-byte Fernet master key."""
    if HAS_CRYPTOGRAPHY and _NativeFernet is not None:
        return _NativeFernet.generate_key().decode("ascii")
    return PureFernet.generate_key().decode("ascii")


def load_or_create_master_key(
    key_env: Optional[str] = None,
    key_file: Optional[str] = None,
    auto_create: bool = False,
) -> str:
    env_val = (key_env if key_env is not None else os.environ.get("NOTIFY_HUB_MASTER_KEY", "")).strip()
    if env_val:
        return env_val
    # Prefer systemd LoadCredential directory ($CREDENTIALS_DIRECTORY/master.key) when present
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if cred_dir:
        cred_path = os.path.join(cred_dir, "master.key")
        if os.path.isfile(cred_path):
            with open(cred_path, "r", encoding="utf-8") as fh:
                val = fh.read().strip()
            if val:
                return val
    path = key_file or os.environ.get("NOTIFY_HUB_MASTER_KEY_FILE", "/etc/notify-hub/master.key")
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            val = fh.read().strip()
        if val:
            return val
    if auto_create and path:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        key = generate_master_key()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, (key + "\n").encode("ascii"))
        finally:
            os.close(fd)
        return key
    raise RuntimeError("Missing Notify Hub master key (NOTIFY_HUB_MASTER_KEY, CREDENTIALS_DIRECTORY, or master.key)")


def load_setup_token(
    token_env: Optional[str] = None,
    token_file: Optional[str] = None,
) -> str:
    """Read one-time bootstrap setup token from systemd LoadCredential, file, or environment."""
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if cred_dir:
        cred_path = os.path.join(cred_dir, "setup.token")
        if os.path.isfile(cred_path):
            with open(cred_path, "r", encoding="utf-8") as fh:
                val = fh.read().strip()
            if val:
                return val
    file_path = (token_file if token_file is not None else os.environ.get("NOTIFY_HUB_SETUP_TOKEN_FILE", "")).strip()
    if file_path and os.path.isfile(file_path):
        with open(file_path, "r", encoding="utf-8") as fh:
            val = fh.read().strip()
        if val:
            return val
    env_val = (token_env if token_env is not None else os.environ.get("NOTIFY_HUB_SETUP_TOKEN", "")).strip()
    return env_val


def ensure_setup_token_file(path: str) -> str:
    """Atomically create a 0600 high-entropy setup token file if missing (never prints the token)."""
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            existing = fh.read().strip()
        if existing:
            return existing
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(path, "r", encoding="utf-8") as fh:
            existing = fh.read().strip()
        if existing:
            return existing
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("ascii"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return token


class SecretBox:
    """Encrypts/decrypts credentials with Fernet and signs short-lived tokens."""

    def __init__(self, master_key: str | bytes) -> None:
        key_bytes = master_key.encode("ascii") if isinstance(master_key, str) else master_key
        # Validate key format up front via PureFernet check
        raw = base64.urlsafe_b64decode(key_bytes)
        if len(raw) != 32:
            raise ValueError("Invalid master key length; expected 32 decoded bytes")
        self._raw_key = raw
        self._hmac_key = hmac.new(raw, b"notify-hub-hmac-token-v1", hashlib.sha256).digest()
        if HAS_CRYPTOGRAPHY and _NativeFernet is not None:
            self._fernet: Any = _NativeFernet(key_bytes)
            self._is_native = True
        else:
            self._fernet = PureFernet(key_bytes)
            self._is_native = False

    @property
    def backend_name(self) -> str:
        return "cryptography" if self._is_native else "stdlib-pure-fernet"

    def encrypt_bytes(self, plaintext: bytes) -> str:
        return self._fernet.encrypt(plaintext).decode("ascii")

    def decrypt_bytes(self, ciphertext: str, ttl: Optional[int] = None) -> bytes:
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii"), ttl=ttl)
        except (_NativeInvalidToken, InvalidToken, ValueError, TypeError) as exc:
            raise InvalidToken("failed to decrypt secret") from exc

    def encrypt_text(self, plaintext: str) -> str:
        if plaintext == "":
            return ""
        return self.encrypt_bytes(plaintext.encode("utf-8"))

    def decrypt_text(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        return self.decrypt_bytes(ciphertext).decode("utf-8")

    def encrypt_json(self, obj: Any) -> str:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return self.encrypt_bytes(raw)

    def decrypt_json(self, ciphertext: str) -> Any:
        if not ciphertext:
            return {}
        raw = self.decrypt_bytes(ciphertext)
        return json.loads(raw.decode("utf-8"))

    def sign_payload(self, payload: Dict[str, Any]) -> str:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64_body = base64.urlsafe_b64encode(body).decode("ascii").rstrip("=")
        sig = hmac.new(self._hmac_key, b64_body.encode("ascii"), hashlib.sha256).digest()
        b64_sig = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{b64_body}.{b64_sig}"

    def verify_signed_payload(self, token: str, now: Optional[int] = None) -> Dict[str, Any]:
        if not token or "." not in token:
            raise InvalidToken("malformed token")
        parts = token.split(".")
        if len(parts) != 2:
            raise InvalidToken("malformed token parts")
        b64_body, b64_sig = parts
        expected_sig = hmac.new(self._hmac_key, b64_body.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(b64_sig, expected_b64):
            raise InvalidToken("invalid token signature")
        pad = "=" * ((4 - len(b64_body) % 4) % 4)
        try:
            data = json.loads(base64.urlsafe_b64decode(b64_body + pad).decode("utf-8"))
        except Exception as exc:
            raise InvalidToken("corrupted token payload") from exc
        if not isinstance(data, dict):
            raise InvalidToken("invalid payload type")
        exp = data.get("exp")
        cur = int(time.time()) if now is None else now
        if not isinstance(exp, int) or exp <= cur:
            raise InvalidToken("token expired")
        return data


# ---------------------------------------------------------------------------
# Centralized Secret Redaction Helper (AC-8 / AC-11)
# ---------------------------------------------------------------------------

_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(/m/)[^\s\"'?#]+"), r"\1[REDACTED]"),
    (re.compile(r"(/api/ui/media/)[^\s\"'?#]+"), r"\1[REDACTED]"),
    (re.compile(r"(/bind/email/confirm\?)[^\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(/api/email/confirm\?)[^\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(/callbacks/)[^\s\"'?#]+"), r"\1[REDACTED]"),
    (re.compile(r"(/api/oauth/)[^\s\"'?#]+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:nk|NHK)_[A-Za-z0-9_-]{8,}\b"), "nk_[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(X-Send-Key\s*:\s*)\S+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)([?&](?:access_token|corpsecret|secret|key|sign|token|code|state|ticket|password|passwd|auth|setup_token)=)[^&\s\"']+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"https://(?:oapi\.dingtalk\.com/robot/send|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send|open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/)[^\s\"']+"
        ),
        "[WEBHOOK_REDACTED]",
    ),
    (re.compile(r"(/open-apis/bot/v2/hook/)[A-Za-z0-9_-]+"), r"\1[REDACTED]"),
    (re.compile(r"(/)[A-Za-z0-9_-]{12,}(\.send\b)"), r"\1[REDACTED]\2"),
    (
        re.compile(
            r"(?i)(\"(?:app_secret|client_secret|secret|password|smtp_password|encoding_aes_key|encrypt_key|verification_token|send_key|webhook_url|setup_token)\"\s*:\s*\")[^\"]*(\")"
        ),
        r"\1[REDACTED]\2",
    ),
)


def redact_secrets(text: Any, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub tokens, SendKeys, webhook URLs, SMTP passwords and explicit secrets (len >= 8)."""
    s = "" if text is None else str(text)
    if not s:
        return ""
    # Sort longest first and require len >= 8 to prevent corrupting ordinary short words
    for secret in sorted({str(x) for x in extra_secrets if isinstance(x, str) and len(x) >= 8}, key=len, reverse=True):
        s = s.replace(secret, "[REDACTED]")
    for pattern, repl in _REDACT_PATTERNS:
        s = pattern.sub(repl, s)
    return s


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def mask_value(val: str, head: int = 4, tail: int = 4) -> str:
    s = (val or "").strip()
    if not s:
        return ""
    if len(s) <= head + tail:
        return s[:2] + "••••"
    return f"{s[:head]}••••••••{s[-tail:]}"
