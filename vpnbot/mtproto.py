"""Проверка MTProxy настоящим рукопожатием: obfuscated2 + intermediate, req_pq_multi → resPQ.

Нужен python3-cryptography (есть в Ubuntu). Секрет читается вызывающим кодом и
никуда не выводится.
"""
import hashlib
import os
import socket
import struct
import time
from typing import Tuple

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    AVAILABLE = True
except Exception:  # pragma: no cover
    AVAILABLE = False


def _ctr(key: bytes, iv: bytes):
    return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()


def probe_packet(secret_hex: str, dc: int):
    secret = bytes.fromhex(secret_hex.strip())
    while True:
        init = bytearray(os.urandom(64))
        if (init[0] == 0xEF or bytes(init[:4]) in (b"HEAD", b"POST", b"GET ", b"OPTI", b"\xdd" * 4,
                                                    b"\xee" * 4, b"\x16\x03\x01\x02")
                or init[4:8] == b"\0" * 4):
            continue
        break
    init[56:60] = b"\xee" * 4
    init[60:62] = struct.pack("<h", dc)
    rev = bytes(init[8:56])[::-1]
    enc = _ctr(hashlib.sha256(bytes(init[8:40]) + secret).digest(), bytes(init[40:56]))
    dec = _ctr(hashlib.sha256(rev[:32] + secret).digest(), rev[32:48])
    init_enc = enc.update(bytes(init))
    body = (b"\0" * 8 + struct.pack("<q", int(time.time() * 2 ** 32) & ~3) + struct.pack("<i", 20)
            + struct.pack("<I", 0xBE7E8EF1) + os.urandom(16))
    return bytes(init[:56]) + init_enc[56:] + enc.update(struct.pack("<i", len(body)) + body), dec


def is_pq_reply(plain):
    return len(plain) >= 28 and plain[24:28] == struct.pack("<I", 0x05162463)


def handshake(host: str, port: int, secret_hex: str, dc: int = 2, timeout: float = 10) -> Tuple[bool, float, str]:
    """(успех, секунды, пояснение)."""
    if not AVAILABLE:
        return False, 0.0, "нет python3-cryptography"
    packet, dec = probe_packet(secret_hex, dc)
    t0 = time.monotonic()
    buf = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(packet)
            while len(buf) < 28:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
    except socket.timeout:
        pass
    except OSError as e:
        return False, time.monotonic() - t0, f"нет соединения ({type(e).__name__})"
    spent = time.monotonic() - t0
    plain = dec.update(buf)
    if is_pq_reply(plain):
        return True, spent, f"{spent:.2f} с"
    return False, spent, "нет ответа" if not buf else "неверный ответ"
