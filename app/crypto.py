from __future__ import annotations

import base64
import hashlib
import hmac
import random
import re
from typing import Any

from Crypto.Cipher import AES

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="


def evp_bytes_to_key(pw: bytes, salt: bytes, length: int = 48) -> bytes:
    digest = b""
    prev = b""
    while len(digest) < length:
        prev = hashlib.md5(prev + pw + salt).digest()
        digest += prev
    return digest[:length]


def aes_decrypt(b64_blob: str, passphrase: str) -> str:
    raw = base64.b64decode(b64_blob)
    if raw[:8] != b"Salted__":
        raise ValueError("not an openssl Salted__ blob")
    salt = raw[8:16]
    kv = evp_bytes_to_key(passphrase.encode(), salt, 48)
    cipher = AES.new(kv[:32], AES.MODE_CBC, kv[32:])
    pt = cipher.decrypt(raw[16:])
    pad = pt[-1]
    if not 1 <= pad <= 16:
        raise ValueError("invalid PKCS7 padding")
    return pt[:-pad].decode()


def unmangle(text: str) -> str:
    rev = text[::-1]
    stripped = "".join(ch for i, ch in enumerate(rev) if i % 4 != 3)
    shifted = "".join(
        ALPHA[(ALPHA.index(ch) - 26) % len(ALPHA)] if ch in ALPHA else ch
        for ch in stripped
    )
    chars = list(shifted)
    for i in range(0, len(chars) - 1, 2):
        chars[i], chars[i + 1] = chars[i + 1], chars[i]
    return "".join(chars)


def pb_first_field(buf: bytes) -> bytes:
    i = 0
    n = len(buf)
    while i < n:
        tag, shift = 0, 0
        while i < n:
            b = buf[i]
            i += 1
            tag |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                break
        wire_type = tag & 7
        if wire_type == 2:
            length, shift = 0, 0
            while i < n:
                b = buf[i]
                i += 1
                length |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            return buf[i : i + length]
        if wire_type == 0:
            while i < n and (buf[i] & 0x80):
                i += 1
            i += 1
        elif wire_type == 5:
            i += 4
        elif wire_type == 1:
            i += 8
        else:
            break
    return b""


def make_probe(hmac_key: str) -> str:
    msg = f"{0x80}.{random.randint(400, 4000)}"
    sig = hmac.new(hmac_key.encode(), msg.encode(), hashlib.sha256).hexdigest()[:20]
    return f"{msg}.{sig}"


def extract_key_candidates(js: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"'([A-Za-z0-9._]{8,32})'", js)))


def extract_hex_blobs(html_text: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"'(0a91[0-9a-f]{200,})'", html_text)))


def split_extras(url: str) -> dict[str, Any]:
    mirrors: list[str] = []
    safe_url: str | None = None

    m = re.search(r"#m=([^#]*)$", url)
    if m:
        mirrors = [item for item in m.group(1).split(",") if item]
        url = url[: m.start()]

    s = re.search(r"#s=([^#]*)$", url)
    if s:
        safe_url = s.group(1)
        url = url[: s.start()]

    return {"url": url, "mirrors": mirrors, "safe_url": safe_url}
