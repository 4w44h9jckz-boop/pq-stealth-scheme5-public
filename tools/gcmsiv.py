"""AES-256-GCM-SIV (RFC 8452), in the Python standard library only, for the vector generator.

    seal(key, nonce, plaintext, aad=b"") -> ciphertext || tag
    open_(key, nonce, sealed, aad=b"")   -> plaintext, or None if the tag does not verify

**Why it exists.** `gen_vectors.py` imports nothing outside the standard library and nothing
from `crates/`, so the note profile's vectors (ERC-NNNN) need an AEAD written here. It is
written from RFC 8452 Section 4 and FIPS 197, not from the Rust crate the reference uses.

**What checks it.** `tools/test-gen-vectors.py` runs it against every AEAD_AES_256_GCM_SIV
vector of RFC 8452 Appendix C, vendored in `vectors/tier1/aes-256-gcm-siv-rfc8452.json`, and its
AES against FIPS 197 Appendix C.3. Where the `cryptography` package is installed it also
compares random inputs with that implementation. None of it is constant-time, and it is not for
anything but generating and checking vectors.
"""

from __future__ import annotations

KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16

# --------------------------------------------------------------------------------------
# AES-256 encryption, FIPS 197. Only the forward cipher: GCM-SIV never decrypts a block.
# --------------------------------------------------------------------------------------


def _xtime(b: int) -> int:
    b <<= 1
    return (b ^ 0x11B) if b & 0x100 else b


def _gmul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = _xtime(a)
        b >>= 1
    return out


def _sbox() -> list[int]:
    """FIPS 197 Section 5.1.1: the multiplicative inverse in GF(2^8), then the affine map."""
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break
    out = []
    for a in range(256):
        x = inv[a]
        s = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        out.append(s ^ 0x63)
    return out


SBOX = _sbox()
ROUNDS = 14  # AES-256


def expand_key(key: bytes) -> list[list[int]]:
    """FIPS 197 Section 5.2, Nk = 8: fifteen 16-byte round keys."""
    if len(key) != KEY_BYTES:
        raise ValueError("AES-256 takes a 32-byte key")
    nk = 8
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (ROUNDS + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % nk == 4:
            t = [SBOX[b] for b in t]
        words.append([a ^ b for a, b in zip(words[i - nk], t)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(ROUNDS + 1)]


def encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    """FIPS 197 Section 5.1. The state is column-major: byte i is row i % 4, column i // 4."""
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for r in range(1, ROUNDS + 1):
        s = [SBOX[b] for b in s]
        # ShiftRows: row j moves left by j columns.
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r != ROUNDS:
            mixed = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                mixed += [
                    _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                    _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2),
                ]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[r])]
    return bytes(s)


# --------------------------------------------------------------------------------------
# POLYVAL, RFC 8452 Section 3.
# --------------------------------------------------------------------------------------

# x^128 + x^127 + x^126 + x^121 + 1. Field elements are 16-byte strings read little-endian:
# bit i of the integer is the coefficient of x^i.
_POLY = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1


def _dot(a: int, b: int) -> int:
    """a * b * x^-128 mod the polynomial: RFC 8452's dot()."""
    v = 0
    while b:
        if b & 1:
            v ^= a
        a <<= 1
        b >>= 1
    # Divide by x, 128 times. The polynomial's constant term is 1, so adding it clears the
    # lowest bit whenever that bit is set, and the result is then divisible by x.
    for _ in range(128):
        if v & 1:
            v ^= _POLY
        v >>= 1
    return v


def polyval(h: bytes, data: bytes) -> bytes:
    """POLYVAL(H, X_1, ..., X_s) over `data`, which must be whole 16-byte blocks."""
    if len(h) != 16 or len(data) % 16:
        raise ValueError("POLYVAL takes a 16-byte key and whole 16-byte blocks")
    hk = int.from_bytes(h, "little")
    s = 0
    for i in range(0, len(data), 16):
        s = _dot(s ^ int.from_bytes(data[i:i + 16], "little"), hk)
    return s.to_bytes(16, "little")


# --------------------------------------------------------------------------------------
# AEAD_AES_256_GCM_SIV, RFC 8452 Section 4.
# --------------------------------------------------------------------------------------


def _pad16(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 16)


def derive_keys(key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    """(message_authentication_key, message_encryption_key): the first 8 bytes of
    AES(key, le32(i) || nonce) for i = 0..5."""
    if len(nonce) != NONCE_BYTES:
        raise ValueError("AES-GCM-SIV takes a 12-byte nonce")
    rk = expand_key(key)
    halves = [encrypt_block(rk, i.to_bytes(4, "little") + nonce)[:8] for i in range(6)]
    return b"".join(halves[:2]), b"".join(halves[2:])


def _tag(auth_key: bytes, enc_rk: list[list[int]], nonce: bytes, plaintext: bytes,
         aad: bytes) -> bytes:
    lengths = (8 * len(aad)).to_bytes(8, "little") + (8 * len(plaintext)).to_bytes(8, "little")
    s = bytearray(polyval(auth_key, _pad16(aad) + _pad16(plaintext) + lengths))
    for i in range(NONCE_BYTES):
        s[i] ^= nonce[i]
    s[15] &= 0x7F
    return encrypt_block(enc_rk, bytes(s))


def _ctr(enc_rk: list[list[int]], tag: bytes, data: bytes) -> bytes:
    """AES-CTR from `tag` with its top bit set; the first 32 bits count, little-endian,
    wrapping."""
    block = bytearray(tag)
    block[15] |= 0x80
    counter = int.from_bytes(block[:4], "little")
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = encrypt_block(enc_rk, counter.to_bytes(4, "little") + bytes(block[4:]))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        counter = (counter + 1) & 0xFFFFFFFF
    return bytes(out)


def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """ciphertext || tag."""
    auth_key, enc_key = derive_keys(key, nonce)
    enc_rk = expand_key(enc_key)
    tag = _tag(auth_key, enc_rk, nonce, plaintext, aad)
    return _ctr(enc_rk, tag, plaintext) + tag


def open_(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes | None:
    """The plaintext, or None if `sealed` is shorter than a tag or its tag does not verify."""
    if len(sealed) < TAG_BYTES:
        return None
    auth_key, enc_key = derive_keys(key, nonce)
    enc_rk = expand_key(enc_key)
    ct, tag = sealed[:-TAG_BYTES], sealed[-TAG_BYTES:]
    plaintext = _ctr(enc_rk, tag, ct)
    if _tag(auth_key, enc_rk, nonce, plaintext, aad) != tag:
        return None
    return plaintext
