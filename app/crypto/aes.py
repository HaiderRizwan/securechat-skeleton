"""AES‑128 ECB + PKCS#7 padding helpers.

The assignment explicitly restricts you to *block‑cipher only* (ECB mode)
to keep the focus on protocol‑level protections (signatures, seqno, etc.).

This module intentionally exposes a very small API:

    encrypt_aes128_ecb(key: bytes, plaintext: bytes) -> bytes
    decrypt_aes128_ecb(key: bytes, ciphertext: bytes) -> bytes

The caller is responsible for providing a 16‑byte key derived from DH.
"""

from __future__ import annotations

from typing import Final

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.hazmat.backends import default_backend


_BLOCK_SIZE_BITS: Final[int] = 128
_KEY_LEN_BYTES: Final[int] = 16  # AES‑128


def _mk_cipher(key: bytes) -> Cipher:
    if len(key) != _KEY_LEN_BYTES:
        raise ValueError("AES‑128 key must be exactly 16 bytes")
    return Cipher(
        algorithms.AES(key),
        modes.ECB(),
        backend=default_backend(),
    )


def encrypt_aes128_ecb(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt ``plaintext`` with AES‑128 ECB and PKCS#7 padding."""

    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")

    cipher = _mk_cipher(key)
    padder = PKCS7(_BLOCK_SIZE_BITS).padder()
    padded = padder.update(plaintext) + padder.finalize()

    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def decrypt_aes128_ecb(key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES‑128 ECB ciphertext and remove PKCS#7 padding."""

    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("ciphertext must be bytes")

    cipher = _mk_cipher(key)
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = PKCS7(_BLOCK_SIZE_BITS).unpadder()
    return unpadder.update(padded) + unpadder.finalize()

