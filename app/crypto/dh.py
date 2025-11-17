"""Classic DH helpers + Trunc16(SHA256(Ks)) derivation.

We use the ``cryptography`` high‑level DH primitives to avoid
implementing big‑integer math ourselves. The public parameters
``p`` and ``g`` as well as public values ``A``/``B`` are always
exposed as Python ``int`` to match the assignment specification.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Final, Tuple

from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.backends import default_backend


_KEY_LEN_BYTES: Final[int] = 16  # AES‑128 key length


@dataclass
class DHParams:
    """Container for DH parameters in integer form."""

    p: int
    g: int


@dataclass
class DHKeyPair:
    """Represents a DH private/public key pair."""

    params: DHParams
    private_key: dh.DHPrivateKey
    public_value: int  # g^a mod p


def generate_parameters(key_size: int = 2048) -> DHParams:
    """Generate safe DH parameters and return them as integers."""

    parameters = dh.generate_parameters(generator=2, key_size=key_size, backend=default_backend())
    numbers = parameters.parameter_numbers()
    return DHParams(p=numbers.p, g=numbers.g)


def generate_keypair(params: DHParams) -> DHKeyPair:
    """Generate a DH key pair for the given parameters."""

    dh_params = dh.DHParameterNumbers(params.p, params.g).parameters(default_backend())
    private_key = dh_params.generate_private_key()
    public_numbers = private_key.public_key().public_numbers()
    return DHKeyPair(params=params, private_key=private_key, public_value=public_numbers.y)


def derive_shared_secret(my_private: DHKeyPair, peer_public_value: int) -> bytes:
    """Compute the raw shared secret Ks as big‑endian bytes."""

    peer_public_numbers = dh.DHPublicNumbers(peer_public_value, dh.DHParameterNumbers(my_private.params.p, my_private.params.g))
    peer_public_key = peer_public_numbers.public_key(default_backend())
    shared = my_private.private_key.exchange(peer_public_key)
    # ``shared`` is already big‑endian bytes per cryptography's contract.
    return shared


def kdf_trunc16_from_shared(shared_secret: bytes) -> bytes:
    """Derive a 16‑byte AES key from ``shared_secret`` using SHA‑256."""

    digest = hashlib.sha256(shared_secret).digest()
    return digest[:_KEY_LEN_BYTES]


def derive_aes_key_from_int(ks_int: int) -> bytes:
    """Assignment‑style helper: SHA256(big‑endian(Ks)) then Trunc16."""

    if ks_int <= 0:
        raise ValueError("Ks integer must be positive")
    ks_bytes = ks_int.to_bytes((ks_int.bit_length() + 7) // 8, byteorder="big")
    return kdf_trunc16_from_shared(ks_bytes)

