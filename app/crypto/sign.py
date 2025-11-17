"""RSA PKCS#1 v1.5 + SHA‑256 sign/verify helpers."""

from __future__ import annotations

from typing import Optional

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def load_private_key_pem(path: str, password: Optional[bytes] = None) -> rsa.RSAPrivateKey:
    """Load an RSA private key from a PEM file."""

    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=password, backend=default_backend())


def load_public_key_pem(path: str) -> rsa.RSAPublicKey:
    """Load an RSA public key from a PEM file."""

    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_public_key(data, backend=default_backend())


def rsa_sign_sha256(priv: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """Sign *data* with RSA PKCS#1 v1.5 + SHA‑256."""

    return priv.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def rsa_verify_sha256(pub: rsa.RSAPublicKey, signature: bytes, data: bytes) -> bool:
    """Verify an RSA PKCS#1 v1.5 + SHA‑256 signature.

    Returns ``True`` if signature is valid, ``False`` otherwise.
    """

    from cryptography.exceptions import InvalidSignature

    try:
        pub.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False

