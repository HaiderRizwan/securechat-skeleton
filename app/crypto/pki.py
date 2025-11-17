"""X.509 validation helpers.

Checks implemented according to the assignment:

* Certificate is issued by the configured Root CA.
* Certificate is currently valid (not before/not after).
* Common Name (CN) or DNSName SAN matches expected hostname.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


@dataclass
class CertBundle:
    """In‑memory representation of a certificate and its public key."""

    cert: x509.Certificate

    @property
    def public_key(self):
        return self.cert.public_key()


def load_cert(path: str) -> CertBundle:
    """Load an X.509 certificate from *path* (PEM)."""

    with open(path, "rb") as f:
        data = f.read()
    cert = x509.load_pem_x509_certificate(data, backend=default_backend())
    return CertBundle(cert=cert)


def verify_cert_signed_by(cert: x509.Certificate, issuer_cert: x509.Certificate) -> None:
    """Raise on invalid signature, otherwise return ``None``."""

    issuer_public_key = issuer_cert.public_key()
    issuer_public_key.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )


def check_hostname(cert: x509.Certificate, expected_hostname: str) -> bool:
    """Return True if CN or a DNS SAN matches *expected_hostname*."""

    # Try SAN first
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san.get_values_for_type(x509.DNSName):
            if name == expected_hostname:
                return True
    except x509.ExtensionNotFound:
        pass

    # Fallback to CN
    for attribute in cert.subject.get_attributes_for_type(x509.NameOID.COMMON_NAME):
        if attribute.value == expected_hostname:
            return True

    return False


def validate_peer_certificate(
    peer_cert_pem: bytes,
    ca_cert_path: str,
    expected_hostname: Optional[str] = None,
) -> CertBundle:
    """Validate a peer certificate against our Root CA and (optionally) hostname.

    :raises ValueError: if any check fails.
    :returns: :class:`CertBundle` for further use (e.g. signature verification).
    """

    peer_cert = x509.load_pem_x509_certificate(peer_cert_pem, backend=default_backend())
    ca_bundle = load_cert(ca_cert_path)

    # 1) Signature chain
    try:
        verify_cert_signed_by(peer_cert, ca_bundle.cert)
    except Exception as exc:  # cryptography-specific exceptions
        raise ValueError(f"BAD_CERT: signature invalid: {exc}") from exc

    # 2) Validity window
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    if not (peer_cert.not_valid_before <= now <= peer_cert.not_valid_after):
        raise ValueError("BAD_CERT: certificate expired or not yet valid")

    # 3) Hostname / CN match
    if expected_hostname is not None and not check_hostname(peer_cert, expected_hostname):
        raise ValueError("BAD_CERT: hostname/CN mismatch")

    return CertBundle(cert=peer_cert)

