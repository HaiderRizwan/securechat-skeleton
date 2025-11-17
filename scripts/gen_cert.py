"""Issue server/client cert signed by Root CA (SAN=DNSName(CN))."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def main() -> None:
    parser = argparse.ArgumentParser(description="Issue server/client certificate signed by Root CA")
    parser.add_argument("--cn", required=True, help="Common Name / hostname (e.g. server.local)")
    parser.add_argument("--out", required=True, help="Output prefix, e.g. certs/server")
    parser.add_argument(
        "--ca-prefix",
        default="certs/ca",
        help="CA prefix used by gen_ca.py (default: certs/ca)",
    )
    args = parser.parse_args()

    ca_key_path = Path(args.ca_prefix).with_suffix(".key.pem")
    ca_cert_path = Path(args.ca_prefix).with_suffix(".cert.pem")

    with ca_key_path.open("rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())

    with ca_cert_path.open("rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), backend=default_backend())

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.cn)])
    now = datetime.now(timezone.utc)

    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(args.cn)]),
            critical=False,
        )
    )

    cert = cert_builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())

    out_prefix = Path(args.out)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)

    key_path = out_prefix.with_suffix(".key.pem")
    cert_path = out_prefix.with_suffix(".cert.pem")

    with key_path.open("wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with cert_path.open("wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"Leaf key:  {key_path}")
    print(f"Leaf cert: {cert_path}")


if __name__ == "__main__":
    main()

