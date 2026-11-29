#!/usr/bin/env python3
"""Generate disposable RSA, CA, and TLS fixtures for one local lab run."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def write_key(path, key):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    path.chmod(0o600)


def validity():
    now = datetime.now(timezone.utc)
    return now - timedelta(days=1), now + timedelta(days=3650)


def write_cert(path, cert):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    path.chmod(0o644)


def generate(root):
    ca_key = private_key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LiteLLM Lab CA")])
    not_before, not_after = validity()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    server_key = private_key()
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "collector")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name).issuer_name(ca_name).public_key(server_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("collector"), x509.DNSName("login.microsoftonline.com"),
        ]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    # JWT signing, CA signing, and TLS server keys are independent.
    write_key(root / "idp/private_key.pem", private_key())
    write_key(root / "tls/lab-ca.key", ca_key)
    write_key(root / "tls/server.key", server_key)
    write_cert(root / "tls/lab-ca.pem", ca_cert)
    write_cert(root / "tls/server.crt", server_cert)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: generate_fixtures.py <empty-lab-fixture-directory>")
    output = Path(sys.argv[1])
    output.mkdir(parents=True, exist_ok=True)
    generate(output)
