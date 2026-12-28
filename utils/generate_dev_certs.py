#!/usr/bin/env python3
"""Create a development CA and TLS certificates for the TA and the worker nodes.

Usage:  python utils/generate_dev_certs.py [outputDir]      (default: <repo>/certs)

These certificates are for local experiments only: the CA private key sits next to them.
"""
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DAYS = 825


def name(commonName):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, commonName)])


def write(path, data, private=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    print('wrote', path)


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'certs'))
    os.makedirs(out, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    caKey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    caSki = x509.SubjectKeyIdentifier.from_public_key(caKey.public_key())
    caCert = (x509.CertificateBuilder().subject_name(name('re-encryption PoC dev CA')).issuer_name(name('re-encryption PoC dev CA'))
              .public_key(caKey.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(caSki, critical=False)
              .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                           data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                           crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
              .sign(caKey, hashes.SHA256()))
    write(os.path.join(out, 'ca.key'), pem(caKey), private=True)
    write(os.path.join(out, 'ca.crt'), caCert.public_bytes(serialization.Encoding.PEM))

    for node in ('ta', 'wn'):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (x509.CertificateBuilder().subject_name(name(f'{node} (dev)')).issuer_name(caCert.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=DAYS))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(caSki), critical=False)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .sign(caKey, hashes.SHA256()))
        write(os.path.join(out, f'{node}.key'), pem(key), private=True)
        write(os.path.join(out, f'{node}.crt'), cert.public_bytes(serialization.Encoding.PEM))


if __name__ == '__main__':
    main()
