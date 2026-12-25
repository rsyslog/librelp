#!/usr/bin/env python3
"""Generate the name-check test certificates for librelp tests/tls-certs.

All certificates are signed by the testbench CA (tls-certs/ca.pem +
ca-key.pem) and share one RSA key (namecheck-key.pem).  Each certificate
carries a crafted identity that must NOT satisfy a name check for
"sender.example.com" (or "*.example.com"), except the control certificate.
"""
import datetime
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, ExtensionOID

out = sys.argv[1]
ca_dir = sys.argv[2]

ca_cert = x509.load_pem_x509_certificate(open(ca_dir + "/ca.pem", "rb").read())
ca_key = serialization.load_pem_private_key(open(ca_dir + "/ca-key.pem", "rb").read(), None)

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open(out + "/namecheck-key.pem", "wb").write(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption()))


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def raw_san(entries):
    """Build a raw subjectAltName value. entries: list of (tag, bytes)."""
    body = b"".join(bytes([0x80 | tag]) + der_len(len(v)) + v for tag, v in entries)
    return bytes([0x30]) + der_len(len(body)) + body


def attr(oid, val):
    return x509.NameAttribute(oid, val)


def make(name, subject_attrs, san=None, raw=None):
    nb = datetime.datetime(2026, 1, 1)
    na = datetime.datetime(2118, 1, 1)
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name(subject_attrs))
         .issuer_name(ca_cert.subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(na)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH,
                                               ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if san is not None:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if raw is not None:
        b = b.add_extension(x509.UnrecognizedExtension(ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
                                                       raw_san(raw)), critical=False)
    cert = b.sign(ca_key, hashes.SHA256())
    open(out + "/namecheck-" + name + ".pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))


# control: the legitimate sender
make("good", [attr(NameOID.COMMON_NAME, "sender.example.com")])
# CN text hidden in OU before the real CN (UJcfT0)
make("ou-first", [attr(NameOID.ORGANIZATIONAL_UNIT_NAME, "CN=sender.example.com"),
                  attr(NameOID.COMMON_NAME, "other.example.com")])
# CN text hidden in O, certificate without any CN (UJcfT0 variant)
make("o-only", [attr(NameOID.ORGANIZATION_NAME, "x/CN=sender.example.com")])
# CN text in OU after the real CN (GnuTLS prints the DN in reverse order)
make("ou-last", [attr(NameOID.COMMON_NAME, "other.example.com"),
                 attr(NameOID.ORGANIZATIONAL_UNIT_NAME, "CN=sender.example.com")])
# two CN attributes: ambiguous identity must not be used
make("two-cn", [attr(NameOID.COMMON_NAME, "sender.example.com"),
                attr(NameOID.COMMON_NAME, "other.example.com")])
# URI and e-mail SANs are no DNS names (SiaIq0)
make("uri-san", [attr(NameOID.COMMON_NAME, "other.example.com")],
     san=[x509.UniformResourceIdentifier("sender.example.com")])
make("email-san", [attr(NameOID.COMMON_NAME, "Bob Smith")],
     san=[x509.RFC822Name("bob@corp.example.com")])
# dNSName with embedded NUL (gkVke2), tag 2 = dNSName
make("nul-san", [attr(NameOID.COMMON_NAME, "other.example.com")],
     raw=[(2, b"sender.example.com\x00.evil.example.org")])
# dNSName with a line break for log injection (vXUghN)
make("nl-san", [attr(NameOID.COMMON_NAME, "other.example.com")],
     raw=[(2, b"evil.example.org\nreceive: FORGED-LINE")])
# overlong dNSName in front of a matching one (GnuTLS stopped at the long one)
make("long-san", [attr(NameOID.COMMON_NAME, "other.example.com")],
     raw=[(2, b"a" * 1500 + b".example.org"), (2, b"sender.example.com")])
