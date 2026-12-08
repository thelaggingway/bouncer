"""Name-constrained interception CA for the gateway.

mitmproxy's own CA could mint a certificate for any name, so a stolen key would let whoever holds
a box's network position impersonate any site. This CA's NameConstraints limit it to the secret
hosts, so the worst a thief can forge is a fake response from one of those APIs.
"""
import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def permitted(hosts):
    # A DNS subtree "x.com" covers x.com and every subdomain, which is what "*.x.com" means here.
    return sorted({h.lower().strip().removeprefix("*.") for h in hosts if h.strip()})


def make_ca(hosts, common_name="bouncer gateway CA", days=365):
    names = permitted(hosts)
    if not names:
        raise ValueError("a name-constrained CA needs at least one host")
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "bouncer")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))  # tolerate box clock skew
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName(n) for n in names],
                                            excluded_subtrees=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def write_ca(out_dir, hosts, **kw):
    """Write mitmproxy-ca.pem (key + cert, what mitmproxy loads from confdir) and mitmproxy-ca-cert.pem."""
    key, cert = make_ca(hosts, **kw)
    os.makedirs(out_dir, exist_ok=True)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    both = os.path.join(out_dir, "mitmproxy-ca.pem")
    fd = os.open(both, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key_pem + cert_pem)
    os.chmod(both, 0o600)  # O_CREAT's mode is ignored if the file already existed
    with open(os.path.join(out_dir, "mitmproxy-ca-cert.pem"), "wb") as f:
        f.write(cert_pem)
    return cert
