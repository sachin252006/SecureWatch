"""Create a lab CA, server cert (localhost) and one client cert per user (CN = username). Lab use only."""
import datetime, sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

out = Path(sys.argv[1] if len(sys.argv) > 1 else "certs")
out.mkdir(exist_ok=True)
now = datetime.datetime.now(datetime.timezone.utc)


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureWatch Lab"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def save(stem, k, c):
    (out / f"{stem}.key").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (out / f"{stem}.key").chmod(0o600)
    (out / f"{stem}.crt").write_bytes(c.public_bytes(serialization.Encoding.PEM))


def issue(cn, k, ca_key, ca_cert, eku, san=None, ca=False):
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(ca_cert.subject if ca_cert else name(cn))
         .public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now)
         .not_valid_after(now + datetime.timedelta(days=365)).add_extension(x509.BasicConstraints(ca=ca, path_length=None), True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), False)
    return b.sign(ca_key or k, hashes.SHA256())


ck = key()
ca = issue("SecureWatch Lab CA", ck, None, None, None, ca=True)
save("ca", ck, ca)
sk = key()
save("server", sk, issue("localhost", sk, ck, ca, ExtendedKeyUsageOID.SERVER_AUTH, san="localhost"))
for u in ("admin", "alice", "bob"):
    k = key()
    save(f"client-{u}", k, issue(u, k, ck, ca, ExtendedKeyUsageOID.CLIENT_AUTH))
print(f"Certificates written to {out}/")
