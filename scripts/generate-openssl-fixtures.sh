#!/bin/sh
# Writes Tests/TLSTests/Fixtures/openssl: a CA, server certificates for
# localhost with each key type, an expired one, and one from an untrusted CA.
# Run from the package root. Needs openssl 3.
set -eu
D=Tests/TLSTests/Fixtures/openssl
mkdir -p "$D"
cd "$D"
cat > ext.cnf <<'X'
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
X
ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.pem" \
    -days 36500 -subj "/CN=$1" -extensions ca -config ext.cnf -set_serial 1 2>/dev/null
}
leaf() { # name keyargs ca days
  openssl req -new -newkey $2 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=localhost" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -set_serial 0x$(openssl rand -hex 8) \
    -days "$4" -extfile ext.cnf -extensions leaf -out "$1.pem" 2>/dev/null
  rm "$1.csr"
}
ca ca
ca untrusted-ca
leaf ecdsa-p256 "ec -pkeyopt ec_paramgen_curve:P-256" ca 36500
leaf ecdsa-p384 "ec -pkeyopt ec_paramgen_curve:P-384" ca 36500
leaf rsa2048 "rsa:2048" ca 36500
leaf ed25519 "ed25519" ca 36500
leaf untrusted "ec -pkeyopt ec_paramgen_curve:P-256" untrusted-ca 36500
# Expired: valid for one day in 2020. openssl 3.0's x509 can't back-date,
# so python's cryptography signs it with the CA key.
python3 - <<'P'
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import ipaddress
ca_key = serialization.load_pem_private_key(open("ca.key", "rb").read(), None)
ca = x509.load_pem_x509_certificate(open("ca.pem", "rb").read())
key = ec.generate_private_key(ec.SECP256R1())
cert = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
    .issuer_name(ca.subject).public_key(key.public_key()).serial_number(99)
    .not_valid_before(datetime.datetime(2020, 1, 1)).not_valid_after(datetime.datetime(2020, 1, 2))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    .sign(ca_key, hashes.SHA256()))
open("expired.pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))
open("expired.key", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
P
rm ext.cnf untrusted-ca.key
openssl x509 -in ca.pem -outform DER -out ca.der
rm ca.key

# DER copies of the leaf certificates, for the in-memory test server.
for name in ecdsa-p256 ecdsa-p384 rsa2048 ed25519 expired untrusted; do
    openssl x509 -in "$name.pem" -outform der -out "$name.der"
done
