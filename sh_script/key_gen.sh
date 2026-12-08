#!/bin/bash
set -e

# Usage: key_gen.sh [output-dir]   (default: key)
OUTPUT_DIR="${1:-key}"
MIGTD_SIGNER_EKU_OID="${MIGTD_SIGNER_EKU_OID:-1.3.6.1.4.1.32473.1.1}"
mkdir -p "$OUTPUT_DIR"

# 1. Create the Root CA Key and Certificate
openssl ecparam -name secp384r1 -genkey -noout -out "$OUTPUT_DIR/ca.key"
if [ ! -s "$OUTPUT_DIR/ca.key" ]; then
	echo "Error: Root CA key ($OUTPUT_DIR/ca.key) was not generated successfully." >&2
	exit 1
fi
openssl req -x509 -new -nodes -key "$OUTPUT_DIR/ca.key" -sha384 -days 3650 -out "$OUTPUT_DIR/root_ca.crt" -subj "/C=US/ST=CA/L=Santa Clara/O=MigTD Issuer/CN=MigTD Root CA"

# 2. Create the Intermediate CA Key and Certificate
openssl ecparam -name secp384r1 -genkey -noout -out "$OUTPUT_DIR/intermediate_ca.key"
if [ ! -s "$OUTPUT_DIR/intermediate_ca.key" ]; then
	echo "Error: Intermediate CA key ($OUTPUT_DIR/intermediate_ca.key) was not generated successfully." >&2
	exit 1
fi
openssl req -new -nodes -key "$OUTPUT_DIR/intermediate_ca.key" -sha384 -out "$OUTPUT_DIR/intermediate_ca.csr" -subj "/C=US/ST=CA/L=Santa Clara/O=MigTD Intermediate Issuer/CN=MigTD Intermediate CA"
# Sign the intermediate CA with RFC 5280 §4.2.1.9 BasicConstraints cA=TRUE
# and §4.2.1.3 KeyUsage keyCertSign,cRLSign so it is recognised as a real
# issuing CA. Without these extensions, a stolen leaf key could be used to
# sign a new "fake leaf" and extend the peer chain — see
# validate_peer_cert_chain's CA-attribute check.
openssl x509 -req -in "$OUTPUT_DIR/intermediate_ca.csr" -CA "$OUTPUT_DIR/root_ca.crt" -CAkey "$OUTPUT_DIR/ca.key" -CAcreateserial -sha384 -days 1825 -extfile <(printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n') -out "$OUTPUT_DIR/intermediate_ca.crt"

# 3. Create the End-Entity (Server/Client) Key and Certificate
openssl ecparam -name secp384r1 -genkey -noout -out "$OUTPUT_DIR/issuer.key"
if [ ! -s "$OUTPUT_DIR/issuer.key" ]; then
	echo "Error: End-Entity key ($OUTPUT_DIR/issuer.key) was not generated successfully." >&2
	exit 1
fi
openssl req -new -nodes -key "$OUTPUT_DIR/issuer.key" -sha384 -out "$OUTPUT_DIR/issuer.csr" -subj "/C=US/ST=CA/L=Santa Clara/O=MigTD Issuer/CN=MigTD Info Issuer"
# Add an explicit Key Usage so the cert is encoded as X.509 v3 (openssl
# omits the [0] version field and produces a v1 certificate when no v3
# extensions are present, which the in-tree x509 parser rejects). The
# leaf MUST NOT be a CA — no BasicConstraints, no keyCertSign. The default EKU
# uses the RFC 5612 documentation PEN; production issuers must override
# MIGTD_SIGNER_EKU_OID with their allocated dedicated signer-purpose OID.
openssl x509 -req -in "$OUTPUT_DIR/issuer.csr" -CA "$OUTPUT_DIR/intermediate_ca.crt" -CAkey "$OUTPUT_DIR/intermediate_ca.key" -CAcreateserial -sha384 -days 365 -extfile <(printf 'keyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' "$MIGTD_SIGNER_EKU_OID") -out "$OUTPUT_DIR/issuer.crt"

# 4. Concat them into cert chain
cat "$OUTPUT_DIR/issuer.crt" "$OUTPUT_DIR/intermediate_ca.crt" "$OUTPUT_DIR/root_ca.crt" > "$OUTPUT_DIR/migtd_issuer_chain.pem"

# 5. Convert issuer key to PKCS8
openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt -in "$OUTPUT_DIR/issuer.key" -out "$OUTPUT_DIR/issuer_pkcs8.key"

if [ ! -s "$OUTPUT_DIR/issuer_pkcs8.key" ]; then
	echo "Error: PKCS8 key ($OUTPUT_DIR/issuer_pkcs8.key) was not generated successfully." >&2
	exit 1
fi
echo "Certificate chain and keys generated successfully in $OUTPUT_DIR."