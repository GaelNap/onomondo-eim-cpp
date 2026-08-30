#!/bin/bash
# Generate the eIM certificates to the GSMA SGP.32 v1.2 profiles:
#
#   * an operator CA (the trust anchor the eUICC/IPA is provisioned with,
#     unless an existing operator CA is supplied via CA_CERT/CA_KEY)
#   * CERT.EIM.TLS  per SGP.32 section 2.6.4.4: ECDSA, CN=<eimId> + C=<country>,
#     keyUsage critical digitalSignature, SAN with dNSName + registeredID
#   * CERT.EIM.ECDSA (eUICC package signing) per SGP.32 section 2.6.4.3
#
# The IPA validates the ESipa TLS server against the anchor and matches the
# SNI/hostname against the SAN dNSName. SGP.32 section 2.6.3.2 mandates
# TLS_ECDHE_ECDSA_* cipher suites, so the keys MUST be EC (prime256v1 or
# brainpoolP256r1) - an RSA certificate fails inside the TLS handshake.
#
# All parameters can be overridden via environment variables:
#   EIM_ID       - the eimId; with EIM_ID_TYPE=oid this is the OID in dotted form
#   EIM_FQDN     - SAN dNSName, the SNI value and the eIM's default TLS domain
#   EIM_OID      - SAN registeredID
#   COUNTRY      - mandatory C= RDN
#   CURVE        - prime256v1 (default) or brainpoolP256r1
#   DAYS         - leaf validity (default 398, per CA/Browser and SGP.26 practice)
#   OUT_DIR      - output directory (default: current directory)
#   PREFIX       - file name prefix (default: demo_eim)
#   CA_CERT/CA_KEY - use an existing CA instead of generating one

set -e

EIM_ID="${EIM_ID:-1.3.6.1.4.1.3.66666.1.800.10}"
EIM_FQDN="${EIM_FQDN:-eim.local.des.com}"
EIM_OID="${EIM_OID:-1.3.6.1.4.1.3.66666.1.800.10}"
COUNTRY="${COUNTRY:-DK}"
CURVE="${CURVE:-prime256v1}"
DAYS="${DAYS:-398}"
OUT_DIR="${OUT_DIR:-.}"
PREFIX="${PREFIX:-demo_eim}"

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

if [ -z "$CA_CERT" ]; then
    CA_CERT="${PREFIX}_ca.crt"
    CA_KEY="${PREFIX}_ca.key"
    if [ ! -f "$CA_CERT" ]; then
        echo "Generating operator CA ($CURVE)..."
        openssl ecparam -genkey -name "$CURVE" -noout -out "$CA_KEY"
        openssl req -key "$CA_KEY" -new -x509 -days 3650 -sha256 \
            -subj "/C=$COUNTRY/O=eIM Operator/CN=eIM Operator Root CA" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -addext "subjectKeyIdentifier=hash" \
            -out "$CA_CERT"
    fi
fi

ext_file=$(mktemp)
trap 'rm -f "$ext_file"' EXIT

make_cert() {
    local name="$1" eku="$2" san="$3"
    echo "Generating $name..."
    openssl ecparam -genkey -name "$CURVE" -noout -out "$name.key"
    openssl req -key "$name.key" -new -sha256 \
        -subj "/C=$COUNTRY/CN=$EIM_ID" -out "$name.csr"
    {
        echo "basicConstraints=CA:FALSE"
        echo "keyUsage=critical,digitalSignature"
        echo "subjectKeyIdentifier=hash"
        echo "authorityKeyIdentifier=keyid"
        [ -n "$eku" ] && echo "extendedKeyUsage=$eku"
        [ -n "$san" ] && echo "subjectAltName=$san"
    } > "$ext_file"
    openssl x509 -req -in "$name.csr" -CA "$CA_CERT" -CAkey "$CA_KEY" \
        -CAcreateserial -days "$DAYS" -sha256 -extfile "$ext_file" -out "$name.crt"
    rm -f "$name.csr"
}

# CERT.EIM.TLS (SGP.32 2.6.4.4): SAN with at least one dNSName and exactly
# one registeredID. EKU serverAuth (+clientAuth, matching SGP.26's profile).
make_cert "${PREFIX}_tls" "serverAuth,clientAuth" "DNS:$EIM_FQDN,RID:$EIM_OID"

# CERT.EIM.ECDSA (SGP.32 2.6.4.3): eUICC package signing.
make_cert "${PREFIX}_sign" "" ""

# Chain file for SSL_CTX_use_certificate_chain_file (leaf first, then CA).
cat "${PREFIX}_tls.crt" "$CA_CERT" > "${PREFIX}_tls_chain.crt"

echo
echo "Done. Files in $OUT_DIR:"
echo "  $CA_CERT                - trust anchor (provision into trustedPublicKeyDataTls)"
echo "  ${PREFIX}_tls.crt/.key  - CERT.EIM.TLS (ESipa server)"
echo "  ${PREFIX}_tls_chain.crt - leaf+CA chain for the ESipa server"
echo "  ${PREFIX}_sign.crt/.key - CERT.EIM.ECDSA (eUICC package signing)"
openssl x509 -in "${PREFIX}_tls.crt" -noout -subject -ext subjectAltName,keyUsage | sed 's/^/  /'
