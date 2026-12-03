#!/bin/bash
# =============================================================================
# EST Validation Server — Native Runner (no Docker / no NGINX required)
#
# Starts:
#   - HTTP  :8080  CA cert download (/cacert.pem) and health check (/health)
#   - HTTPS :8443  Cisco libest EST server (/.well-known/est/)
#   - HTTPS :8081  mTLS protected endpoint (OpenSSL s_server, -Verify 2,
#                  NIAP cipher allowlist, static SHA-384 OCSP staple)
#   - HTTPS :$NO_STAPLE_PORT (optional, if env var set) mTLS endpoint WITHOUT
#                  OCSP stapling for negative verification
#
# Environment variables:
#   OPENSSL          OpenSSL binary (default: /opt/homebrew/bin/openssl if
#                    present, else openssl on PATH)
#   OCSP_DAYS        Validity in days for the static OCSP staple (default: 30)
#   NO_STAPLE_PORT   If set (e.g. 8083), also starts an mTLS listener without
#                    OCSP stapling on that port for negative testing
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="${SCRIPT_DIR}/local_run"
CA_DIR="${WORK_DIR}/estCA"
PRIV_DIR="${CA_DIR}/private"
OCSP_DAYS="${OCSP_DAYS:-30}"

if [ -n "${OPENSSL:-}" ]; then
    OPENSSL_BIN="${OPENSSL}"
elif [ -x "/opt/homebrew/bin/openssl" ]; then
    OPENSSL_BIN="/opt/homebrew/bin/openssl"
else
    OPENSSL_BIN="openssl"
fi

ESTSERVER_BIN="${SCRIPT_DIR}/build/libest/example/server/.libs/estserver"
if [ ! -x "${ESTSERVER_BIN}" ]; then
    ESTSERVER_BIN="${SCRIPT_DIR}/build/libest/example/server/estserver"
fi
if [ ! -x "${ESTSERVER_BIN}" ]; then
    echo "ERROR: libest estserver binary not found. Run ./build_native.sh first." >&2
    exit 1
fi

mkdir -p "${WORK_DIR}"
cd "${WORK_DIR}"

if [ ! -f "${PRIV_DIR}/estservercertandkey.pem" ]; then
    echo "=== Initializing Local Certificate Authority (NIAP Profile) ==="
    mkdir -p "${CA_DIR}/newcerts" "${CA_DIR}/certs" "${CA_DIR}/crl" "${PRIV_DIR}"
    chmod 700 "${PRIV_DIR}"
    touch "${CA_DIR}/index.txt"
    echo "unique_subject = no" > "${CA_DIR}/index.txt.attr"
    echo "01" > "${CA_DIR}/serial"

    cat > estExampleCA.cnf << 'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir              = ./estCA
certs            = $dir/certs
crl_dir          = $dir/crl
database         = $dir/index.txt
new_certs_dir    = $dir/newcerts
certificate      = $dir/cacert.crt
serial           = $dir/serial
private_key      = $dir/private/cakey.pem
x509_extensions  = usr_cert
default_days     = 365
default_crl_days = 30
default_md       = sha384
preserve         = no
policy           = policy_match
unique_subject   = no
[ policy_match ]
countryName            = optional
stateOrProvinceName    = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied
emailAddress           = optional
[ req ]
default_bits       = 3072
default_md         = sha384
distinguished_name = req_distinguished_name
attributes         = req_attributes
[ req_distinguished_name ]
countryName            = Country Name (2 letter code)
stateOrProvinceName    = State or Province Name
organizationName       = Organization Name
commonName             = Common Name
[ req_attributes ]
[ usr_cert ]
basicConstraints       = CA:FALSE
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
keyUsage               = critical,digitalSignature
extendedKeyUsage       = clientAuth
[ v3_ca ]
basicConstraints       = critical,CA:true,pathlen:0
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
keyUsage               = critical,keyCertSign,cRLSign
EOF

    echo "Generating Root CA (ECDSA P-384, SHA-384)..."
    "${OPENSSL_BIN}" ecparam -name secp384r1 -genkey -noout -out "${PRIV_DIR}/cakey.pem"
    chmod 600 "${PRIV_DIR}/cakey.pem"
    "${OPENSSL_BIN}" req -new -x509 -sha384 -days 3650 -key "${PRIV_DIR}/cakey.pem" \
        -out "${CA_DIR}/cacert.crt" \
        -subj "/C=JP/ST=Tokyo/O=NIAP Test Lab/CN=EST Validation Root CA" \
        -extensions v3_ca -config estExampleCA.cnf

    echo "Generating Server Certificate (ECDSA P-384, SHA-384, NIAP extensions)..."
    "${OPENSSL_BIN}" ecparam -name secp384r1 -genkey -noout -out "${PRIV_DIR}/estserver.key"
    chmod 600 "${PRIV_DIR}/estserver.key"

    cat > server_ext.cnf << 'EOF'
[ server_cert ]
basicConstraints        = CA:FALSE
subjectKeyIdentifier    = hash
authorityKeyIdentifier  = keyid,issuer
keyUsage                = critical,digitalSignature
extendedKeyUsage        = serverAuth,1.3.6.1.5.5.7.3.28
subjectAltName          = @san_names
authorityInfoAccess     = OCSP;URI:http://localhost:8082
[ san_names ]
DNS.1 = est-server
DNS.2 = localhost
IP.1  = 127.0.0.1
IP.2  = 10.0.2.2
[ req ]
distinguished_name = req_dn
[ req_dn ]
EOF

    "${OPENSSL_BIN}" req -new -sha384 -key "${PRIV_DIR}/estserver.key" \
        -out "${CA_DIR}/estserver.csr" \
        -subj "/C=JP/ST=Tokyo/O=NIAP Test Lab/CN=est-server"

    "${OPENSSL_BIN}" x509 -req -sha384 -days 397 -in "${CA_DIR}/estserver.csr" \
        -CA "${CA_DIR}/cacert.crt" -CAkey "${PRIV_DIR}/cakey.pem" \
        -CAcreateserial -out "${PRIV_DIR}/estserver.crt" \
        -extfile server_ext.cnf -extensions server_cert

    cat "${PRIV_DIR}/estserver.crt" "${PRIV_DIR}/estserver.key" > "${PRIV_DIR}/estservercertandkey.pem"
    chmod 600 "${PRIV_DIR}/estservercertandkey.pem"
    cat "${PRIV_DIR}/estserver.crt" "${CA_DIR}/cacert.crt" > "${PRIV_DIR}/estserver-chain.pem"
    cp "${CA_DIR}/cacert.crt" trustedcerts.crt
fi

# Always ensure estserver-chain.pem exists (for upgrades from older local_run)
if [ ! -f "${PRIV_DIR}/estserver-chain.pem" ]; then
    cat "${PRIV_DIR}/estserver.crt" "${CA_DIR}/cacert.crt" > "${PRIV_DIR}/estserver-chain.pem"
fi

# Regenerate static SHA-384 OCSP staple on every start so validity is fresh
SERVER_SERIAL="$("${OPENSSL_BIN}" x509 -in "${PRIV_DIR}/estserver.crt" -noout -serial | cut -d= -f2)"
printf "V\t301231235959Z\t\t%s\tunknown\t/C=JP/ST=Tokyo/O=NIAP Test Lab/CN=est-server\n" \
    "${SERVER_SERIAL}" > "${CA_DIR}/ocsp_index.txt"
"${OPENSSL_BIN}" ocsp -issuer "${CA_DIR}/cacert.crt" -cert "${PRIV_DIR}/estserver.crt" \
    -no_nonce -reqout "${CA_DIR}/ocsp_req.der"
"${OPENSSL_BIN}" ocsp -reqin "${CA_DIR}/ocsp_req.der" -index "${CA_DIR}/ocsp_index.txt" \
    -CA "${CA_DIR}/cacert.crt" -rsigner "${CA_DIR}/cacert.crt" -rkey "${PRIV_DIR}/cakey.pem" \
    -rmd sha384 -ndays "${OCSP_DAYS}" -respout "${CA_DIR}/ocsp_good.der"
echo "Generated static SHA-384 OCSP staple: ${CA_DIR}/ocsp_good.der (valid ${OCSP_DAYS} days)"

# Serve CA cert and health check over HTTP on port 8080
mkdir -p html
cp "${CA_DIR}/cacert.crt" html/cacert.pem
printf "OK\n" > html/health
echo "Serving CA cert at http://localhost:8080/cacert.pem"
(cd html && python3 -m http.server 8080 --bind 127.0.0.1) &
HTTP_PID=$!

export EST_TRUSTED_CERTS="${WORK_DIR}/trustedcerts.crt"
export EST_CACERTS_RESP="${CA_DIR}/cacert.crt"
export EST_OPENSSL_CACONFIG="${WORK_DIR}/estExampleCA.cnf"
export LD_LIBRARY_PATH="${SCRIPT_DIR}/build/libest/src/est/.libs${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export DYLD_LIBRARY_PATH="${SCRIPT_DIR}/build/libest/src/est/.libs${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}"

echo "Starting libest EST server on port 8443..."
"${ESTSERVER_BIN}" \
    -p 8443 \
    -c "estCA/private/estservercertandkey.pem" \
    -k "estCA/private/estservercertandkey.pem" \
    -r "estrealm" \
    -v < /dev/null &
EST_PID=$!

echo "Starting mTLS + OCSP-stapling server on port 8081 (${OPENSSL_BIN})..."
"${OPENSSL_BIN}" s_server \
    -accept 127.0.0.1:8081 \
    -cert "${PRIV_DIR}/estserver-chain.pem" \
    -key "${PRIV_DIR}/estserver.key" \
    -CAfile "${CA_DIR}/cacert.crt" \
    -Verify 2 \
    -status_file "${CA_DIR}/ocsp_good.der" \
    -cipher "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256" \
    -ciphersuites "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" \
    -www < /dev/null &
MTLS_PID=$!

NO_STAPLE_PID=""
if [ -n "${NO_STAPLE_PORT:-}" ]; then
    echo "Starting negative-test mTLS server (NO OCSP staple) on port ${NO_STAPLE_PORT}..."
    "${OPENSSL_BIN}" s_server \
        -accept "127.0.0.1:${NO_STAPLE_PORT}" \
        -cert "${PRIV_DIR}/estserver-chain.pem" \
        -key "${PRIV_DIR}/estserver.key" \
        -CAfile "${CA_DIR}/cacert.crt" \
        -Verify 2 \
        -cipher "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256" \
        -ciphersuites "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" \
        -www < /dev/null &
    NO_STAPLE_PID=$!
fi

cleanup() {
    echo "Shutting down servers..."
    kill "${HTTP_PID}" "${EST_PID}" "${MTLS_PID}" ${NO_STAPLE_PID:+"${NO_STAPLE_PID}"} 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "Servers are running!"
echo "  CA cert / health:     http://localhost:8080/cacert.pem"
echo "  EST (libest):         https://localhost:8443/.well-known/est/"
echo "  mTLS (OCSP stapled):  https://localhost:8081/protected/"
if [ -n "${NO_STAPLE_PORT:-}" ]; then
    echo "  mTLS (no staple):     https://localhost:${NO_STAPLE_PORT}/protected/"
fi
echo "Press Ctrl+C to stop."
wait
