#!/bin/sh
set -eu

CERT_DIR="/etc/nginx/certs"
CRT="${CERT_DIR}/server.crt"
KEY="${CERT_DIR}/server.key"
PUB_OUT="/usr/share/nginx/html/tls-cert.crt"
SAN_IP="${TLS_SAN_IP:-10.100.31.12}"
EXTRA_SANS="${TLS_EXTRA_SANS:-}"

mkdir -p "$CERT_DIR"

SAN="IP:${SAN_IP},IP:127.0.0.1,DNS:localhost"
if [ -n "$EXTRA_SANS" ]; then
  SAN="${SAN},${EXTRA_SANS}"
fi

STAMP_FILE="${CERT_DIR}/.san_stamp"
NEED_GEN=0
if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
  NEED_GEN=1
elif [ ! -f "$STAMP_FILE" ] || [ "$(cat "$STAMP_FILE")" != "$SAN" ]; then
  NEED_GEN=1
fi

if [ "$NEED_GEN" -eq 1 ]; then
  echo "[tls] Generating LAN self-signed SAN certificate for: ${SAN}"
  openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
    -keyout "$KEY" \
    -out "$CRT" \
    -subj "/CN=${SAN_IP}/O=Agentic-Soc/OU=LAN-Ingest" \
    -addext "subjectAltName=${SAN}" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth"
  chmod 600 "$KEY"
  chmod 644 "$CRT"
  printf '%s' "$SAN" > "$STAMP_FILE"
fi

# Publish public certificate only (never private key) for easy download in vendor UIs (e.g. ExtraHop).
cp "$CRT" "$PUB_OUT"
chmod 644 "$PUB_OUT"
