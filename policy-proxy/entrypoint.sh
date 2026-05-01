#!/usr/bin/env bash
# Stateless boot: every artifact this script generates lives in tmpfs and
# disappears on container exit.
set -euo pipefail

CA_DIR=/etc/squid/ssl_cert
CA_KEY="${CA_DIR}/ca.key"
CA_CERT="${CA_DIR}/ca.pem"
SSL_DB=/tmp/ssl_db
RUNTIME=/etc/squid/runtime
ACTIVE="${RUNTIME}/active-policy.conf"
mkdir -p "${RUNTIME}"

# 1. Mint a throwaway CA into tmpfs. Key never leaves this container.
if [[ ! -s "${CA_CERT}" ]]; then
    mkdir -p "${CA_DIR}"
    openssl req -new -newkey rsa:2048 -sha256 -days 1 -nodes -x509 \
        -keyout "${CA_KEY}" -out "${CA_CERT}" \
        -subj "/CN=absolute-netcheck-lab CA (ephemeral)" 2>/dev/null
    cat "${CA_KEY}" >> "${CA_CERT}"
    chmod 0600 "${CA_KEY}" "${CA_CERT}"
fi

# 2. Initialise the per-host cert DB (also tmpfs).
if [[ ! -d "${SSL_DB}/certs" ]]; then
    /usr/lib/squid/security_file_certgen -c -s "${SSL_DB}" -M 4MB >/dev/null
fi

# 3. Default policy = allow-all.
if [[ ! -e "${ACTIVE}" ]]; then
    ln -sf /etc/squid/squid.conf.d/allow-all.conf "${ACTIVE}"
fi

# 4. Validate then launch.
squid -k parse -f /etc/squid/squid.conf
squid -N -f /etc/squid/squid.conf &
SQUID_PID=$!

# 5. Admin API (foreground; PID 1).
exec python3 /usr/local/bin/admin.py
