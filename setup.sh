#!/bin/bash
# One-time setup: Python dependencies, the cipher library, development certificates and keys.
#
#   bash setup.sh                        # default users: user1 (admin), user2 (read/write), user3 (read-only)
#   bash setup.sh --users alice:A bob:W  # other users (see utils/generate_keys.py)
#   PYTHON=.venv/bin/python bash setup.sh
#
# Needs g++ and the OpenSSL headers (libssl-dev on Debian/Ubuntu) for the cipher library.
set -euo pipefail
cd "$(dirname "$0")"
PYTHON=${PYTHON:-python3}

echo "[1/4] Python dependencies"
"$PYTHON" -m pip install -r requirements.txt

echo "[2/4] Building the cipher library"
bash aont_based_encryption/build.sh

echo "[3/4] Development TLS certificates (certs/, for local experiments only)"
if [ ! -f certs/ca.crt ]; then
    "$PYTHON" utils/generate_dev_certs.py
else
    echo "certs/ already exists: keeping it"
fi

echo "[4/4] TA and user keys (stay local: they are git-ignored)"
"$PYTHON" utils/generate_keys.py "$@"

cat <<EOF

Next:
  export WN_ENROLMENT_TOKEN=\$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  python3 TA/main.py &            # or: cd TA && python3 main.py [config.yaml]
  WN/start-cluster.sh             # two worker nodes on this machine
  python3 Client/main.py user1    # interactive client
EOF
