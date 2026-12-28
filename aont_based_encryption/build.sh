#!/bin/bash
# Builds bin/libAontBasedEncryption.so against the system OpenSSL (1.1.1 or 3.x).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p bin
# SHA256() is deprecated (but supported) in OpenSSL 3.x, hence -Wno-deprecated-declarations.
g++ -std=gnu++17 -O3 -Wall -Wextra -Wno-deprecated-declarations -fPIC -shared \
    AontBasedEncryption.cpp -o bin/libAontBasedEncryption.so -lcrypto
echo "Built $(pwd)/bin/libAontBasedEncryption.so"
