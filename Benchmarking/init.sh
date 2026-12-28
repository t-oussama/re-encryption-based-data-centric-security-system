#!/bin/bash
# Run Client/PerformanceTest.py for several cipher block sizes: for each block size the TA and
# two worker nodes are started with a fresh state, the benchmark runs, and they are stopped.
#
#   ./init.sh                                   # block size 32, file sizes 5MB 500MB 1GB
#   ./init.sh 512 1024 2048                     # other block sizes
#   SIZES="5MB" POLICY=strict WINDOW=60 ./init.sh
#   TLS=off ./init.sh                           # without TLS (isolated host only)
#
# Needs `bash setup.sh` once (dependencies, cipher library, certificates, keys) and the input
# files data/random_text_<size> (utils/generateRandomInput.py). Server logs go to
# Benchmarking/logs/, the measurements to Client/logs/<block size>/ (overwritten).
set -uo pipefail
cd "$(dirname "$0")"
root=$(cd .. && pwd)
PYTHON=${PYTHON:-python3}
[ $# -gt 0 ] || set -- 32
SIZES=${SIZES:-5MB 500MB 1GB}
POLICY=${POLICY:-lazy}
WINDOW=${WINDOW:-300}
TLS=${TLS:-on}

tlsFlag=()
scheme=https
if [ "$TLS" = off ]; then
    tlsFlag=(--no-tls)
    scheme=http
elif [ ! -f "$root/certs/ca.crt" ]; then
    echo "certs/ is missing: run 'python utils/generate_dev_certs.py' (or TLS=off)" >&2
    exit 1
fi

# One enrolment secret per run, shared by the TA and the worker nodes through the environment.
export WN_ENROLMENT_TOKEN=${WN_ENROLMENT_TOKEN:-$("$PYTHON" -c 'import secrets; print(secrets.token_hex(16))')}
mkdir -p logs

start() {   # name directory arguments...
    local name=$1 dir=$2
    shift 2
    (
        cd "$dir" || exit 1
        nohup "$PYTHON" "$@" >> "$root/Benchmarking/logs/$name.log" 2>&1 &
        echo $! > "$root/Benchmarking/logs/$name.pid"
    )
    echo "started $name (pid "$(cat "logs/$name.pid")")"
}
stop() {
    for pidFile in logs/*.pid; do
        [ -f "$pidFile" ] || continue
        if pid=$(cat "$pidFile") && kill "$pid" 2>/dev/null; then
            echo "stopped $(basename "$pidFile" .pid) (pid $pid)"
        fi
        rm -f "$pidFile"
    done
}
trap stop EXIT
status=0

waiting() {   # url
    "$PYTHON" - "$1" <<'EOF'
import ssl, sys, urllib.request
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
try:
    urllib.request.urlopen(sys.argv[1], timeout=2, context=context)
except OSError:
    sys.exit(1)
EOF
}
wait_http() {   # url...
    for url in "$@"; do
        for _ in $(seq 1 60); do
            waiting "$url" && return 0
            sleep 0.5
        done
    done
    echo "some component did not become ready (see logs/*.log)" >&2
    return 1
}

for blockSize in "$@"; do
    echo "== block size $blockSize, policy $POLICY, access window ${WINDOW}s"
    rm -rf state ../Client/data ../WN/data ../WN/data-node2
    "$PYTHON" setup.py --block-size "$blockSize" --policy "$POLICY" --window "$WINDOW" "${tlsFlag[@]}"
    start ta "$root/TA" main.py "$root/Benchmarking/config.yaml"
    start node1 "$root/WN" main.py cluster-configs/node1.yaml
    start node2 "$root/WN" main.py cluster-configs/node2.yaml
    wait_http "$scheme://localhost:5000/health" "$scheme://localhost:8080/health" "$scheme://localhost:8081/health" || exit 1
    # shellcheck disable=SC2086
    # shellcheck disable=SC2086
    (cd ../Client && "$PYTHON" PerformanceTest.py "$blockSize" $SIZES) || status=1
    stop
done
exit $status
