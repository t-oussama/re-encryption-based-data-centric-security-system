#!/bin/bash
# Start worker nodes in the background.
#
#   WN/start-cluster.sh                              # node1 and node2 of cluster-configs/
#   WN/start-cluster.sh cluster-configs/node1.yaml   # explicit configuration files
#
# The nodes register with the Trusted Authority, which must be running and must know the
# same enrolment secret (WN_ENROLMENT_TOKEN in the environment of both).
# PIDs and logs go to WN/.pids/.
set -euo pipefail
cd "$(dirname "$0")"
PYTHON=${PYTHON:-python3}
: "${WN_ENROLMENT_TOKEN:?set WN_ENROLMENT_TOKEN to the enrolment token of the TA (workerNodes.enrolmentToken)}"

[ $# -gt 0 ] || set -- cluster-configs/node1.yaml cluster-configs/node2.yaml
mkdir -p .pids
for config in "$@"; do
    name=$(basename "$config" .yaml)
    nohup "$PYTHON" main.py "$config" >> ".pids/$name.log" 2>&1 &
    echo $! > ".pids/$name.pid"
    echo "started $name (pid $!) -> .pids/$name.log"
done
