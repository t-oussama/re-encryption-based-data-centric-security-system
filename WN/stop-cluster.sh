#!/bin/bash
# Stop the worker nodes started by start-cluster.sh (SIGTERM: in-flight re-encryptions are
# finished or reconciled by the TA when the node is back).
cd "$(dirname "$0")"
status=0
for pidFile in .pids/*.pid; do
    [ -f "$pidFile" ] || continue
    if pid=$(cat "$pidFile") && kill "$pid" 2>/dev/null; then
        echo "stopped $(basename "$pidFile" .pid) (pid $pid)"
    else
        echo "$(basename "$pidFile" .pid) is not running"
    fi
    rm -f "$pidFile"
done
exit $status
