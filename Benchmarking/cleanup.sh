#!/bin/bash
# Remove what benchmark runs left behind: chunk data on the worker nodes, downloads and the
# benchmark logs. (Client/logs/<block size>/ is kept: those are the measurement results.)
cd "$(dirname "$0")"
rm -rf ../Client/data ../WN/data ../WN/data-node2 logs state
