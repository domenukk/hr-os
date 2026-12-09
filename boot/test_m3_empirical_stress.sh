#!/bin/sh
# Run M3 Challenger empirical stress test suite via test_runner_scripts.py
set -eu
exec python3 -B "$(dirname "$0")/test_runner_scripts.py" m3-stress "$@"

