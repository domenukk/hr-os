#!/bin/sh
# Run Servo browser rendering integration test via test_runner_scripts.py
set -eu
exec python3 -B "$(dirname "$0")/test_runner_scripts.py" servo-browser "$@"

