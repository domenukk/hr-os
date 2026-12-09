#!/bin/sh
set -eu
exec python3 -B "$(dirname "$0")/test_runner_scripts.py" "boot-and-screenshot" "$@"
