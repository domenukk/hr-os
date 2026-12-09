#!/bin/sh
set -eu
exec python3 -B "$(dirname "$0")/../boot/test_runner_scripts.py" "test-compile-webserver" "$@"
