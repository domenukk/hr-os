#!/bin/sh
# Test HR-OS AArch64 browser in QEMU via test_runner_scripts.py
set -eu
exec python3 -B "$(dirname "$0")/test_runner_scripts.py" aarch64-browser "$@"

