#!/bin/sh
set -eu
exec python3 -B "$(dirname "$0")/build_kernel.py" "servo-user" "$@"
