#!/bin/sh
set -eu
exec python3 -B "$(dirname "$0")/../boot/create_servo_disk.py" "$@"
