version := `python3 -B -c 'import pathlib, tomllib; print(tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))["package"]["version"])'`
qemu_x86_accel := `os="$(uname -s)"; arch="$(uname -m)"; if [ "$os" = "Linux" ] && [ "$arch" = "x86_64" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then echo "-accel kvm -cpu host"; elif [ "$os" = "Darwin" ] && [ "$arch" = "x86_64" ]; then echo "-accel hvf -cpu host"; else echo "-accel tcg -cpu max"; fi`
qemu_aarch64_accel := `os="$(uname -s)"; arch="$(uname -m)"; if [ "$os" = "Linux" ] && { [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; } && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then echo "-accel kvm -cpu host"; elif [ "$os" = "Darwin" ] && { [ "$arch" = "arm64" ] || [ "$arch" = "aarch64" ]; }; then echo "-accel hvf -cpu host"; else echo "-accel tcg -cpu max"; fi`

default:
    @just --list

# ══════════════════════════════════════════════════════════════════════════════
# 1. Host Simulator, Workspace Quality & Cross-Repo Verification
# ══════════════════════════════════════════════════════════════════════════════

# Build hr-os host simulator and nested-virtualization library
[group('workspace')]
build:
    cargo build -j 2 --all-targets

# Run HR-OS host Rust workspace tests (without LLVM codegen)
[group('workspace')]
test:
    cargo test -j 2 --workspace --all-targets -- --test-threads=2

# Run HR-OS host Rust workspace tests with LLVM codegen enabled
[group('workspace')]
test-codegen:
    cargo test -j 2 --workspace --all-targets --features codegen -- --test-threads=2

# Run a specific integration test suite
[group('workspace')]
test-suite suite:
    cargo test -j 2 --test "{{suite}}" -- --test-threads=2

# Run a single test by name
[group('workspace')]
test-one name:
    cargo test -j 2 "{{name}}" -- --test-threads=2

# Run cross-repo smoke verification against sibling ../hr-lang
[group('workspace')]
verify-with-hr-lang:
    python3 -B scripts/verify_with_hr_lang.py

# Run LibAFL ExFAT and URL/HTTP security fuzzing unit tests
[group('workspace')]
test-fuzz:
    cargo test -j 2 --manifest-path fuzz/Cargo.toml -- --test-threads=2

# Run Clippy across the HR-OS workspace, fuzz crate, and optional flm_port crate
[group('workspace')]
clippy:
    cargo clippy -j 2 --workspace --all-targets -- -D warnings
    cargo clippy -j 2 --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
    [ ! -d ../edge0-rs ] || cargo clippy -j 2 --manifest-path boot/flm_port/Cargo.toml --all-targets -- -D warnings

# Check Rust formatting across HR-OS workspace, bare-metal crates, fuzz, and standalone ports
[group('workspace')]
fmt-check:
    cargo fmt -p hr-os -- --check
    cargo fmt --manifest-path runtime_nostd/Cargo.toml -- --check
    cargo fmt --manifest-path libc_stubs/Cargo.toml -- --check
    cargo fmt --manifest-path libhr_user/Cargo.toml -- --check
    cargo fmt --manifest-path fuzz/Cargo.toml -- --check
    python3 -B -c "import sys; sys.path.insert(0, 'scripts'); from lint_hygiene import audit_standalone_port_rustfmt; errs = audit_standalone_port_rustfmt('.'); sys.stderr.write('\n'.join(errs) + '\n') if errs else None; sys.exit(1 if errs else 0)"

# Format all Rust crates in HR-OS
[group('workspace')]
fmt:
    cargo fmt -p hr-os
    cargo fmt --manifest-path runtime_nostd/Cargo.toml
    cargo fmt --manifest-path libc_stubs/Cargo.toml
    cargo fmt --manifest-path libhr_user/Cargo.toml
    cargo fmt --manifest-path fuzz/Cargo.toml
    python3 -B -c "import sys; sys.path.insert(0, 'scripts'); from lint_hygiene import audit_standalone_port_rustfmt; errs = audit_standalone_port_rustfmt('.', check=False); sys.stderr.write('\n'.join(errs) + '\n') if errs else None; sys.exit(1 if errs else 0)"

# Run repository hygiene and architectural invariant checks
[group('workspace')]
hygiene:
    python3 -B scripts/lint_hygiene.py --self-test
    python3 -B scripts/lint_hygiene.py

# Boot HR-OS natively as a Linux host process via hr-os-sim
[group('workspace')]
host-run file='boot/src/main_host.hr':
    cargo run -j 2 --bin hr-os-sim -- host-run "{{file}}"

# Run host-platform OS tests via hr-os-sim
[group('workspace')]
test-host:
    cargo run -j 2 --bin hr-os-sim -- test-host

# ══════════════════════════════════════════════════════════════════════════════
# 2. HR-OS — Bare-Metal Microkernel, Native Servo Engine & Cobalt Desktop Shell
# ══════════════════════════════════════════════════════════════════════════════

# Run all offline HR-OS bare-metal crate host tests and boot/ unit & CDP suites
[group('hr-os')]
test-os:
    cargo +nightly test -j 2 --manifest-path runtime_nostd/Cargo.toml --target x86_64-unknown-linux-gnu --lib -- --test-threads=2
    cd libc_stubs && cargo +nightly test -j 2 --lib --target x86_64-unknown-linux-gnu -- --test-threads=2
    cargo test -j 2 --manifest-path libhr_user/Cargo.toml --target x86_64-unknown-linux-gnu -- --test-threads=2
    python3 -B -m unittest discover -s boot -p "test_*.py"

# Bundle the TypeScript Cobalt Web Shell and sibling hr_frontend.wasm into boot/desktop_shell.html
[group('hr-os')]
webshell-build:
    python3 -B boot/web_shell/build.py

# Build the #![no_std] bare-metal kernel runtime
[group('hr-os')]
build-runtime-nostd:
    cargo +nightly build -j 2 --manifest-path runtime_nostd/Cargo.toml --target libc_stubs/x86_64-hros-none.json -Z build-std=core,alloc -Z json-target-spec --release

# Build libc_stubs (bare-metal POSIX, W^X mmap, TLS 1.3, and TCP layer for Servo)
[group('hr-os')]
build-libc-stubs:
    cd libc_stubs && cargo +nightly build -j 2 -Zbuild-std=core,alloc -Zjson-target-spec --release --target x86_64-hros-none.json

# Stage upstream Servo + minimal bare-metal patches into target/servo_upstream
[group('hr-os')]
servo-port-stage:
    python3 -B boot/servo_port/build_servo_port.py --stage-only

# Export a shareable offline upstream Servo bundle into vendor/
[group('hr-os')]
servo-export-bundle:
    python3 -B boot/servo_port/build_servo_port.py --export-bundle vendor --stage-only

# Build libhros_servo.a from staged upstream Servo sources
[group('hr-os')]
servo-port-build:
    python3 -B boot/servo_port/build_servo_port.py -j 2

# Build optional VirtIO-GPU Venus + CPU-SIMD libhros_flm.a (with flm-get) and verify bare-metal link
[group('hr-os')]
flm-port-build:
    python3 -B boot/flm_port/build_flm_port.py --offline --features flm-get --verify-link --target-dir target/flm_port_get -j 2

# Cross-compile and link-verify optional libhros_flm_aarch64.a for AArch64 EL0t
[group('hr-os')]
flm-port-aarch64:
    python3 -B boot/flm_port/build_flm_port.py --arch aarch64 --offline --verify-link --target-dir target/flm_port_aarch64 -j 2

# Build standalone Ring-3 Full-RELRO ferrisLM ELF binary (boot/flm_user.elf)
[group('hr-os')]
flm-user-elf:
    python3 -B boot/flm_port/build_flm_port.py --offline --features flm-get --build-user-elf --target-dir target/flm_port_get -j 2
    ls -lh boot/flm_user.elf

# Run host unit, multi-turn KV, streaming, and hermetic flm-get tests for optional boot/flm_port
[group('hr-os')]
flm-port-test:
    cargo test -j 2 --offline --manifest-path boot/flm_port/Cargo.toml --features flm-get -- --test-threads=2

# Build FLM-enabled Ring-3 Servo desktop ELF (boot/servo_user.elf with in-process /api/kernel/app/flm-chat/*)
[group('hr-os')]
servo-user-flm: flm-port-build
    python3 -B boot/build_kernel.py servo-user --with-flm --offline
    ls -lh boot/servo_user.elf

# Create ExFAT disk image (boot/disk.img) with FLM-enabled Servo, HR-Chat .hrapp, and optional model dir
[group('hr-os')]
servo-disk-flm model_dir='../edge0-rs/models/flm-tiny': servo-kernel servo-user-flm
    python3 -B boot/create_servo_disk.py boot/disk.img --with-flm --flm-model-dir "{{model_dir}}"

# Boot HR-OS Servo desktop with VirtIO-GPU Venus / GPU forwarding and FLM disk image
[group('hr-os')]
run-servo-flm mode='auto':
    python3 -B boot/qemu_gpu.py --kernel boot/kernel32.elf --disk boot/disk.img --memory-mb 8192 --mode "{{mode}}" -- -device e1000,netdev=net0,mac=52:54:00:12:34:56 -netdev user,id=net0,hostfwd=tcp::8081-:80

# Run offline + live QEMU VirtIO-GPU Venus VRAM staging, CPU parity, and Servo FLM desktop E2E tests
[group('hr-os')]
test-flm-live:
    HROS_RUN_LIVE_TESTS=1 python3 -B boot/test_flm_venus_live.py --live

# Build the bare-metal Servo desktop kernel (boot/kernel32.elf)
[group('hr-os')]
servo-kernel:
    python3 -B boot/build_kernel.py --profile servo

# Alias for servo-kernel
[group('hr-os')]
link-servo-kernel: servo-kernel

# Alias for servo-kernel
[group('hr-os')]
kernel:
    bash boot/build_servo_kernel.sh

# Alias for servo-kernel
[group('hr-os')]
gui-kernel: servo-kernel

# Alias for servo-kernel
[group('hr-os')]
gui-os-kernel: servo-kernel

# Boot the bare-metal Servo desktop kernel in QEMU
[group('hr-os')]
run-servo:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel32.elf \
        -device VGA,vgamem_mb=16 \
        -serial stdio \
        -m 8192 \
        -no-reboot \
        -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
        -netdev user,id=net0,hostfwd=tcp::8082-:80 \
        -drive file=boot/disk.img,format=raw,if=ide,snapshot=on

# Alias for run-servo
[group('hr-os')]
run-gui: run-servo

# Alias for run-servo
[group('hr-os')]
run-gui-os: run-servo

# Build the standalone Ring 3 Servo ELF binary (boot/servo_user.elf)
[group('hr-os')]
servo-user-elf:
    bash boot/build_servo_user.sh
    ls -lh boot/servo_user.elf

# Create the ExFAT disk image (boot/disk.img) with Servo ELF, fonts, and apps
[group('hr-os')]
servo-disk: servo-kernel servo-user-elf
    bash boot/create_servo_disk.sh boot/disk.img

# Boot HR-OS with bochs-display and ExFAT disk image
[group('hr-os')]
run-servo-user:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel32.elf \
        -device bochs-display \
        -serial stdio \
        -m 8192 \
        -no-reboot \
        -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
        -netdev user,id=net0,hostfwd=tcp::8081-:80 \
        -drive file=boot/disk.img,format=raw,if=ide,snapshot=on

# Boot HR-OS with VGA fallback
[group('hr-os')]
run-servo-user-vga:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel32.elf \
        -device VGA,vgamem_mb=16 \
        -serial stdio \
        -m 8192 \
        -no-reboot \
        -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
        -netdev user,id=net0,hostfwd=tcp::8080-:80 \
        -drive file=boot/disk.img,format=raw,if=ide,snapshot=on

# Probe host GPU forwarding capabilities (DRM render node, Virgl3D, Venus, KVM/HVF)
[group('hr-os')]
gpu-probe:
    python3 -B boot/qemu_gpu.py --probe

# Boot HR-OS full microkernel with automatic host GPU forwarding (Virgl3D -> 2D -> VGA fallback)
[group('hr-os')]
run-gpu mode='auto':
    python3 -B boot/qemu_gpu.py --kernel boot/kernel_full_mb.elf --mode "{{mode}}" --display auto

# Boot HR-OS full microkernel headless with host EGL/Virgl3D hardware GPU forwarding
[group('hr-os')]
run-gpu-headless mode='auto':
    python3 -B boot/qemu_gpu.py --kernel boot/kernel_full_mb.elf --mode "{{mode}}" --display headless

# Boot HR-OS Servo desktop with host GPU forwarding and ExFAT disk image
[group('hr-os')]
run-servo-gpu mode='auto':
    python3 -B boot/qemu_gpu.py --kernel boot/kernel32.elf --disk boot/disk.img --memory-mb 8192 --mode "{{mode}}" -- -device e1000,netdev=net0,mac=52:54:00:12:34:56 -netdev user,id=net0,hostfwd=tcp::8081-:80

# Run live QEMU VirtIO-GPU (Virgl3D, Venus/blob, 2D, VGA fallback, Ring-3 syscall & screendump) tests
[group('hr-os')]
test-gpu-live:
    HROS_RUN_LIVE_TESTS=1 python3 -B boot/test_virtio_gpu_live.py --live

# Benchmark HR-OS graphics backends (TCG vs KVM, VGA vs VirtIO-GPU 2D vs Virgl3D, full vs dirty-rect)
[group('hr-os')]
bench-gpu:
    python3 -B boot/bench_graphics.py

# Generate concatenated full kernel HR-Lang manifest
[group('hr-os')]
build-full-src:
    python3 -B boot/build_kernel.py --profile full --manifest-only

# Compile full kernel HR-Lang source to object file (-O3 + noredzone via build_kernel.py)
[group('hr-os')]
build-full-obj:
    python3 -B boot/build_kernel.py --profile full

# Alias for build-full-obj (also mirrors boot/kernel_full.o -> boot/kernel.o)
[group('hr-os')]
build-kernel-obj: build-full-obj
    cp -f boot/kernel_full.o boot/kernel.o

# Build full non-Servo microkernel ELF
[group('hr-os')]
full-kernel:
    python3 -B boot/build_kernel.py --profile full

# Alias for full-kernel
[group('hr-os')]
link-full-kernel: full-kernel

# Alias for full-kernel
[group('hr-os')]
link-kernel: full-kernel

# Boot full non-Servo kernel in QEMU
[group('hr-os')]
run-full:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel_full_mb.elf \
        -device VGA \
        -serial stdio \
        -m 4096 \
        -no-reboot \
        -usb -device usb-mouse \
        -device e1000,netdev=net0 \
        -netdev user,id=net0,hostfwd=tcp::8080-:80 \
        -drive file=boot/disk.img,format=raw,if=ide,snapshot=on

# Alias for run-full
[group('hr-os')]
run-full-net: run-full

# Generate concatenated text-mode codegen kernel manifest
[group('hr-os')]
build-codegen-src:
    python3 -B boot/build_kernel.py --profile codegen --manifest-only

# Compile text-mode codegen kernel HR-Lang source to object file (-O3 + noredzone via build_kernel.py)
[group('hr-os')]
build-codegen-obj:
    python3 -B boot/build_kernel.py --profile codegen

# Build text-mode codegen kernel ELF
[group('hr-os')]
codegen-kernel:
    python3 -B boot/build_kernel.py --profile codegen

# Alias for codegen-kernel
[group('hr-os')]
link-codegen-kernel: codegen-kernel

# Boot text-mode codegen kernel in QEMU
[group('hr-os')]
run-codegen:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel_codegen_mb.elf \
        -serial stdio \
        -m 4096 \
        -no-reboot

# Boot text-mode codegen kernel with E1000 NIC
[group('hr-os')]
run-codegen-net:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel_codegen_mb.elf \
        -serial stdio \
        -m 4096 \
        -no-reboot \
        -device e1000,netdev=net0 \
        -netdev user,id=net0,hostfwd=tcp::8080-:80

# Boot text-mode codegen kernel with ExFAT disk + E1000 NIC
[group('hr-os')]
run-disk-net:
    qemu-system-x86_64 \
        {{qemu_x86_accel}} \
        -kernel boot/kernel_codegen_mb.elf \
        -serial stdio \
        -m 4096 \
        -no-reboot \
        -device e1000,netdev=net0 \
        -netdev user,id=net0,hostfwd=tcp::8080-:80 \
        -drive file=boot/disk.img,format=raw,if=ide,snapshot=on

# Build the bare-metal AArch64 EL1/EL0t microkernel ELF (boot/kernel_aarch64.elf)
[group('hr-os')]
aarch64-kernel:
    python3 -B boot/build_kernel.py --profile aarch64

# Build the Android AVF / pKVM AArch64 Linux Image (boot/kernel_avf_aarch64.bin)
[group('hr-os')]
avf-kernel:
    python3 -B boot/build_kernel.py --profile avf-aarch64

# Deploy and boot HR-OS on an attached Android AVF / pKVM device with Wi-Fi and UI
[group('hr-os')]
run-avf *args:
    python3 -B boot/run_pixel_fold_avf.py {{args}}

# Stop the running HR-OS AVF / pKVM bridge and VM on the attached Android device
[group('hr-os')]
stop-avf:
    python3 -B boot/run_pixel_fold_avf.py --stop

# Boot the AArch64 microkernel in QEMU virt with serial output
[group('hr-os')]
run-aarch64:
    qemu-system-aarch64 \
        -M virt,highmem-ecam=off \
        {{qemu_aarch64_accel}} \
        -m 2048 \
        -kernel boot/kernel_aarch64.elf \
        -display none \
        -serial stdio \
        -no-reboot

# Build an OVMF-bootable GPT + FAT32 ESP + ExFAT UEFI disk image (boot/hros_uefi.img)
[group('hr-os')]
uefi-disk: full-kernel
    python3 -B boot/create_servo_disk.py --gpt-uefi --kernel boot/kernel_full_mb.elf --size-mb 64 --arch x86_64 boot/hros_uefi.img

# Boot HR-OS from the GPT/UEFI disk image via OVMF in QEMU
[group('hr-os')]
run-uefi:
    #!/usr/bin/env bash
    set -euo pipefail
    ovmf_code="${OVMF_CODE:-}"
    ovmf_vars="${OVMF_VARS:-}"
    if [ -z "$ovmf_code" ]; then
        for c in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/edk2/x64/OVMF_CODE.4m.fd; do
            if [ -r "$c" ]; then ovmf_code="$c"; break; fi
        done
    fi
    if [ -z "$ovmf_vars" ]; then
        for v in /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/OVMF_VARS.fd /usr/share/edk2/ovmf/OVMF_VARS.fd /usr/share/edk2/x64/OVMF_VARS.4m.fd; do
            if [ -r "$v" ]; then ovmf_vars="$v"; break; fi
        done
    fi
    : "${ovmf_code:?OVMF_CODE firmware image not found; install ovmf or set OVMF_CODE}"
    : "${ovmf_vars:?OVMF_VARS template image not found; install ovmf or set OVMF_VARS}"
    vars_tmp="$(mktemp "${TMPDIR:-/tmp}/hros_ovmf_vars.XXXXXX.fd")"
    trap 'rm -f "$vars_tmp"' EXIT
    cp "$ovmf_vars" "$vars_tmp"
    qemu-system-x86_64 \
        -machine pc \
        {{qemu_x86_accel}} \
        -m 4096 \
        -device VGA,vgamem_mb=16 \
        -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code" \
        -drive "if=pflash,format=raw,file=$vars_tmp" \
        -drive if=ide,format=raw,file=boot/hros_uefi.img,snapshot=on \
        -serial stdio \
        -no-reboot

# Run live bare-metal QEMU microkernel security, AArch64 EL0t, and OVMF UEFI tests
[group('hr-os')]
test-os-live:
    HROS_RUN_LIVE_TESTS=1 python3 -B -m unittest boot/test_microkernel_security_live.py

# Package HR-OS x86_64, AArch64, and Cobalt WebShell release bundles into dist/
[group('hr-os')]
os-release-bundle tag="v0.1.0": full-kernel codegen-kernel aarch64-kernel webshell-build site-build uefi-disk
    python3 -B boot/package_os_release.py --tag "{{tag}}" --out-dir dist

# Build the static GitHub Pages HR-OS site and live browser OS bundle into dist/site/
[group('release')]
site-build:
    python3 -B site/build_site.py --out-dir dist/site

# Serve the built HR-OS browser desktop locally on all interfaces (default port 8092)
[group('release')]
site-serve port="8092": site-build
    python3 -B -c 'import socket; print(f"Serving dist/site at http://{socket.getfqdn()}:{{port}}/")'
    python3 -B -m http.server "{{port}}" --bind 0.0.0.0 --directory dist/site

# Print the current HR-OS release version from Cargo.toml
[group('release')]
release-version:
    @echo "{{version}}"

# Verify version parity across all 6 HR-OS Cargo manifests and Cobalt Web Shell
[group('release')]
check-versions:
    python3 -B -c 'import json, pathlib, sys, tomllib; v = sys.argv[1]; ms = ["Cargo.toml", "runtime_nostd/Cargo.toml", "libc_stubs/Cargo.toml", "libhr_user/Cargo.toml", "boot/flm_port/Cargo.toml", "boot/servo_port/Cargo.toml"]; errs = [f"{m}: {got} != {v}" for m in ms for got in (tomllib.loads(pathlib.Path(m).read_text(encoding="utf-8"))["package"]["version"],) if got != v]; wp = json.loads(pathlib.Path("boot/web_shell/package.json").read_text(encoding="utf-8"))["version"]; errs += [f"boot/web_shell/package.json: {wp} != {v}"] if wp != v else []; sys.exit("Version mismatch: " + ", ".join(errs) if errs else 0)' "{{version}}"
    @echo "[OK] Verified version {{version}} across all 6 HR-OS crates and Cobalt Web Shell"

# Create annotated git tag v<version> from a clean verified working tree (does not push)
[group('release')]
release-tag: check-versions
    test -z "$(git status --porcelain)"
    git rev-parse -q --verify "refs/tags/v{{version}}^{commit}" >/dev/null || git tag -a "v{{version}}" -m "HR-OS v{{version}}"

# Publish HR-OS GitHub release and Pages by tagging v<version> and pushing main + tag
[group('release')]
publish: release-tag
    git push origin main
    git push origin "v{{version}}"

# Switch remaining path/git deps (hr-codegen-cl, hr_wasm, flm-*) to pure crates.io once published
[group('release')]
use-upstream-crates:
    python3 -B scripts/use_upstream_crates.py
