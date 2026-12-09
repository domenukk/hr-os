# libhr_user

`#![no_std]` Ring 3 / EL0t userspace syscall, IPC, and runtime SDK for [HR-OS](../boot/README.md).

## Overview

`libhr_user` provides safe Rust wrappers over the HR-OS microkernel syscall ABI, sharing syscall numbers, struct layouts, and address-space constants with sibling [`libhr_common`](https://github.com/domenukk/hr-lang/tree/main/crates/libhr_common):

- **Syscall Entry (`src/arch.rs`, `src/syscall.rs`)**: Architecture-specific Ring 3 (`x86_64` `syscall`) and `EL0t` (`AArch64` `svc #0`) invocation wrappers.
- **IPC, VMOs & `io_uring` (`src/ipc.rs`, `src/vmo.rs`, `src/ioring.rs`)**: Badged 64-bit capability IPC ports, zero-copy Virtual Memory Object creation/mapping/loaning/reclamation, and lockless `io_uring` submission and completion rings.
- **Userspace Runtime Services (`src/allocator.rs`, `src/malloc.rs`, `src/thread.rs`, `src/sync.rs`, `src/process.rs`, `src/file.rs`, `src/net.rs`, `src/gui.rs`, `src/console.rs`, `src/runtime.rs`)**: Heap allocation, threads, synchronization, filesystem, networking, GUI, and console primitives used by Ring 3 services, helper binaries (`src/bin/servo.rs`, `src/bin/test_thread.rs`), and [`boot/servo_port/hr_std`](../boot/servo_port/README.md).

## Build and Test

```bash
# Run host unit tests
cargo test --manifest-path libhr_user/Cargo.toml \
  --target x86_64-unknown-linux-gnu -- --test-threads=2

# Build bare-metal x86_64 or AArch64 archive (requires nightly + rust-src)
cargo +nightly build --manifest-path libhr_user/Cargo.toml \
  --target x86_64-unknown-none -Z build-std=core,alloc \
  -Z build-std-features=compiler-builtins-mem --release
cargo +nightly build --manifest-path libhr_user/Cargo.toml \
  --target aarch64-unknown-none -Z build-std=core,alloc \
  -Z build-std-features=compiler-builtins-mem --release
```

## License

Dual-licensed under [`LICENSE-MIT`](../LICENSE-MIT) or [`LICENSE-APACHE`](../LICENSE-APACHE).
