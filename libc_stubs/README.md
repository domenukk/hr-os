# libc_stubs

`#![no_std]` bare-metal POSIX, virtual memory, ELF64 loader, TLS 1.3, and networking layer for [HR-OS](../boot/README.md).

## Overview

`libc_stubs` implements the C and POSIX runtime surface linked into bare-metal `x86_64` and `AArch64` HR-OS microkernels as well as the `x86_64` Servo / SpiderMonkey (`JS_CODEGEN_X64`) desktop engine without Linux:

- **Feature-Gated Allocator & Zero-Ring-0 `servo_user` Split (`src/memory/`, `src/memory/vma_backend.rs`)**: Segregated freelist heap and `PML4[1]` `W^X` `mmap`/`mprotect` virtual memory manager with 17-bit ASLR. Supports `--features slim_arena` (`16 MiB` `.bss` heap and `64 KiB` HTTP scratch buffers for standalone `x86_64`, OVMF UEFI, and `AArch64` microkernels) and `--features servo_user` (`64 MiB` `.bss` heap routing all `mmap`/`mprotect`/`munmap`/`madvise`, clock, and stdio operations exclusively through POSIX `syscall`s with zero privileged Ring-0 FFI calls).
- **SMAP-Safe POSIX Syscalls & Cross-Arch ELF64 Loader (`src/process/`)**: `process_syscall.rs` enforces user-range bounds (`access_ok_read`/`access_ok_write`/`access_ok_string`), scoped `SmapUserAccessGuard` (`CR4.SMAP` / `FEAT_PAN`), and canonical `ARCH_SET_FS` validation. `elf_loader/` maps non-PIE `ET_EXEC` (exact `p_vaddr`) and PIE `ET_DYN` ELF64 binaries into isolated `x86_64` Ring-3 (`user_pml4`) and `AArch64` `EL0t` (`TTBR0_EL1`) address spaces with per-segment `W^X`, Full-RELRO (`PT_GNU_RELRO` downgraded to `R--` before entry), Variant-II `PT_TLS`, and guarded `256 KiB` user stacks.
- **Threads & `SA_SIGINFO` Trap Delivery (`src/pthread/`, `src/signal/`)**: Priority-aware `pthread` threads with 4 KiB-aligned guarded stacks, mutexes, condition variables, futexes, TLS, and glibc-compatible `sigaction`/`sigaltstack` delivery for SpiderMonkey `WasmTrapHandler`.
- **TLS 1.3 & X.509 WebPKI (`src/tls_client/`, `src/net/net_cookies.rs`)**: Negotiates `TLS_AES_128_GCM_SHA256` (`0x1301`) and `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) alongside `AES-256-GCM` (`0x1302`) record AEAD (`chacha_aes256.rs`) with RFC 8446 `16,640`-byte record caps, X25519 key exchange, P-256 ECDSA, RSA-PSS (up to 4096-bit), SHA-256/384/512, and hardware-seeded SHA-256 CTR-DRBG. Validates X.509 chains, KeyUsage/EKU, DNS and IP SANs, critical extensions, critical and non-critical RFC 5280 `NameConstraints` (`2.5.29.30`), and Public Suffix List (PSL) wildcard SAN and cookie `Domain=` boundaries.
- **Networking, Clocks, Fonts & 128-Bit Intrinsics (`src/net/`, `src/time.rs`, `src/file_io/`, `src/unwind.rs`)**: TCP/IP socket bridge, DNS cache, origin-gated HTTP fetch client, virtual filesystem, zlib (`miniz_oxide`), FreeType UTF-8 glyph shaping, hardware clock anchoring (MC146818 CMOS RTC + `rdtsc` on `x86_64`, QEMU `virt` PL031 RTC `0x0901_0000` + `cntvct_el0` on `AArch64`, and `SYS_CLOCK_GETTIME` under `servo_user`), and overflow-safe non-recursive `udivmod_u128` (`__udivti3`, `__umodti3`, `__divti3`, `__modti3`).

## Build and Test

```bash
# Run host unit tests
cd libc_stubs && cargo +nightly test --lib \
  --target x86_64-unknown-linux-gnu -- --test-threads=2

# Build bare-metal x86_64 archive (default Ring-0 Servo profile; requires nightly + rust-src)
cd libc_stubs && cargo +nightly build --release \
  --target x86_64-hros-none.json -Z build-std=core,alloc -Z json-target-spec

# Build slim microkernel archive (x86_64 or AArch64) or zero-Ring-0 servo_user archive
cargo +nightly build --manifest-path libc_stubs/Cargo.toml --features slim_arena \
  --target aarch64-unknown-none -Z build-std=core,alloc --release
cargo +nightly build --manifest-path libc_stubs/Cargo.toml --features servo_user \
  --target libc_stubs/x86_64-hros-none.json -Z build-std=core,alloc -Z json-target-spec --release
```

## License

Dual-licensed under [`LICENSE-MIT`](../LICENSE-MIT) or [`LICENSE-APACHE`](../LICENSE-APACHE).
