# runtime_nostd

`#![no_std]` Ring 0 / EL1 hardware, paging, and trap runtime for [HR-OS](../boot/README.md).

## Overview

`runtime_nostd` provides the bare-metal architecture, page-table, interrupt, and C-ABI support linked into `x86_64` and `AArch64` HR-OS kernels:

- **Atomic Cross-PML4 `W^X` & Virtual Memory (`src/paging/`)**: 4-level `x86_64` PML4 and `AArch64` `TTBR0_EL1`/`TTBR1_EL1` 4 KiB page-table management, hardware `W^X` enforcement (`CR0.WP`, `EFER.NXE`, `SCTLR_EL1.WXN`), atomic cross-PML4 physical-alias tracking (`transition_pte_wx_locked`, preventing concurrent writable and executable aliases on any physical frame across address spaces), NULL-page (`0x0..0x1000`) unmapping, 2 MiB hugepage splitting, and the `512 GiB` `PML4[1]` demand-backed virtual memory arena with 17-bit (`0..256 GiB`, 2 MiB-aligned) ASLR.
- **Physical Frame Allocator (`src/paging/buddy.rs`)**: `O(1)` free-frame bitmap and doubly-linked-list buddy allocator over the `512 MiB` frame pool (`0x7000_0000..0x9000_0000`).
- **CPU Hardening, `SWAPGS`, & Guarded Trap Stacks (`src/gdt.rs`, `src/cpu_local/`, `src/interrupts/`)**: Configures GDT/TSS with locked `TSS.iomap_base = 104` (`sizeof(TaskStateSegment) > limit = 103`, denying unprivileged Ring-3 port I/O), `SMEP`, `SMAP` (`stac`/`clac` user-copy gates), `UMIP`, `PGE`, `CR4.FSGSBASE = 0`, conditional `SWAPGS` guards, per-CPU `CpuLocal` state, and live security-flag attestation (`hr_cpu_security_flags`: `0x3FF`, or `0x3EF` on pre-UMIP KVM `-cpu host` CPUs). Protects all 8 static kernel and exception stacks (`EMERGENCY_KERNEL_STACK`, `IST1` `#DF`, `IST2` external IRQs, `IST3` synchronous `#DE`/`#UD`/`#GP`/`#PF`, `IST4` `NMI`, `IST5` `#MC`, `RING3_BLOB_KERNEL_STACK`, and `RING0_RECOVERY_STACK`) with 4 KiB-aligned `PROT_NONE` (`PTE_SW_GUARD`) bottom guard pages, and saves 704-byte GPR + `fxsave64` exception frames with safe `MXCSR = 0x1F80`.
- **AArch64 `EL1` / `EL0t`, GICv2, Generic Timer & Ring-3 ELF Loader (`src/interrupts_aarch64.rs`, `src/paging/user_exec.rs`, `src/paging/elf_ring3.rs`)**: Probes and enforces `FEAT_PAN` (`ID_AA64MMFR1_EL1` with `SCTLR_EL1.SPAN == 0` and `PSTATE.PAN` user-copy gating), configures GICv2, ARM Generic Timer interrupts, and PL011 serial input/output, handles 6-argument `EL0t` `SVC #0` syscalls, and executes isolated `CPL=3` / `EL0t` ELF64 binaries and blobs via `hr_ring3_run_elf` and `hr_ring3_run_blob` with clean supervisor fault recovery (`-1000` on trapped `EL1` sysreg access, `-1036` on supervisor Data Abort).
- **UEFI / OVMF Early-Boot Safety (`src/lib.rs`, `src/cpu_local/mod.rs`)**: Runs `hr_runtime_init` (`.init_array`) atomically once, zeroes the `[8 MiB .. 26 MiB)` kernel table window (`zero_kernel_table_window_once`) so stale firmware RAM cannot fault early interrupt paths, and gates timer IRQ hooks behind `KERNEL_IRQ_HOOKS_READY` until kernel and scheduler tables are initialized.
- **Graphics, Input & In-Kernel JIT (`src/fb_damage.rs`, `src/fb_blend/`, `src/scancodes.rs`, `src/hw_io/`)**: Linear framebuffer dirty-band damage tracking (AVX2 and scalar), PS/2 keyboard and mouse decoding, serial UART, and integration hooks for sibling [`hr-codegen-cl`](https://github.com/domenukk/hr-lang/tree/main/hr-codegen-cl) and [`hr_wasm`](https://github.com/domenukk/hr-lang/tree/main/hr_wasm).

## Build and Test

```bash
# Run host unit tests
cargo +nightly test --manifest-path runtime_nostd/Cargo.toml \
  --target x86_64-unknown-linux-gnu --lib -- --test-threads=2

# Build bare-metal x86_64 release archive (requires nightly + rust-src)
cargo +nightly build --manifest-path runtime_nostd/Cargo.toml \
  --target libc_stubs/x86_64-hros-none.json \
  -Z build-std=core,alloc -Z json-target-spec --release

# Build bare-metal AArch64 release archive (requires nightly + rust-src)
cargo +nightly build --manifest-path runtime_nostd/Cargo.toml \
  --target aarch64-unknown-none \
  -Z build-std=core,alloc --release
```

## License

Dual-licensed under [`LICENSE-MIT`](../LICENSE-MIT) or [`LICENSE-APACHE`](../LICENSE-APACHE).
