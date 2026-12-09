# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| `0.1.x` (`main`) | Yes |

## Scope & Trust Boundaries

This policy covers **HR-OS** (the `x86_64` / `AArch64` microkernel, bare-metal Servo desktop, Cobalt Web Shell, and Android AVF bridge). Vulnerabilities in the standalone compiler or runtime crates should be reported to [domenukk/hr-lang](https://github.com/domenukk/hr-lang/security/advisories/new).

1. **Microkernel Privilege & Memory Isolation**
   - `x86_64` Ring 0 / Ring 3 (`SMEP`, `SMAP`, `UMIP`, KPTI user/kernel PML4 roots, locked `TSS.iomap_base`, `SWAPGS`, `IST1..IST5`) and `AArch64` `EL1` / `EL0t` (`TTBR0_EL1`/`TTBR1_EL1`, `SCTLR_EL1.WXN`, `FEAT_PAN`) privilege isolation, atomic cross-PML4 `W^X` page-table enforcement, `copy_from_user` / `copy_to_user` bounds checking, capability token integrity, 128-bit syscall sandboxes, ELF64 Full-RELRO / `PT_TLS` loading (`hr_ring3_run_elf`, `elf_loader/`), VirtIO-GPU Ring-3 resource isolation, and zero-Ring-0 `servo_user` confinement (`boot/src/kernel/`, `runtime_nostd/`, `libc_stubs/src/process/`, `libc_stubs/src/memory/vma_backend.rs`).
2. **Networking, TLS 1.3 & Servo Isolation**
   - Bare-metal TLS 1.3 (`AES-128-GCM`, `ChaCha20-Poly1305`, `AES-256-GCM`) and X.509 certificate verification (including critical and non-critical `NameConstraints` and Public Suffix List wildcard SAN/cookie enforcement), TCP/IP validation, `hros:` internal document origin isolation, per-tab/per-site partitioned cookie jars, origin-gated `/api/kernel/*` RPC authorization, and subresource SSRF guards (`libc_stubs/src/tls_client/`, `libc_stubs/src/net/`, `boot/servo_port/`).
3. **Cobalt Web Shell & Android AVF Bridge**
   - Untrusted web HTML5/CSS/URI sanitization in `CosmoBrowse`, `.hrapp` sandbox isolation, bounded Web Worker WebAssembly execution, and `virtio-vsock` bridge framing (`boot/web_shell/`, `boot/avf_android/`, `site/`).

## Reporting a Vulnerability

Please do not open a public GitHub issue for undisclosed security vulnerabilities.

Report security issues privately via [GitHub Private Vulnerability Reporting](https://github.com/domenukk/hr-os/security/advisories/new). Include the affected component and file path(s), a minimal runnable proof-of-concept and reproduction command, and the security boundary crossed. Reports are triaged promptly and fixed with regression tests prior to disclosure.
