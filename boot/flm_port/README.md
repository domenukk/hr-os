# Optional HR-OS ferrisLM Port (`boot/flm_port`)

Builds a CPU-SIMD-only `libhros_flm.a` static archive and standalone Full-RELRO Ring-3
`boot/flm_user.elf` from a sibling `../edge0-rs` (`ferrisLM`) checkout targeting HR-OS's
`std`-compatible bare-metal target specs (`boot/servo_port/{x86_64,aarch64}-hros-linux-gnu.json`).

This crate is excluded from the root `hr-os` Cargo workspace so default HR-OS builds and CI do not
depend on `../edge0-rs` or Rust 1.100+.

## Usage

```bash
# Build libhros_flm.a and verify linking against liblibc_stubs.a + libhr_runtime_nostd.a
just flm-port-build

# Build standalone zero-privilege Full-RELRO Ring-3 boot/flm_user.elf
just flm-user-elf

# Run host unit & CPU-SIMD inference tests (uses ../edge0-rs/models/flm-tiny when present)
just flm-port-test
```
