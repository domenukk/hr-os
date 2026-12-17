# Optional HR-OS ferrisLM Port (`boot/flm_port`)

Builds a `libhros_flm.a` static archive and standalone Full-RELRO Ring-3
`boot/flm_user.elf` from upstream [ferrisLM](https://github.com/domenukk/ferrislm) (`flm-*`,
`gpu-compute`, `wgsl-tmpl`) and `libhr_common` targeting HR-OS's `std`-compatible bare-metal
target specs (`boot/servo_port/{x86_64,aarch64}-hros-linux-gnu.json`).

No sibling `../edge0-rs` checkout is required to compile. This crate stays excluded from the root
`hr-os` Cargo workspace so default OS builds do not require Rust 1.100+.

## Usage

```bash
# Build libhros_flm.a and verify linking against liblibc_stubs.a + libhr_runtime_nostd.a
just flm-port-build

# Build standalone zero-privilege Full-RELRO Ring-3 boot/flm_user.elf
just flm-user-elf

# Run host unit & CPU-SIMD inference tests (optionally uses ../edge0-rs/models/flm-tiny when present)
just flm-port-test
```
