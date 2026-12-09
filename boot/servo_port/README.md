# HR-OS Servo Port

Minimal bare-metal HR-OS Servo wrapper crates (`hros-servo 0.1.0`) and plain-text patches over upstream Servo (`0ad37176b17bc1a7a95e3dcaecb06e690417b12a`, Servo `0.9.0` with SpiderMonkey `153` / `mozjs 0.28.0`, `resvg 0.50.0`, pure-Rust `harfrust 0.15`, `fontsan 0.7.0`, `surfman 0.14.0`, `webrender 0.70.1`, and `swgl 0.70.0`), keeping almost all of Servo and its crates.io dependencies unmodified while supporting both online upstream builds and 100% local/offline shareable bundles.

## Layout

- [`Cargo.toml`](Cargo.toml) and [`src/`](src/lib.rs): `hros_servo` static library and binary built with Servo's `"baked-in-resources"`, `"harfrust"`, `"js_jit"` (`JS_CODEGEN_X64` / `JS_CODEGEN_ARM64` SpiderMonkey JIT + WebAssembly SIMD/JSPI), and `"subtlecrypto"` features plus `rustls` (`ring` provider), exposing the C ABI (`hr_servo_init`, `hr_servo_tick`, `hr_servo_new_tab`, `hr_servo_load_html`, WebRender SWGL compositing with full SIMD `copy_bgra8_to_rgba8` sRGB texture upload, and DOM input forwarding) plus the zero-copy `hros:` internal protocol handler ([`src/internal_protocol.rs`](src/internal_protocol.rs), serving `desktop_shell.html` and staged documents via `O(1)` opaque `hros:doc-<seq>-<token>` URLs with origin isolation instead of multi-megabyte `data:` URL copies). Linked by [`../servo_entry.rs`](../servo_entry.rs) into both the integrated Ring-0 `x86_64` desktop kernel (`boot/kernel32.elf`) and the zero-privilege Ring-3 Full-RELRO `ET_EXEC` userspace binaries (`boot/servo_user.elf` / `boot/servo_user_aarch64.elf`, linked against `libc_stubs --features servo_user` so all VMA, clock, and I/O calls go through POSIX syscalls with zero Ring-0 FFI imports).
- [`hr_std/`](hr_std/Cargo.toml): Minimal `#![no_std]` Rust `std` facade mapping `fs`, `io`, `thread`, `sync`, and `time` onto HR-OS [`libhr_user`](../../libhr_user/Cargo.toml) syscalls across `x86_64` and `AArch64`.
- [`shims/`](shims/fontsan_dummy/Cargo.toml): Legacy pure-Rust bare-metal font shims kept available for standalone unit tests; Servo `0.9.0` builds directly against unmodified upstream `harfrust 0.15` and `fontsan 0.7.0`.
- [`patches/`](patches/01_servo_baremetal.diff) and [`patches/crates/`](patches/crates/swgl-0.70.0.diff): Minimal Servo diffs (`01_servo_baremetal.diff`, `02_servo_baremetal.diff`, and `03_servo_lockfile.diff`, touching 24 upstream Servo source/manifest files plus `Cargo.lock`) and two software-rendering companion diffs (`swgl-0.70.0.diff`, `webrender-0.70.1.diff`; `surfman`, `fontsan`, `harfrust`, and `wr_glyph_rasterizer` run unmodified from upstream).
- [`x86_64-hros-linux-gnu.json`](x86_64-hros-linux-gnu.json), [`x86_64-hros.json`](x86_64-hros.json), [`aarch64-hros-linux-gnu.json`](aarch64-hros-linux-gnu.json), and [`aarch64-hros.json`](aarch64-hros.json): Target specifications for `cargo +nightly -Z build-std` across both `x86_64` and `AArch64` (Android AVF / pKVM EL0t graphical desktop).
- [`build_servo_port.py`](build_servo_port.py): Resolves upstream Servo and companion crates from local bundles/caches (`vendor/servo-upstream.tar.gz`, `vendor/crates/`, `target/.crate_cache/`, `$CARGO_HOME`) or upstream GitHub/crates.io, applies patches, and builds or exports shareable offline bundles.

## Usage

```bash
# Stage and compile from local bundle/cache (if present) or upstream Servo + crates.io
python3 -B boot/servo_port/build_servo_port.py -j 2

# Export a self-contained shareable offline bundle into vendor/ (upstream .tar.gz + .crate files)
python3 -B boot/servo_port/build_servo_port.py --export-bundle vendor --stage-only

# Stage and build 100% offline from the local bundle/cache with zero network calls
python3 -B boot/servo_port/build_servo_port.py --offline -j 2

# Point directly at a custom pre-rebased Servo fork or local checkout without applying diffs
python3 -B boot/servo_port/build_servo_port.py --servo-git-url <repo-or-path> --servo-commit <sha> --no-patches -j 2

# Link the integrated Ring-0 Servo desktop kernel (boot/kernel32.elf) and Ring-3 Servo ELF (boot/servo_user.elf)
bash boot/build_servo_kernel.sh
bash boot/build_servo_user.sh
```
