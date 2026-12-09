# Third-Party Notices

First-party code in this repository is dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) or [`LICENSE-APACHE`](LICENSE-APACHE).

## Bare-Metal `#![no_std]` Rust Crate Dependencies

The bare-metal HR-OS crates ([`runtime_nostd/`](runtime_nostd/), [`libc_stubs/`](libc_stubs/), [`libhr_user/`](libhr_user/), [`boot/servo_port/shims/`](boot/servo_port/shims/harfbuzz_sys_dummy/Cargo.toml)) and sibling compiler/Wasm crates from [domenukk/hr-lang](https://github.com/domenukk/hr-lang) statically link the following upstream Rust crates:

| Crate | Purpose in HR-OS | License |
|-------|------------------|---------|
| `cranelift-codegen`, `cranelift-control`, `cranelift-frontend`, `wasmparser`, `target-lexicon` | `#![no_std]` WebAssembly validation and native `x86_64`/`AArch64` JIT code generation (via sibling `hr_wasm` / `hr-codegen-cl`) | `Apache-2.0 WITH LLVM-exception` |
| `md-tmpl` | `#![no_std]` typed frontmatter Markdown template engine | `MIT OR Apache-2.0` |
| `rustybuzz` (`0.20.1`) | Pure-Rust `#![no_std]` OpenType glyph shaping engine backing the HarfBuzz C-ABI shim (`boot/servo_port/shims/harfbuzz_sys_dummy/`) | `MIT` |
| `ttf-parser` (`0.25.1`) | Zero-allocation TrueType / OpenType font table parser used by `rustybuzz` (`boot/servo_port/shims/harfbuzz_sys_dummy/`) | `MIT OR Apache-2.0` |
| `p384` (`0.14`) & `webpki-roots` (`1.0`) | `#![no_std]` NIST P-384 ECDSA verification (`RustCrypto/elliptic-curves`) and Mozilla CCADB root CA trust anchors (`libc_stubs/`) | `Apache-2.0 OR MIT` (`p384`); `CDLA-Permissive-2.0` (`webpki-roots`) |
| `miniz_oxide` | `#![no_std]` DEFLATE / zlib compression and decompression (`libc_stubs/`) | `MIT OR Zlib OR Apache-2.0` |
| `libm` | Pure-Rust IEEE-754 math functions (`libc_stubs/`) | `MIT OR Apache-2.0` |
| `log` | `#![no_std]` structured logging facade (`runtime_nostd/`) | `MIT OR Apache-2.0` |
| `hashbrown` | `#![no_std]` SwissTable hash maps (`runtime_nostd/`, `boot/servo_port/hr_std/`) | `MIT OR Apache-2.0` |
| `spin` | `#![no_std]` spin-based synchronization primitives (`runtime_nostd/`, `boot/servo_port/hr_std/`) | `MIT` |

## Bare-Metal Servo Port & Statically Linked Libraries

The bare-metal Servo WebEngine integration ([`boot/servo_port/`](boot/servo_port/)) stages upstream Servo `0.9.0` sources and statically links the following Rust crates and native libraries when building `boot/kernel32.elf`, `boot/servo_user.elf`, and `boot/servo_user_aarch64.elf`:

| Component | Upstream Project | License |
|-----------|------------------|---------|
| Servo WebEngine (`0.9.0`) | Servo Project (`servo/servo`) | `MPL-2.0` |
| Mozilla SpiderMonkey `153` JS/Wasm JIT (`mozjs 0.28.0` / `mozjs_sys 153.8.0-0`) | Mozilla SpiderMonkey (`servo/mozjs`) | `MPL-2.0` |
| SWGL (`0.70.0`), WebRender (`0.70.1`), & `surfman` (`0.14.0`) | Mozilla / Servo Software WebGL (`swgl`), WebRender, & GPU surface manager (`servo/surfman`) | `MPL-2.0` (`swgl`, `webrender`); `Apache-2.0 OR MIT` (`surfman`) |
| `harfrust` (`0.15`), `fontsan` (`0.7.0`), `rustybuzz` (`0.20.1`), & `ttf-parser` (`0.25.1`) | Pure-Rust OpenType text shaping (`harfbuzz/harfrust`, `harfbuzz/rustybuzz`), OpenType Sanitizer (`servo/fontsan`, incorporating OTS BSD-3-Clause), and font table parsing | `MIT` (`harfrust`, `rustybuzz`); `BSD-3-Clause` (`fontsan`); `MIT OR Apache-2.0` (`ttf-parser`) |
| `resvg` (`0.50.0`) | Pure-Rust SVG rendering library (`linebender/resvg`) | `Apache-2.0 OR MIT` |
| `rustls` (`0.23.41`), `rustls-webpki` (`0.103.13`), `rustls-pki-types` (`1.14.1`), `webpki-roots` (`1.0.8`) | Pure-Rust TLS implementation, X.509 WebPKI verifier, PKI types, and Mozilla root CA bundle linked by Servo's networking stack | `Apache-2.0 OR ISC OR MIT` (`rustls`), `ISC` (`rustls-webpki`), `MIT OR Apache-2.0` (`rustls-pki-types`), `CDLA-Permissive-2.0` (`webpki-roots`) |
| `ring` (`0.17.14`) | Cryptographic primitives library linked by Servo (`briansmith/ring`, incorporating code from BoringSSL and OpenSSL; see attribution notice below) | `Apache-2.0 AND ISC` (with BoringSSL / OpenSSL-style notices) |
| `rusqlite` (`0.37.0`) & `libsqlite3-sys` (`0.35.0`) + SQLite 3 | Rust SQLite bindings (`rusqlite/rusqlite`) and embedded SQLite C storage engine used by Servo web storage | `MIT` (`rusqlite`, `libsqlite3-sys`); `Public Domain` (SQLite 3) |
| GNU `libstdc++` | GNU Compiler Collection C++ Standard Library (`libstdc++.a`, linked with SpiderMonkey/Servo C++ components) | `GPL-3.0-or-later WITH GCC-exception-3.1` |
| `libexpat` | Expat XML Parser (`libexpat.a`, linked via Fontconfig/FreeType/Servo) | `MIT` |
| FreeType 2 | The FreeType Project (`libfreetype`) | `FTL` (or `GPL-2.0-or-later`; linked under `FTL`) |
| libpng | PNG Reference Library (`libpng`) | `Zlib` / `libpng` |
| zlib | `zlib` compression library (`libz`) | `Zlib` |
| bzip2 | `bzip2` / `libbzip2` (`libbz2`) | `bzip2-1.0.6` |
| Brotli | Brotli compression library (`libbrotlidec`, `libbrotlicommon`) | `MIT` |
| DejaVu Fonts (`DejaVuSans.ttf`, `DejaVuSerif.ttf`, `DejaVuSansMono.ttf`) | DejaVu Fonts Project (derived from Bitstream Vera Fonts & Arev Fonts; embedded from the build host at compile time via [`libc_stubs/build.rs`](libc_stubs/build.rs) and staged by [`boot/create_servo_disk.py`](boot/create_servo_disk.py)) | `Bitstream-Vera` and `Arev` permissive font licenses (with Public Domain DejaVu glyph additions) |

### `ring` / BoringSSL / OpenSSL Attribution Notice

Binary builds of the Servo desktop profile (`boot/kernel32.elf`, `boot/servo_user.elf`, and `boot/servo_user_aarch64.elf`) link `ring 0.17.14` (Copyright Brian Smith and contributors, licensed under `Apache-2.0 AND ISC`), which incorporates cryptographic code derived from Google's BoringSSL project (ISC and OpenSSL licenses):

- *This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit (http://www.openssl.org/).*
- *This product includes cryptographic software written by Eric Young (eay@cryptsoft.com).*
- *This product includes software written by Tim Hudson (tjh@cryptsoft.com).*

Standalone HR-OS microkernel images (`kernel_full_mb.elf`, `kernel_codegen_mb.elf`, `kernel_aarch64.elf`, `hros_uefi.img`, and the Cobalt Web Shell bundle) do not link `ring`, `rustls`, `rusqlite`, or Servo.
