# HR-OS Fuzzing Suite

Coverage-guided `LibAFL` (`0.16.1`) binary fuzzing targets for [HR-OS](../README.md) ExFAT parsing and CosmoBrowse URL/HTTP security.

## Harnesses

- `fuzz_exfat` (`src/exfat_fuzz.rs`, `src/bin/fuzz_exfat.rs`): Coverage-guided `havoc_mutations()` over 512-byte ExFAT VBR boot sectors and 32-byte `0x85`/`0xC0`/`0xC1` directory entry streams driving HR-OS's real `exfat_drv::ExfatDriver` with round-trip verification.
- `fuzz_url_security` (`src/url_security_fuzz.rs`, `src/bin/fuzz_url_security.rs`): Coverage-guided `havoc_mutations()` driving HR-OS's real `url_security` canonicalization/SSRF/RPC guard and `libhr_common` HTTP/JSON framing helpers.

## Usage

Run lint and in-process fuzzing unit tests:

```bash
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path fuzz/Cargo.toml -- --test-threads=2
```

Run standalone fuzzing binaries with a custom iteration budget:

```bash
FUZZ_ITERS=5000 cargo run --release --manifest-path fuzz/Cargo.toml --bin fuzz_exfat
FUZZ_ITERS=5000 cargo run --release --manifest-path fuzz/Cargo.toml --bin fuzz_url_security
```

## License

Dual-licensed under [`LICENSE-MIT`](../LICENSE-MIT) or [`LICENSE-APACHE`](../LICENSE-APACHE).
