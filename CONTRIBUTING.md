# Contributing to HR-OS

Clone [HR-Lang](https://github.com/domenukk/hr-lang) alongside `hr-os` (or set `HR_LANG_ROOT`) with `git config core.symlinks true`. Requires nightly Rust (`rust-src`, `x86_64-unknown-none`, `aarch64-unknown-none`), stable Rust `1.87+` (`wasm32-unknown-unknown`, `wasm32-wasip1`), LLVM 18, QEMU, OVMF, `exfatprogs`, DejaVu fonts, and Node.js `22+`.

- **Rules**: Keep every file `< 1,200` lines, use `<module>/mod.rs` layout, add zero lint/format suppressions, handle every `Result` explicitly, and run `python3 -B`.

```bash
just fmt-check && python3 -B scripts/lint_hygiene.py
python3 -B scripts/verify_with_hr_lang.py
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -j 2 -- --test-threads=2
just test-os && just test-os-live
```

Dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) or [`LICENSE-APACHE`](LICENSE-APACHE).
