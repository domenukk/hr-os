# AGENTS.md

- Keep every file `< 1,200` lines; use `<module>/mod.rs` directories (zero `#[path]`).
- Zero lint/formatter suppressions (`#[allow]`, `#[rustfmt::skip]`, `NOLINT`, `@ts-ignore`).
- Propagate or log all errors explicitly (zero discarded `Result`s, `.ok()`, or empty `Err(_)` / `catch {}`).
- Use named constants and strong structs/enums; run builds, tests, lints, and QEMU/AVF targets via `justfile` (`just hygiene`, `just fmt-check`, `just clippy`, `just test`, `just test-os`, `just test-os-live`, `just verify-with-hr-lang`, `just site-build`).
- Always clean up tested physical Android devices (`just stop-avf`, force-stop `dev.hros.fold`, restore display timeout, sleep screen).
