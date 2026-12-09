//! Standalone CLI runner for Harness 4 (`fuzz_url_security`):
//! coverage-guided `LibAFL` havoc fuzzer for HR-OS's real `url_security`
//! canonicalization/SSRF/RPC guard and `libhr_common` HTTP/JSON framing helpers.

use std::process::ExitCode;

use hr_fuzz::{
    parse_fuzz_iters_env, registered_sancov_guards, url_security_fuzz::run_url_security_fuzzer,
};

const DEFAULT_URL_SECURITY_ITERS: usize = 500;
const URL_SECURITY_RNG_SEED: u64 = 0x5552_4C53_2026;

fn main() -> ExitCode {
    let iters = match parse_fuzz_iters_env(DEFAULT_URL_SECURITY_ITERS) {
        Ok(n) if n > 0 => n,
        Ok(_) => {
            eprintln!("FUZZ_ITERS must be greater than 0");
            return ExitCode::from(2);
        }
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    let stats = match run_url_security_fuzzer(iters, URL_SECURITY_RNG_SEED) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("fuzz_url_security error: {err}");
            return ExitCode::from(1);
        }
    };

    println!(
        "fuzz_url_security: rounds={} executions={} seeds={} corpus_size={} covered_edges={} sancov_guards={} objectives={}",
        stats.rounds,
        stats.executions,
        stats.seed_count,
        stats.corpus_size,
        stats.covered_edges,
        registered_sancov_guards(),
        stats.objectives
    );

    if stats.objectives > 0 || stats.covered_edges == 0 || stats.corpus_size <= stats.seed_count {
        eprintln!("fuzz_url_security invariant failure: {stats:?}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
