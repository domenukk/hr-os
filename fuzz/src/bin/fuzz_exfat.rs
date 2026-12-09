//! Standalone CLI runner for Harness 3 (`fuzz_exfat`):
//! coverage-guided `LibAFL` havoc fuzzer driving HR-OS's real `exfat_drv::ExfatDriver`.

use std::process::ExitCode;

use hr_fuzz::{exfat_fuzz::run_exfat_fuzzer, parse_fuzz_iters_env, registered_sancov_guards};

const DEFAULT_EXFAT_ITERS: usize = 500;
const EXFAT_RNG_SEED: u64 = 0xE8FA_7001_2026;

fn main() -> ExitCode {
    let iters = match parse_fuzz_iters_env(DEFAULT_EXFAT_ITERS) {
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

    let stats = match run_exfat_fuzzer(iters, EXFAT_RNG_SEED) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("fuzz_exfat error: {err}");
            return ExitCode::from(1);
        }
    };

    println!(
        "fuzz_exfat: rounds={} executions={} seeds={} corpus_size={} covered_edges={} sancov_guards={} objectives={}",
        stats.rounds,
        stats.executions,
        stats.seed_count,
        stats.corpus_size,
        stats.covered_edges,
        registered_sancov_guards(),
        stats.objectives
    );

    if stats.objectives > 0 || stats.covered_edges == 0 || stats.corpus_size <= stats.seed_count {
        eprintln!("fuzz_exfat invariant failure: {stats:?}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
