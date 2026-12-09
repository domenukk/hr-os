use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "hr-os-sim",
    version,
    about = "HR-OS Linux host simulator and kernel test runner"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Boot HR-OS natively as a Linux host process.
    #[command(name = "host-run")]
    HostRun {
        /// Source file path or kernel bundle (default: boot/src/main_host.hr).
        file: Option<String>,
        /// Enable JIT compilation for host runner.
        #[arg(long)]
        jit: bool,
        /// Execution timeout in milliseconds.
        #[arg(long)]
        timeout_ms: Option<u64>,
    },
    /// Run host-platform unit and integration test suite.
    #[command(name = "test-host")]
    TestHost {
        /// Optional test file path (defaults to all host tests).
        file: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::HostRun {
            file,
            jit,
            timeout_ms,
        } => hr_os::host_os::cmd_host_run(file.as_deref(), jit, timeout_ms),
        Command::TestHost { file } => hr_os::host_os::cmd_test_host(file.as_deref()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code as u8),
    }
}
