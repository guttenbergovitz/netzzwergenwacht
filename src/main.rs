//! `NetzZwergenWacht` CLI entry point (`DokumentationsZwerg` presentation).

mod cli;

use std::process::ExitCode;

use clap::Parser;

use cli::args::{Cli, Command};
use cli::{admin, auth, batch, check, evidence, investigate, patrol, probe, report, scan, tui};

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();

    let command = async {
        match Cli::parse().command {
            Command::Auth(args) => auth::auth_command(args),
            Command::Config(args) => admin::config_command(args),
            Command::Doctor(args) => admin::doctor_command(args),
            Command::Scan(args) => scan::scan_command(args).await,
            Command::Mcp(args) => admin::mcp_command(args).await,
            Command::Validate(args) => admin::validate_command(args),
            Command::Check(args) => check::check_command(args).await,
            Command::Batch(args) => batch::batch_command(args).await,
            Command::Diff(args) => report::diff_command(args),
            Command::Investigate(args) => investigate::investigate_command(args).await,
            Command::Verify(args) => investigate::verify_command(args).await,
            Command::Evidence(args) => evidence::evidence_command(args).await,
            Command::Patrol(args) => patrol::patrol_command(args).await,
            Command::Probe(args) => probe::probe_command(args).await,
            Command::Report(args) => report::report_command(args),
            Command::Tui(args) => tui::tui_command(args).await,
        }
    };

    // Cancelling the command future on SIGINT/SIGTERM drops active adapter process-group
    // guards and restores the terminal session via `TerminalSession::drop`.
    tokio::select! {
        code = command => code,
        signal_code = shutdown_signal() => {
            netzzwergenwacht::tui::terminal::restore_terminal_best_effort();
            ExitCode::from(signal_code)
        }
    }
}

async fn shutdown_signal() -> u8 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => 130,
            () = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => 143,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        130
    }
}
