//! `nzw tui`: the Zwergenleitstand workbench launcher.

use netzzwergenwacht::config::{self};
use netzzwergenwacht::domain::TargetPolicy;
use netzzwergenwacht::tui::{self, ThemeMode, TuiStartupOptions};
use std::path::PathBuf;
use std::process::ExitCode;

use super::args::{EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_OK, TuiArgs};

/// Resolves the configuration for a workbench launch, reporting a hard error
/// instead of silently falling back to defaults.
pub(crate) fn load_tui_config(explicit: Option<PathBuf>) -> Option<config::LoadedConfig> {
    let discovery = config::ConfigDiscovery {
        explicit,
        ..config::ConfigDiscovery::from_process()
    };
    match discovery.resolve() {
        Ok(loaded) => Some(loaded),
        Err(err) => {
            eprintln!("configuration error: {err}");
            None
        }
    }
}

pub(crate) async fn run_tui_cmd(options: TuiStartupOptions) -> ExitCode {
    if let Err(err) = Box::pin(tui::run_tui(options)).await {
        eprintln!("tui error: {err}");
        return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
    }
    ExitCode::from(EXIT_OK)
}

pub(crate) async fn tui_command(args: TuiArgs) -> ExitCode {
    let TuiArgs {
        url,
        report,
        history,
        output,
        mode,
        browser,
        axe,
        lighthouse,
        allow_private,
        config,
        monochrome,
        high_contrast,
        ascii,
        memory_dir,
        evidence_dir,
        max_pages,
        max_depth,
    } = args;
    let discovery = config::ConfigDiscovery {
        explicit: config,
        ..config::ConfigDiscovery::from_process()
    };
    let loaded = match discovery.resolve() {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    };
    let configured_policy = loaded.config.target_policy();
    let budget = loaded.config.execution_budget();
    let config = loaded.config;
    let loaded_source = loaded.source.label();
    let theme_mode = if monochrome {
        Some(ThemeMode::Monochrome)
    } else if high_contrast {
        Some(ThemeMode::HighContrast)
    } else {
        None
    };
    let options = TuiStartupOptions {
        target: url,
        mode: mode.into(),
        enable_browser: browser,
        enable_axe: axe,
        enable_lighthouse: lighthouse,
        report_path: report,
        history_path: history,
        output_path: output,
        policy: if allow_private {
            TargetPolicy::AllowPrivate
        } else {
            configured_policy
        },
        budget,
        memory_dir,
        evidence_dir,
        max_pages,
        max_depth,
        config: Some(config),
        config_source: Some(loaded_source),
        theme_mode,
        ascii_only: ascii,
        ..TuiStartupOptions::default()
    };
    run_tui_cmd(options).await
}
