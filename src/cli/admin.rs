//! `nzw config`, `doctor`, `mcp` and `validate`.

use netzzwergenwacht::config::{self};
use netzzwergenwacht::doctor;
use netzzwergenwacht::domain::AuditTarget;
use std::process::ExitCode;

use super::args::{
    ConfigAction, ConfigArgs, DoctorArgs, EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_OK, McpArgs,
    OutputFormat, ValidateArgs, target_policy,
};

pub(crate) fn config_command(args: ConfigArgs) -> ExitCode {
    let ConfigArgs { action } = args;
    match action {
        ConfigAction::Show { config, format } => {
            let discovery = config::ConfigDiscovery {
                explicit: config,
                ..config::ConfigDiscovery::from_process()
            };
            match discovery.resolve() {
                Ok(loaded) => {
                    let effective = loaded.config.effective(&loaded.source);
                    match format {
                        OutputFormat::Json => match serde_json::to_string_pretty(&effective) {
                            Ok(json) => println!("{json}"),
                            Err(err) => {
                                eprintln!("failed to render configuration: {err}");
                                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
                            }
                        },
                        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
                            for line in effective.render_lines() {
                                println!("{line}");
                            }
                        }
                        OutputFormat::Html => {
                            println!(
                                "{}",
                                netzzwergenwacht::report_html::wrap_preformatted_html(
                                    "Effective Configuration",
                                    &effective.render_lines().join("\n"),
                                )
                            );
                        }
                        OutputFormat::Sarif
                        | OutputFormat::Junit
                        | OutputFormat::Github
                        | OutputFormat::Sitemap
                        | OutputFormat::Llms => {
                            eprintln!(
                                "format `{format:?}` is not supported for `nzw config show` (use text, json, markdown, llm or html)"
                            );
                            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
                        }
                    }
                    ExitCode::from(EXIT_OK)
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
                }
            }
        }
    }
}

pub(crate) fn doctor_command(args: DoctorArgs) -> ExitCode {
    let DoctorArgs { config, format } = args;
    let (resolved, source) = doctor::resolve_config(config);
    let report = doctor::diagnose(&resolved, source.as_deref());
    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("doctor error: {err}");
                return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
            }
        },
        OutputFormat::Text | OutputFormat::Markdown | OutputFormat::Llm => {
            for line in report.render_lines() {
                println!("{line}");
            }
        }
        OutputFormat::Html => {
            println!(
                "{}",
                netzzwergenwacht::report_html::wrap_preformatted_html(
                    "Doctor Diagnostics",
                    &report.render_lines().join("\n"),
                )
            );
        }
        OutputFormat::Sarif
        | OutputFormat::Junit
        | OutputFormat::Github
        | OutputFormat::Sitemap
        | OutputFormat::Llms => {
            eprintln!(
                "format `{format:?}` is not supported for `nzw doctor` (use text, json, markdown, llm or html)"
            );
            return ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR);
        }
    }
    if report.is_ready() {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
    }
}

pub(crate) async fn mcp_command(args: McpArgs) -> ExitCode {
    let McpArgs {
        allow_private,
        evidence_dir,
    } = args;
    let options = netzzwergenwacht::mcp::McpOptions {
        allow_private,
        evidence_dir,
    };
    match netzzwergenwacht::mcp::run_stdio_server(options).await {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(err) => {
            eprintln!("mcp server error: {err}");
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        }
    }
}

pub(crate) fn validate_command(args: ValidateArgs) -> ExitCode {
    let ValidateArgs { url, allow_private } = args;
    let policy = target_policy(allow_private);
    match AuditTarget::parse(&url, policy) {
        Ok(target) => {
            println!(
                "valid target: {} (host: {})",
                target.as_str(),
                target.host()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("invalid target: {err}");
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        }
    }
}
