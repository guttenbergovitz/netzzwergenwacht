//! `nzw probe`: active access control probes from a probe file.

use netzzwergenwacht::probe::evaluate::ProbeOutcome;
use netzzwergenwacht::probe::plan::ProbePlan;
use netzzwergenwacht::probe::{self, ProbeReport};
use std::fmt::Write as _;
use std::process::ExitCode;

use super::args::{
    EXIT_COLLECTION_OR_INPUT_ERROR, EXIT_FINDINGS, EXIT_INSUFFICIENT_EVIDENCE, EXIT_OK, ProbeArgs,
    ProbeFormat, target_policy,
};
use super::output::write_output_or_stdout;

pub(crate) async fn probe_command(args: ProbeArgs) -> ExitCode {
    match run(&args).await {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(EXIT_COLLECTION_OR_INPUT_ERROR)
        }
    }
}

async fn run(args: &ProbeArgs) -> Result<ExitCode, String> {
    let policy = target_policy(args.allow_private);
    let raw = std::fs::read_to_string(&args.file)
        .map_err(|err| format!("failed to read {}: {err}", args.file.display()))?;
    let plan = ProbePlan::parse(&raw, policy).map_err(|err| err.to_string())?;
    let credentials = plan
        .resolve_credentials(|name| std::env::var(name).ok())
        .map_err(|err| err.to_string())?;
    let report = probe::run(&plan, &credentials, &probe::default_budget(), policy).await?;

    let content = match args.format {
        ProbeFormat::Text => render_text(&report),
        ProbeFormat::Json => serde_json::to_string_pretty(&report)
            .map_err(|err| format!("failed to serialise the report: {err}"))?,
    };
    Ok(
        match write_output_or_stdout(args.output.as_deref(), content.trim_end()) {
            Ok(()) => ExitCode::from(exit_code(&report)),
            Err(code) => code,
        },
    )
}

/// A violation wins over a missing conclusion, as findings do for `check` and `scan`.
fn exit_code(report: &ProbeReport) -> u8 {
    let any = |wanted: fn(&ProbeOutcome) -> bool| report.probes.iter().any(|p| wanted(&p.outcome));
    if any(|outcome| matches!(outcome, ProbeOutcome::Violated { .. })) {
        EXIT_FINDINGS
    } else if any(|outcome| matches!(outcome, ProbeOutcome::Inconclusive { .. })) {
        EXIT_INSUFFICIENT_EVIDENCE
    } else {
        EXIT_OK
    }
}

fn render_text(report: &ProbeReport) -> String {
    let mut out = format!("Access control probes: {}\n", report.origin);
    for probe in &report.probes {
        let outcome = match &probe.outcome {
            ProbeOutcome::Violated { readers } => {
                let readers: Vec<String> = readers.iter().map(ToString::to_string).collect();
                format!("VIOLATED: read by: {}", readers.join(", "))
            }
            ProbeOutcome::Enforced => "ENFORCED for this resource and these identities".to_owned(),
            ProbeOutcome::Inconclusive { reason } => format!("INCONCLUSIVE: {reason}"),
        };
        let _ = writeln!(out, "\n{} {outcome}", probe.id);
        for (index, pass) in probe.passes.iter().enumerate() {
            let _ = writeln!(out, "  pass {}", index + 1);
            for exchange in pass {
                let _ = writeln!(out, "    {exchange}");
            }
        }
    }
    out
}
