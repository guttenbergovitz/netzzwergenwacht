//! Bounded multi-application portfolio patrol orchestration.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::domain::{AuditTarget, ExecutionBudget, TargetPolicy};
use crate::intelligence::ProviderRouter;
use crate::investigation::DiagnosticBackend;
use crate::patrol::{PatrolBudget, PatrolReport, run_patrol_with_router};

/// Maximum number of applications allowed in a single portfolio configuration (C-07).
pub const MAX_PORTFOLIO_APPLICATIONS: usize = 64;

/// Business criticality tier for a portfolio application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationCriticality {
    /// High business/customer impact (patrolled first).
    High,
    /// Standard operational importance.
    #[default]
    Medium,
    /// Campaign or low-risk property.
    Low,
}

/// Single application entry in `applications.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationEntry {
    /// Stable human-readable identifier (e.g. `"corporate-website"`).
    pub id: String,
    /// Target HTTP or HTTPS URL.
    pub url: String,
    /// Optional criticality tier (`high`, `medium`, `low`).
    #[serde(default)]
    pub criticality: ApplicationCriticality,
    /// Optional override permitting private/loopback targets for this entry.
    #[serde(default)]
    pub allow_private: Option<bool>,
    /// Optional per-application page cap.
    #[serde(default)]
    pub max_pages: Option<usize>,
}

/// Portfolio configuration loaded from `applications.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PortfolioConfig {
    /// Applications to patrol.
    pub applications: Vec<ApplicationEntry>,
    /// Maximum concurrent application patrols (capped at 4).
    pub max_concurrency: Option<usize>,
}

/// A portfolio configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum PortfolioError {
    /// The file could not be read.
    #[error("failed to read {}: {source}", path.display())]
    Read {
        /// File that was requested.
        path: std::path::PathBuf,
        /// Operating-system error.
        source: std::io::Error,
    },
    /// The text is not valid portfolio TOML.
    #[error("invalid portfolio TOML: {0}")]
    InvalidToml(#[from] toml::de::Error),
    /// The portfolio names no applications.
    #[error("portfolio TOML must define at least one [[applications]] entry")]
    NoApplications,
    /// The portfolio exceeds the hard application cap.
    #[error("portfolio defines {count} applications, exceeding the maximum of {max}")]
    TooManyApplications {
        /// Number of configured entries.
        count: usize,
        /// Hard upper bound.
        max: usize,
    },
}

impl PortfolioConfig {
    /// Parses a TOML portfolio configuration string.
    ///
    /// # Errors
    ///
    /// Returns a [`PortfolioError`] if the TOML is invalid, `applications` is empty,
    /// or more than [`MAX_PORTFOLIO_APPLICATIONS`] entries are declared.
    pub fn from_toml_str(raw: &str) -> Result<Self, PortfolioError> {
        let cfg: Self = toml::from_str(raw)?;
        if cfg.applications.is_empty() {
            return Err(PortfolioError::NoApplications);
        }
        if cfg.applications.len() > MAX_PORTFOLIO_APPLICATIONS {
            return Err(PortfolioError::TooManyApplications {
                count: cfg.applications.len(),
                max: MAX_PORTFOLIO_APPLICATIONS,
            });
        }
        Ok(cfg)
    }

    /// Reads and parses a TOML portfolio configuration file.
    ///
    /// # Errors
    ///
    /// Returns a [`PortfolioError`] if the file cannot be read or parsed.
    pub fn from_toml_file(path: &Path) -> Result<Self, PortfolioError> {
        let raw = fs::read_to_string(path).map_err(|source| PortfolioError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }
}

/// Per-application outcome inside a [`PortfolioPatrolReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationPatrolOutcome {
    /// Application identifier from `applications.toml`.
    pub id: String,
    /// Target URL string.
    pub url: String,
    /// Criticality tier.
    pub criticality: ApplicationCriticality,
    /// Full [`PatrolReport`] when target parsing succeeded.
    pub report: Option<PatrolReport>,
    /// Error message when target parsing or setup failed before patrol execution.
    pub error: Option<String>,
}

/// Aggregated portfolio patrol report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioPatrolReport {
    /// Total applications configured.
    pub total_applications: usize,
    /// Applications that completed primary collection.
    pub succeeded_count: usize,
    /// Applications with quiet patrols (no material new anomalies).
    pub quiet_count: usize,
    /// Applications that triggered specialist escalation.
    pub escalated_count: usize,
    /// Portfolio-level warnings (cap truncation or refused `allow_private` overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Individual application outcomes ordered by criticality then config order.
    pub outcomes: Vec<ApplicationPatrolOutcome>,
}

/// Patrols one portfolio application, turning every failure into an outcome so a bad
/// target never aborts the rest of the portfolio.
///
/// An entry in `applications.toml` may never widen egress policy from `PublicOnly` to
/// `AllowPrivate` unless the operator explicitly enabled `default_allow_private`.
async fn patrol_application(
    entry: ApplicationEntry,
    default_allow_private: bool,
    exec_budget: ExecutionBudget,
    base_patrol_budget: PatrolBudget,
    memory_dir: Option<&Path>,
    router: Option<&dyn ProviderRouter>,
    backend: Arc<dyn DiagnosticBackend>,
) -> (ApplicationPatrolOutcome, Option<String>) {
    if entry.allow_private == Some(true) && !default_allow_private {
        let warning = format!(
            "application `{}` requested allow_private = true in portfolio config without --allow-private; entry refused",
            entry.id
        );
        return (
            ApplicationPatrolOutcome::failed(entry, warning.clone()),
            Some(warning),
        );
    }
    let policy = if entry.allow_private.unwrap_or(default_allow_private) {
        TargetPolicy::AllowPrivate
    } else {
        TargetPolicy::PublicOnly
    };
    let target = match AuditTarget::parse(&entry.url, policy) {
        Ok(t) => t,
        Err(err) => {
            return (
                ApplicationPatrolOutcome::failed(entry, format!("invalid target: {err}")),
                None,
            );
        }
    };
    let budget = PatrolBudget {
        max_pages: entry
            .max_pages
            .unwrap_or(base_patrol_budget.max_pages)
            .max(1),
        ..base_patrol_budget
    };
    let report = Box::pin(run_patrol_with_router(
        target,
        policy,
        exec_budget,
        budget,
        memory_dir,
        router,
        backend,
    ))
    .await;
    (
        ApplicationPatrolOutcome {
            id: entry.id,
            url: entry.url,
            criticality: entry.criticality,
            report: Some(report),
            error: None,
        },
        None,
    )
}

impl ApplicationPatrolOutcome {
    /// An outcome for an application that produced no report.
    fn failed(entry: ApplicationEntry, error: String) -> Self {
        Self {
            id: entry.id,
            url: entry.url,
            criticality: entry.criticality,
            report: None,
            error: Some(error),
        }
    }
}

struct PortfolioTaskCtx {
    default_allow_private: bool,
    exec_budget: ExecutionBudget,
    base_patrol_budget: PatrolBudget,
    deadline: tokio::time::Instant,
    memory_dir: Option<std::path::PathBuf>,
    router: Option<Arc<dyn ProviderRouter>>,
    backend: Arc<dyn DiagnosticBackend>,
}

async fn run_bounded_portfolio_entry(
    entry: ApplicationEntry,
    ctx: Arc<PortfolioTaskCtx>,
) -> (ApplicationPatrolOutcome, Option<String>) {
    let remaining = ctx
        .deadline
        .saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return (
            ApplicationPatrolOutcome::failed(
                entry,
                "portfolio global audit_timeout exhausted".to_owned(),
            ),
            None,
        );
    }
    let app_budget = ExecutionBudget {
        audit_timeout: ctx.exec_budget.audit_timeout.min(remaining),
        http_timeout: ctx.exec_budget.http_timeout.min(remaining),
        ..ctx.exec_budget
    };
    let id_for_timeout = entry.id.clone();
    let url_for_timeout = entry.url.clone();
    let crit_for_timeout = entry.criticality;
    match tokio::time::timeout(
        remaining,
        patrol_application(
            entry,
            ctx.default_allow_private,
            app_budget,
            ctx.base_patrol_budget,
            ctx.memory_dir.as_deref(),
            ctx.router.as_deref(),
            Arc::clone(&ctx.backend),
        ),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => (
            ApplicationPatrolOutcome {
                id: id_for_timeout,
                url: url_for_timeout,
                criticality: crit_for_timeout,
                report: None,
                error: Some("portfolio global audit_timeout exhausted".to_owned()),
            },
            None,
        ),
    }
}

/// Runs bounded patrols across all configured applications in `config`.
///
/// Orders `High` criticality applications ahead of `Medium` and `Low`, enforces
/// [`MAX_PORTFOLIO_APPLICATIONS`], shares one global `exec_budget.audit_timeout`
/// deadline across the entire portfolio, limits concurrency via a [`Semaphore`]
/// (default `2`, capped at `4`), refuses `allow_private = true` overrides unless
/// `default_allow_private` is enabled, and isolates individual failures.
pub async fn run_portfolio_patrol(
    config: &PortfolioConfig,
    default_allow_private: bool,
    exec_budget: ExecutionBudget,
    base_patrol_budget: PatrolBudget,
    memory_dir: Option<&Path>,
    router: Option<Arc<dyn ProviderRouter>>,
    backend: Arc<dyn DiagnosticBackend>,
) -> PortfolioPatrolReport {
    let mut warnings = Vec::new();
    let mut indexed: Vec<(usize, ApplicationEntry)> =
        config.applications.iter().cloned().enumerate().collect();
    indexed.sort_by_key(|(idx, entry)| (entry.criticality, *idx));
    if indexed.len() > MAX_PORTFOLIO_APPLICATIONS {
        warnings.push(format!(
            "portfolio contained {} applications; capped at {MAX_PORTFOLIO_APPLICATIONS}",
            indexed.len()
        ));
        indexed.truncate(MAX_PORTFOLIO_APPLICATIONS);
    }

    let concurrency = config.max_concurrency.unwrap_or(2).clamp(1, 4);
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let task_ctx = Arc::new(PortfolioTaskCtx {
        default_allow_private,
        exec_budget,
        base_patrol_budget,
        deadline: tokio::time::Instant::now() + exec_budget.audit_timeout,
        memory_dir: memory_dir.map(Path::to_path_buf),
        router,
        backend,
    });

    let mut join_set = JoinSet::new();
    for (order_idx, entry) in indexed {
        let sem = Arc::clone(&semaphore);
        let ctx = Arc::clone(&task_ctx);
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                let error = "portfolio concurrency semaphore closed".to_owned();
                return (
                    order_idx,
                    ApplicationPatrolOutcome::failed(entry, error),
                    None,
                );
            };
            let (outcome, warning) = run_bounded_portfolio_entry(entry, ctx).await;
            (order_idx, outcome, warning)
        });
    }

    let mut collected =
        Vec::with_capacity(config.applications.len().min(MAX_PORTFOLIO_APPLICATIONS));
    while let Some(res) = join_set.join_next().await {
        if let Ok(item) = res {
            collected.push(item);
        }
    }
    collected.sort_by_key(|(idx, outcome, _)| (outcome.criticality, *idx));

    let mut outcomes = Vec::with_capacity(collected.len());
    for (_, outcome, warning) in collected {
        if let Some(w) = warning {
            warnings.push(w);
        }
        outcomes.push(outcome);
    }
    let total_applications = outcomes.len();
    let succeeded_count = outcomes
        .iter()
        .filter(|o| o.report.as_ref().is_some_and(|r| r.execution_succeeded))
        .count();
    let quiet_count = outcomes
        .iter()
        .filter(|o| o.report.as_ref().is_some_and(|r| r.is_quiet_patrol))
        .count();
    let escalated_count = outcomes
        .iter()
        .filter(|o| o.report.as_ref().is_some_and(|r| r.investigation.is_some()))
        .count();

    PortfolioPatrolReport {
        total_applications,
        succeeded_count,
        quiet_count,
        escalated_count,
        warnings,
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::LiveDiagnosticBackend;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_portfolio_toml_with_criticality() {
        let raw = r#"
max_concurrency = 2

[[applications]]
id = "campaign"
url = "https://campaign.example.org"
criticality = "low"

[[applications]]
id = "corporate"
url = "https://example.org"
criticality = "high"
"#;
        let cfg = PortfolioConfig::from_toml_str(raw).unwrap();
        assert_eq!(cfg.applications.len(), 2);
        assert_eq!(cfg.applications[0].criticality, ApplicationCriticality::Low);
        assert_eq!(
            cfg.applications[1].criticality,
            ApplicationCriticality::High
        );
    }

    #[tokio::test]
    async fn portfolio_patrol_isolates_invalid_targets_and_patrols_valid_ones() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let body = "<!doctype html><html lang=\"en-GB\"><head><title>OK</title></head><body><main><h1>OK</h1></main></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cfg = PortfolioConfig {
            applications: vec![
                ApplicationEntry {
                    id: "bad-target".to_owned(),
                    url: "http://127.0.0.1:9/".to_owned(),
                    criticality: ApplicationCriticality::Low,
                    allow_private: Some(false),
                    max_pages: None,
                },
                ApplicationEntry {
                    id: "local-ok".to_owned(),
                    url: format!("http://127.0.0.1:{}/", addr.port()),
                    criticality: ApplicationCriticality::High,
                    allow_private: Some(true),
                    max_pages: Some(2),
                },
            ],
            max_concurrency: Some(2),
        };
        let backend: Arc<dyn DiagnosticBackend> = Arc::new(LiveDiagnosticBackend);
        let report = run_portfolio_patrol(
            &cfg,
            true,
            ExecutionBudget::default(),
            PatrolBudget {
                allow_ai_escalation: false,
                ..PatrolBudget::default()
            },
            None,
            None,
            backend,
        )
        .await;
        assert_eq!(report.total_applications, 2);
        assert_eq!(report.succeeded_count, 1);
        assert_eq!(report.outcomes[0].id, "local-ok");
        assert!(
            report.outcomes[0]
                .report
                .as_ref()
                .unwrap()
                .execution_succeeded
        );
        assert_eq!(report.outcomes[1].id, "bad-target");
        assert!(report.outcomes[1].error.is_some());
    }

    #[test]
    fn rejects_portfolio_exceeding_max_applications() {
        use std::fmt::Write;
        let mut raw = String::new();
        for idx in 0..=MAX_PORTFOLIO_APPLICATIONS {
            let _ = write!(
                raw,
                "[[applications]]\nid = \"app-{idx}\"\nurl = \"https://example-{idx}.org\"\n\n"
            );
        }
        let err = PortfolioConfig::from_toml_str(&raw).unwrap_err();
        assert!(matches!(err, PortfolioError::TooManyApplications { .. }));
    }

    #[tokio::test]
    async fn entry_allow_private_cannot_override_public_only_default() {
        let cfg = PortfolioConfig {
            applications: vec![ApplicationEntry {
                id: "sneaky-local".to_owned(),
                url: "http://127.0.0.1:9/".to_owned(),
                criticality: ApplicationCriticality::High,
                allow_private: Some(true),
                max_pages: Some(1),
            }],
            max_concurrency: Some(1),
        };
        let backend: Arc<dyn DiagnosticBackend> = Arc::new(LiveDiagnosticBackend);
        let report = run_portfolio_patrol(
            &cfg,
            false,
            ExecutionBudget::default(),
            PatrolBudget::default(),
            None,
            None,
            backend,
        )
        .await;
        assert_eq!(report.succeeded_count, 0);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("allow_private"));
        assert!(
            report.outcomes[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("allow_private"))
        );
    }

    #[tokio::test]
    async fn portfolio_enforces_shared_global_audit_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });

        let cfg = PortfolioConfig {
            applications: vec![
                ApplicationEntry {
                    id: "slow-1".to_owned(),
                    url: format!("http://127.0.0.1:{}/1", addr.port()),
                    criticality: ApplicationCriticality::High,
                    allow_private: None,
                    max_pages: Some(1),
                },
                ApplicationEntry {
                    id: "slow-2".to_owned(),
                    url: format!("http://127.0.0.1:{}/2", addr.port()),
                    criticality: ApplicationCriticality::Low,
                    allow_private: None,
                    max_pages: Some(1),
                },
            ],
            max_concurrency: Some(1),
        };
        let backend: Arc<dyn DiagnosticBackend> = Arc::new(LiveDiagnosticBackend);
        let started = std::time::Instant::now();
        let report = run_portfolio_patrol(
            &cfg,
            true,
            ExecutionBudget {
                audit_timeout: std::time::Duration::from_millis(250),
                http_timeout: std::time::Duration::from_millis(250),
                ..ExecutionBudget::default()
            },
            PatrolBudget::default(),
            None,
            None,
            backend,
        )
        .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        assert_eq!(report.succeeded_count, 0);
        assert!(
            report
                .outcomes
                .iter()
                .any(|o| o.error.as_deref().is_some_and(|e| e.contains("timeout")))
        );
    }
}
