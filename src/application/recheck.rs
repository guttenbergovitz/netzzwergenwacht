//! Checking a fix: audit the pages an agent names, then say for each problem of an earlier run
//! whether it is gone, still there, new, or not established (ADR 0050).
//!
//! Every page is audited by the same single-page check as `nzw check` and recorded as a run, so
//! the history shows the verification. The result is the comparison of those runs with the
//! baseline restricted to the named pages. A problem is called gone only when the check had every
//! check its specialist needed; otherwise it is not established, and it is never called gone
//! because the check was blind (ADR 0041).

use std::collections::BTreeSet;
use std::time::Duration;

use nzw_contracts::workbench::{CheckRequest, ComparedRuns, RunEvent, RunRef, RunRequest};

use super::comparison::compare_pages;
use super::{LocalWorkbench, ServiceError};
use crate::domain::{AuditTarget, TargetPolicy};

/// The most pages one recheck audits. Each is a full single-page audit, so the cost grows with it.
pub const MAX_RECHECK_PAGES: usize = 10;

/// One page that was audited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecheckedPage {
    /// The page, as the audit names it.
    pub page_url: String,
    /// The run that recorded the audit, when it was recorded.
    pub run: Option<RunRef>,
    /// Whether the audit fully observed the page, so an absent finding there is an observation.
    pub observed: bool,
    /// Why the page could not be audited, when it could not.
    pub problem: Option<String>,
}

/// What the recheck found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recheck {
    /// The run the pages are compared with.
    pub baseline: RunRef,
    /// The pages, in the order they were asked for.
    pub pages: Vec<RecheckedPage>,
    /// The findings of the baseline and of the audits on those pages, compared.
    pub compared: ComparedRuns,
}

fn merge(into: &mut ComparedRuns, from: ComparedRuns) {
    into.new.extend(from.new);
    into.persistent.extend(from.persistent);
    into.resolved.extend(from.resolved);
    into.unverified.extend(from.unverified);
    into.not_previously_checked
        .extend(from.not_previously_checked);
}

/// The host a page or an application address names, lower case, or `None` when it names none.
fn host_of(address: &str) -> Option<String> {
    AuditTarget::parse(address, TargetPolicy::AllowPrivate)
        .ok()
        .map(|target| target.host().to_ascii_lowercase())
}

impl LocalWorkbench {
    /// Audits `pages` of the application `baseline` audited and compares them with it.
    ///
    /// A page must be on the baseline's application, so a recheck cannot be used to audit
    /// something else. Pages are audited one after another, each within the run budget.
    /// `allow_private` is the operator's decision, not the caller's. Returns `None` when the
    /// baseline is not in the store.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Recheck`] when no page is given, more than [`MAX_RECHECK_PAGES`]
    /// are, or a page is not on the baseline's application, [`ServiceError::InvalidTarget`] when a
    /// page is refused, and [`ServiceError::Store`] when the store cannot be read.
    pub async fn recheck(
        &self,
        baseline: &RunRef,
        pages: &[String],
        allow_private: bool,
    ) -> Result<Option<Recheck>, ServiceError> {
        if pages.is_empty() || pages.len() > MAX_RECHECK_PAGES {
            return Err(ServiceError::Recheck(format!(
                "name between 1 and {MAX_RECHECK_PAGES} pages"
            )));
        }
        let Some(store) = self.open_store().await? else {
            return Ok(None);
        };
        let Some(before) = store.comparison_basis(baseline.as_str()).await? else {
            return Ok(None);
        };
        let policy = if allow_private {
            TargetPolicy::AllowPrivate
        } else {
            TargetPolicy::PublicOnly
        };
        let application_host = host_of(&before.run.application);
        let mut targets = Vec::with_capacity(pages.len());
        for page in pages {
            let target = AuditTarget::parse(page, policy)?;
            if Some(target.host().to_ascii_lowercase()) != application_host {
                return Err(ServiceError::Recheck(format!(
                    "{} is not on the application the baseline audited ({})",
                    target.as_str(),
                    before.run.application
                )));
            }
            targets.push(target);
        }

        let mut checked = Vec::with_capacity(targets.len());
        for target in &targets {
            checked.push((
                target.as_str().to_owned(),
                self.audit_page(target, allow_private).await?,
            ));
        }

        // The store is read again, since the audits wrote to it.
        let store = self.open_store().await?.ok_or_else(|| {
            ServiceError::Recheck("the evidence store disappeared during the recheck".to_owned())
        })?;
        let mut compared = ComparedRuns::default();
        let mut rechecked = Vec::with_capacity(checked.len());
        for (page_url, outcome) in checked {
            let page = match outcome {
                Ok(run) => match store.comparison_basis(run.as_str()).await? {
                    Some(after) => {
                        let scope: BTreeSet<String> = BTreeSet::from([page_url.clone()]);
                        merge(&mut compared, compare_pages(&before, &after, &scope));
                        RecheckedPage {
                            observed: after.observed_pages.contains(&page_url),
                            page_url,
                            run: Some(run),
                            problem: None,
                        }
                    }
                    None => RecheckedPage {
                        page_url,
                        run: Some(run),
                        observed: false,
                        problem: Some("the audit was not found in the store".to_owned()),
                    },
                },
                Err(problem) => RecheckedPage {
                    page_url,
                    run: None,
                    observed: false,
                    problem: Some(problem),
                },
            };
            rechecked.push(page);
        }
        Ok(Some(Recheck {
            baseline: baseline.clone(),
            pages: rechecked,
            compared,
        }))
    }

    /// Audits one page and waits for the run to end. The outer error is a refusal before the run;
    /// the inner one is a run that did not record.
    async fn audit_page(
        &self,
        target: &AuditTarget,
        allow_private: bool,
    ) -> Result<Result<RunRef, String>, ServiceError> {
        let mut started = self.start(RunRequest::Check(CheckRequest {
            url: target.as_str().to_owned(),
            allow_private,
        }))?;
        // The run has its own deadline. This one only keeps a lost event from holding the call.
        let wait = self.config.budget.audit_timeout + Duration::from_secs(30);
        let ended = tokio::time::timeout(wait, async {
            while let Some(event) = started.events.recv().await {
                if let RunEvent::Finished { run, error } = event {
                    return Some((run, error));
                }
            }
            None
        })
        .await;
        Ok(match ended {
            Ok(Some((Some(summary), _))) => Ok(summary.run),
            Ok(Some((None, error))) => {
                Err(error.unwrap_or_else(|| "the audit recorded nothing".to_owned()))
            }
            Ok(None) => Err("the audit ended without a result".to_owned()),
            Err(_) => {
                let _ = self.cancel(&started.run);
                Err("the audit did not finish in time".to_owned())
            }
        })
    }
}
