//! Native desktop host for the Workbench.
//!
//! The host owns what a shared component must not touch: the window and the local application
//! service that runs the engine and reads its evidence store. It reads what the screens need,
//! turns it into plain data and hands it to `nzw-ui`, which decides nothing about it.
//!
//! The evidence store is the one the `nzw` command line writes (`.nzw/evidence` in the working
//! directory), unless `NZW_EVIDENCE_DIR` names another.

use std::path::PathBuf;

use dioxus::prelude::*;
use netzzwergenwacht::application::{LocalWorkbench, ServiceError, WorkbenchConfig};
use netzzwergenwacht::config::PolicyConfig;
use netzzwergenwacht::domain::ExecutionBudget;
use nzw_contracts::workbench::OverviewView;
use nzw_ui::{OverviewState, Shell};

/// Environment variable that names the evidence directory.
const EVIDENCE_DIR_VARIABLE: &str = "NZW_EVIDENCE_DIR";

/// What the overview shows for the outcome of reading the evidence store. Nothing is read yet
/// while `read` is `None`.
fn overview_state(read: Option<&Result<Option<OverviewView>, ServiceError>>) -> OverviewState {
    match read {
        None => OverviewState::Loading,
        Some(Err(error)) => OverviewState::Unavailable(error.to_string()),
        Some(Ok(None)) => OverviewState::NeverAudited,
        Some(Ok(Some(overview))) => OverviewState::Loaded(Box::new(overview.clone())),
    }
}

fn workbench() -> LocalWorkbench {
    let evidence_dir = std::env::var_os(EVIDENCE_DIR_VARIABLE)
        .map_or_else(|| PathBuf::from(".nzw/evidence"), PathBuf::from);
    LocalWorkbench::new(WorkbenchConfig {
        evidence_dir,
        budget: ExecutionBudget::default(),
        policy: PolicyConfig::default(),
    })
}

fn app() -> Element {
    let workbench = use_context::<LocalWorkbench>();
    let overview = use_resource(move || {
        let workbench = workbench.clone();
        async move { workbench.overview().await }
    });
    let state = overview_state(overview.read().as_ref());
    rsx! { Shell { overview: state } }
}

fn main() {
    dioxus::LaunchBuilder::desktop()
        .with_context(workbench())
        .launch(app);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_read_yet_is_loading_not_empty() {
        assert_eq!(overview_state(None), OverviewState::Loading);
    }

    #[test]
    fn a_store_that_was_never_written_is_an_unaudited_product() {
        assert_eq!(overview_state(Some(&Ok(None))), OverviewState::NeverAudited);
    }

    #[test]
    fn a_store_that_cannot_be_read_is_reported_not_treated_as_empty() {
        let error = ServiceError::Store(netzzwergenwacht::evidence_store::StoreError::Path(
            "denied".to_owned(),
        ));
        let state = overview_state(Some(&Err(error)));
        assert!(
            matches!(&state, OverviewState::Unavailable(reason) if reason.contains("denied")),
            "{state:?}"
        );
    }
}
