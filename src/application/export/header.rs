//! What every export file says about itself, whatever its format.
//!
//! A file leaves the window and is read later by someone who never saw the screen. It therefore
//! states which run it holds, whether it holds the whole run or a filtered part, and what it
//! cannot say, in the same words in every format.

use nzw_contracts::export::ExportFormat;
use nzw_contracts::time::format_utc;
use nzw_contracts::workbench::{RunRef, RunSummaryView};

/// The facts an export states about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExportFacts {
    pub run: RunRef,
    pub application: String,
    pub seed: String,
    /// When the run was recorded, as `YYYY-MM-DD HH:MM UTC`.
    pub recorded_utc: String,
    /// How many findings the file holds.
    pub shown: usize,
    /// How many findings the run has, as far as it was read.
    pub total: usize,
    /// The filters that cut the run down, in words. Empty when the file holds all of it.
    pub filters: String,
    /// Whether the run holds more findings than were read.
    pub truncated: bool,
    /// Whether the run recorded which findings a waiver suppressed.
    pub waivers_recorded: bool,
}

fn findings_word(count: usize) -> &'static str {
    if count == 1 { "finding" } else { "findings" }
}

impl ExportFacts {
    pub(super) fn new(
        summary: &RunSummaryView,
        shown: usize,
        total: usize,
        filters: String,
        truncated: bool,
        waivers_recorded: bool,
    ) -> Self {
        Self {
            run: summary.run.clone(),
            application: summary.application.clone(),
            seed: summary.seed_url.clone(),
            recorded_utc: format_utc(summary.recorded_at_unix_secs),
            shown,
            total,
            filters,
            truncated,
            waivers_recorded,
        }
    }

    /// Whether the file holds only part of the run because of a filter.
    pub(super) fn is_filtered(&self) -> bool {
        !self.filters.is_empty()
    }

    /// What the file holds, in words.
    pub(super) fn scope_sentence(&self) -> String {
        if self.is_filtered() {
            format!(
                "{} of {} {}. Filters: {}",
                self.shown,
                self.total,
                findings_word(self.total),
                self.filters
            )
        } else {
            format!("All {} {}", self.total, findings_word(self.total))
        }
    }

    /// What the file cannot say, one sentence each.
    pub(super) fn notices(&self) -> Vec<&'static str> {
        let mut notices = Vec::new();
        if self.truncated {
            notices
                .push("The run holds more findings than were read, so this file is not complete.");
        }
        if !self.waivers_recorded {
            notices.push("This run did not record which findings a waiver suppressed.");
        }
        notices
    }

    #[cfg(test)]
    pub(super) fn for_tests(total: usize, shown: usize, filters: &str) -> Self {
        Self {
            run: RunRef("run-1".to_owned()),
            application: "https://x.test".to_owned(),
            seed: "https://x.test/".to_owned(),
            recorded_utc: "2023-11-14 22:13 UTC".to_owned(),
            shown,
            total,
            filters: filters.to_owned(),
            truncated: false,
            waivers_recorded: true,
        }
    }
}

/// A file name that holds no path separator and no control character, so the save dialog never
/// receives anything but a plain name.
pub(super) fn file_name(run: &str, filtered: bool, format: ExportFormat) -> String {
    let safe: String = run
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let scope = if filtered { "filtered" } else { "all" };
    format!("nzw-{safe}-{scope}.{}", format.extension())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_name_holds_no_separator_or_control_character() {
        let name = file_name("../../etc/pass wd\n", false, ExportFormat::Csv);
        assert_eq!(name, "nzw-.._.._etc_pass_wd_-all.csv");
        assert!(!name.contains('/') && !name.contains('\\'));
        assert!(!name.chars().any(char::is_control));
        assert_eq!(
            file_name("app-scan-1", true, ExportFormat::Html),
            "nzw-app-scan-1-filtered.html"
        );
    }

    #[test]
    fn the_scope_is_in_words_and_says_how_many_of_how_many() {
        let filtered = ExportFacts::for_tests(61, 12, "severity High");
        assert_eq!(
            filtered.scope_sentence(),
            "12 of 61 findings. Filters: severity High"
        );
        assert_eq!(
            ExportFacts::for_tests(61, 61, "").scope_sentence(),
            "All 61 findings"
        );
        assert_eq!(
            ExportFacts::for_tests(1, 1, "").scope_sentence(),
            "All 1 finding"
        );
    }

    #[test]
    fn a_file_says_what_it_cannot_say() {
        let mut facts = ExportFacts::for_tests(3, 3, "");
        assert_eq!(facts.notices().len(), 0);
        facts.truncated = true;
        facts.waivers_recorded = false;
        let notices = facts.notices();
        assert_eq!(notices.len(), 2);
        assert!(notices[0].contains("not complete"));
        assert!(notices[1].contains("did not record which findings"));
    }
}
