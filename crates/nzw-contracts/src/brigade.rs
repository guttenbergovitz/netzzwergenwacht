//! Die Zwergenbrigade as an interface shows it: the members, what each is responsible for and the
//! motto.
//!
//! The engine keeps the registry (`src/brigade.rs`) and turns it into these views, so a window
//! that cannot link the engine still names every Zwerg exactly as the registry does. German
//! names, the collective name and the motto stay German, and the descriptions are British
//! English. The views carry presentation only: no analytical logic depends on them.

use serde::{Deserialize, Serialize};

/// The layer a Zwerg works in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DwarfRoleView {
    /// Acquires external evidence.
    Collector,
    /// Evaluates rules over captured evidence.
    Analyser,
    /// Formats and persists reports.
    Reporting,
    /// Optional AI-assisted synthesis.
    Intelligence,
}

impl DwarfRoleView {
    /// The words for the role.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Collector => "Collector",
            Self::Analyser => "Analyser",
            Self::Reporting => "Reporting",
            Self::Intelligence => "Optional AI synthesis",
        }
    }
}

/// One member of Die Zwergenbrigade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DwarfView {
    /// The German display name, which may contain umlauts. A finding names its Zwerg the same way.
    pub display_name: String,
    /// What the Zwerg is responsible for.
    pub responsibility: String,
    /// The character of the Zwerg in a few words.
    pub character: String,
    /// The layer the Zwerg works in.
    pub role: DwarfRoleView,
    /// Whether the engine implements the Zwerg today. A planned one raises no findings yet.
    pub implemented: bool,
}

/// The whole brigade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrigadeView {
    /// The collective name, `Die Zwergenbrigade`.
    pub name: String,
    /// The motto.
    pub motto: String,
    /// The members in registry order.
    pub dwarfs: Vec<DwarfView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_role_has_its_own_words() {
        let labels: std::collections::BTreeSet<_> = [
            DwarfRoleView::Collector,
            DwarfRoleView::Analyser,
            DwarfRoleView::Reporting,
            DwarfRoleView::Intelligence,
        ]
        .map(DwarfRoleView::label)
        .into();
        assert_eq!(labels.len(), 4);
    }
}
