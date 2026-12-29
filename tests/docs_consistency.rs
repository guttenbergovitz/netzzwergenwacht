//! Keeps published figures and ADR numbering in step with the code.
//!
//! These counts appear in `docs/roadmap.md`. Hand-edited numbers drift, so the test derives each
//! one from its source of truth and fails when the document disagrees.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    fs::read_to_string(root().join(relative)).unwrap()
}

/// Text between the first `start` marker and the next line that is exactly `end`.
fn block<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).unwrap();
    let rest = &source[from..];
    let to = rest.find(&format!("\n{end}\n")).unwrap();
    &rest[..to]
}

#[test]
fn adr_numbers_are_unique() {
    let mut by_number: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in fs::read_dir(root().join("docs/adr")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        let Some((number, _)) = name.split_once('-') else {
            continue;
        };
        if number.len() == 4 && number.bytes().all(|b| b.is_ascii_digit()) {
            by_number.entry(number.to_owned()).or_default().push(name);
        }
    }
    let clashes: Vec<_> = by_number
        .iter()
        .filter(|(_, files)| files.len() > 1)
        .collect();
    assert!(
        clashes.is_empty(),
        "ADR numbers used more than once: {clashes:?}"
    );
}

#[test]
fn roadmap_states_the_real_number_of_offline_query_tools() {
    let model = read("src/investigation/model.rs");
    let list = block(&model, "const OFFLINE_QUERY_TOOLS", "];");
    let tools = list
        .lines()
        .filter(|line| line.trim_start().starts_with('"'))
        .count();
    assert!(tools > 0);
    let claim = format!("**{tools} offline Evidence Query Engine** tools");
    assert!(
        read("docs/roadmap.md").contains(&claim),
        "docs/roadmap.md must state `{claim}`"
    );
}

#[test]
fn roadmap_states_the_real_number_of_evidence_categories() {
    let types = read("src/tui/state/types.rs");
    let body = block(&types, "pub enum EvidenceCategory", "}");
    let categories = body
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            line.starts_with(|c: char| c.is_ascii_uppercase()) && line.ends_with(',')
        })
        .count();
    assert!(categories > 0);
    let claim = format!("with {categories} Evidence categories");
    assert!(
        Path::new(&root().join("docs/roadmap.md")).exists()
            && read("docs/roadmap.md").contains(&claim),
        "docs/roadmap.md must state `{claim}`"
    );
}

fn four_digit_number(text: &str) -> bool {
    text.len() == 4 && text.bytes().all(|b| b.is_ascii_digit())
}

/// Extracts referenced ADR numbers when `status` matches a canonical reference form.
fn amended_or_superseded_refs(status: &str) -> Option<Vec<String>> {
    if let Some(target) = status.strip_prefix("Superseded by ") {
        return four_digit_number(target).then(|| vec![target.to_owned()]);
    }
    let inner = status
        .strip_prefix("Accepted (Amended by ")?
        .strip_suffix(')')?;
    let parts: Vec<&str> = inner.split(", ").collect();
    if parts.is_empty() || !parts.iter().all(|p| four_digit_number(p)) {
        return None;
    }
    if parts.join(", ") != inner || !parts.windows(2).all(|w| w[0] < w[1]) {
        return None;
    }
    Some(parts.into_iter().map(str::to_owned).collect())
}

fn is_canonical_status(status: &str) -> bool {
    if status == "Proposed" || status == "Accepted" {
        return true;
    }
    if let Some(target) = status.strip_prefix("Superseded by ") {
        return four_digit_number(target);
    }
    amended_or_superseded_refs(status).is_some_and(|refs| !refs.is_empty())
}

#[test]
fn every_adr_uses_canonical_status_vocabulary_and_valid_references() {
    let adr_dir = root().join("docs/adr");
    let mut by_number = BTreeMap::new();
    for entry in fs::read_dir(&adr_dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let Some((number, _)) = name.split_once('-') else {
            continue;
        };
        if four_digit_number(number) && path.extension().is_some_and(|ext| ext == "md") {
            by_number.insert(number.to_owned(), path);
        }
    }
    assert!(!by_number.is_empty());

    for (number, path) in &by_number {
        let source = fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = source.lines().collect();
        assert!(
            !lines
                .iter()
                .any(|line| line.trim_start().starts_with("- **Status**:")),
            "{} still uses a legacy `- **Status**:` bullet",
            path.display()
        );
        let headings: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, line)| (line.trim() == "## Status").then_some(i))
            .collect();
        assert_eq!(
            headings.len(),
            1,
            "{} must have exactly one `## Status` section",
            path.display()
        );
        let status_idx = (headings[0] + 1..lines.len())
            .find(|&i| !lines[i].trim().is_empty())
            .expect("status value present after ## Status");
        let status = lines[status_idx].trim();
        assert_eq!(
            lines[status_idx + 1].trim(),
            "",
            "{} status value must stand alone on one line",
            path.display()
        );
        assert!(
            is_canonical_status(status),
            "{} has non-canonical status `{status}` (allowed: Proposed, Accepted, Accepted (Amended by NNNN...), Superseded by NNNN)",
            path.display()
        );
        for reference in amended_or_superseded_refs(status).unwrap_or_default() {
            assert_ne!(
                &reference,
                number,
                "{} status references its own ADR number",
                path.display()
            );
            assert!(
                by_number.contains_key(&reference),
                "{} status references missing ADR {reference}",
                path.display()
            );
        }
    }
}
