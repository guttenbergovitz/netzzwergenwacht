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
