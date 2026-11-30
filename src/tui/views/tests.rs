use super::evidence::lines::build_waterfall_bar;

#[test]
fn unobserved_start_renders_as_dots() {
    assert_eq!(
        build_waterfall_bar(None, Some(10), 1_000, "#"),
        "................"
    );
}

#[test]
fn unobserved_duration_marks_only_the_observed_start() {
    let bar = build_waterfall_bar(Some(0), None, 1_000, "#");
    assert_eq!(bar.chars().filter(|cell| *cell == '#').count(), 1);
}

#[test]
fn observed_duration_spans_proportional_cells() {
    let bar = build_waterfall_bar(Some(0), Some(1_000), 1_000, "#");
    assert_eq!(bar.chars().filter(|cell| *cell == '#').count(), 16);
}

#[test]
fn observed_duration_never_collapses_to_zero_cells() {
    let bar = build_waterfall_bar(Some(0), Some(1), 1_000_000, "#");
    assert_eq!(bar.chars().filter(|cell| *cell == '#').count(), 1);
}
