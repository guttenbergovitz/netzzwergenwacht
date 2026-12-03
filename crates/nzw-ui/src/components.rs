//! Base components: a panel, a button, a text input, a table, tabs, a selectable list, a command
//! palette and the theme switch.
//!
//! They carry roles and labels so assistive technology can read them, take every action from
//! the keyboard, and hold no application state: the host passes values in and receives events.
//! Selection and filtering are the pure functions of [`crate::nav`].

use dioxus::prelude::*;

use crate::icons::{Icon, IconName};
use crate::nav::{Command, NavKey, filter_commands, move_selection};
use crate::theme::ThemeChoice;

/// A titled group of related content.
#[component]
pub fn Panel(title: String, children: Element) -> Element {
    rsx! {
        section { class: "nzw-panel", "aria-label": "{title}",
            h2 { "{title}" }
            {children}
        }
    }
}

/// A button. A disabled one stays in the page, dashed, so it can still be read.
#[component]
pub fn Button(
    label: String,
    onclick: EventHandler<()>,
    #[props(default)] disabled: bool,
    #[props(default)] icon: Option<IconName>,
) -> Element {
    rsx! {
        button {
            class: "nzw-button nzw-with-icon",
            r#type: "button",
            disabled,
            onclick: move |_| onclick.call(()),
            if let Some(name) = icon {
                Icon { name }
            }
            "{label}"
        }
    }
}

/// A labelled text field. The label is always visible and tied to the field.
#[component]
pub fn TextInput(
    id: String,
    label: String,
    value: String,
    oninput: EventHandler<String>,
    #[props(default)] placeholder: String,
) -> Element {
    rsx! {
        div {
            label { class: "nzw-label", r#for: "{id}", "{label}" }
            input {
                class: "nzw-input",
                id: "{id}",
                r#type: "text",
                value: "{value}",
                placeholder: "{placeholder}",
                oninput: move |event| oninput.call(event.value()),
            }
        }
    }
}

/// A drop-down with a visible label. Option 0 is the one that applies no restriction, so a
/// filter reads "All ..." until the operator narrows it.
#[component]
pub fn Select(
    id: String,
    label: String,
    options: Vec<String>,
    selected: usize,
    onchange: EventHandler<usize>,
) -> Element {
    rsx! {
        div {
            label { class: "nzw-label", r#for: "{id}", "{label}" }
            select {
                class: "nzw-input",
                id: "{id}",
                onchange: move |event| onchange.call(event.value().parse().unwrap_or(0)),
                for (index, option) in options.iter().enumerate() {
                    option { key: "{index}", value: "{index}", selected: index == selected, "{option}" }
                }
            }
        }
    }
}

/// A read-only table with a caption and column headers.
#[component]
pub fn Table(caption: String, columns: Vec<String>, rows: Vec<Vec<String>>) -> Element {
    rsx! {
        table { class: "nzw-table",
            caption { "{caption}" }
            thead {
                tr {
                    for column in columns.iter() {
                        th { key: "{column}", scope: "col", "{column}" }
                    }
                }
            }
            tbody {
                for (index, row) in rows.iter().enumerate() {
                    tr { key: "{index}",
                        for (position, cell) in row.iter().enumerate() {
                            td { key: "{position}", "{cell}" }
                        }
                    }
                }
            }
        }
    }
}

/// A strip of tabs. Left and right arrows move between them.
#[component]
pub fn Tabs(
    label: String,
    tabs: Vec<String>,
    active: usize,
    onselect: EventHandler<usize>,
    #[props(default)] icons: Vec<IconName>,
) -> Element {
    let count = tabs.len();
    rsx! {
        div { class: "nzw-tabs", role: "tablist", "aria-label": "{label}",
            for (index, tab) in tabs.iter().enumerate() {
                button {
                    key: "{index}",
                    class: "nzw-tab nzw-with-icon",
                    r#type: "button",
                    role: "tab",
                    "aria-selected": "{index == active}",
                    tabindex: if index == active { "0" } else { "-1" },
                    "title": "{tab}",
                    onclick: move |_| onselect.call(index),
                    onkeydown: move |event| {
                        let nav = match event.key().to_string().as_str() {
                            "ArrowRight" => NavKey::Next,
                            "ArrowLeft" => NavKey::Previous,
                            _ => return,
                        };
                        event.prevent_default();
                        onselect.call(move_selection(active, count, nav));
                    },
                    if let Some(name) = icons.get(index).copied() {
                        Icon { name }
                    }
                    span { class: "nzw-tab-label", "{tab}" }
                }
            }
        }
    }
}

/// A list with one selected item, moved with `j`/`k` or the arrows, `g`/`G` and `Home`/`End`,
/// and activated with `Enter` or a click.
#[component]
pub fn SelectList(
    id: String,
    label: String,
    items: Vec<String>,
    selected: usize,
    onselect: EventHandler<usize>,
    onactivate: EventHandler<usize>,
    #[props(default)] leads: Vec<Lead>,
) -> Element {
    let count = items.len();
    let current = selected.min(count.saturating_sub(1));
    rsx! {
        ul {
            class: "nzw-list",
            id: "{id}",
            role: "listbox",
            tabindex: "0",
            "aria-label": "{label}",
            "aria-activedescendant": "{id}-{current}",
            onkeydown: move |event| {
                let Some(nav) = NavKey::from_key(&event.key().to_string()) else {
                    return;
                };
                event.prevent_default();
                if nav == NavKey::Activate {
                    onactivate.call(current);
                } else {
                    onselect.call(move_selection(current, count, nav));
                }
            },
            for (index, item) in items.iter().enumerate() {
                li {
                    key: "{index}",
                    class: "nzw-option",
                    id: "{id}-{index}",
                    role: "option",
                    "aria-selected": "{index == current}",
                    onclick: move |_| {
                        onselect.call(index);
                        onactivate.call(index);
                    },
                    if let Some(lead) = leads.get(index) {
                        span { class: "nzw-lead {lead.tone}", "{lead.text}" }
                    }
                    span { class: "nzw-option-text", "{item}" }
                }
            }
        }
    }
}

/// A short word that leads a list item, such as a severity. `tone` is a style class, and the
/// word always carries the meaning so colour is never the only signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lead {
    /// The word.
    pub text: String,
    /// The style class that colours the marker beside it.
    pub tone: &'static str,
}

/// A command palette: type to narrow, arrows to choose, `Enter` to run, `Escape` to close. Only
/// keys that cannot be text act while typing.
#[component]
pub fn CommandPalette(
    commands: Vec<Command>,
    onrun: EventHandler<String>,
    ondismiss: EventHandler<()>,
) -> Element {
    let mut query = use_signal(String::new);
    let mut selected = use_signal(|| 0_usize);
    let matches: Vec<Command> = filter_commands(&commands, &query())
        .into_iter()
        .cloned()
        .collect();
    let count = matches.len();
    let current = selected().min(count.saturating_sub(1));
    let chosen = matches.get(current).map(|command| command.id.clone());
    rsx! {
        div {
            class: "nzw-palette",
            role: "dialog",
            "aria-label": "Command palette",
            onkeydown: move |event| {
                let Some(nav) = NavKey::from_key_while_typing(&event.key().to_string()) else {
                    return;
                };
                event.prevent_default();
                match nav {
                    NavKey::Activate => {
                        if let Some(id) = chosen.clone() {
                            onrun.call(id);
                        }
                    }
                    NavKey::Dismiss => ondismiss.call(()),
                    other => selected.set(move_selection(current, count, other)),
                }
            },
            label { class: "nzw-label", r#for: "nzw-palette-query", "Command" }
            input {
                class: "nzw-input",
                id: "nzw-palette-query",
                r#type: "text",
                autofocus: true,
                value: "{query}",
                oninput: move |event| {
                    query.set(event.value());
                    selected.set(0);
                },
            }
            ul { class: "nzw-list", role: "listbox", "aria-label": "Matching commands",
                for (index, command) in matches.iter().enumerate() {
                    li {
                        key: "{command.id}",
                        class: "nzw-option",
                        role: "option",
                        "aria-selected": "{index == current}",
                        "{command.title}"
                    }
                }
            }
        }
    }
}

const fn theme_icon(choice: ThemeChoice) -> IconName {
    match choice {
        ThemeChoice::System => IconName::Monitor,
        ThemeChoice::Dark => IconName::Moon,
        ThemeChoice::Light => IconName::Sun,
    }
}

/// Chooses between following the system and a fixed dark or light variant.
#[component]
pub fn ThemeSwitch(choice: ThemeChoice, onchange: EventHandler<ThemeChoice>) -> Element {
    rsx! {
        div { class: "nzw-switch", role: "group", "aria-label": "Colour theme",
            for option in ThemeChoice::ALL {
                button {
                    key: "{option.label()}",
                    class: "nzw-button nzw-with-icon",
                    r#type: "button",
                    "aria-pressed": "{option == choice}",
                    onclick: move |_| onchange.call(option),
                    "title": "{option.label()}",
                    Icon { name: theme_icon(option) }
                    span { class: "nzw-switch-label", "{option.label()}" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(app: fn() -> Element) -> String {
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn a_panel_names_itself_and_holds_its_content() {
        fn app() -> Element {
            rsx! { Panel { title: "Coverage".to_owned(), p { "12 pages" } } }
        }
        let html = render(app);
        assert!(html.contains("aria-label=\"Coverage\""), "{html}");
        assert!(
            html.contains("<h2>Coverage</h2>") && html.contains("12 pages"),
            "{html}"
        );
    }

    #[test]
    fn a_disabled_button_stays_readable_and_a_label_is_tied_to_its_field() {
        fn app() -> Element {
            rsx! {
                Button { label: "Cancel".to_owned(), onclick: |()| {}, disabled: true }
                TextInput {
                    id: "target".to_owned(),
                    label: "Target URL".to_owned(),
                    value: "https://example.org/".to_owned(),
                    oninput: |_| {},
                }
            }
        }
        let html = render(app);
        assert!(
            html.contains("disabled") && html.contains(">Cancel<"),
            "{html}"
        );
        assert!(
            html.contains("for=\"target\"") && html.contains("id=\"target\""),
            "{html}"
        );
        assert!(
            html.contains("Target URL"),
            "the label is visible text: {html}"
        );
    }

    #[test]
    fn a_table_has_a_caption_and_column_headers() {
        fn app() -> Element {
            rsx! {
                Table {
                    caption: "Runs".to_owned(),
                    columns: vec!["Run".to_owned(), "Verdict".to_owned()],
                    rows: vec![vec!["app-scan-1".to_owned(), "Passed".to_owned()]],
                }
            }
        }
        let html = render(app);
        assert!(html.contains("<caption>Runs</caption>"), "{html}");
        assert_eq!(html.matches("scope=\"col\"").count(), 2, "{html}");
        assert!(
            html.contains("<td>app-scan-1</td>") && html.contains("<td>Passed</td>"),
            "{html}"
        );
    }

    #[test]
    fn only_the_active_tab_is_selected_and_reachable_by_tab_key() {
        fn app() -> Element {
            rsx! {
                Tabs {
                    label: "Views".to_owned(),
                    tabs: vec!["Overview".to_owned(), "Findings".to_owned()],
                    active: 1,
                    onselect: |_| {},
                }
            }
        }
        let html = render(app);
        assert!(
            html.contains("role=\"tablist\"") && html.contains("aria-label=\"Views\""),
            "{html}"
        );
        assert_eq!(html.matches("aria-selected=\"true\"").count(), 1, "{html}");
        assert_eq!(html.matches("tabindex=\"0\"").count(), 1, "{html}");
        assert_eq!(html.matches("tabindex=\"-1\"").count(), 1, "{html}");
    }

    #[test]
    fn a_list_marks_its_selection_and_clamps_a_stale_one() {
        fn app() -> Element {
            rsx! {
                SelectList {
                    id: "findings".to_owned(),
                    label: "Findings".to_owned(),
                    items: vec!["a".to_owned(), "b".to_owned()],
                    selected: 9,
                    onselect: |_| {},
                    onactivate: |_| {},
                }
            }
        }
        let html = render(app);
        assert!(
            html.contains("role=\"listbox\"") && html.contains("tabindex=\"0\""),
            "{html}"
        );
        assert!(
            html.contains("aria-activedescendant=\"findings-1\""),
            "{html}"
        );
        assert_eq!(html.matches("role=\"option\"").count(), 2, "{html}");
        assert_eq!(html.matches("aria-selected=\"true\"").count(), 1, "{html}");
    }

    #[test]
    fn a_palette_lists_every_command_and_selects_the_first() {
        fn app() -> Element {
            let commands = ["Start scan", "Cancel run"]
                .into_iter()
                .map(|title| Command {
                    id: title.to_lowercase(),
                    title: title.to_owned(),
                })
                .collect();
            rsx! { CommandPalette { commands, onrun: |_| {}, ondismiss: |()| {} } }
        }
        let html = render(app);
        assert!(
            html.contains("role=\"dialog\"") && html.contains("Command palette"),
            "{html}"
        );
        assert!(
            html.contains("Start scan") && html.contains("Cancel run"),
            "{html}"
        );
        assert_eq!(html.matches("aria-selected=\"true\"").count(), 1, "{html}");
    }

    #[test]
    fn the_switch_shows_which_choice_is_in_force() {
        fn app() -> Element {
            rsx! { ThemeSwitch { choice: ThemeChoice::Light, onchange: |_| {} } }
        }
        let html = render(app);
        for label in ["System", "Dark", "Light"] {
            assert!(html.contains(label), "{label}: {html}");
        }
        assert_eq!(html.matches("aria-pressed=\"true\"").count(), 1, "{html}");
    }
}
