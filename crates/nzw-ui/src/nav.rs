//! Keyboard navigation shared by every list, tab strip and palette.
//!
//! The key vocabulary follows the terminal workbench (ADR 0015 and 0044): `j` and `k` or the
//! arrow keys move, `g` and `G` jump, `Enter` activates, `Escape` dismisses, `/` filters and `?`
//! asks for help. While an operator is typing, only keys that cannot be text act, so a
//! shortcut never fires in the middle of a word. The logic is plain functions over indices and
//! strings; components only translate events into calls.

/// What a key asks a list to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavKey {
    /// Move to the next item.
    Next,
    /// Move to the previous item.
    Previous,
    /// Jump to the first item.
    First,
    /// Jump to the last item.
    Last,
    /// Act on the current item.
    Activate,
    /// Close or step back.
    Dismiss,
    /// Start filtering.
    Filter,
    /// Show the key help.
    Help,
}

impl NavKey {
    /// Reads a key by its W3C name (`KeyboardEvent.key`), when it is not text being typed.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "j" | "ArrowDown" | "ArrowRight" => Some(Self::Next),
            "k" | "ArrowUp" | "ArrowLeft" => Some(Self::Previous),
            "g" | "Home" => Some(Self::First),
            "G" | "End" => Some(Self::Last),
            "Enter" => Some(Self::Activate),
            "Escape" => Some(Self::Dismiss),
            "/" => Some(Self::Filter),
            "?" => Some(Self::Help),
            _ => None,
        }
    }

    /// Reads a key typed into a text field. Letters and punctuation are text, so only keys that
    /// cannot be text act.
    #[must_use]
    pub fn from_key_while_typing(key: &str) -> Option<Self> {
        match key {
            "ArrowDown" => Some(Self::Next),
            "ArrowUp" => Some(Self::Previous),
            "Enter" => Some(Self::Activate),
            "Escape" => Some(Self::Dismiss),
            _ => None,
        }
    }
}

/// The selection after `key`, for a list of `len` items. Movement stops at the ends rather than
/// wrapping, so an operator always knows where the list begins and ends. Keys that do not move
/// leave the selection as it is.
#[must_use]
pub fn move_selection(selected: usize, len: usize, key: NavKey) -> usize {
    let last = len.saturating_sub(1);
    match key {
        NavKey::Next => selected.saturating_add(1).min(last),
        NavKey::Previous => selected.saturating_sub(1).min(last),
        NavKey::First => 0,
        NavKey::Last => last,
        NavKey::Activate | NavKey::Dismiss | NavKey::Filter | NavKey::Help => selected.min(last),
    }
}

/// An action the command palette can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Stable identifier handed to the host when the command runs.
    pub id: String,
    /// What the operator reads and searches.
    pub title: String,
}

/// The commands whose title contains every word of `query`, in their original order. Matching
/// ignores case. An empty query lists every command.
#[must_use]
pub fn filter_commands<'a>(commands: &'a [Command], query: &str) -> Vec<&'a Command> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    commands
        .iter()
        .filter(|command| {
            let title = command.title.to_lowercase();
            words.iter().all(|word| title.contains(word))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_map_to_the_terminal_workbench_vocabulary() {
        for (key, expected) in [
            ("j", NavKey::Next),
            ("ArrowDown", NavKey::Next),
            ("k", NavKey::Previous),
            ("ArrowUp", NavKey::Previous),
            ("g", NavKey::First),
            ("Home", NavKey::First),
            ("G", NavKey::Last),
            ("End", NavKey::Last),
            ("Enter", NavKey::Activate),
            ("Escape", NavKey::Dismiss),
            ("/", NavKey::Filter),
            ("?", NavKey::Help),
        ] {
            assert_eq!(NavKey::from_key(key), Some(expected), "{key}");
        }
        assert_eq!(NavKey::from_key("x"), None);
        assert_eq!(
            NavKey::from_key("Tab"),
            None,
            "Tab keeps its browser meaning"
        );
    }

    #[test]
    fn while_typing_a_letter_is_never_a_shortcut() {
        for letter in ["j", "k", "g", "G", "/", "?", "a", " "] {
            assert_eq!(NavKey::from_key_while_typing(letter), None, "{letter:?}");
        }
        assert_eq!(
            NavKey::from_key_while_typing("ArrowDown"),
            Some(NavKey::Next)
        );
        assert_eq!(
            NavKey::from_key_while_typing("Enter"),
            Some(NavKey::Activate)
        );
        assert_eq!(
            NavKey::from_key_while_typing("Escape"),
            Some(NavKey::Dismiss)
        );
    }

    #[test]
    fn movement_stops_at_the_ends() {
        assert_eq!(move_selection(0, 3, NavKey::Next), 1);
        assert_eq!(
            move_selection(2, 3, NavKey::Next),
            2,
            "no wrap past the last"
        );
        assert_eq!(
            move_selection(0, 3, NavKey::Previous),
            0,
            "no wrap before the first"
        );
        assert_eq!(move_selection(2, 3, NavKey::Previous), 1);
        assert_eq!(move_selection(1, 3, NavKey::First), 0);
        assert_eq!(move_selection(0, 3, NavKey::Last), 2);
    }

    #[test]
    fn an_empty_list_has_nowhere_to_go() {
        for key in [NavKey::Next, NavKey::Previous, NavKey::First, NavKey::Last] {
            assert_eq!(move_selection(0, 0, key), 0);
        }
    }

    #[test]
    fn a_selection_beyond_a_shrunken_list_is_pulled_back() {
        assert_eq!(move_selection(9, 3, NavKey::Activate), 2);
        assert_eq!(move_selection(9, 3, NavKey::Previous), 2);
    }

    #[test]
    fn keys_that_do_not_move_keep_the_selection() {
        for key in [
            NavKey::Activate,
            NavKey::Dismiss,
            NavKey::Filter,
            NavKey::Help,
        ] {
            assert_eq!(move_selection(1, 3, key), 1);
        }
    }

    fn commands() -> Vec<Command> {
        ["Start scan", "Start check", "Cancel run", "Open history"]
            .into_iter()
            .map(|title| Command {
                id: title.to_lowercase().replace(' ', "-"),
                title: title.to_owned(),
            })
            .collect()
    }

    #[test]
    fn an_empty_query_lists_every_command_in_order() {
        let all = commands();
        let found: Vec<_> = filter_commands(&all, "  ")
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(
            found,
            ["start-scan", "start-check", "cancel-run", "open-history"]
        );
    }

    #[test]
    fn every_word_must_match_in_any_order_ignoring_case() {
        let all = commands();
        let ids = |query: &str| -> Vec<String> {
            filter_commands(&all, query)
                .iter()
                .map(|c| c.id.clone())
                .collect()
        };
        assert_eq!(ids("START"), ["start-scan", "start-check"]);
        assert_eq!(ids("scan start"), ["start-scan"]);
        assert_eq!(ids("history"), ["open-history"]);
        assert_eq!(ids("zzz"), Vec::<String>::new());
    }
}
