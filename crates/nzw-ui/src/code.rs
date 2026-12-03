//! The code window: a source excerpt as a reader expects to see code.
//!
//! A finding often comes from one line of the audited page: an element without an `alt`, a
//! header with the wrong value, a rule in a stylesheet. The window shows that line with its line
//! number, colours its syntax and underlines the part that is the evidence, with the engine's
//! label beneath. The colouring is decoration, so every piece of information the colour carries
//! is also in the text: the underline is a row of carets and the label is words.
//!
//! The snippet is bounded, single-line and cleaned of control characters by the service. The
//! tokeniser here is deliberately small. It colours the shapes that appear in such excerpts
//! (tags and attributes, header names, CSS properties, strings, numbers and comments) and does
//! not parse a language. It never rejects input and loses nothing: the tokens of a snippet
//! always join back into that snippet.

use dioxus::prelude::*;
use nzw_contracts::workbench::{ExcerptView, HighlightView};

use crate::icons::{Icon, IconName};

/// What the snippet is written in, as far as it can be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeLanguage {
    /// A fragment of an HTML document.
    Html,
    /// An HTTP header line: `name: value`.
    Header,
    /// A fragment of a stylesheet.
    Css,
    /// Anything else; shown without colour.
    Plain,
}

/// The role of a piece of the snippet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Text with no special role.
    Plain,
    /// Brackets, separators and operators.
    Punctuation,
    /// An element name, a header name or an at-rule.
    Tag,
    /// An attribute name or a CSS property.
    Attribute,
    /// A string or the value of an attribute or header.
    Value,
    /// A number, a length or a colour.
    Number,
    /// A comment.
    Comment,
}

impl TokenKind {
    /// The CSS class suffix.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Punctuation => "punctuation",
            Self::Tag => "tag",
            Self::Attribute => "attribute",
            Self::Value => "value",
            Self::Number => "number",
            Self::Comment => "comment",
        }
    }
}

/// A piece of the snippet and its role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    /// The role.
    pub kind: TokenKind,
    /// The text, exactly as it appears in the snippet.
    pub text: &'a str,
}

/// Which language to colour the snippet as. Evidence from response headers is a header line.
/// Anything else is told apart by its shape: a leading `<` is HTML, braces or `property: value;`
/// is CSS.
#[must_use]
pub fn language_for(source: &str, snippet: &str) -> CodeLanguage {
    let text = snippet.trim_start();
    if source == "http_headers" {
        CodeLanguage::Header
    } else if text.starts_with('<') {
        CodeLanguage::Html
    } else if text.contains('{') || text.contains('}') || text.trim_end().ends_with(';') {
        CodeLanguage::Css
    } else {
        CodeLanguage::Plain
    }
}

/// Splits a snippet into tokens. Never fails and never drops text.
#[must_use]
pub fn tokenise(language: CodeLanguage, snippet: &str) -> Vec<Token<'_>> {
    match language {
        CodeLanguage::Html => html(snippet),
        CodeLanguage::Header => header(snippet),
        CodeLanguage::Css => css(snippet),
        CodeLanguage::Plain if snippet.is_empty() => Vec::new(),
        CodeLanguage::Plain => vec![Token {
            kind: TokenKind::Plain,
            text: snippet,
        }],
    }
}

/// Byte length of the leading run of characters that satisfy `keep`.
fn run(text: &str, keep: impl Fn(char) -> bool) -> usize {
    text.char_indices()
        .find(|(_, ch)| !keep(*ch))
        .map_or(text.len(), |(index, _)| index)
}

fn first_len(text: &str) -> usize {
    text.chars().next().map_or(0, char::len_utf8)
}

/// Where the markup scanner is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Markup {
    Text,
    Name,
    Attributes { expect_value: bool },
}

fn html(snippet: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut at = 0;
    let mut state = Markup::Text;
    while at < snippet.len() {
        let rest = &snippet[at..];
        let (kind, len, next) = match state {
            Markup::Text if rest.starts_with("<!--") => (
                TokenKind::Comment,
                rest.find("-->").map_or(rest.len(), |end| end + 3),
                Markup::Text,
            ),
            Markup::Text if rest.starts_with('<') => {
                let marker = rest[1..].starts_with(['/', '!']);
                (
                    TokenKind::Punctuation,
                    1 + usize::from(marker),
                    Markup::Name,
                )
            }
            Markup::Text => (
                TokenKind::Plain,
                run(rest, |ch| ch != '<').max(first_len(rest)),
                Markup::Text,
            ),
            Markup::Name => {
                let len = run(rest, |ch| {
                    ch.is_alphanumeric() || matches!(ch, '-' | ':' | '_')
                });
                if len == 0 {
                    state = Markup::Attributes {
                        expect_value: false,
                    };
                    continue;
                }
                (
                    TokenKind::Tag,
                    len,
                    Markup::Attributes {
                        expect_value: false,
                    },
                )
            }
            Markup::Attributes { expect_value } => attribute(rest, expect_value),
        };
        tokens.push(Token {
            kind,
            text: &rest[..len],
        });
        at += len;
        state = next;
    }
    tokens
}

/// The next token inside a start tag.
fn attribute(rest: &str, expect_value: bool) -> (TokenKind, usize, Markup) {
    let stay = |expect_value| Markup::Attributes { expect_value };
    let Some(first) = rest.chars().next() else {
        return (TokenKind::Plain, 0, stay(false));
    };
    if rest.starts_with("/>") {
        (TokenKind::Punctuation, 2, Markup::Text)
    } else if first == '>' {
        (TokenKind::Punctuation, 1, Markup::Text)
    } else if first.is_whitespace() {
        (
            TokenKind::Plain,
            run(rest, char::is_whitespace),
            stay(expect_value),
        )
    } else if first == '"' || first == '\'' {
        let len = rest[1..].find(first).map_or(rest.len(), |close| close + 2);
        (TokenKind::Value, len, stay(false))
    } else if expect_value {
        let len = run(rest, |ch| !ch.is_whitespace() && ch != '>');
        (TokenKind::Value, len, stay(false))
    } else if first == '/' {
        (TokenKind::Punctuation, 1, stay(false))
    } else if first == '=' {
        (TokenKind::Punctuation, 1, stay(true))
    } else {
        let len = run(rest, |ch| {
            !ch.is_whitespace() && !matches!(ch, '=' | '>' | '/' | '"' | '\'')
        });
        (TokenKind::Attribute, len, stay(false))
    }
}

fn header(snippet: &str) -> Vec<Token<'_>> {
    let Some(colon) = snippet.find(':') else {
        return tokenise(CodeLanguage::Plain, snippet);
    };
    let (name, after) = snippet.split_at(colon);
    let value = &after[1..];
    let spaces = run(value, char::is_whitespace);
    [
        (TokenKind::Tag, name),
        (TokenKind::Punctuation, ":"),
        (TokenKind::Plain, &value[..spaces]),
        (TokenKind::Value, &value[spaces..]),
    ]
    .into_iter()
    .filter(|(_, text)| !text.is_empty())
    .map(|(kind, text)| Token { kind, text })
    .collect()
}

fn css(snippet: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < snippet.len() {
        let rest = &snippet[at..];
        let Some(first) = rest.chars().next() else {
            break;
        };
        let (kind, len) = if rest.starts_with("/*") {
            (
                TokenKind::Comment,
                rest.find("*/").map_or(rest.len(), |end| end + 2),
            )
        } else if first == '"' || first == '\'' {
            (
                TokenKind::Value,
                rest[1..].find(first).map_or(rest.len(), |close| close + 2),
            )
        } else if first.is_whitespace() {
            (TokenKind::Plain, run(rest, char::is_whitespace))
        } else if first == '#' || first.is_ascii_digit() {
            let body = run(&rest[first_len(rest)..], |ch| {
                ch.is_ascii_alphanumeric() || matches!(ch, '.' | '%')
            });
            (TokenKind::Number, first_len(rest) + body)
        } else if first.is_alphabetic() || matches!(first, '-' | '_' | '@') {
            let len = run(rest, |ch| {
                ch.is_alphanumeric() || matches!(ch, '-' | '_' | '@')
            });
            let kind = if first == '@' {
                TokenKind::Tag
            } else if rest[len..].starts_with(": ") {
                TokenKind::Attribute
            } else {
                TokenKind::Plain
            };
            (kind, len)
        } else if matches!(first, '{' | '}' | '(' | ')' | ';' | ':' | ',') {
            (TokenKind::Punctuation, 1)
        } else {
            (TokenKind::Plain, first_len(rest))
        };
        tokens.push(Token {
            kind,
            text: &rest[..len],
        });
        at += len;
    }
    tokens
}

/// A token, or part of one, and whether it lies in the highlighted span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    /// The role of the token the text belongs to.
    pub kind: TokenKind,
    /// The text.
    pub text: &'a str,
    /// Whether the text is part of the evidence.
    pub hit: bool,
}

/// Cuts the tokens at the edges of the highlighted span, which counts characters from the start
/// of the snippet.
#[must_use]
pub fn segments<'a>(tokens: &[Token<'a>], highlight: Option<HighlightView>) -> Vec<Segment<'a>> {
    let (from, to) = highlight.map_or((usize::MAX, usize::MAX), |h| {
        (h.start, h.start.saturating_add(h.len))
    });
    let mut out = Vec::new();
    let mut offset = 0;
    for token in tokens {
        let count = token.text.chars().count();
        // Character offsets, within this token, at which the highlight starts and ends.
        let cuts = [from, to]
            .into_iter()
            .map(|edge| edge.saturating_sub(offset).min(count))
            .collect::<Vec<_>>();
        let mut bounds = vec![0, cuts[0], cuts[1], count];
        bounds.dedup();
        for pair in bounds.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            let text = char_slice(token.text, a, b);
            let middle = offset + a;
            out.push(Segment {
                kind: token.kind,
                text,
                hit: middle >= from && middle < to,
            });
        }
        offset += count;
    }
    out
}

/// The characters `a..b` of `text`.
fn char_slice(text: &str, a: usize, b: usize) -> &str {
    let byte = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
    &text[byte(a)..byte(b)]
}

/// The row of carets that underlines the evidence, with the leading spaces that line it up.
#[must_use]
pub fn caret_row(highlight: HighlightView) -> (String, String) {
    (
        " ".repeat(highlight.start),
        "^".repeat(highlight.len.max(1)),
    )
}

/// A source excerpt in a code window. `source` is the evidence source it came from, which tells
/// the window how to colour it.
#[component]
pub fn CodeWindow(excerpt: ExcerptView, source: String) -> Element {
    let language = language_for(&source, &excerpt.snippet);
    let tokens = tokenise(language, &excerpt.snippet);
    let parts = segments(&tokens, excerpt.highlight);
    let position = match (excerpt.line, excerpt.column) {
        (Some(line), Some(column)) => format!("{}:{line}:{column}", excerpt.location),
        (Some(line), None) => format!("{}:{line}", excerpt.location),
        _ => excerpt.location.clone(),
    };
    let gutter = excerpt
        .line
        .map_or_else(String::new, |line| line.to_string());
    let carets = excerpt.highlight.map(caret_row);
    rsx! {
        figure { class: "nzw-code", "data-language": "{language_name(language)}",
            figcaption { class: "nzw-with-icon",
                Icon { name: IconName::FileSearch }
                code { "{position}" }
            }
            div {
                class: "nzw-code-body",
                role: "region",
                "aria-label": "Source excerpt",
                tabindex: "0",
                div { class: "nzw-code-row",
                    span { class: "nzw-code-gutter", "aria-hidden": "true", "{gutter}" }
                    pre { class: "nzw-code-line",
                        for (index, part) in parts.iter().enumerate() {
                            span {
                                key: "{index}",
                                class: segment_class(part),
                                "data-hit": if part.hit { "true" } else { "false" },
                                "{part.text}"
                            }
                        }
                    }
                }
                if let Some((lead, marks)) = carets {
                    div { class: "nzw-code-row",
                        span { class: "nzw-code-gutter", "aria-hidden": "true" }
                        pre { class: "nzw-code-line nzw-code-carets",
                            "{lead}"
                            span { "aria-hidden": "true", "{marks}" }
                            if let Some(label) = excerpt.label.as_ref() {
                                " {label}"
                            }
                        }
                    }
                }
            }
            if let Some(help) = excerpt.help.as_ref() {
                p { class: "nzw-code-help", "{help}" }
            }
        }
    }
}

fn segment_class(part: &Segment<'_>) -> String {
    let hit = if part.hit { " code-hit" } else { "" };
    format!("tok tok-{}{hit}", part.kind.slug())
}

const fn language_name(language: CodeLanguage) -> &'static str {
    match language {
        CodeLanguage::Html => "html",
        CodeLanguage::Header => "header",
        CodeLanguage::Css => "css",
        CodeLanguage::Plain => "plain",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(language: CodeLanguage, snippet: &str) -> Vec<(TokenKind, &str)> {
        tokenise(language, snippet)
            .into_iter()
            .map(|t| (t.kind, t.text))
            .collect()
    }

    #[test]
    fn tokens_join_back_into_the_snippet_whatever_it_holds() {
        let cases = [
            "",
            " ",
            "<",
            "<div",
            "<img src=\"a.png alt",
            "<a href=x/y class='z'>text</a>",
            "<!-- never closed",
            "<!DOCTYPE html>",
            "<p>ünïcödé ✓ <b>日本語</b></p>",
            "= = / > \" '",
            "server: nginx",
            ":::",
            "x:",
            "a { color: #fff; margin: 0 auto }",
            "/* open",
            "\"unterminated",
            "@media (min-width: 40em) {",
            "a:hover{}",
            "日本: 語",
        ];
        for snippet in cases {
            for language in [
                CodeLanguage::Html,
                CodeLanguage::Header,
                CodeLanguage::Css,
                CodeLanguage::Plain,
            ] {
                let joined: String = tokenise(language, snippet)
                    .iter()
                    .map(|token| token.text)
                    .collect();
                assert_eq!(joined, snippet, "{language:?} lost text of {snippet:?}");
            }
        }
    }

    #[test]
    fn an_element_is_split_into_tag_attributes_and_values() {
        use TokenKind::{Attribute, Punctuation, Tag, Value};
        assert_eq!(
            kinds(CodeLanguage::Html, "<img src=\"a.png\" alt>"),
            [
                (Punctuation, "<"),
                (Tag, "img"),
                (TokenKind::Plain, " "),
                (Attribute, "src"),
                (Punctuation, "="),
                (Value, "\"a.png\""),
                (TokenKind::Plain, " "),
                (Attribute, "alt"),
                (Punctuation, ">"),
            ]
        );
    }

    #[test]
    fn an_unquoted_value_may_contain_slashes_and_a_comment_runs_to_its_end() {
        use TokenKind::{Comment, Value};
        let tokens = kinds(CodeLanguage::Html, "<a href=/x/y>");
        assert!(tokens.contains(&(Value, "/x/y")), "{tokens:?}");
        assert_eq!(
            kinds(CodeLanguage::Html, "<!-- a --><b>")[0],
            (Comment, "<!-- a -->")
        );
        assert_eq!(
            kinds(CodeLanguage::Html, "<!-- cut")[0],
            (Comment, "<!-- cut")
        );
    }

    #[test]
    fn a_header_has_a_name_a_separator_and_a_value() {
        use TokenKind::{Plain, Punctuation, Tag, Value};
        assert_eq!(
            kinds(CodeLanguage::Header, "cache-control: max-age=0"),
            [
                (Tag, "cache-control"),
                (Punctuation, ":"),
                (Plain, " "),
                (Value, "max-age=0")
            ]
        );
    }

    #[test]
    fn css_properties_numbers_strings_and_comments_are_told_apart() {
        use TokenKind::{Attribute, Comment, Number, Tag, Value};
        let tokens = kinds(
            CodeLanguage::Css,
            "@media a { color: #fff; width: 10px; content: \"x\" } /* c */",
        );
        for expected in [
            (Tag, "@media"),
            (Attribute, "color"),
            (Number, "#fff"),
            (Number, "10px"),
            (Value, "\"x\""),
            (Comment, "/* c */"),
        ] {
            assert!(tokens.contains(&expected), "{expected:?} in {tokens:?}");
        }
        let hover = kinds(CodeLanguage::Css, "a:hover");
        assert!(
            hover.iter().all(|(kind, _)| *kind != Attribute),
            "a pseudo-class is not a property: {hover:?}"
        );
    }

    #[test]
    fn the_language_follows_the_source_then_the_shape_of_the_snippet() {
        assert_eq!(language_for("http_headers", "<x>"), CodeLanguage::Header);
        assert_eq!(language_for("http_body", "  <p>"), CodeLanguage::Html);
        assert_eq!(language_for("axe_report", "a { x: y }"), CodeLanguage::Css);
        assert_eq!(language_for("http_body", "color: red;"), CodeLanguage::Css);
        assert_eq!(
            language_for("browser_runtime", "Uncaught"),
            CodeLanguage::Plain
        );
    }

    #[test]
    fn the_highlight_cuts_tokens_by_characters_not_bytes() {
        let snippet = "<p>ünï</p>";
        let tokens = tokenise(CodeLanguage::Html, snippet);
        let parts = segments(&tokens, Some(HighlightView { start: 3, len: 2 }));
        let hit: String = parts.iter().filter(|p| p.hit).map(|p| p.text).collect();
        assert_eq!(hit, "ün");
        let joined: String = parts.iter().map(|p| p.text).collect();
        assert_eq!(joined, snippet, "cutting loses nothing");
    }

    #[test]
    fn without_a_highlight_or_with_one_past_the_end_nothing_is_marked() {
        let tokens = tokenise(CodeLanguage::Html, "<br>");
        assert!(segments(&tokens, None).iter().all(|p| !p.hit));
        let beyond = segments(&tokens, Some(HighlightView { start: 9, len: 2 }));
        assert!(beyond.iter().all(|p| !p.hit));
    }

    fn render(excerpt: ExcerptView, source: &str) -> String {
        #[derive(Props, Clone, PartialEq)]
        struct P {
            excerpt: ExcerptView,
            source: String,
        }
        fn app(p: P) -> Element {
            rsx! { CodeWindow { excerpt: p.excerpt, source: p.source } }
        }
        let mut dom = VirtualDom::new_with_props(
            app,
            P {
                excerpt,
                source: source.to_owned(),
            },
        );
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    fn excerpt() -> ExcerptView {
        ExcerptView {
            location: "https://example.org/".to_owned(),
            line: Some(12),
            column: Some(5),
            snippet: "<img src=\"a.png\">".to_owned(),
            highlight: Some(HighlightView { start: 1, len: 3 }),
            label: Some("no alt attribute".to_owned()),
            help: Some("Describe the image.".to_owned()),
        }
    }

    #[test]
    fn the_window_shows_position_code_carets_label_and_help() {
        let html = render(excerpt(), "http_body");
        assert!(html.contains("https://example.org/:12:5"), "{html}");
        assert!(html.contains("data-language=\"html\""), "{html}");
        assert!(html.contains(">12<"), "the line number: {html}");
        assert!(html.contains("tok-tag code-hit"), "{html}");
        assert!(
            html.contains("<span aria-hidden=\"true\">^^^</span> no alt attribute"),
            "{html}"
        );
        assert!(html.contains("Describe the image."), "{html}");
        assert!(
            html.contains("tabindex=\"0\""),
            "scrollable by keyboard: {html}"
        );
    }

    #[test]
    fn the_carets_line_up_under_the_evidence() {
        assert_eq!(
            caret_row(HighlightView { start: 4, len: 2 }),
            ("    ".to_owned(), "^^".to_owned())
        );
        assert_eq!(
            caret_row(HighlightView { start: 0, len: 0 }).1,
            "^",
            "an empty span still points somewhere"
        );
    }

    #[test]
    fn an_excerpt_without_a_position_or_a_highlight_is_shown_plainly() {
        let mut bare = excerpt();
        bare.line = None;
        bare.column = None;
        bare.highlight = None;
        bare.label = None;
        bare.help = None;
        let html = render(bare, "http_body");
        assert!(!html.contains('^'), "{html}");
        assert!(!html.contains("code-hit"), "{html}");
        assert!(html.contains("<code>https://example.org/</code>"), "{html}");
    }

    #[test]
    fn page_text_is_escaped_never_interpreted() {
        let mut hostile = excerpt();
        hostile.snippet = "<script>alert(1)</script>".to_owned();
        hostile.highlight = None;
        let html = render(hostile, "http_body");
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&#60;"), "{html}");
    }
}
