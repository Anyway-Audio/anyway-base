// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Finding what the facts name as evidence: tests in Rust sources, steps
//! in CI workflows, headings in documents. By text, not by a parser: what
//! it cannot find is refused, so its mistakes ask for more evidence, never
//! for less. The one thing it takes on trust is that a test tests what
//! the statement says, which is for review.

use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

/// A `#[test]` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Test {
    /// Whether `cargo test` leaves it out without `--ignored`.
    pub ignored: bool,
    /// Its file's name without `.rs`, as `--test` names an integration
    /// test.
    pub file: String,
}

/// The functions of `text` that carry `#[test]` (or a runtime's, as
/// `#[tokio::test]`), by name. One name may be several tests.
pub(super) fn tests_in(text: &str, file: &str, into: &mut BTreeMap<String, Vec<Test>>) {
    let (mut test, mut ignored) = (false, false);
    let mut attribute = String::new();
    let mut in_comment = false;
    for line in text.lines() {
        let line = line.trim();
        if in_comment {
            in_comment = !line.contains("*/");
            continue;
        }
        if line.starts_with("/*") {
            in_comment = !line.contains("*/");
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if !attribute.is_empty() || line.starts_with("#[") {
            attribute.push_str(line);
            attribute.push(' ');
            if !line.ends_with(']') {
                continue;
            }
            let inside = attribute.trim_start_matches("#[").trim_start();
            let path = inside.split(['(', ']', '=', ' ']).next().unwrap_or("");
            test |= path == "test" || path.ends_with("::test");
            // `cfg_attr(..., ignore)` leaves it out somewhere: not good
            // enough by itself either.
            ignored |= path == "ignore" || (path == "cfg_attr" && inside.contains("ignore"));
            attribute.clear();
            continue;
        }
        if test && let Some(name) = function(line) {
            into.entry(name).or_default().push(Test {
                ignored,
                file: file.to_string(),
            });
        }
        (test, ignored) = (false, false);
    }
}

/// The function a line starts: `pub async fn name(`.
fn function(line: &str) -> Option<String> {
    let mut words = line.split_whitespace();
    words
        .by_ref()
        .find(|w| !matches!(*w, "pub" | "pub(crate)" | "async" | "unsafe" | "const"))
        .filter(|w| *w == "fn")?;
    let name: String = words
        .next()?
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The steps of a workflow with their text, one command a line.
pub(super) fn steps_in(text: &str, into: &mut BTreeMap<String, String>) {
    let mut now: Option<(String, usize)> = None;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let inside = line.trim();
        if inside.is_empty() || inside.starts_with('#') {
            continue;
        }
        if let Some((_, at)) = &now
            && indent <= *at
        {
            now = None;
        }
        if let Some(name) = inside.strip_prefix("- name:") {
            let name = name.trim().trim_matches(['"', '\'']).to_string();
            into.entry(name.clone()).or_default();
            now = Some((name, indent));
        } else if let Some((name, _)) = &now {
            let body = into.entry(name.clone()).or_default();
            match inside.strip_suffix('\\') {
                Some(more) => body.push_str(more),
                None => {
                    body.push_str(inside);
                    body.push('\n');
                }
            }
        }
    }
}

/// Whether one of a step's commands runs the ignored test `name` of
/// `--test file`: it says `--ignored` (or `--include-ignored`), and what
/// it gives after `--` to choose tests by does not leave this one out.
pub(super) fn runs(body: &str, file: &str, name: &str) -> bool {
    body.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = words.iter().position(|w| *w == "--") else {
            return false;
        };
        let (cargo, given) = (&words[..at], &words[at + 1..]);
        let mut filters = given.iter().filter(|w| !w.starts_with('-')).peekable();
        cargo.windows(2).any(|w| w == ["--test", file])
            && given.iter().any(|w| {
                matches!(
                    w.trim_end_matches(['\'', '"']),
                    "--ignored" | "--include-ignored"
                )
            })
            && !given.contains(&"--skip")
            && (filters.peek().is_none()
                || filters.any(|f| name.contains(f.trim_matches(['\'', '"']))))
    })
}

/// The anchors of a Markdown document's headings, as GitHub makes them.
pub(super) fn anchors(text: &str) -> Vec<String> {
    let mut fenced = false;
    text.lines()
        .filter(|line| {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
            }
            !fenced && line.starts_with('#')
        })
        .filter_map(|line| line.trim_start_matches('#').strip_prefix(' '))
        .map(|title| {
            title
                .trim()
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
                .map(|c| if c == ' ' { '-' } else { c })
                .collect()
        })
        .collect()
}
