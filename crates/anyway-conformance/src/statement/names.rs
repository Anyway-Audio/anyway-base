// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Finding what the facts name as evidence: tests in Rust sources,
//! headings in documents (a CI workflow's steps are in `workflow`). By text, not by a parser: what
//! it cannot find is refused, so its mistakes ask for more evidence, never
//! for less. The one thing it takes on trust is that a test tests what
//! the statement says, which is for review.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

/// The crate a file belongs to, from the nearest `Cargo.toml` above it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Crate {
    /// The package's name.
    pub name: String,
    /// The features it has, its optional dependencies' aside.
    pub features: Vec<String>,
    /// Its `[[test]]` targets with the features each asks for.
    targets: BTreeMap<String, Vec<String>>,
}

impl Crate {
    /// Reads a manifest; `None` for one with no package.
    pub(super) fn read(manifest: &str) -> Option<Crate> {
        let manifest: toml::Table = manifest.parse().ok()?;
        let name = manifest.get("package")?.get("name")?.as_str()?.to_string();
        let words = |v: &toml::Value| -> Vec<String> {
            let list = v.as_array().into_iter().flatten();
            list.filter_map(|w| w.as_str().map(String::from)).collect()
        };
        let tests = manifest.get("test").and_then(toml::Value::as_array);
        Some(Crate {
            name,
            features: manifest
                .get("features")
                .and_then(toml::Value::as_table)
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default(),
            targets: tests
                .into_iter()
                .flatten()
                .filter_map(|t| {
                    let asks = t.get("required-features").map(words).unwrap_or_default();
                    Some((t.get("name")?.as_str()?.to_string(), asks))
                })
                .collect(),
        })
    }
}

/// Where in its crate a test is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// Under `src`.
    Library,
    /// `tests/<name>.rs`, which `--test <name>` names.
    Integration(String),
    /// Anywhere else: no command is taken to run it.
    Other,
}

/// A `#[test]` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Test {
    /// Whether `cargo test` leaves it out without `--ignored`.
    pub ignored: bool,
    /// Its crate.
    pub krate: Option<Rc<Crate>>,
    /// Where it is.
    pub place: Place,
    /// The features its target asks for.
    pub features: Vec<String>,
}

/// The place of the file at `path` below its crate's root, and the
/// features it needs.
pub(super) fn place(path: &str, krate: Option<&Crate>) -> (Place, Vec<String>) {
    if path.starts_with("src/") {
        return (Place::Library, Vec::new());
    }
    let name = path
        .strip_prefix("tests/")
        .and_then(|p| p.strip_suffix(".rs"));
    match name {
        Some(name) if !name.contains('/') => (
            Place::Integration(name.to_string()),
            krate
                .and_then(|k| k.targets.get(name).cloned())
                .unwrap_or_default(),
        ),
        _ => (Place::Other, Vec::new()),
    }
}

/// The functions of `text` that carry `#[test]` (or a runtime's, as
/// `#[tokio::test]`), by name. One name may be several tests.
pub(super) fn tests_in(
    text: &str,
    krate: Option<&Rc<Crate>>,
    path: &str,
    into: &mut BTreeMap<String, Vec<Test>>,
) {
    let (place, features) = place(path, krate.map(|k| &**k));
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
                krate: krate.cloned(),
                place: place.clone(),
                features: features.clone(),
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
