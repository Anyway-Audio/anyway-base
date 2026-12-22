// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Reading the facts, writing the statements, and the check CI runs.

use std::borrow::ToOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::fs;
use std::path::{Path, PathBuf};
use std::string::String;
use std::vec::Vec;

use super::facts::{Evidence, Facts, ProductFacts};
use super::render::{MARK, render, render_index};

/// The product repository the evidence is looked up in: the names of its
/// Rust functions and of its workflows' steps.
#[derive(Debug)]
pub struct Sources {
    root: PathBuf,
    functions: BTreeSet<String>,
    steps: BTreeSet<String>,
}

impl Sources {
    /// Reads every `.rs` file and every workflow under `root`, but for
    /// `target` and hidden directories (`.github` apart). By text: a
    /// function in a comment counts, and one a macro makes does not.
    pub fn read(root: &Path) -> Result<Sources, String> {
        let mut out = Sources {
            root: root.to_owned(),
            functions: BTreeSet::new(),
            steps: BTreeSet::new(),
        };
        let mut dirs = Vec::from([root.to_owned()]);
        while let Some(dir) = dirs.pop() {
            let entries =
                fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
                let (path, name) = (entry.path(), entry.file_name());
                let name = name.to_string_lossy();
                // Not followed when a link: a loop would never end.
                let kind = entry
                    .file_type()
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                if kind.is_dir() {
                    if name != "target" && (!name.starts_with('.') || name == ".github") {
                        dirs.push(path);
                    }
                } else if kind.is_file() && name.ends_with(".rs") {
                    out.functions_in(&text(&path)?);
                } else if kind.is_file() && (name.ends_with(".yml") || name.ends_with(".yaml")) {
                    out.steps_in(&text(&path)?);
                }
            }
        }
        Ok(out)
    }

    fn functions_in(&mut self, text: &str) {
        for line in text.lines() {
            let Some(at) = line.find("fn ") else { continue };
            let name: String = line[at + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                self.functions.insert(name);
            }
        }
    }

    fn steps_in(&mut self, text: &str) {
        for line in text.lines() {
            if let Some(name) = line.trim().trim_start_matches("- ").strip_prefix("name:") {
                self.steps
                    .insert(name.trim().trim_matches(['"', '\'']).to_owned());
            }
        }
    }

    fn missing(&self, e: &Evidence) -> Option<String> {
        match e {
            // The last part is the function: `rates::name` reads well.
            Evidence::Test(t) if !self.functions.contains(t.rsplit("::").next().unwrap_or(t)) => {
                Some(format!("no function `{t}`"))
            }
            Evidence::Ci(t) if !self.steps.contains(t) => Some(format!("no CI step named \"{t}\"")),
            Evidence::Doc(t) | Evidence::Code(t)
                if !self.root.join(t.split('#').next().unwrap_or(t)).is_file() =>
            {
                Some(format!("no file `{t}`"))
            }
            _ => None,
        }
    }
}

/// A file as text, with `\n` line ends whatever the checkout made them.
fn text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|t| t.replace("\r\n", "\n"))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// One product's statements: where its facts are, and where they go.
#[derive(Clone, Debug)]
pub struct Job {
    /// The directory with `product.toml` and a `<standard>.toml` each.
    pub facts: PathBuf,
    /// The directory the statements are in: a `<standard>.md` each, and
    /// `README.md`.
    pub out: PathBuf,
    /// The repository's root, for the evidence.
    pub source: PathBuf,
}

impl Job {
    /// Every file, by name. An error lists everything wrong with the
    /// facts, not the first thing only.
    pub fn files(&self) -> Result<BTreeMap<String, String>, String> {
        let product =
            ProductFacts::parse("product.toml", &text(&self.facts.join("product.toml"))?)?;
        let sources = Sources::read(&self.source)?;
        let mut names: Vec<String> = fs::read_dir(&self.facts)
            .and_then(|entries| {
                entries
                    .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
                    .collect()
            })
            .map_err(|e| format!("cannot read {}: {e}", self.facts.display()))?;
        names.retain(|n| n.ends_with(".toml") && n != "product.toml");
        names.sort();
        let mut all = Vec::new();
        let mut problems = Vec::new();
        for name in &names {
            let facts = Facts::parse(name, &text(&self.facts.join(name))?)?;
            if *name != format!("{}.toml", facts.standard.key()) {
                problems.push(format!(
                    "{name}: holds {0}, so its name must be {0}.toml",
                    facts.standard.key()
                ));
            }
            problems.extend(facts.problems(product.product));
            for s in facts.statements() {
                for e in &s.evidence {
                    if let Some(what) = sources.missing(e) {
                        problems.push(format!("{} {}: {what}", facts.standard.key(), s.id));
                    }
                }
            }
            all.push(facts);
        }
        if !problems.is_empty() {
            return Err(problems.join("\n"));
        }
        let mut out: BTreeMap<String, String> = all
            .iter()
            .map(|f| (format!("{}.md", f.standard.key()), render(&product, f)))
            .collect();
        out.insert("README.md".to_owned(), render_index(&product, &all));
        Ok(out)
    }

    /// Generated files in `out` that nothing generates any more.
    fn left_over(&self, files: &BTreeMap<String, String>) -> Result<Vec<PathBuf>, String> {
        let Ok(entries) = fs::read_dir(&self.out) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot read {}: {e}", self.out.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".md")
                && !files.contains_key(&name)
                && text(&entry.path())?.starts_with(MARK)
            {
                out.push(entry.path());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Writes the statements, and removes generated ones whose facts are
    /// gone.
    pub fn write(&self) -> Result<(), String> {
        let files = self.files()?;
        fs::create_dir_all(&self.out)
            .map_err(|e| format!("cannot make {}: {e}", self.out.display()))?;
        for (name, body) in &files {
            let path = self.out.join(name);
            fs::write(&path, body).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
        for path in self.left_over(&files)? {
            fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Whether the committed statements are what the facts and the
    /// registry give now. The error names each stale file and its first
    /// differing line.
    pub fn check(&self) -> Result<(), String> {
        let files = self.files()?;
        let mut stale = Vec::new();
        for (name, want) in &files {
            let path = self.out.join(name);
            if !path.is_file() {
                stale.push(format!("{}: missing", path.display()));
                continue;
            }
            let have = text(&path)?;
            if have != *want {
                let same = have
                    .lines()
                    .zip(want.lines())
                    .take_while(|(a, b)| a == b)
                    .count();
                stale.push(format!(
                    "{}:{}: stale\n  committed: {}\n  generated: {}",
                    path.display(),
                    same + 1,
                    have.lines().nth(same).unwrap_or("(end)"),
                    want.lines().nth(same).unwrap_or("(end)")
                ));
            }
        }
        for path in self.left_over(&files)? {
            stale.push(format!("{}: its facts are gone", path.display()));
        }
        if stale.is_empty() {
            Ok(())
        } else {
            Err(stale.join("\n"))
        }
    }
}
