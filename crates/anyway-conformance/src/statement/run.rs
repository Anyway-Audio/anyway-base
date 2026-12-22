// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Reading the facts, writing the statements, and the check CI runs.

use std::borrow::ToOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;

use crate::registry::DepartureSet;
use crate::resolve::resolve;
use crate::setting::{Setting, Source};
use crate::spec::Spec;
use crate::standard::Product;

use super::facts::{Evidence, Facts, ProductFacts};
use super::names::{self, Crate, Test};
use super::render::{MARK, render_for, render_index};
use super::workflow::{self, Step};

/// The repository the evidence is looked up in: its tests, the steps of
/// its workflows, and its files.
#[derive(Debug)]
pub struct Sources {
    root: PathBuf,
    tests: BTreeMap<String, Vec<Test>>,
    steps: Vec<Step>,
}

impl Sources {
    /// Reads every `.rs` file and every workflow under `root`, but for
    /// `target` and hidden directories (`.github` apart). By text: see
    /// the module `names`.
    pub fn read(root: &Path) -> Result<Sources, String> {
        let mut out = Sources {
            root: root.to_owned(),
            tests: BTreeMap::new(),
            steps: Vec::new(),
        };
        out.walk(root, root, None)?;
        Ok(out)
    }

    /// Reads `dir`, whose files belong to `krate`, rooted at `home`.
    fn walk(&mut self, dir: &Path, home: &Path, krate: Option<&Rc<Crate>>) -> Result<(), String> {
        let manifest = dir.join("Cargo.toml");
        let own = if manifest.is_file() {
            Crate::read(&text(&manifest)?).map(Rc::new)
        } else {
            None
        };
        let (home, krate) = match &own {
            Some(own) => (dir, Some(own)),
            None => (home, krate),
        };
        let entries =
            fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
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
                    self.walk(&path, home, krate)?;
                }
            } else if kind.is_file() && name.ends_with(".rs") {
                let below: Vec<_> = path
                    .strip_prefix(home)
                    .unwrap_or(&path)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect();
                names::tests_in(&text(&path)?, krate, &below.join("/"), &mut self.tests);
            } else if kind.is_file()
                && dir.ends_with(".github/workflows")
                && (name.ends_with(".yml") || name.ends_with(".yaml"))
            {
                workflow::steps_in(&text(&path)?, &name, &mut self.steps);
            }
        }
        Ok(())
    }

    /// The test's last part is the function: `rates::name` reads well.
    fn tests(&self, name: &str) -> &[Test] {
        let name = name.rsplit("::").next().unwrap_or(name);
        self.tests.get(name).map_or(&[], Vec::as_slice)
    }

    /// The steps of this name; an error when there are none that count,
    /// and when the name is in more than one workflow. Evidence names a
    /// step without its workflow, and another workflow may run at other
    /// times or never (`on:` is not read): its step must not stand in for
    /// the one that is meant.
    fn steps(&self, name: &str) -> Result<Vec<&Step>, String> {
        let all: Vec<&Step> = self.steps.iter().filter(|s| s.name == name).collect();
        let files: BTreeSet<&str> = all.iter().map(|s| s.file.as_str()).collect();
        if files.len() > 1 {
            let files: Vec<&str> = files.into_iter().collect();
            return Err(format!(
                "the CI step \"{name}\" is in more than one workflow ({}): give it a name of \
                 its own in one, as evidence names a step without its workflow",
                files.join(", ")
            ));
        }
        let refused = all.iter().find_map(|s| s.refused.clone());
        let count: Vec<&Step> = all.into_iter().filter(|s| s.refused.is_none()).collect();
        match (count.is_empty(), refused) {
            (false, _) => Ok(count),
            (true, Some(why)) => Err(format!("the CI step \"{name}\" {why}")),
            (true, None) => Err(format!("no CI step named \"{name}\"")),
        }
    }

    /// The CI step a piece of evidence names, when a step of that name
    /// that counts is in a job that runs for a pull request only once it
    /// is ready to merge.
    fn when_ready<'a>(&self, e: &'a Evidence) -> Option<&'a str> {
        let (Evidence::Ci(name) | Evidence::CiTest { step: name, .. }) = e else {
            return None;
        };
        let held = |s: &&Step| s.name == *name && s.refused.is_none() && s.when_ready;
        self.steps.iter().any(|s| held(&s)).then_some(name.as_str())
    }

    /// Why a piece of evidence is not there to look at, if it is not.
    pub fn missing(&self, e: &Evidence) -> Option<String> {
        match e {
            Evidence::Test(t) => {
                let found = self.tests(t);
                if found.is_empty() {
                    Some(format!("no #[test] `{t}`"))
                } else if found.iter().all(|t| t.ignored) {
                    Some(format!(
                        "the test `{t}` is ignored: name the CI step that runs it \
                         (`ci-test:{t} in <step>`)"
                    ))
                } else {
                    None
                }
            }
            Evidence::CiTest { test, step } => {
                let found = self.tests(test);
                let name = test.rsplit("::").next().unwrap_or(test);
                match self.steps(step) {
                    Err(why) => Some(why),
                    Ok(_) if found.is_empty() => Some(format!("no #[test] `{test}`")),
                    Ok(steps) => {
                        let runs = |t: &Test| steps.iter().any(|s| s.runs(t, name));
                        (!found.iter().any(runs)).then(|| {
                            format!(
                                "the CI step \"{step}\" has no plain `cargo test` that runs \
                                 the ignored test `{test}` for certain"
                            )
                        })
                    }
                }
            }
            Evidence::Ci(t) => self.steps(t).err(),
            Evidence::Base { krate, test } => base_missing(krate, test),
            Evidence::Hardware { record, .. } => {
                let (file, heading) = record.split_once('#').unwrap_or((record, ""));
                match text(&self.root.join(file)) {
                    Err(_) => Some(format!("no record `{file}`")),
                    Ok(doc) if !names::anchors(&doc).iter().any(|a| a == heading) => {
                        Some(format!("`{file}` has no heading `#{heading}`"))
                    }
                    Ok(_) => None,
                }
            }
            Evidence::Doc(t) | Evidence::Code(t) => {
                let file = t.split('#').next().unwrap_or(t);
                (!self.root.join(file).is_file()).then(|| format!("no file `{t}`"))
            }
        }
    }
}

/// Why a test of a crate of Anyway Base cannot be found. Its sources are
/// beside this crate's: in the same checkout, or, from a registry, in a
/// directory of the same version, as every crate of Base has one version.
fn base_missing(krate: &str, test: &str) -> Option<String> {
    let beside = Path::new(env!("CARGO_MANIFEST_DIR")).parent();
    let versioned = format!("{krate}-{}", env!("CARGO_PKG_VERSION"));
    let plain = !krate.is_empty() && krate.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let found = beside
        .filter(|_| plain)
        .and_then(|dir| {
            [dir.join(krate), dir.join(&versioned)]
                .into_iter()
                .find(|d| d.join("Cargo.toml").is_file())
        })
        .map(|dir| Sources::read(&dir));
    match found {
        None => Some(format!("no crate `{krate}` of Anyway Base beside this one")),
        Some(Err(why)) => Some(why),
        Some(Ok(sources)) => sources
            .missing(&Evidence::Test(test.to_owned()))
            .map(|why| format!("in `{krate}`: {why}")),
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
        let mut ready = Vec::new();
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
            let mut when_ready = BTreeSet::new();
            for s in facts.statements() {
                for e in &s.evidence {
                    if let Some(what) = sources.missing(e) {
                        problems.push(format!("{} {}: {what}", facts.standard.key(), s.id));
                    }
                    when_ready.extend(sources.when_ready(e));
                }
            }
            ready.push(when_ready.len());
            all.push(facts);
        }
        if !problems.is_empty() {
            return Err(problems.join("\n"));
        }
        let mut out: BTreeMap<String, String> = all
            .iter()
            .zip(ready)
            .map(|(f, n)| {
                (
                    format!("{}.md", f.standard.key()),
                    render_for(&product, f, n),
                )
            })
            .collect();
        out.insert("README.md".to_owned(), render_index(&product, &all));
        if let Some(setting) = &product.setting {
            for (name, body) in &out {
                for spec in printed_settings(body, setting) {
                    if let Some(why) = refused(spec, product.product) {
                        problems.push(format!(
                            "{name}: prints `{setting} {spec}`, which is refused: {why}"
                        ));
                    }
                }
            }
        }
        if problems.is_empty() {
            Ok(out)
        } else {
            Err(problems.join("\n"))
        }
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

/// Why the setting `spec` is refused for `product` with no other flag
/// given, if it is.
fn refused(spec: &str, product: Product) -> Option<String> {
    let spec = match Spec::parse(spec) {
        Ok(spec) => spec,
        Err(why) => return Some(why.to_string()),
    };
    let setting = Setting::from_spec(Source::CommandLine, &spec);
    resolve(&setting, product, DepartureSet::EMPTY)
        .err()
        .map(|why| why.to_string())
}

/// Every setting a Markdown text tells its reader to give: what follows
/// `setting` (`--conformance`) in a code span, up to a space or the end of
/// the span. A placeholder (`<SPEC>`) is none.
///
/// [`Job::check`] tries those of the statements with the parser and the
/// resolver. A command may refuse more than they do, so a product's own
/// tests try them with the command itself.
pub fn printed_settings<'t>(text: &'t str, setting: &str) -> Vec<&'t str> {
    let lead = format!("{setting} ");
    // Within a line, every second piece between backticks is a span.
    text.lines()
        .flat_map(|line| line.split('`').skip(1).step_by(2))
        .filter_map(|span| span.split_once(lead.as_str()))
        .filter_map(|(_, rest)| rest.split_whitespace().next())
        .filter(|spec| !spec.starts_with('<'))
        .collect()
}
