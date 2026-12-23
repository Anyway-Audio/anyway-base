// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The facts a product keeps, read from TOML, and their check against
//! the registry.

use std::collections::BTreeSet;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use toml::{Table, Value};

use crate::registry::{Id, Kind, Status};
use crate::standard::{Product, Standard};

use super::forms::{self, NotApplicable};
use super::render::{Mode, closure, in_force};

/// How strongly a statement binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// A requirement.
    Shall,
    /// A recommendation.
    Should,
    /// An option.
    May,
    /// Information asked for, not a requirement.
    Information,
}

impl Level {
    /// The word.
    pub const fn word(self) -> &'static str {
        match self {
            Level::Shall => "shall",
            Level::Should => "should",
            Level::May => "may",
            Level::Information => "information",
        }
    }
}

/// The answer to a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Supported.
    Yes,
    /// Not supported.
    No,
    /// Supported in part; counts as not supported.
    Partial,
    /// Nobody has checked; counts as not supported.
    Unverified,
    /// Does not apply to the product.
    NotApplicable,
    /// Information only.
    Information,
}

impl Answer {
    /// The word a statement prints.
    pub const fn word(self) -> &'static str {
        match self {
            Answer::Yes => "Yes",
            Answer::No => "No",
            Answer::Partial => "Partial",
            Answer::Unverified => "Not verified",
            Answer::NotApplicable => "n/a",
            Answer::Information => "-",
        }
    }

    /// Whether a requirement with this answer is still open.
    pub const fn is_open(self) -> bool {
        matches!(self, Answer::No | Answer::Partial | Answer::Unverified)
    }
}

/// What an answer rests on: `kind:text` in the facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// `test:name`: a `#[test]` in the product's repository that is not
    /// ignored (checked).
    Test(String),
    /// `ci-test:name in step`: an ignored `#[test]` that a CI step runs
    /// (checked: the step's command names its file and `--ignored`, and
    /// no filter leaves it out).
    CiTest {
        /// The test.
        test: String,
        /// The step's name.
        step: String,
    },
    /// `ci:step`: a CI step that is no Rust test, by its name (checked).
    Ci(String),
    /// `base:crate name`: a `#[test]` of a crate of Anyway Base, in the
    /// release this generator is of (checked).
    Base {
        /// The crate.
        krate: String,
        /// The test.
        test: String,
    },
    /// `hardware:path#heading what`: a run on hardware, recorded under
    /// that heading (checked), and what it was.
    Hardware {
        /// The record: a document and a heading's anchor.
        record: String,
        /// What was run.
        what: String,
    },
    /// `run:path#heading what`: a run of software alone (a test tool, a
    /// script), recorded under that heading (checked), and what it was.
    Run {
        /// The record: a document and a heading's anchor.
        record: String,
        /// What was run.
        what: String,
    },
    /// A document's path, in the product's repository (checked).
    Doc(String),
    /// A source file's path (checked): the code does it, and nothing
    /// shows that it does.
    Code(String),
}

impl Evidence {
    fn parse(text: &str) -> Option<Evidence> {
        let (kind, rest) = text.split_once(':')?;
        let rest = rest.trim().to_string();
        if rest.is_empty() {
            return None;
        }
        Some(match kind {
            "test" => Evidence::Test(rest),
            "ci-test" => {
                let (test, step) = rest.split_once(" in ")?;
                Evidence::CiTest {
                    test: test.trim().to_string(),
                    step: step.trim().to_string(),
                }
            }
            "ci" => Evidence::Ci(rest),
            "base" => {
                let (krate, test) = rest.split_once(' ')?;
                Evidence::Base {
                    krate: krate.to_string(),
                    test: test.trim().to_string(),
                }
            }
            "hardware" | "run" => {
                let (record, what) = rest.split_once(' ')?;
                record.split_once('#')?;
                let (record, what) = (record.to_string(), what.trim().to_string());
                if kind == "run" {
                    Evidence::Run { record, what }
                } else {
                    Evidence::Hardware { record, what }
                }
            }
            "doc" => Evidence::Doc(rest),
            "code" => Evidence::Code(rest),
            _ => return None,
        })
    }

    /// What makes two of these one piece of evidence: a step, a test, a
    /// record's heading or a document, whatever is said of it. `None` for
    /// code, which shows nothing.
    fn piece(&self) -> Option<String> {
        let last = |t: &str| t.rsplit("::").next().unwrap_or(t).to_string();
        Some(match self {
            Evidence::Test(t) => format!("test {}", last(t)),
            Evidence::CiTest { test, .. } => format!("test {}", last(test)),
            Evidence::Ci(step) => format!("step {step}"),
            Evidence::Base { krate, test } => format!("base {krate} {}", last(test)),
            Evidence::Hardware { record, .. } | Evidence::Run { record, .. } => {
                format!("record {record}")
            }
            Evidence::Doc(path) => format!("document {path}"),
            Evidence::Code(_) => return None,
        })
    }
}

/// One numbered statement of the standard's form.
#[derive(Clone, Debug)]
pub struct Statement {
    /// Its number.
    pub id: String,
    /// The feature, in our own words.
    pub feature: String,
    /// How strongly it binds.
    pub level: Level,
    /// The answer as delivered.
    pub answer: Answer,
    /// The answer under strict.
    pub strict: Answer,
    /// Whether the facts gave `strict` themselves.
    strict_given: bool,
    /// The value or description the form asks for.
    pub value: Option<String>,
    /// What the answer rests on.
    pub evidence: Vec<Evidence>,
    /// The registry rows it touches.
    pub departures: Vec<Id>,
    /// Anything else.
    pub note: Option<String>,
}

impl Statement {
    /// The answer in a mode.
    pub const fn answer_in(&self, mode: Mode) -> Answer {
        match mode {
            Mode::Delivered => self.answer,
            Mode::Strict => self.strict,
        }
    }
}

/// A part of the standard that a device may leave out: claimed only when
/// one statement is answered yes.
#[derive(Clone, Debug)]
pub struct Optional {
    /// The statement that asks for it.
    pub statement: String,
    /// What it is, in our own words: `the media profile of Annex A`.
    pub name: String,
}

/// A section of the form.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Section {
    /// Its clause number.
    pub clause: String,
    /// Its title, in our own words.
    pub title: String,
    /// The document it is of, such as `IS-08 v1.0`, where the standard is
    /// a family of them: the page's title and the claim are made of these.
    pub document: Option<String>,
    /// The statement it depends on: when that one's answer is not yes,
    /// this section's requirements do not bind.
    pub applies_if: Option<String>,
    /// A line under the title.
    pub note: Option<String>,
    /// Its statements, in the form's order.
    pub statements: Vec<Statement>,
}

/// A product, from `product.toml`.
#[derive(Clone, Debug)]
pub struct ProductFacts {
    /// Which product.
    pub product: Product,
    /// Its name, such as `Anyway Stream`.
    pub name: String,
    /// The release the facts were checked for.
    pub version: String,
    /// How the setting is given, such as `--conformance`. `None` while
    /// the product does not read it: then nothing is said for strict.
    pub setting: Option<String>,
    /// The document that lists the command's flags, such as
    /// `docs/COMMAND.md`, from the repository's root. Every flag that a
    /// printed setting comes with has to be in it.
    pub flags: Option<String>,
    /// Whether the page leaves out what the registry knows of the
    /// standards that have no statement: for a product that has few of the
    /// switches the registry names (`without_statement = "left out"`).
    pub leaves_out_unstated: bool,
}

/// One standard's facts for one product.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Facts {
    /// The standard.
    pub standard: Standard,
    /// The form followed, such as `AES67-2023 Annex G`.
    pub form: String,
    /// The one part of the standard that the facts are about, when they
    /// are not about all that binds the product, such as `finding a
    /// registry`. The claim then names it, and is never "conforms to".
    pub part: Option<String>,
    /// The numbers of all that this part asks, answered here or not: the
    /// claim says how many are not.
    pub part_asks: Vec<String>,
    /// What the claim covers and what it leaves out.
    pub scope: Vec<String>,
    /// The flags that strict for this standard needs besides the setting,
    /// such as `--ptp-profile st2059-2`: said in the line that says how
    /// strict is given.
    pub strict_with: Option<String>,
    /// The form's identification items: item and answer.
    pub identification: Vec<(String, String)>,
    /// Departures the form has no statement for (one from a definition,
    /// say), and why none fits.
    pub untied: Vec<(Id, String)>,
    /// The parts that may be left out, and are said to be when they are.
    pub optional: Vec<Optional>,
    /// The sections.
    pub sections: Vec<Section>,
}

/// Reads keys out of a table and, at the end, refuses those left over.
struct Reader<'a> {
    table: &'a Table,
    at: String,
    seen: BTreeSet<&'static str>,
}

impl<'a> Reader<'a> {
    fn new(table: &'a Table, at: impl Into<String>) -> Reader<'a> {
        Reader {
            table,
            at: at.into(),
            seen: BTreeSet::new(),
        }
    }

    fn value(&mut self, key: &'static str) -> Option<&'a Value> {
        self.seen.insert(key);
        self.table.get(key)
    }

    fn optional(&mut self, key: &'static str) -> Result<Option<String>, String> {
        match self.value(key) {
            None => Ok(None),
            Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim().to_string())),
            Some(_) => Err(format!("{}: `{key}` must be a string with text", self.at)),
        }
    }

    fn text(&mut self, key: &'static str) -> Result<String, String> {
        self.optional(key)?
            .ok_or_else(|| format!("{}: `{key}` is missing", self.at))
    }

    fn texts(&mut self, key: &'static str) -> Result<Vec<String>, String> {
        let Some(value) = self.value(key) else {
            return Ok(Vec::new());
        };
        value
            .as_array()
            .and_then(|a| a.iter().map(|v| v.as_str().map(String::from)).collect())
            .ok_or_else(|| format!("{}: `{key}` must be a list of strings", self.at))
    }

    fn tables(&mut self, key: &'static str) -> Result<Vec<&'a Table>, String> {
        let Some(value) = self.value(key) else {
            return Ok(Vec::new());
        };
        value
            .as_array()
            .and_then(|a| a.iter().map(Value::as_table).collect())
            .ok_or_else(|| format!("{}: `{key}` must be a list of tables", self.at))
    }

    /// An unknown key is refused: a misspelt `departures` must not pass
    /// for a statement with none.
    fn finish(self) -> Result<(), String> {
        match self.table.keys().find(|k| !self.seen.contains(k.as_str())) {
            Some(key) => Err(format!("{}: unknown key `{key}`", self.at)),
            None => Ok(()),
        }
    }
}

fn table(name: &str, text: &str) -> Result<Table, String> {
    text.parse::<Table>().map_err(|e| format!("{name}: {e}"))
}

impl ProductFacts {
    /// Reads `product.toml`.
    pub fn parse(name: &str, text: &str) -> Result<ProductFacts, String> {
        let table = table(name, text)?;
        let mut r = Reader::new(&table, name);
        let word = r.text("product")?;
        let product = Product::ALL
            .into_iter()
            .find(|p| p.name() == word)
            .ok_or_else(|| format!("{name}: no product named `{word}`"))?;
        let facts = ProductFacts {
            product,
            name: r.text("name")?,
            version: r.text("version")?,
            setting: r.optional("setting")?,
            flags: r.optional("flags")?,
            leaves_out_unstated: match r.optional("without_statement")?.as_deref() {
                None => false,
                Some("left out") => true,
                Some(_) => {
                    return Err(format!(
                        "{name}: `without_statement` is \"left out\", or not there"
                    ));
                }
            },
        };
        r.finish()?;
        Ok(facts)
    }
}

fn answer(at: &str, word: &str) -> Result<Answer, String> {
    Ok(match word {
        "yes" => Answer::Yes,
        "no" => Answer::No,
        "partial" => Answer::Partial,
        "unverified" => Answer::Unverified,
        "n/a" => Answer::NotApplicable,
        _ => {
            return Err(format!(
                "{at}: no answer `{word}` (yes, no, partial, unverified, n/a)"
            ));
        }
    })
}

fn statement(name: &str, table: &Table) -> Result<Statement, String> {
    let mut r = Reader::new(table, format!("{name}: a statement"));
    let id = r.text("id")?;
    r.at = format!("{name}: {id}");
    let level = match r.text("level")?.as_str() {
        "shall" => Level::Shall,
        "should" => Level::Should,
        "may" => Level::May,
        "information" => Level::Information,
        other => return Err(format!("{}: no level `{other}`", r.at)),
    };
    let given = r.optional("answer")?;
    let answer_now = match (&given, level) {
        (Some(word), _) => answer(&r.at, word)?,
        (None, Level::Information) => Answer::Information,
        (None, _) => return Err(format!("{}: `answer` is missing", r.at)),
    };
    let strict = r.optional("strict")?;
    let mut evidence = Vec::new();
    for text in r.texts("evidence")? {
        evidence.push(
            Evidence::parse(&text)
                .ok_or_else(|| format!("{}: evidence `{text}` has no known kind", r.at))?,
        );
    }
    let mut departures = Vec::new();
    for text in r.texts("departures")? {
        departures
            .push(Id::from_name(&text).ok_or_else(|| format!("{}: no departure `{text}`", r.at))?);
    }
    let out = Statement {
        feature: r.text("feature")?,
        level,
        answer: answer_now,
        strict: match &strict {
            Some(word) => answer(&r.at, word)?,
            None => answer_now,
        },
        strict_given: strict.is_some(),
        value: r.optional("value")?,
        evidence,
        departures,
        note: r.optional("note")?,
        id,
    };
    r.finish()?;
    Ok(out)
}

/// A departure the facts name must be the product's, and in the
/// registry's force.
fn live(id: Id, product: Product, at: &str, out: &mut Vec<String>) {
    let d = id.departure();
    if !d.applies_to(product) {
        out.push(format!("{at}: {id} is not a departure of {product}"));
    } else if let Status::Retired { release } = d.status(product) {
        out.push(format!("{at}: {id} was retired in {release}"));
    }
}

/// What a document is known by: the first word with a digit, without an
/// edition after a colon. `IS-08`, `AMWA IS-08 v1.0` and `is-08 v1.0` are
/// one; `BCP-008-01` and `BCP-008-02` are two.
fn designation(document: &str) -> String {
    let number = document
        .split_whitespace()
        .find(|w| w.contains(|c: char| c.is_ascii_digit()));
    let known_by = number.map_or(document, |w| w.split(':').next().unwrap_or(w));
    known_by.to_lowercase()
}

impl Facts {
    /// Reads one standard's facts. `name` is the file's name, for
    /// messages. It checks the form only; [`Facts::problems`] checks what
    /// the facts say.
    pub fn parse(name: &str, text: &str) -> Result<Facts, String> {
        let table = table(name, text)?;
        let mut r = Reader::new(&table, name);
        let key = r.text("standard")?;
        let standard = Standard::from_key(&key)
            .ok_or_else(|| format!("{name}: no standard with the key `{key}`"))?;
        let mut identification = Vec::new();
        for row in r.tables("identification")? {
            let mut i = Reader::new(row, format!("{name}: identification"));
            identification.push((i.text("item")?, i.text("answer")?));
            i.finish()?;
        }
        let mut optional = Vec::new();
        for row in r.tables("optional")? {
            let mut o = Reader::new(row, format!("{name}: optional"));
            optional.push(Optional {
                statement: o.text("statement")?,
                name: o.text("name")?,
            });
            o.finish()?;
        }
        let mut untied = Vec::new();
        for row in r.tables("untied")? {
            let mut u = Reader::new(row, format!("{name}: untied"));
            let text = u.text("departure")?;
            let id =
                Id::from_name(&text).ok_or_else(|| format!("{}: no departure `{text}`", u.at))?;
            untied.push((id, u.text("why")?));
            u.finish()?;
        }
        let mut sections = Vec::new();
        for row in r.tables("section")? {
            let mut s = Reader::new(row, format!("{name}: a section"));
            let clause = s.text("clause")?;
            s.at = format!("{name}: section {clause}");
            sections.push(Section {
                title: s.text("title")?,
                document: s.optional("document")?,
                applies_if: s.optional("applies_if")?,
                note: s.optional("note")?,
                statements: s
                    .tables("statement")?
                    .into_iter()
                    .map(|t| statement(name, t))
                    .collect::<Result<_, _>>()?,
                clause,
            });
            s.finish()?;
        }
        let facts = Facts {
            standard,
            form: r.text("form")?,
            part: r.optional("part")?,
            part_asks: r.texts("part_asks")?,
            scope: r.texts("scope")?,
            strict_with: r.optional("strict_with")?,
            identification,
            untied,
            optional,
            sections,
        };
        r.finish()?;
        Ok(facts)
    }

    /// The documents the sections are of, each once and in their order.
    /// Empty when no section names one: the standard's own name stands
    /// then.
    pub fn documents(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for d in self.sections.iter().filter_map(|s| s.document.as_deref()) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }

    /// Every statement, in order.
    pub fn statements(&self) -> impl Iterator<Item = &Statement> {
        self.sections.iter().flat_map(|s| &s.statements)
    }

    /// The statement with this number.
    pub fn statement(&self, id: &str) -> Option<&Statement> {
        self.statements().find(|s| s.id == id)
    }

    /// Whether a section's requirements bind in a mode.
    pub fn applies(&self, section: &Section, mode: Mode) -> bool {
        section.applies_if.as_deref().is_none_or(|id| {
            self.statement(id)
                .is_some_and(|s| s.answer_in(mode) == Answer::Yes)
        })
    }

    /// Where the facts contradict the registry or themselves. Empty when
    /// they do not.
    pub fn problems(&self, product: Product) -> Vec<String> {
        let mut out = Vec::new();
        let key = self.standard.key();
        let mut seen = BTreeSet::new();
        let mut named = BTreeSet::new();
        match &self.part {
            None if !self.part_asks.is_empty() => {
                out.push(format!("{key}: `part_asks` without a `part`"));
            }
            None => {}
            Some(_) => {
                if self.scope.is_empty() {
                    out.push(format!(
                        "{key}: `part` needs a `scope` that says what is left out"
                    ));
                }
                for s in self.statements() {
                    if !self.part_asks.contains(&s.id) {
                        out.push(format!("{key} {}: not in `part_asks`", s.id));
                    }
                }
            }
        }
        if self.statements().next().is_none() {
            out.push(format!(
                "{key}: no statements, so there is nothing to claim"
            ));
        }
        for section in &self.sections {
            if let Some(id) = &section.applies_if
                && !self.optional.iter().any(|o| o.statement == *id)
            {
                out.push(format!(
                    "{key} {}: applies_if names `{id}`, and no [[optional]] part does, so \
                     leaving it out would not be said",
                    section.clause
                ));
            }
        }
        for o in &self.optional {
            if self.statement(&o.statement).is_none() {
                out.push(format!(
                    "{key} optional: `{}` is not a statement",
                    o.statement
                ));
            }
        }
        self.documents_are_told(&mut out);
        self.against_the_form(&mut out);
        for s in self.statements() {
            let at = format!("{key} {}", s.id);
            if !seen.insert(&s.id) {
                out.push(format!("{at}: given twice"));
            }
            for &id in &s.departures {
                named.insert(id);
                live(id, product, &at, &mut out);
            }
            self.consistent(product, s, &at, &mut out);
        }
        for (id, _) in &self.untied {
            live(*id, product, &format!("{key} untied"), &mut out);
            if !named.insert(*id) {
                out.push(format!("{key} untied: a statement names {id} too"));
            }
        }
        // Every row against this standard is answered for somewhere.
        for id in closure(self.standard, product) {
            let d = id.departure();
            if d.standards().any(|s| s == self.standard) && !named.contains(&id) {
                out.push(format!("{key}: no statement names the departure {id}"));
            }
        }
        out
    }

    /// The pieces of evidence that show a statement: a test, a step, a
    /// record; a document only where the statement asks for one. Empty
    /// when it rests on code, or on nothing.
    pub fn shown_by(&self, s: &Statement) -> BTreeSet<String> {
        let document = forms::asks_for_a_document(self.standard, &s.id);
        s.evidence
            .iter()
            .filter(|e| document || !matches!(e, Evidence::Doc(_)))
            .filter_map(Evidence::piece)
            .collect()
    }

    /// The statements the form asks and the facts do not answer; `None`
    /// when no form is written down for the standard. With a
    /// [`part`](Self::part), what that part asks.
    pub fn unanswered(&self) -> Option<Vec<&str>> {
        if self.part.is_some() {
            let asks = self.part_asks.iter().map(String::as_str);
            return Some(asks.filter(|id| self.statement(id).is_none()).collect());
        }
        let form = forms::form(self.standard)?;
        Some(
            form.iter()
                .map(|(id, ..)| *id)
                .filter(|id| self.statement(id).is_none())
                .collect(),
        )
    }

    /// The level of the statements that tell whether a document is
    /// implemented: "shall"; or "should" where the facts are of one
    /// [`part`](Self::part) and that part has no "shall". Without a part,
    /// none only means that nobody wrote one down.
    pub(super) fn told_by(&self, document: &str) -> Option<Level> {
        let of = |s: &&Section| s.document.as_deref() == Some(document);
        let has = |level| {
            let mut all = self.sections.iter().filter(of).flat_map(|s| &s.statements);
            all.any(|s| s.level == level)
        };
        match self.part {
            _ if has(Level::Shall) => Some(Level::Shall),
            Some(_) if has(Level::Should) => Some(Level::Should),
            _ => None,
        }
    }

    /// Where one section names its document, every one that says more
    /// than information does, one name for each document, and each has a
    /// requirement or a recommendation: without one nothing says whether it
    /// is implemented.
    fn documents_are_told(&self, out: &mut Vec<String>) {
        let key = self.standard.key();
        let all = self.documents();
        if all.is_empty() {
            return;
        }
        for s in &self.sections {
            let binds = s.statements.iter().any(|s| s.level != Level::Information);
            if binds && s.document.is_none() {
                out.push(format!(
                    "{key} {}: no `document`, and other sections name theirs",
                    s.clause
                ));
            }
        }
        for (i, one) in all.iter().enumerate() {
            if let Some(other) = all[..i].iter().find(|o| designation(o) == designation(one)) {
                out.push(format!("{key}: `{other}` and `{one}` are one document"));
            }
            if self.told_by(one).is_none() {
                let why = match self.part {
                    Some(_) => "and no `should` statement",
                    None => "statement, and these facts are not of one part",
                };
                out.push(format!("{key}: `{one}` has no `shall` {why}"));
            }
        }
    }

    /// Numbers, levels and "not applicable", against the form.
    fn against_the_form(&self, out: &mut Vec<String>) {
        let key = self.standard.key();
        let form = forms::form(self.standard);
        for s in self.statements() {
            let na = s.answer == Answer::NotApplicable || s.strict == Answer::NotApplicable;
            if na && s.note.is_none() {
                out.push(format!("{key} {}: n/a needs a note saying why", s.id));
            }
            let Some(form) = form else { continue };
            match form.iter().find(|(id, ..)| *id == s.id) {
                None => out.push(format!("{key} {}: the form has no such statement", s.id)),
                Some((_, level, _)) if *level != s.level => out.push(format!(
                    "{key} {}: the form's level is {}, not {}",
                    s.id,
                    level.word(),
                    s.level.word()
                )),
                Some((_, _, NotApplicable::No)) if na => {
                    out.push(format!("{key} {}: the form does not take n/a here", s.id))
                }
                Some(_) => {}
            }
        }
    }

    fn consistent(&self, product: Product, s: &Statement, at: &str, out: &mut Vec<String>) {
        for (mode, answer) in [(Mode::Delivered, s.answer), (Mode::Strict, s.strict)] {
            let Ok(on) = in_force(self.standard, product, mode) else {
                continue;
            };
            // Options (O) and modes outside the claim (X) are not in the
            // way of a yes: nothing turns them on by default.
            let mut departs = s
                .departures
                .iter()
                .filter(|id| matches!(id.departure().kind, Kind::D | Kind::G) && on.contains(**id));
            if answer == Answer::Yes
                && let Some(id) = departs.next()
            {
                out.push(format!(
                    "{at}: the answer {} is yes, but {id} is in force",
                    mode.words()
                ));
            }
        }
        let reasons = !s.departures.is_empty() || s.note.is_some();
        if (s.answer.is_open() || s.strict.is_open()) && !reasons {
            out.push(format!(
                "{at}: an answer other than yes needs a departure or a note saying why"
            ));
        }
        if s.answer.is_open() && !s.strict_given && !s.departures.is_empty() {
            let left = in_force(self.standard, product, Mode::Strict)
                .is_ok_and(|on| s.departures.iter().any(|&id| on.contains(id)));
            if !left {
                out.push(format!(
                    "{at}: strict turns its departures off, so `strict` must say what \
                     the answer is then"
                ));
            }
        }
        if (s.answer == Answer::Yes || s.strict == Answer::Yes) && s.evidence.is_empty() {
            out.push(format!("{at}: a yes needs evidence"));
        }
        if s.answer == Answer::Information && s.value.is_none() {
            out.push(format!("{at}: the form asks for a `value`"));
        }
    }
}
