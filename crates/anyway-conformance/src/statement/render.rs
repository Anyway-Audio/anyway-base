// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The statement's Markdown. The order is the registry's and the facts',
//! and nothing in the output is a date, a commit or a path of the
//! machine it ran on, so two runs on the same inputs are the same bytes
//! and a change shows as the lines that changed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use crate::registry::{Departure, DepartureSet, Id, Kind};
use crate::resolve::resolve;
use crate::setting::{Setting, Source};
use crate::spec::Spec;
use crate::standard::{Product, Standard};

use super::facts::{Evidence, Facts, Level, ProductFacts, Section, Statement};

/// The two columns of a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// As delivered: the setting `anyway`, no departing flag given.
    Delivered,
    /// The standard, and those it builds on, set to `strict`.
    Strict,
}

impl Mode {
    pub(super) const fn words(self) -> &'static str {
        match self {
            Mode::Delivered => "as delivered",
            Mode::Strict => "under strict",
        }
    }
}

/// The standard and every standard it references, and theirs.
fn family(standard: Standard) -> Vec<Standard> {
    let mut out = Vec::from([standard]);
    let mut at = 0;
    while at < out.len() {
        for &next in out[at].references() {
            if !out.contains(&next) {
                out.push(next);
            }
        }
        at += 1;
    }
    out
}

/// The product's live rows against the standard or one it builds on, in
/// registry order.
pub(super) fn closure(standard: Standard, product: Product) -> Vec<Id> {
    let family = family(standard);
    Id::all()
        .filter(|id| {
            let d = id.departure();
            d.is_live(product) && d.standards().any(|s| family.contains(&s))
        })
        .collect()
}

/// The setting that makes one standard strict, as the statement prints it
/// and as [`in_force`] resolves it: one text, so that what is printed is
/// what was looked at.
fn strict_alone(standard: Standard) -> String {
    format!("{}=strict", standard.key())
}

/// The rows of [`closure`] in force in a mode with no departing flag
/// given; or why the mode cannot be had.
pub(super) fn in_force(
    standard: Standard,
    product: Product,
    mode: Mode,
) -> Result<DepartureSet, String> {
    let mut setting = Setting::new();
    if mode == Mode::Strict {
        let text = strict_alone(standard);
        let spec = Spec::parse(&text)
            .map_err(|_| String::from("strict is not offered for this edition"))?;
        setting = Setting::from_spec(Source::CommandLine, &spec);
    }
    let resolved = resolve(&setting, product, DepartureSet::EMPTY)
        .map_err(|r| format!("strict is refused on this product: {}", r.ids()))?;
    let mut out = DepartureSet::EMPTY;
    for id in closure(standard, product) {
        // An older edition's own rows are never "in force" to the
        // resolver (no strict mode exists there), but a statement for
        // that edition must still count them.
        if resolved.is_on(id) || id.departure().kind == Kind::E {
            out.insert(id);
        }
    }
    Ok(out)
}

/// What may be said, in one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// "conforms to": nothing departs, every statement of the standard's
    /// form is answered, and every requirement was answered yes on
    /// evidence.
    Conforms {
        /// How many distinct pieces of evidence that rests on.
        evidence: usize,
    },
    /// "implements ..., with": this many departures in force and this
    /// many requirements open.
    Implements {
        /// Departures, residuals and shortfalls in force.
        departures: usize,
        /// Requirements that are open or rest on code alone.
        open: usize,
        /// Statements of the form that nobody has answered; `None` when
        /// no form is written down for the standard.
        unanswered: Option<usize>,
    },
    /// Nothing may be claimed: the mode cannot be had.
    Unavailable,
}

impl Claim {
    /// The claim the facts and the registry allow.
    pub fn of(facts: &Facts, product: Product, mode: Mode) -> Claim {
        let Ok(on) = in_force(facts.standard, product, mode) else {
            return Claim::Unavailable;
        };
        let (departures, open) = (on.len(), open(facts, mode).len());
        let unanswered = facts.unanswered().map(|ids| ids.len());
        let whole = facts.part.is_none() && unanswered == Some(0);
        if departures == 0 && open == 0 && whole {
            Claim::Conforms {
                evidence: Rests::of(facts, mode).pieces.len(),
            }
        } else {
            Claim::Implements {
                departures,
                open,
                unanswered,
            }
        }
    }

    /// The claim as a sentence. The only place the two verbs are
    /// written.
    fn sentence(self, who: &str, facts: &Facts, mode: Mode) -> String {
        let (standard, part) = (facts.standard, facts.part.as_deref());
        let named = match Documents::of(facts, mode) {
            None => standard.document().to_string(),
            Some(d) if self != Claim::Unavailable && d.implemented.is_empty() => {
                return format!(
                    "{who} makes no claim: nothing asked by {} is answered yes on evidence.",
                    d.not.join(", ")
                );
            }
            Some(_) if self == Claim::Unavailable => title(facts),
            Some(d) => d.implemented.join(", "),
        };
        let what = match part {
            None => named,
            Some(part) => format!("one part of {named} ({part})"),
        };
        match self {
            Claim::Conforms { evidence } => format!(
                "{who} conforms to {what}, on {}.",
                count(evidence, "distinct piece") + " of evidence"
            ),
            Claim::Implements {
                departures,
                open,
                unanswered,
            } => {
                let mut with = Vec::new();
                if departures > 0 {
                    with.push(format!("these departures: the {departures} in force below"));
                }
                if open > 0 {
                    with.push(count(open, "open requirement"));
                }
                match unanswered {
                    Some(n) if part.is_some() => {
                        with.push(format!("{n} of what this part asks not answered"));
                    }
                    Some(0) => {}
                    Some(n) => with.push(format!(
                        "{} of the standard's form not answered",
                        count(n, "statement")
                    )),
                    None => with.push("no list here of all the standard asks".to_string()),
                }
                format!("{who} implements {what}, with {}.", with.join(", and "))
            }
            Claim::Unavailable => format!("{who} makes no claim for {what}."),
        }
    }

    fn short(self, facts: &Facts, mode: Mode) -> String {
        let part = facts.part.as_deref();
        let documents = Documents::of(facts, mode).unwrap_or_default();
        if !documents.not.is_empty() && documents.implemented.is_empty() {
            return "no claim".to_string();
        }
        match self {
            Claim::Conforms { evidence } => {
                format!(
                    "conforms, on {} of evidence",
                    count(evidence, "distinct piece")
                )
            }
            Claim::Implements {
                departures,
                open,
                unanswered,
            } => format!(
                "implements{}{}, with {} and {}",
                match documents.not.as_slice() {
                    [] => String::new(),
                    not => format!(" all but {}", not.join(", ")),
                },
                part.map(|p| format!(
                    " one part ({p}; {} of what it asks not answered)",
                    unanswered.unwrap_or(0)
                ))
                .unwrap_or_default(),
                count(departures, "departure"),
                count(open, "open requirement")
            ),
            Claim::Unavailable => "no claim".to_string(),
        }
    }
}

/// The documents of a family's facts, in one mode.
#[derive(Default)]
struct Documents<'a> {
    /// Those of which at least one requirement that binds is answered yes
    /// on evidence; or one recommendation, where the facts are of a part
    /// that has no requirement of it.
    implemented: Vec<&'a str>,
    /// The others.
    not: Vec<&'a str>,
    /// Those of the others of which every answer that binds is no.
    none: Vec<&'a str>,
}

impl<'a> Documents<'a> {
    /// `None` when the facts name no documents.
    fn of(facts: &'a Facts, mode: Mode) -> Option<Documents<'a>> {
        let open: BTreeSet<&str> = open(facts, mode).iter().map(|(s, _)| &*s.id).collect();
        let met = |document: &str| {
            let told_by = facts.told_by(document);
            facts
                .sections
                .iter()
                .filter(|s| s.document.as_deref() == Some(document) && facts.applies(s, mode))
                .flat_map(|s| &s.statements)
                .any(|s| {
                    Some(s.level) == told_by
                        && s.answer_in(mode) == super::Answer::Yes
                        && !open.contains(&*s.id)
                        && !facts.shown_by(s).is_empty()
                })
        };
        let all = facts.documents();
        if all.is_empty() {
            return None;
        }
        let (implemented, not): (Vec<&str>, Vec<&str>) = all.into_iter().partition(|d| met(d));
        let refused = |document: &&str| {
            let mut answers = facts
                .sections
                .iter()
                .filter(|s| s.document.as_deref() == Some(*document) && facts.applies(s, mode))
                .flat_map(|s| &s.statements)
                .filter(|s| s.level != Level::Information)
                .map(|s| s.answer_in(mode))
                .peekable();
            answers.peek().is_some() && answers.all(|a| a == super::Answer::No)
        };
        let none = not.iter().copied().filter(refused).collect();
        Some(Documents {
            implemented,
            not,
            none,
        })
    }
}

/// What a page is about: every document it has rows of, or the standard.
fn title(facts: &Facts) -> String {
    match facts.documents().as_slice() {
        [] => facts.standard.document().to_string(),
        all => all.join(", "),
    }
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// The most requirements that may rest on one piece of evidence and on
/// nothing else. A test or a run shows a few related things; beyond that
/// it is named for want of anything better, and shows none of them.
pub const ALONE: usize = 8;

/// What the answers in a mode rest on.
struct Rests {
    /// Every distinct piece of evidence for an answer of yes that binds.
    pieces: BTreeSet<String>,
    /// How many requirements each piece carries by itself.
    alone: BTreeMap<String, usize>,
}

impl Rests {
    fn of(facts: &Facts, mode: Mode) -> Rests {
        let mut out = Rests {
            pieces: BTreeSet::new(),
            alone: BTreeMap::new(),
        };
        for s in binding(facts, mode).filter(|s| s.answer_in(mode) == super::Answer::Yes) {
            let mut shown = facts.shown_by(s);
            if s.level == Level::Shall
                && shown.len() == 1
                && let Some(one) = shown.first()
            {
                *out.alone.entry(one.clone()).or_default() += 1;
            }
            out.pieces.append(&mut shown);
        }
        out
    }
}

/// The statements that bind in a mode: those of a part left out do not.
fn binding(facts: &Facts, mode: Mode) -> impl Iterator<Item = &Statement> {
    facts
        .sections
        .iter()
        .filter(move |s| facts.applies(s, mode))
        .flat_map(|s| &s.statements)
}

/// The requirements ("shall") that bind in a mode and are not answered
/// yes on evidence, each with why.
fn open(facts: &Facts, mode: Mode) -> Vec<(&Statement, &'static str)> {
    let rests = Rests::of(facts, mode);
    binding(facts, mode)
        .filter(|s| s.level == Level::Shall)
        .filter_map(|s| {
            let answer = s.answer_in(mode);
            if answer.is_open() {
                return Some((s, answer.word()));
            }
            if answer != super::Answer::Yes {
                return None;
            }
            let shown = facts.shown_by(s);
            match shown.first() {
                None => Some((s, "no test shows it")),
                Some(one) if shown.len() == 1 && rests.alone[one] > ALONE => {
                    Some((s, "rests only on what too many others rest on"))
                }
                Some(_) => None,
            }
        })
        .collect()
}

/// A cell: one line, and no bar that would end it.
fn cell(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

fn row(out: &mut String, cells: &[&str]) {
    let cells: Vec<String> = cells.iter().map(|c| cell(c)).collect();
    let _ = writeln!(out, "| {} |", cells.join(" | "));
}

fn head(out: &mut String, cells: &[&str]) {
    row(out, cells);
    let _ = writeln!(out, "|{}", "---|".repeat(cells.len()));
}

fn clauses(d: &Departure) -> String {
    d.clauses
        .iter()
        .map(|c| match c.strength {
            crate::Strength::Unrated => c.to_string(),
            s => format!("{c} ({})", s.word()),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// What strict does to a row.
fn under_strict(id: Id, strict: &Result<DepartureSet, String>) -> &'static str {
    match (strict, id.departure().kind) {
        (Err(_), _) => "no strict mode",
        (Ok(on), _) if on.contains(id) => "stays",
        (Ok(_), Kind::O) if id.departure().strict_ok => "allowed, and declared",
        (Ok(_), Kind::O | Kind::X) => "refused",
        (Ok(_), _) => "off",
    }
}

const NO_SETTING: &str = "this product does not read the setting yet";

/// The lines that name the documents with rows and nothing met, in each
/// mode there is a claim for: not implemented where every answer is no, not
/// claimed where something is there.
fn not_implemented(out: &mut String, facts: &Facts, strict: bool) {
    let not = |mode| Documents::of(facts, mode).unwrap_or_default();
    let (delivered, under) = (not(Mode::Delivered), not(Mode::Strict));
    let mut lines = |when: &str, d: &Documents| {
        let some = d.not.iter().copied().filter(|n| !d.none.contains(n));
        for (what, which) in [
            ("implemented", d.none.clone()),
            ("claimed", some.collect::<Vec<_>>()),
        ] {
            if !which.is_empty() {
                let _ = writeln!(out, "- **Not {what}{when}:** {}.", which.join(", "));
            }
        }
    };
    if !strict || (&delivered.not, &delivered.none) == (&under.not, &under.none) {
        lines("", &delivered);
    } else {
        lines(", as delivered", &delivered);
        lines(", under strict", &under);
    }
}

/// The registry's rows for a standard, in groups. `strict` is whether
/// the product reads the setting.
fn departures(out: &mut String, standard: Standard, product: Product, strict: bool) {
    let rows = closure(standard, product);
    let on = in_force(standard, product, Mode::Delivered).unwrap_or_default();
    let strict = if strict {
        in_force(standard, product, Mode::Strict)
    } else {
        Err(NO_SETTING.to_string())
    };
    let own = |id: &Id| id.departure().standards().any(|s| s == standard);
    let kinds = |kinds: &[Kind], own_only: Option<bool>| -> Vec<Id> {
        rows.iter()
            .copied()
            .filter(|id| kinds.contains(&id.departure().kind))
            .filter(|id| own_only.is_none_or(|want| own(id) == want))
            .collect()
    };
    let default = |on_by_default: bool, ids: Vec<Id>| -> Vec<Id> {
        ids.into_iter()
            .filter(|&id| on.contains(id) == on_by_default)
            .collect()
    };
    let by_default = [Kind::D, Kind::E, Kind::O, Kind::X];
    let groups = [
        (
            "Departures",
            "On as delivered.",
            default(true, kinds(&by_default, Some(true))),
        ),
        (
            "Departures from the standards it builds on",
            "On as delivered, against a standard this one references.",
            default(true, kinds(&by_default, Some(false))),
        ),
        (
            "Shortfalls",
            "Not deliberate: not built yet, and no setting changes them.",
            kinds(&[Kind::G], None),
        ),
        (
            "Options that depart",
            "Off as delivered: each departs only when its switch is used.",
            default(false, kinds(&[Kind::O], None)),
        ),
        (
            "Modes outside this statement",
            "While one of these runs, nothing here is claimed.",
            default(false, kinds(&[Kind::X], None)),
        ),
        (
            "Recorded choices",
            "The standard leaves these open; they are not departures.",
            kinds(&[Kind::S], None),
        ),
    ];
    for (title, about, ids) in groups {
        if ids.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n### {title}\n\n{about}\n");
        head(
            out,
            &[
                "Departure",
                "Clause",
                "Here",
                "The standard",
                "Reason",
                "Switch",
                "Under strict",
            ],
        );
        for id in ids {
            let d = id.departure();
            let last = if d.kind == Kind::S {
                "no change"
            } else {
                under_strict(id, &strict)
            };
            row(
                out,
                &[
                    &format!("`{id}`"),
                    &clauses(d),
                    d.ours,
                    d.theirs,
                    d.why,
                    d.switch.unwrap_or("none"),
                    last,
                ],
            );
        }
    }
}

fn evidence(facts: &Facts, s: &Statement) -> String {
    let mut parts: Vec<String> = s
        .evidence
        .iter()
        .map(|e| match e {
            Evidence::Test(t) => format!("test `{t}`"),
            Evidence::CiTest { test, step } => format!("test `{test}` (CI step \"{step}\")"),
            Evidence::Ci(t) => format!("CI step \"{t}\""),
            Evidence::Base { krate, test } => format!("test `{test}` (Anyway Base, `{krate}`)"),
            Evidence::Hardware { record, what } => format!("hardware: {what} (`{record}`)"),
            Evidence::Run { record, what } => format!("software run: {what} (`{record}`)"),
            Evidence::Doc(t) => format!("`{t}`"),
            Evidence::Code(t) => format!("code `{t}`"),
        })
        .collect();
    if s.answer == super::Answer::Yes && facts.shown_by(s).is_empty() {
        parts.push("**no test shows it**".to_string());
    }
    parts.join("; ")
}

fn section(out: &mut String, facts: &Facts, s: &Section, strict: bool) {
    let _ = writeln!(out, "\n### {} {}\n", s.clause, s.title);
    if let Some(note) = &s.note {
        let _ = writeln!(out, "{note}\n");
    }
    if let Some(id) = &s.applies_if {
        let binds = |mode| {
            if facts.applies(s, mode) {
                "they bind"
            } else {
                "they do not bind"
            }
        };
        let under = if strict {
            format!(", under strict {}", binds(Mode::Strict))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "These bind only where {id} is answered yes: as delivered {}{under}. They are \
             answered all the same.\n",
            binds(Mode::Delivered),
        );
    }
    head(
        out,
        &[
            "Statement",
            "Feature",
            "Level",
            "As delivered",
            "Under strict",
            "Evidence",
            "Departures and notes",
        ],
    );
    for s in &s.statements {
        let mut notes: Vec<String> = Vec::new();
        if let Some(value) = &s.value {
            notes.push(format!("**{value}**"));
        }
        if !s.departures.is_empty() {
            notes.push(
                s.departures
                    .iter()
                    .map(|id| format!("`{id}`"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        notes.extend(s.note.clone());
        row(
            out,
            &[
                &s.id,
                &s.feature,
                s.level.word(),
                s.answer.word(),
                if strict { s.strict.word() } else { "-" },
                &evidence(facts, s),
                &notes.join(". "),
            ],
        );
    }
}

/// The first line of every generated file: how a stale one is known.
pub(super) const MARK: &str = "<!-- Generated by `anyway-conformance statement`";

fn mark(out: &mut String, from: &str) {
    let _ = writeln!(
        out,
        "{MARK} from {from} and the departure registry. Do not edit: change the facts \
         and generate it again. -->\n<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->\n\
         <!-- Copyright (C) 2026 Chase Fiore -->\n"
    );
}

/// One standard's statement. It says nothing of when CI evidence runs:
/// that is known with the workflows, which [`super::Job`] reads.
pub fn render(product: &ProductFacts, facts: &Facts) -> String {
    render_for(product, facts, 0)
}

/// [`render`], where `when_ready` of the CI steps named are in jobs that
/// run for a pull request only once it is ready to merge.
pub(super) fn render_for(product: &ProductFacts, facts: &Facts, when_ready: usize) -> String {
    let who = product.name.as_str();
    let std = facts.standard;
    let mut out = String::new();
    mark(&mut out, &format!("`{}.toml`", std.key()));
    let _ = writeln!(out, "# {who}: statement for {}\n", title(facts));
    let _ = writeln!(
        out,
        "Self-assessed: no outside body has tested or certified it. Clause numbers and \
         statement numbers are the standard's; the words are ours. The form follows {}.\n",
        facts.form
    );
    let _ = writeln!(out, "## The claim\n");
    let _ = writeln!(
        out,
        "- **As delivered:** {}",
        Claim::of(facts, product.product, Mode::Delivered).sentence(who, facts, Mode::Delivered)
    );
    let strict = product
        .setting
        .as_deref()
        .ok_or_else(|| NO_SETTING.to_string())
        .and_then(|setting| in_force(std, product.product, Mode::Strict).map(|_| setting));
    match &strict {
        Ok(setting) => {
            let _ = writeln!(
                out,
                "- **Under `{setting} {}{}`:** {}",
                strict_alone(std),
                facts
                    .strict_with
                    .as_ref()
                    .map(|flags| format!(" {flags}"))
                    .unwrap_or_default(),
                Claim::of(facts, product.product, Mode::Strict).sentence(who, facts, Mode::Strict)
            );
        }
        Err(why) => {
            let _ = writeln!(out, "- **Under strict:** no claim: {why}.");
        }
    }
    let strict = strict.is_ok();
    not_implemented(&mut out, facts, strict);
    for o in &facts.optional {
        let claimed = |mode| {
            facts
                .statement(&o.statement)
                .is_some_and(|s| s.answer_in(mode) == super::Answer::Yes)
        };
        let words = match (claimed(Mode::Delivered), claimed(Mode::Strict) && strict) {
            (true, true) => continue,
            (true, false) if !strict => continue,
            (false, false) => "Not claimed",
            (false, true) => "Claimed only under strict",
            (true, false) => "Not claimed under strict",
        };
        let _ = writeln!(
            out,
            "- **{words}:** {}. Statement {} is not answered yes.",
            o.name, o.statement
        );
    }
    let mut answers: Vec<(&str, usize)> = Vec::new();
    for s in facts.statements() {
        let word = match s.answer {
            super::Answer::Information => "information only",
            a => a.word(),
        };
        match answers.iter_mut().find(|(w, _)| *w == word) {
            Some((_, n)) => *n += 1,
            None => answers.push((word, 1)),
        }
    }
    answers.sort();
    let answers: Vec<String> = answers.iter().map(|(w, n)| format!("{n} {w}")).collect();
    let _ = writeln!(
        out,
        "- **Answers, as delivered:** {} in all: {}.",
        facts.statements().count(),
        answers.join(", ")
    );
    let rests = Rests::of(facts, Mode::Delivered);
    let _ = writeln!(
        out,
        "- **Evidence, as delivered:** {} (tests, CI steps, records). The most \
         requirements that rest on one alone: {}; over {ALONE} would leave them open.",
        count(rests.pieces.len(), "distinct piece"),
        rests.alone.values().max().unwrap_or(&0)
    );
    if when_ready > 0 {
        let _ = writeln!(
            out,
            "- **When the evidence runs:** {when_ready} of the CI steps named here {} in a job \
             that runs for a pull request only once it is ready to merge: not for a draft, and \
             not for one of dependabot's. So a change merged from one of dependabot's own pull \
             requests was not tested by {} before the merge, only by a later run. Outside pull \
             requests the job runs whenever its workflow does; when that is, is not read here.",
            if when_ready == 1 { "is" } else { "are" },
            if when_ready == 1 { "it" } else { "them" }
        );
    }
    if let Some(missing) = facts.unanswered().filter(|m| !m.is_empty()) {
        let _ = writeln!(out, "- **Not answered here:** {}.", missing.join(", "));
    }
    let _ = writeln!(out, "- **Checked for:** {}", product.version);
    for line in &facts.scope {
        let _ = writeln!(out, "- {}", line.trim());
    }

    let _ = writeln!(out, "\n## Departures, shortfalls and choices");
    departures(&mut out, std, product.product, strict);

    if !facts.untied.is_empty() {
        let _ = writeln!(out, "\nThe form has no statement for:\n");
        for (id, why) in &facts.untied {
            let _ = writeln!(out, "- `{id}`: {}", cell(why));
        }
    }

    let _ = writeln!(out, "\n## Open requirements\n");
    let mut any = false;
    for mode in [Mode::Delivered, Mode::Strict] {
        let open = open(facts, mode);
        if open.is_empty() || (mode == Mode::Strict && !strict) {
            continue;
        }
        any = true;
        let list: Vec<String> = open
            .iter()
            .map(|(s, why)| format!("{} ({})", s.id, why.to_lowercase()))
            .collect();
        let _ = writeln!(
            out,
            "- Requirements that bind {} and are not answered yes on evidence: {}.",
            mode.words(),
            list.join(", ")
        );
    }
    if !any {
        let _ = writeln!(out, "None.");
    }

    if !facts.identification.is_empty() {
        let _ = writeln!(out, "\n## Identification\n");
        head(&mut out, &["Item", "Answer"]);
        for (item, answer) in &facts.identification {
            row(&mut out, &[item, answer]);
        }
    }
    let _ = writeln!(out, "\n## Statements");
    for s in &facts.sections {
        section(&mut out, facts, s, strict);
    }
    out
}

/// The product's page: a line for each standard, and the known
/// departures of each one that has no statement yet.
pub fn render_index(product: &ProductFacts, facts: &[Facts]) -> String {
    let mut out = String::new();
    mark(&mut out, "`product.toml`");
    index(&mut out, product, facts);
    out
}

/// The same page for a product whose facts are not at hand: no claim,
/// and what the registry knows.
pub fn registry_only(product: Product) -> String {
    let mut out = String::new();
    mark(&mut out, "no facts");
    let nameless = ProductFacts {
        product,
        name: product.name().to_string(),
        version: "the registry only".to_string(),
        setting: None,
        flags: None,
        leaves_out_unstated: false,
    };
    index(&mut out, &nameless, &[]);
    out
}

fn index(out: &mut String, about: &ProductFacts, facts: &[Facts]) {
    let (who, version, product) = (&about.name, &about.version, about.product);
    let strict = about.setting.is_some();
    let _ = writeln!(out, "# {who}: standards\n");
    let rest = if about.leaves_out_unstated {
        "nothing is claimed for it. The departures known for it are in Anyway Base's \
         registry (docs/design/conformance.md there), and are not listed here."
    } else {
        "nothing is claimed for it, and a short list of departures there is not a sign \
         that it is met."
    };
    let _ = writeln!(
        out,
        "Self-assessed, for {version}. A standard without a statement has not been gone \
         through row by row: {rest}\n"
    );
    head(
        out,
        &["Standard", "As delivered", "Under strict", "Statement"],
    );
    let of = |s: Standard| facts.iter().find(|f| f.standard == s);
    // A standard is on the page when it has a statement or a row of its
    // own (a row against one it references is told there).
    let listed: Vec<Standard> = Standard::ALL
        .into_iter()
        .filter(|&s| {
            of(s).is_some()
                || closure(s, product)
                    .iter()
                    .any(|id| id.departure().standards().any(|c| c == s))
        })
        .collect();
    for &s in &listed {
        match of(s) {
            Some(f) => row(
                out,
                &[
                    &title(f),
                    &Claim::of(f, product, Mode::Delivered).short(f, Mode::Delivered),
                    &if strict {
                        Claim::of(f, product, Mode::Strict)
                    } else {
                        Claim::Unavailable
                    }
                    .short(f, Mode::Strict),
                    &format!("[{0}.md]({0}.md)", s.key()),
                ],
            ),
            None => row(out, &[s.document(), "no claim", "no claim", "none yet"]),
        }
    }
    if about.leaves_out_unstated {
        return;
    }
    for &s in listed.iter().filter(|&&s| of(s).is_none()) {
        let _ = writeln!(out, "\n## {}\n\nNo claim. Known so far:", s.document());
        departures(out, s, product, strict);
    }
}
