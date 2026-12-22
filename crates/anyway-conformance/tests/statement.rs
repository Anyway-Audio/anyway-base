// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The statement generator: what it may claim, what it refuses, and that
//! a stale statement is caught.
#![cfg(feature = "statement")]

use std::fs;
use std::path::{Path, PathBuf};

use anyway_conformance::statement::{Claim, Facts, Job, Mode, registry_only};
use anyway_conformance::{DEPARTURES, Kind, Product, Standard, Status};

fn here(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// A directory of this test's own, removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    /// With a copy of the example's facts and a small source tree.
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("anyway-conformance-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["facts", "src", ".github/workflows"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for file in ["product.toml", "st2059-2.toml"] {
            fs::copy(
                here("tests/statement/facts").join(file),
                dir.join("facts").join(file),
            )
            .unwrap();
        }
        fs::write(dir.join("src/lib.rs"), "fn the_example_test() {}\n").unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "      - name: The step\n",
        )
        .unwrap();
        Scratch(dir)
    }

    fn job(&self) -> Job {
        Job {
            facts: self.0.join("facts"),
            out: self.0.join("out"),
            source: self.0.clone(),
        }
    }

    fn edit(&self, file: &str, from: &str, to: &str) {
        let path = self.0.join(file);
        let text = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        assert!(text.contains(from), "{file} has no {from:?}");
        fs::write(path, text.replacen(from, to, 1)).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn aes67(product: Product, body: &str) -> (Facts, Vec<String>) {
    of("aes67", product, body)
}

fn of(standard: &str, product: Product, body: &str) -> (Facts, Vec<String>) {
    let text = format!(
        "standard = \"{standard}\"\nform = \"x\"\n[[section]]\nclause = \"1\"\ntitle = \"t\"\n{body}"
    );
    let facts = Facts::parse("t.toml", &text).unwrap();
    let problems = facts.problems(product);
    (facts, problems)
}

fn statement(rest: &str) -> String {
    format!("[[section.statement]]\nid = \"a\"\nlevel = \"shall\"\nfeature = \"f\"\n{rest}\n")
}

/// The whole output, as committed: a change to it is seen in review.
#[test]
fn the_example_reads_as_committed() {
    let s = Scratch::new("golden");
    let files = s.job().files().unwrap();
    for (name, body) in &files {
        let path = here("tests/statement/expected").join(name);
        if std::env::var_os("UPDATE_EXPECTED").is_some() {
            fs::write(&path, body).unwrap();
        }
        let want = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        assert_eq!(*body, want, "{name}: run with UPDATE_EXPECTED=1 if meant");
    }
}

#[test]
fn a_stale_statement_fails_the_check() {
    let s = Scratch::new("stale");
    let job = s.job();
    let missing = job.check().unwrap_err();
    assert!(missing.contains("st2059-2.md: missing"), "{missing}");
    job.write().unwrap();
    job.check().unwrap();
    // The same on a checkout with CRLF line ends.
    let path = s.0.join("out/st2059-2.md");
    let body = fs::read_to_string(&path).unwrap();
    fs::write(&path, body.replace('\n', "\r\n")).unwrap();
    job.check().unwrap();
    // A fact changed and the statement not made again.
    s.edit("facts/st2059-2.toml", "Marks its packets", "Marks them");
    let stale = job.check().unwrap_err();
    assert!(
        stale.contains("stale") && stale.contains("Marks them"),
        "{stale}"
    );
    job.write().unwrap();
    job.check().unwrap();
    // The statement edited by hand.
    s.edit("out/st2059-2.md", "implements", "conforms to");
    assert!(job.check().unwrap_err().contains("st2059-2.md"));
    job.write().unwrap();
    // The facts removed, the statement left.
    fs::remove_file(s.0.join("facts/st2059-2.toml")).unwrap();
    assert!(job.check().unwrap_err().contains("its facts are gone"));
    // A file written by a person is not touched.
    fs::write(s.0.join("out/notes.md"), "mine\n").unwrap();
    job.write().unwrap();
    job.check().unwrap();
    assert!(!path.exists() && s.0.join("out/notes.md").exists());
}

#[test]
fn evidence_that_is_gone_fails_the_check() {
    let s = Scratch::new("evidence");
    s.job().write().unwrap();
    s.edit("src/lib.rs", "the_example_test", "renamed");
    let why = s.job().check().unwrap_err();
    assert!(
        why.contains("6.12-1: no function `the_example_test`"),
        "{why}"
    );
    s.edit("src/lib.rs", "renamed", "the_example_test");
    for (evidence, fails) in [
        ("ci:The step", false),
        ("ci:Another step", true),
        ("doc:src/lib.rs", false),
        ("doc:src/none.rs", true),
        ("hardware:one hour on the bench", false),
    ] {
        let s = Scratch::new("kinds");
        s.edit("facts/st2059-2.toml", "test:the_example_test", evidence);
        assert_eq!(s.job().files().is_err(), fails, "{evidence}");
    }
}

/// The registry's own word is not evidence: with no facts there is no
/// claim, for any product and any standard.
#[test]
fn no_facts_no_claim() {
    for p in Product::ALL {
        let page = registry_only(p);
        assert!(
            !page.contains("conforms") && !page.contains("implements"),
            "{p}"
        );
        for d in DEPARTURES.iter().filter(|d| d.status == Status::Live) {
            assert_eq!(
                page.contains(&format!("| `{}` |", d.id)),
                d.applies_to(p),
                "{p} {}",
                d.id
            );
        }
    }
    let (facts, problems) = aes67(Product::Control, "");
    assert!(problems[0].contains("nothing to claim"), "{problems:?}");
    assert_ne!(
        Claim::of(&facts, Product::Control, Mode::Delivered),
        Claim::Conforms
    );
}

/// A product that does not read the setting says nothing about strict.
#[test]
fn no_setting_nothing_for_strict() {
    let s = Scratch::new("setting");
    s.edit("facts/product.toml", "setting = \"--conformance\"", "");
    let files = s.job().files().unwrap();
    let body = &files["st2059-2.md"];
    assert!(body.contains("no claim: this product does not read the setting yet"));
    assert!(!body.contains("=strict"), "{body}");
    assert!(files["README.md"].contains("open requirements | no claim |"));
}

/// "Conforms" needs no departure, residual or shortfall, and every
/// requirement answered yes on evidence. Control has no row against ST
/// 2022-7, so only the answers decide there.
#[test]
fn conforms_only_when_nothing_is_left() {
    let claim = |standard, product, body: &str, mode| {
        Claim::of(&of(standard, product, &statement(body)).0, product, mode)
    };
    let yes = "answer = \"yes\"\nevidence = [\"test:t\"]";
    let control = |body| claim("st2022-7", Product::Control, body, Mode::Delivered);
    assert_eq!(control(yes), Claim::Conforms);
    for open in [
        "answer = \"yes\"\nevidence = [\"code:c\"]",
        "answer = \"yes\"",
        "answer = \"no\"",
        "answer = \"partial\"",
        "answer = \"unverified\"",
    ] {
        assert_eq!(
            control(open),
            Claim::Implements {
                departures: 0,
                open: 1
            },
            "{open}"
        );
    }
    // Every product and standard with a row in force, against the
    // registry read directly: a default departure or a shortfall is
    // enough to lose the word, in either mode for a residual one.
    for p in Product::ALL {
        for s in Standard::ALL {
            let has = |kinds: &[Kind], residual: bool| {
                DEPARTURES.iter().any(|d| {
                    d.status == Status::Live
                        && d.applies_to(p)
                        && kinds.contains(&d.kind)
                        && d.standards().any(|c| c == s)
                        && (!residual || d.switch.is_none() || d.kind == Kind::G)
                })
            };
            let at = |mode| claim(s.key(), p, yes, mode);
            if has(&[Kind::D, Kind::G], false) {
                assert_ne!(at(Mode::Delivered), Claim::Conforms, "{p} {s}");
            }
            if has(&[Kind::D, Kind::G], true) {
                assert_ne!(at(Mode::Strict), Claim::Conforms, "{p} {s} strict");
            }
            if has(&[Kind::E], false) {
                assert_ne!(at(Mode::Delivered), Claim::Conforms, "{p} {s} older");
            }
        }
    }
}

#[test]
fn facts_that_contradict_the_registry_are_refused() {
    let named = |rest: &str, product| aes67(product, &statement(rest)).1.join("\n");
    for (rest, want) in [
        (
            "answer = \"yes\"\nevidence = [\"test:t\"]\ndepartures = [\"aes67.priority1\"]",
            "a: the answer as delivered is yes, but aes67.priority1 is in force",
        ),
        (
            "answer = \"no\"\nstrict = \"yes\"\nevidence = [\"test:t\"]\ndepartures = [\"aes67.rtcp\"]",
            "a: the answer under strict is yes, but aes67.rtcp is in force",
        ),
        (
            "answer = \"no\"\ndepartures = [\"aes67.priority1\"]",
            "strict turns its departures off",
        ),
        ("answer = \"no\"", "needs a departure or a note"),
        ("answer = \"yes\"", "a yes needs evidence"),
        (
            "answer = \"no\"\ndepartures = [\"aes67.master-ranges\"]",
            "aes67.master-ranges was retired",
        ),
        (
            "answer = \"no\"\ndepartures = [\"aes70.no-listener\"]",
            "aes70.no-listener is not a departure of stream",
        ),
        (
            "answer = \"yes\"\nevidence = [\"test:t\"]",
            "no statement names the departure aes67.priority1",
        ),
    ] {
        let got = named(rest, Product::Stream);
        assert!(got.contains(want), "{rest}: {got}");
    }
    let untied = |id: &str, body: &str| {
        let body = format!("{body}\n[[untied]]\ndeparture = \"{id}\"\nwhy = \"w\"\n");
        aes67(Product::Stream, &body).1.join("\n")
    };
    let rest = statement("answer = \"no\"\ndepartures = [\"aes67.rtcp\"]");
    let missing = "no statement names the departure aes67.gmid-eui64";
    assert!(untied("aes67.rtcp", "").contains(missing));
    assert!(!untied("aes67.gmid-eui64", "").contains(missing));
    assert!(untied("aes67.rtcp", &rest).contains("a statement names aes67.rtcp too"));
    let twice = statement("answer = \"n/a\"").repeat(2);
    assert!(
        aes67(Product::Stream, &twice)
            .1
            .join("\n")
            .contains("a: given twice")
    );
}

/// A misspelt key or word is refused, not read as nothing.
#[test]
fn a_misspelling_is_refused() {
    for (from, to, want) in [
        ("departures =", "departure =", "unknown key `departure`"),
        ("answer = \"no\"", "answer = \"nope\"", "no answer `nope`"),
        ("level = \"shall\"", "level = \"must\"", "no level `must`"),
        ("sm-tlv-off", "sm-tlv", "no departure `st2059-2.sm-tlv`"),
        ("test:the", "tests:the", "has no known kind"),
        ("st2059-2\"", "st2059\"", "no standard with the key"),
    ] {
        let s = Scratch::new("spelling");
        s.edit("facts/st2059-2.toml", from, to);
        let why = s.job().files().unwrap_err();
        assert!(why.contains(want), "{to}: {why}");
    }
}

/// The tool, as CI runs it.
#[test]
fn the_tools_exit_status_says_stale() {
    let s = Scratch::new("tool");
    let run = |check: bool| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_anyway-conformance"));
        c.current_dir(&s.0)
            .args(["statement", "--facts", "facts", "--out", "out"]);
        if check {
            c.arg("--check");
        }
        c.output().unwrap().status.code()
    };
    assert_eq!(run(true), Some(1));
    assert_eq!(run(false), Some(0));
    assert_eq!(run(true), Some(0));
    s.edit("out/README.md", "Example Clock", "Another");
    assert_eq!(run(true), Some(1));
}
