// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The statement generator: what it may claim, what it refuses, and that
//! a stale statement is caught.
#![cfg(feature = "statement")]

use std::fs;
use std::path::{Path, PathBuf};

use anyway_conformance::statement::forms::{NotApplicable, form};
use anyway_conformance::statement::{Claim, Facts, Job, Level, Mode, registry_only};
use anyway_conformance::{DEPARTURES, Product, Standard};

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
        fs::write(
            dir.join("src/lib.rs"),
            "#[test]\nfn the_example_test() {}\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/wire.rs"),
            "#[test]\n#[ignore = \"slow, \\\n  very\"]\nfn slow_one() {}\n// #[test]\nfn helper() {}\n",
        )
        .unwrap();
        fs::write(dir.join("runs.md"), "# Runs\n\n## The bench, 2026\n").unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "      - name: The step\n        run: |\n          cargo test --test wire -- --ignored\n\
             \x20     - name: Another file\n        run: cargo test --test other -- --ignored\n\
             \x20     - name: Not ignored\n        run: cargo test --test wire -- --nocapture\n\
             \x20     - name: Filtered\n        run: cargo test --test wire -- --ignored fast\n\
             \x20     - name: By script\n        run: runs.sh\n",
        )
        .unwrap();
        fs::write(
            dir.join("runs.sh"),
            "cargo test --test wire \\\n  -- --ignored slow\n",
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
        why.contains("6.12-1: no #[test] `the_example_test`"),
        "{why}"
    );
    s.edit("src/lib.rs", "renamed", "the_example_test");
    for (evidence, fails) in [
        // A test: one that runs, not a name, a comment or an ignored one.
        ("test:lib::the_example_test", false),
        ("test:helper", true),
        ("test:slow_one", true),
        // An ignored test: by the step that runs it.
        ("ci-test:slow_one in The step", false),
        ("ci-test:slow_one in By script", false),
        ("ci-test:slow_one in Another file", true),
        ("ci-test:slow_one in Not ignored", true),
        ("ci-test:slow_one in Filtered", true),
        ("ci-test:slow_one in No step", true),
        ("ci-test:none in The step", true),
        ("ci:The step", false),
        ("ci:No step", true),
        // A record: the document and the heading are there.
        ("hardware:runs.md#the-bench-2026 one hour", false),
        ("hardware:runs.md#another one hour", true),
        ("hardware:none.md#the-bench-2026 one hour", true),
        ("hardware:trust me", true),
        // Anyway Base's own tests, beside this crate.
        (
            "base:anyway-stream-proto skips_csrc_extension_and_padding",
            false,
        ),
        ("base:anyway-stream-proto no_such_test", true),
        ("base:no-such-crate skips_csrc_extension_and_padding", true),
        ("base:../anyway-dns x", true),
        ("base:trust me", true),
        ("doc:src/lib.rs", false),
        ("doc:src/none.rs", true),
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
        for d in DEPARTURES {
            assert_eq!(
                page.contains(&format!("| `{}` |", d.id)),
                d.is_live(p),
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

/// Facts that answer every statement of AES67's form with a yes on a
/// test, but for `change`, which may alter a statement or leave it out.
fn whole_form(change: impl Fn(&str, Level) -> Option<String>) -> String {
    form(Standard::Aes67)
        .unwrap()
        .iter()
        .filter_map(|(id, level, _)| {
            let answer = change(id, *level)?;
            Some(format!(
                "[[section.statement]]\nid = \"{id}\"\nlevel = \"{}\"\nfeature = \"f\"\n{answer}\n",
                level.word()
            ))
        })
        .collect()
}

fn yes(_: &str, level: Level) -> Option<String> {
    Some(match level {
        Level::Information => "value = \"v\"".into(),
        _ => "answer = \"yes\"\nevidence = [\"test:t\"]".into(),
    })
}

/// "Conforms" needs no departure, residual or shortfall, every statement
/// of the standard's form, and every requirement answered yes on
/// evidence. Control has no row against AES67, so only the answers decide
/// there.
#[test]
fn conforms_only_when_nothing_is_left() {
    let claim = |body: &str| {
        let (facts, problems) = aes67(Product::Control, body);
        (
            Claim::of(&facts, Product::Control, Mode::Delivered),
            problems,
        )
    };
    let (whole, problems) = claim(&whole_form(yes));
    assert_eq!((whole, problems), (Claim::Conforms, vec![]));
    // Each statement of the form left out, by itself.
    for (left_out, ..) in form(Standard::Aes67).unwrap() {
        let (claim, _) = claim(&whole_form(
            |id, l| if id == *left_out { None } else { yes(id, l) },
        ));
        assert!(
            matches!(
                claim,
                Claim::Implements {
                    unanswered: Some(1),
                    ..
                }
            ),
            "{left_out}: {claim:?}"
        );
    }
    // Each requirement open, or on code alone, by itself.
    for (id_, level, _) in form(Standard::Aes67).unwrap() {
        if *level != Level::Shall {
            continue;
        }
        for open in [
            "answer = \"yes\"\nevidence = [\"code:c\"]",
            "answer = \"no\"\nnote = \"n\"",
            "answer = \"partial\"\nnote = \"n\"",
            "answer = \"unverified\"\nnote = \"n\"",
        ] {
            let (claim, _) = claim(&whole_form(|id, l| {
                if id == *id_ {
                    Some(open.into())
                } else {
                    yes(id, l)
                }
            }));
            assert!(
                matches!(claim, Claim::Implements { open: 1, .. }),
                "{id_} {open}: {claim:?}"
            );
        }
    }
}

/// The review of #9: one n/a and one invented record got "conforms" for
/// 26 of the pairs of a product and a standard. Whatever a facts file
/// says, no standard without its form written down gets the word, and a
/// product with a row in force does not either.
#[test]
fn a_few_lines_of_facts_never_conform() {
    let body = "[[section.statement]]\nid = \"4.3-1\"\nlevel = \"may\"\nfeature = \"f\"\n\
                answer = \"n/a\"\nnote = \"n\"\n\
                [[section.statement]]\nid = \"4.0-1\"\nlevel = \"shall\"\nfeature = \"f\"\n\
                answer = \"yes\"\nevidence = [\"hardware:trust#me it works\"]\n";
    for p in Product::ALL {
        for s in Standard::ALL {
            for body in [body, &whole_form(yes)] {
                let (facts, _) = of(s.key(), p, body);
                for mode in [Mode::Delivered, Mode::Strict] {
                    let conforms = Claim::of(&facts, p, mode) == Claim::Conforms;
                    // The whole form for AES67, by the two products that
                    // have no row against it or PTP.
                    let may = s == Standard::Aes67 && p == Product::Control && body.len() > 1_000;
                    assert_eq!(conforms, may, "{p} {s} {mode:?}");
                }
            }
        }
    }
    let s = Scratch::new("trust-me");
    fs::write(
        s.0.join("facts/aes67.toml"),
        format!(
            "standard = \"aes67\"\nform = \"x\"\n[[section]]\nclause = \"1\"\ntitle = \"t\"\n{body}"
        ),
    )
    .unwrap();
    assert!(s.job().files().unwrap_err().contains("no record `trust`"));
}

/// Numbers, levels and n/a are the form's, not the facts'.
#[test]
fn facts_that_differ_from_the_form_are_refused() {
    let asked = form(Standard::Aes67).unwrap();
    let mut ids: Vec<_> = asked.iter().map(|(id, ..)| id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), asked.len(), "a number twice");
    let problem = |id: &str, level: &str, answer: &str| {
        let body = format!(
            "[[section.statement]]\nid = \"{id}\"\nlevel = \"{level}\"\nfeature = \"f\"\n{answer}\n"
        );
        aes67(Product::Control, &body).1.join("\n")
    };
    let na = "answer = \"n/a\"\nnote = \"n\"";
    assert!(problem("4.0-9", "shall", na).contains("the form has no such statement"));
    assert!(problem("4.0-2", "should", na).contains("the form's level is shall"));
    assert!(problem("4.0-1", "shall", na).contains("does not take n/a"));
    assert!(problem("4.0-2", "shall", "answer = \"n/a\"").contains("n/a needs a note"));
    assert_eq!(problem("4.0-2", "shall", na), "");
    assert_eq!(problem("10.1.1-1", "shall", na), "", "excused");
    assert!(
        asked
            .iter()
            .any(|(id, _, na)| *id == "4.0-1" && *na == NotApplicable::No)
    );
}

/// A part left out is said in the claim, or the facts are refused.
#[test]
fn an_optional_part_not_claimed_is_said() {
    let s = Scratch::new("optional");
    let body = &s.job().files().unwrap()["st2059-2.md"];
    assert!(
        body.contains("- **Claimed only under strict:** the extra part. Statement 6.12-1 is"),
        "{body}"
    );
    s.edit(
        "facts/st2059-2.toml",
        "[[optional]]\nstatement = \"6.12-1\"\nname = \"the extra part\"\n",
        "",
    );
    let why = s.job().files().unwrap_err();
    assert!(why.contains("leaving it out would not be said"), "{why}");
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
    let twice = statement("answer = \"n/a\"\nnote = \"n\"").repeat(2);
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
