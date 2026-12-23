// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The statement generator: what it may claim, what it refuses, and that
//! a stale statement is caught.
#![cfg(feature = "statement")]

use std::fs;
use std::path::{Path, PathBuf};

use anyway_conformance::statement::forms::{NotApplicable, form};
use anyway_conformance::statement::{
    Claim, Facts, Job, Level, Mode, printed_lines, printed_settings, registry_only,
};
use anyway_conformance::{DEPARTURES, Product, Standard};

fn here(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// What a step says that runs the example's ignored test.
const RUNS: &str = "run: cargo test -p example --features hooks --test wire -- --ignored";

/// A directory of this test's own, removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    /// With a copy of the example's facts and a small source tree.
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("anyway-conformance-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["facts", "src", "tests", "other", ".github/workflows"] {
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
            dir.join("tests/wire.rs"),
            "#[test]\n#[ignore = \"slow, \\\n  very\"]\nfn slow_one() {}\n// #[test]\nfn helper() {}\n",
        )
        .unwrap();
        fs::write(dir.join("runs.md"), "# Runs\n\n## The bench, 2026\n").unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"example\"\n[features]\nhooks = []\nmore = []\n\
             [[test]]\nname = \"wire\"\nrequired-features = [\"hooks\"]\n",
        )
        .unwrap();
        fs::write(
            dir.join("other/Cargo.toml"),
            "[package]\nname = \"other\"\n",
        )
        .unwrap();
        let scratch = Scratch(dir);
        scratch.workflow("", RUNS);
        scratch
    }

    fn file(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    /// A workflow of one job, with `job` among its keys, and one step
    /// named `The step`, of these lines.
    fn workflow(&self, job: &str, step: &str) {
        let step: String = step.lines().map(|l| format!("        {l}\n")).collect();
        fs::write(
            self.0.join(".github/workflows/ci.yml"),
            format!(
                "name: CI\non: [push]\njobs:\n  build:\n{job}    runs-on: x\n    steps:\n      \
                 # A comment\n      - uses: a/checkout@1\n      - name: The step\n{step}"
            ),
        )
        .unwrap();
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
        // An ignored test: by the step that runs it (more below).
        ("ci-test:slow_one in The step", false),
        ("ci-test:slow_one in No step", true),
        ("ci-test:none in The step", true),
        ("ci:The step", false),
        ("ci:No step", true),
        // A record: the document and the heading are there.
        ("hardware:runs.md#the-bench-2026 one hour", false),
        ("hardware:runs.md#another one hour", true),
        ("hardware:none.md#the-bench-2026 one hour", true),
        ("hardware:trust me", true),
        ("run:runs.md#the-bench-2026 a test tool", false),
        ("run:runs.md#another a test tool", true),
        ("run:trust me", true),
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

/// The one condition a job may have and its steps still count: "not for
/// a draft pull request, nor for one of dependabot's", word for word.
const READY: &str = "${{ github.event_name != 'pull_request' || \
                     (!github.event.pull_request.draft && \
                     github.event.pull_request.user.login != 'dependabot[bot]') }}";

#[test]
fn a_job_for_ready_pull_requests_counts_and_the_statement_says_so() {
    let s = Scratch::new("ready");
    s.edit(
        "facts/st2059-2.toml",
        "test:the_example_test",
        "ci-test:slow_one in The step",
    );
    let says = "- **When the evidence runs:** 1 of the CI steps named here is in a job that \
                runs for a pull request only once it is ready to merge: not for a draft, and \
                not for one of dependabot's. So a change merged from one of dependabot's own \
                pull requests was not tested by it before the merge, only by a later run. \
                Outside pull requests the job runs whenever its workflow does; when that is, \
                is not read here.\n";
    s.workflow("", RUNS);
    let plain = s.job().files().unwrap();
    assert!(!plain["st2059-2.md"].contains("When the evidence runs"));
    s.workflow(&format!("    if: {READY}\n"), RUNS);
    let ready = s.job().files().unwrap();
    assert!(
        ready["st2059-2.md"].contains(says),
        "{}",
        ready["st2059-2.md"]
    );
    // What `on:` would say is not made up.
    assert!(!ready["st2059-2.md"].contains("on a schedule"));
    // A step that is no Rust test: the same.
    s.edit(
        "facts/st2059-2.toml",
        "ci-test:slow_one in The step",
        "ci:The step",
    );
    assert!(s.job().files().unwrap()["st2059-2.md"].contains(says));
}

/// Any other condition on a job goes on failing, however like it.
#[test]
fn no_other_job_condition_counts() {
    let s = Scratch::new("not-ready");
    s.edit(
        "facts/st2059-2.toml",
        "test:the_example_test",
        "ci-test:slow_one in The step",
    );
    let login = "github.event.pull_request.user.login != 'dependabot[bot]'";
    let draft = "!github.event.pull_request.draft";
    for other in [
        format!("${{{{ github.event_name != 'pull_request' || {draft} }}}}"),
        format!("${{{{ github.event_name != 'pull_request' || ({draft} || {login}) }}}}"),
        format!("${{{{ github.event_name == 'pull_request' && {draft} && {login} }}}}"),
        format!(
            "${{{{ github.event_name == 'workflow_dispatch' || (github.event_name == \
             'pull_request' && {draft} && {login}) }}}}"
        ),
        format!("${{{{ github.event_name != 'pull_request' || ({draft} && {login}) && false }}}}"),
        READY.replace("!github", "github"),
        READY.replace("${{ ", "${{").replace(" }}", "}}"),
        READY
            .trim_start_matches("${{ ")
            .trim_end_matches(" }}")
            .to_owned(),
        format!("\"{READY}\""),
        format!("{READY} && false"),
        READY.to_uppercase(),
    ] {
        s.workflow(&format!("    if: {other}\n"), RUNS);
        let why = s.job().files().expect_err(&other);
        assert!(why.contains("is in a job that has the condition"), "{why}");
    }
    // On a step it is not known either: a step has its job's condition.
    s.workflow("", &format!("if: {READY}\n{RUNS}"));
    assert!(s.job().files().is_err());
    // And it does not make up for another reason to refuse.
    s.workflow(
        &format!("    if: {READY}\n    continue-on-error: true\n"),
        RUNS,
    );
    assert!(s.job().files().is_err());
}

/// A job counts only with keys that cannot keep it from running: any
/// other is refused, as nothing here can judge it.
#[test]
fn a_job_counts_only_with_keys_that_cannot_stop_it() {
    let s = Scratch::new("job-keys");
    s.edit(
        "facts/st2059-2.toml",
        "test:the_example_test",
        "ci-test:slow_one in The step",
    );
    let fails = |job: &str| {
        let job: String = job.lines().map(|l| format!("    {l}\n")).collect();
        s.workflow(&job, RUNS);
        s.job().files().err()
    };
    for taken in [
        "name: The job",
        "\"name\": The job",
        "permissions:\n  contents: read",
        "timeout-minutes: 30",
        "env:\n  A: \"1\"",
        "container: fedora:45@sha256:ab",
        "container:\n  image: fedora:45\n  options: --cap-add=SYS_NICE",
        "defaults:\n  run:\n    shell: bash",
        "strategy:\n  fail-fast: false\n  matrix:\n    target: [a, b]",
        "strategy:\n  matrix:\n    target: [a]\n    os: [x, y]",
        "continue-on-error: false",
        "if: ${{ !cancelled() }}",
    ] {
        assert_eq!(fails(taken), None, "{taken}");
    }
    for refused in [
        // The reviewer's.
        "needs: never",
        "needs: [ready]",
        "uses: ./.github/workflows/other.yml",
        "strategy:\n  matrix:\n    target: [a]\n    exclude:\n      - target: a",
        // Others like them.
        "\"needs\": never",
        "environment: release",
        "concurrency: one",
        "concurrency:\n  group: one\n  cancel-in-progress: true",
        "outputs:\n  a: b",
        "services:\n  db:\n    image: x",
        "secrets: inherit",
        "with:\n  a: b",
        "anything-else: 1",
        "defaults:\n  run:\n    shell: cat {0}",
        "defaults:\n  run:\n    working-directory: other",
        "defaults:\n  run:\n    shell: bash\n    working-directory: other",
        "defaults:\n  other:\n    shell: bash",
        "defaults: {run: {shell: sh}}",
        "strategy:\n  matrix:\n    target: []",
        "strategy:\n  matrix:\n    target: [ ]",
        "strategy:\n  matrix:\n    target: [a, ]",
        "strategy:\n  matrix:\n    target: a",
        "strategy:\n  matrix:\n    target:\n      - a",
        "strategy:\n  matrix:\n    target: ${{ fromJSON(needs.a.outputs.b) }}",
        "strategy:\n  matrix:\n    target: [\"${{ inputs.a }}\"]",
        "strategy:\n  matrix: ${{ fromJSON(needs.a.outputs.b) }}",
        "strategy:\n  matrix:\n    include:\n      - target: a",
        "strategy:\n  matrix:\n    include: []",
        "strategy:\n  matrix:",
        "strategy:\n  max-parallel: 0\n  matrix:\n    target: [a]",
        "strategy: {matrix: {target: []}}",
    ] {
        let why = fails(refused).unwrap_or_else(|| panic!("taken:\n{refused}"));
        assert!(
            why.contains("the CI step \"The step\" is in a job that"),
            "{why}"
        );
    }
}

/// What a workflow sets for all of its jobs is judged as a job's own.
#[test]
fn a_workflow_with_another_shell_for_all_does_not_count() {
    let s = Scratch::new("top-defaults");
    s.edit(
        "facts/st2059-2.toml",
        "test:the_example_test",
        "ci-test:slow_one in The step",
    );
    let fails = |top: &str| {
        s.file(
            ".github/workflows/ci.yml",
            &format!(
                "name: CI\non: [push]\n{top}jobs:\n  build:\n    runs-on: x\n    steps:\n      \
                 - name: The step\n        {RUNS}\n"
            ),
        );
        s.job().files().err()
    };
    assert_eq!(fails(""), None);
    assert_eq!(fails("defaults:\n  run:\n    shell: bash\n"), None);
    assert_eq!(
        fails("env:\n  A: \"1\"\npermissions:\n  contents: read\n"),
        None
    );
    for refused in [
        "defaults:\n  run:\n    shell: cat {0}\n",
        "defaults:\n  run:\n    working-directory: other\n",
    ] {
        assert!(fails(refused).is_some(), "taken:\n{refused}");
    }
}

/// A step is named by its name alone, so the name must be in one
/// workflow only: a second workflow may run at other times, or never.
#[test]
fn a_step_name_in_two_workflows_is_refused() {
    let s = Scratch::new("two-files");
    s.edit(
        "facts/st2059-2.toml",
        "test:the_example_test",
        "ci-test:slow_one in The step",
    );
    let other = |job: &str, step: &str| {
        format!(
            "name: Other\non: workflow_dispatch\njobs:\n  never:\n{job}    runs-on: x\n    \
             steps:\n      - name: {step}\n        {RUNS}\n"
        )
    };
    // The step that is meant does not run the test; its namesake would.
    s.workflow("", "run: cargo build");
    s.file(".github/workflows/other.yml", &other("", "The step"));
    let why = s.job().files().unwrap_err();
    assert!(
        why.contains("the CI step \"The step\" is in more than one workflow (ci.yml, other.yml)"),
        "{why}"
    );
    // Refused too where both would do, and where the namesake does not count.
    s.workflow("", RUNS);
    assert!(s.job().files().is_err());
    s.file(
        ".github/workflows/other.yml",
        &other("    if: false\n", "The step"),
    );
    assert!(s.job().files().is_err());
    // Another name there, and twice in one workflow: as before.
    let twice = format!(
        "{}  again:\n    runs-on: y\n    steps:\n      - name: Another step\n        {RUNS}\n",
        other("", "Another step")
    );
    s.file(".github/workflows/other.yml", &twice);
    assert_eq!(s.job().files().err(), None);
    s.edit(
        "facts/st2059-2.toml",
        "ci-test:slow_one in The step",
        "ci-test:slow_one in Another step",
    );
    assert_eq!(s.job().files().err(), None);
    // And for a step that is no Rust test.
    s.edit(
        "facts/st2059-2.toml",
        "ci-test:slow_one in Another step",
        "ci:The step",
    );
    assert_eq!(s.job().files().err(), None);
    s.file(".github/workflows/other.yml", &other("", "The step"));
    assert!(s.job().files().is_err());
}

/// The review of #9: a step that names a test does not have to run it.
#[test]
fn a_ci_step_counts_only_where_it_runs_the_test() {
    let s = Scratch::new("steps");
    s.edit(
        "facts/st2059-2.toml",
        "test:the_example_test",
        "ci-test:slow_one in The step",
    );
    let fails = |job: &str, step: &str| {
        s.workflow(job, step);
        s.job().files().err()
    };
    let cargo = "cargo test -p example --features hooks --test wire";
    let line = |line: &str| format!("run: {line}");
    let block = |lines: &str| format!("run: |\n  {}", lines.replace('\n', "\n  "));
    for taken in [
        RUNS.to_string(),
        line(&format!(
            "{cargo} -- --include-ignored --nocapture --test-threads=1 slow"
        )),
        line(&format!("{cargo} -- --ignored --exact slow_one")),
        line("cargo test --release --locked --package=example -F hooks,more -- --ignored"),
        line("cargo nextest run -p example --all-features --test wire --run-ignored all"),
        block(&format!(
            "ip link set lo up\n{cargo} \\\n  -- --ignored\necho done"
        )),
        format!("if: ${{{{ !cancelled() }}}}\ntimeout-minutes: 5\nenv:\n  A: \"1\"\n{RUNS}"),
        format!("continue-on-error: false\nshell: bash\n{RUNS}"),
    ] {
        assert_eq!(fails("", &taken), None, "{taken}");
    }
    for refused in [
        // The reviewer's.
        format!("if: false\n{RUNS}"),
        format!("{RUNS}\nif: false"),
        format!("continue-on-error: true\n{RUNS}"),
        line(&format!("{cargo} --no-run -- --ignored")),
        line(&format!("echo {cargo} -- --ignored")),
        line(&format!("{cargo} -- --ignored --exact slow")),
        line("cargo test -p other --features never --test wire -- --ignored"),
        // Others like them.
        line("cargo test -p other --features hooks --test wire -- --ignored"),
        line("cargo test -p example --features hooks,never --test wire -- --ignored"),
        format!("\"if\": false\n{RUNS}"),
        format!("if: ${{{{ github.event_name == 'never' }}}}\n{RUNS}"),
        format!("continue-on-error: ${{{{ true }}}}\n{RUNS}"),
        format!("shell: cat {{0}}\n{RUNS}"),
        format!("working-directory: other\n{RUNS}"),
        format!("run: >\n  {cargo}\n  -- --ignored"),
        line("cargo test -p example --features never --test wire -- --ignored"),
        line("cargo test -p example --test wire -- --ignored"),
        line("cargo test --features hooks --test wire -- --ignored"),
        line("cargo test -p example --features hooks --test other -- --ignored"),
        line("cargo test -p example --features hooks --lib -- --ignored"),
        line("cargo check -p example --features hooks --test wire -- --ignored"),
        line("cargo nextest run -p example --features hooks --test wire"),
        line("cargo nextest list -p example --features hooks --test wire --run-ignored all"),
        line(&format!("{cargo} -- --nocapture")),
        line(&format!("{cargo} -- --ignored --list")),
        line(&format!("{cargo} -- --ignored --skip slow")),
        line(&format!("{cargo} -- --ignored fast")),
        line(&format!("{cargo} fast -- --ignored")),
        line(&format!("{cargo} --config x -- --ignored")),
        line(&format!("{cargo} -- --ignored || true")),
        line(&format!("false && {cargo} -- --ignored")),
        line(&format!("# {cargo} -- --ignored")),
        block(&format!("if false; then\n  {cargo} -- --ignored\nfi")),
        block(&format!("exit 0\n{cargo} -- --ignored")),
        block(&format!("set +e\n{cargo} -- --ignored\ntrue")),
        block(&format!("cat <<END\n{cargo} -- --ignored\nEND")),
        block(&format!("run_it() {{\n{cargo} -- --ignored\n}}")),
        block(&format!("cargo() {{ :; }}\n{cargo} -- --ignored")),
        block(&format!("alias cargo=true\n{cargo} -- --ignored")),
    ] {
        assert!(fails("", &refused).is_some(), "taken:\n{refused}");
    }
    for job in ["    if: false\n", "    continue-on-error: true\n"] {
        assert!(fails(job, RUNS).is_some(), "taken: {job}");
    }
    // The same for a step that is no Rust test.
    s.edit(
        "facts/st2059-2.toml",
        "ci-test:slow_one in The step",
        "ci:The step",
    );
    assert_eq!(fails("", "run: ./check.sh"), None);
    for refused in [
        "if: false\nrun: ./check.sh",
        "continue-on-error: true\nrun: ./check.sh",
    ] {
        assert!(fails("", refused).is_some(), "{refused}");
    }
    assert!(fails("    if: false\n", "run: ./check.sh").is_some());
}

/// The registry's own word is not evidence: with no facts there is no
/// claim, for any product and any standard.
#[test]
fn a_claim_for_one_part_names_it_and_never_conforms() {
    let s = Scratch::new("part");
    s.job().write().unwrap();
    let file = s.0.join("facts/st2059-2.toml");
    let text = fs::read_to_string(&file).unwrap();
    // The numbers it answers, and one that it does not.
    let ids = text.lines().filter_map(|l| l.strip_prefix("id = "));
    let asks = ids.collect::<Vec<_>>().join(", ") + ", \"9.9-z\"";
    let part = format!("\npart = \"the message rates\"\npart_asks = [{asks}]\nform = ");
    let marked = text.replacen("\nform = ", &part, 1);
    assert_ne!(marked, text);
    fs::write(&file, marked).unwrap();
    s.job().write().unwrap();
    let out = |name: &str| fs::read_to_string(s.job().out.join(name)).unwrap();
    let page = out("st2059-2.md");
    assert!(page.contains("implements one part of SMPTE ST 2059-2:2021 (the message rates), with"));
    assert!(page.contains("1 of what this part asks not answered"));
    assert!(page.contains("- **Not answered here:** 9.9-z."));
    let short = "implements one part (the message rates; 1 of what it asks not answered), with";
    assert!(out("README.md").contains(short));

    // Even where all that the form asks is answered yes.
    let (mut facts, _) = aes67(Product::Control, &whole_form(yes));
    let claim = |facts: &Facts| Claim::of(facts, Product::Control, Mode::Delivered);
    assert!(matches!(claim(&facts), Claim::Conforms { .. }));
    facts.part = Some("a part".into());
    facts.part_asks = facts.statements().map(|s| s.id.clone()).collect();
    let none_left = Claim::Implements {
        departures: 0,
        open: 0,
        unanswered: Some(0),
    };
    assert_eq!(claim(&facts), none_left);
    // What is answered has to be among what it asks, and what is left out said.
    let problems = |facts: &Facts| facts.problems(Product::Control).join("\n");
    facts.scope = vec!["Covers: a part.".into()];
    assert!(!problems(&facts).contains("part"), "{}", problems(&facts));
    facts.part_asks.pop();
    assert!(problems(&facts).contains("not in `part_asks`"));
    facts.scope.clear();
    assert!(problems(&facts).contains("needs a `scope`"));
    facts.part = None;
    assert!(problems(&facts).contains("without a `part`"));
}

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
    let claim = Claim::of(&facts, Product::Control, Mode::Delivered);
    assert!(!matches!(claim, Claim::Conforms { .. }));
}

/// A setting that a statement prints is one that works: in the claim, and
/// in the product's own notes, where a person wrote it.
#[test]
fn a_setting_printed_is_one_that_is_taken() {
    let s = Scratch::new("printed");
    let files = s.job().files().unwrap();
    let printed = printed_settings(&files["st2059-2.md"], "--conformance");
    assert_eq!(printed, ["st2059-2=strict"]);
    for (wrong, why) in [
        (
            "--conformance strict,st2059=strict",
            "did you mean st2059-2?",
        ),
        ("--conformance st2059-2", "the setting starts with"),
        (
            "anyway --conformance ptp-2008=strict ptp",
            "no strict mode yet",
        ),
    ] {
        let s = Scratch::new("printed-wrong");
        s.edit(
            "facts/st2059-2.toml",
            "Marks its packets",
            &format!("`{wrong}` marks"),
        );
        let e = s.job().files().unwrap_err();
        assert!(e.contains("st2059-2.md: prints") && e.contains(why), "{e}");
    }
}

/// A standard that needs a flag besides the setting has it in the line that
/// says how strict is given, and the check tries the whole line: a flag the
/// product does not document, or one that departs, fails.
#[test]
fn the_strict_line_has_the_flags_it_needs() {
    let with = |name: &str, flags: &str, manual: Option<&str>| {
        let s = Scratch::new(name);
        s.edit(
            "facts/st2059-2.toml",
            "form = ",
            &format!("strict_with = \"{flags}\"\nform = "),
        );
        if let Some(manual) = manual {
            s.edit(
                "facts/product.toml",
                "setting = \"--conformance\"",
                "setting = \"--conformance\"\nflags = \"COMMAND.md\"",
            );
            s.file("COMMAND.md", manual);
        }
        s.job().files()
    };
    const MANUAL: &str =
        "| `--ptp-profile <PROFILE>` |\n| `--ptp-management <on\\|off>` |\n| `--quiet` |\n";
    let files = with("with", "--ptp-profile st2059-2 --quiet", Some(MANUAL)).unwrap();
    let line = "- **Under `--conformance st2059-2=strict --ptp-profile st2059-2 --quiet`:** ";
    assert!(
        files["st2059-2.md"].contains(line),
        "{}",
        files["st2059-2.md"]
    );
    assert_eq!(
        printed_settings(&files["st2059-2.md"], "--conformance"),
        ["st2059-2=strict"]
    );
    assert_eq!(
        printed_lines(&files["st2059-2.md"], "--conformance"),
        ["st2059-2=strict --ptp-profile st2059-2 --quiet"]
    );
    for (name, flags, manual, why) in [
        (
            "w1",
            "--ptp-profil st2059-2",
            Some(MANUAL),
            "`--ptp-profil`",
        ),
        ("w2", "--ptp st2059-2", Some(MANUAL), "`--ptp`"),
        (
            "w3",
            "--ptp-profile=st2059-2 --loud",
            Some(MANUAL),
            "`--loud`",
        ),
        ("w4", "--ptp-profile st2059-2", None, "`flags`"),
        ("w5", "st2059-2", Some(MANUAL), "starts with a flag"),
        (
            "w6",
            "--conformance strict",
            Some(MANUAL),
            "starts with a flag",
        ),
        ("w7", "--quiet `x`", Some(MANUAL), "starts with a flag"),
    ] {
        let e = with(name, flags, manual).unwrap_err();
        assert!(e.contains(why), "{flags}: {e}");
    }
    // Said for nothing where strict is not.
    let s = Scratch::new("with-no-setting");
    s.edit("facts/product.toml", "setting = \"--conformance\"", "");
    s.edit(
        "facts/st2059-2.toml",
        "form = ",
        "strict_with = \"--quiet\"\nform = ",
    );
    assert!(s.job().files().unwrap_err().contains("`setting`"));
}

#[test]
fn printed_settings_are_read_from_code_spans() {
    let text = "Give `--conformance strict` or `anyway --conformance aes67=strict send`.\n\
                `--conformance <SPEC>` and --conformance (with others) are none. `--conformance`\n";
    assert_eq!(
        printed_settings(text, "--conformance"),
        ["strict", "aes67=strict"]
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

/// A product may leave out what the registry knows of the standards it has
/// no statement for: it says so, and still that nothing is claimed.
#[test]
fn standards_without_a_statement_can_be_left_out() {
    let s = Scratch::new("unstated");
    let page = |s: &Scratch| s.job().files().unwrap()["README.md"].clone();
    let full = page(&s);
    assert!(full.contains("No claim. Known so far:") && full.contains("| none yet |"));
    let setting = "setting = \"--conformance\"";
    s.edit(
        "facts/product.toml",
        setting,
        "without_statement = \"left out\"",
    );
    let short = page(&s);
    assert!(short.contains("| none yet |"), "{short}");
    assert!(short.contains("are not listed here"), "{short}");
    assert!(!short.contains("Known so far"), "{short}");
    assert!(!short.contains("| Switch |"), "{short}");
    s.edit("facts/product.toml", "\"left out\"", "\"hidden\"");
    let why = s.job().files().unwrap_err();
    assert!(why.contains("without_statement"), "{why}");
}

/// NMOS is a family: its own name lists no document, which a statement's rows
/// do. TLS and authorization, which no product has built, are then named only
/// where rows ask for them.
#[test]
fn the_family_of_nmos_lists_no_documents_by_itself() {
    assert_eq!(Standard::Nmos.document(), "AMWA NMOS");
}

/// The title names every document with rows; the claim in each column only
/// those of which that column has a requirement answered yes on evidence, and
/// the others are said not to be implemented.
#[test]
fn a_family_is_claimed_document_by_document() {
    let s = Scratch::new("documents");
    let file = "facts/st2059-2.toml";
    s.edit(
        file,
        "clause = \"6\"",
        "clause = \"6\"\ndocument = \"DOC-1 v1\"",
    );
    s.edit(
        file,
        "clause = \"7\"",
        "clause = \"7\"\ndocument = \"DOC-2\"",
    );
    let more = "[[section]]\nclause = \"8\"\ntitle = \"More\"\ndocument = \"DOC-3\"\n\
                [[section.statement]]\nid = \"8-1\"\nlevel = \"shall\"\nfeature = \"Is there\"\n\
                answer = \"yes\"\nevidence = [\"test:the_example_test\"]\n\n[[untied]]";
    s.edit(file, "[[untied]]", more);
    let out = |name: &str| {
        s.job().write().unwrap();
        fs::read_to_string(s.job().out.join(name)).unwrap()
    };
    let page = out("st2059-2.md");
    let has = |text: &str| assert!(page.contains(text), "{text}\n{page}");
    has("# Example Clock: statement for DOC-1 v1, DOC-2, DOC-3\n");
    // DOC-1's one yes rests on code; under strict another is shown by a test.
    has("- **As delivered:** Example Clock implements DOC-3, with");
    has("=strict`:** Example Clock implements DOC-1 v1, DOC-3, with");
    // Something is there of both: not claimed, not "not implemented".
    has("- **Not claimed, as delivered:** DOC-1 v1, DOC-2.\n");
    has("- **Not claimed, under strict:** DOC-2.\n");
    assert!(!page.contains("**Not implemented"), "{page}");
    let index = out("README.md");
    assert!(
        index.contains(
            "| DOC-1 v1, DOC-2, DOC-3 | implements all but DOC-1 v1, DOC-2, with 3 departures"
        ),
        "{index}"
    );
    assert!(index.contains("| implements all but DOC-2, with 2 departures"));

    // Every answer no: not implemented.
    let yes = "answer = \"yes\"\nevidence = [\"test:the_example_test\"]\n\n[[untied]]";
    let no = "answer = \"no\"\nnote = \"Not built\"\n\n[[untied]]";
    s.edit(file, yes, no);
    let page = out("st2059-2.md");
    let lines = "- **Not implemented, as delivered:** DOC-3.\n- **Not claimed, as delivered:** DOC-1 v1, DOC-2.\n";
    assert!(page.contains(lines), "{page}");
    s.edit(file, no, yes);

    // Only recommendations of a document: refused, since nobody may have
    // written its requirements down.
    let shall = "id = \"8-1\"\nlevel = \"shall\"";
    let should = "id = \"8-1\"\nlevel = \"should\"";
    s.edit(file, shall, should);
    let why = s.job().files().unwrap_err();
    let told = "`DOC-3` has no `shall` statement, and these facts are not of one part";
    assert!(why.contains(told), "{why}");
    // Of one part, whose requests are listed, a recommendation tells.
    let asks = "[\"6.12-1\", \"6.9-1\", \"6.1-1\", \"7-1\", \"8-1\"]";
    let part = format!("part = \"a part\"\npart_asks = {asks}\nform = ");
    s.edit(file, "form = ", &part);
    assert!(
        out("st2059-2.md").contains("Example Clock implements one part of DOC-3 (a part), with")
    );
    // But never less than that.
    s.edit(file, should, "id = \"8-1\"\nlevel = \"may\"");
    let why = s.job().files().unwrap_err();
    assert!(
        why.contains("`DOC-3` has no `shall` and no `should`"),
        "{why}"
    );
    s.edit(file, &part, "form = ");
    s.edit(file, "id = \"8-1\"\nlevel = \"may\"", shall);

    // Partial is not yes: with no yes at all there is no claim.
    s.edit(
        file,
        "answer = \"yes\"\nevidence = [\"test:the_example_test\"]\n\n[[untied]]",
        "answer = \"partial\"\nevidence = [\"test:the_example_test\"]\nnote = \"Half\"\n\n[[untied]]",
    );
    let page = out("st2059-2.md");
    let none = "**As delivered:** Example Clock makes no claim: nothing asked by DOC-1 v1, DOC-2, \
                DOC-3 is answered yes on evidence.";
    assert!(page.contains(none), "{page}");
    assert!(out("README.md").contains("| DOC-1 v1, DOC-2, DOC-3 | no claim | implements all but"));
}

#[test]
fn documents_named_by_halves_are_refused() {
    let shall = "[[section.statement]]\nid = \"ID\"\nlevel = \"shall\"\nfeature = \"f\"\n\
                 answer = \"unverified\"\n";
    let section = |id: &str, document: &str, statement: &str| {
        let document = match document {
            "" => String::new(),
            d => format!("document = \"{d}\"\n"),
        };
        let statement = statement.replace("ID", id);
        format!("[[section]]\nclause = \"{id}\"\ntitle = \"t\"\n{document}{statement}")
    };
    let problems = |sections: &[String]| {
        let text = format!("standard = \"nmos\"\nform = \"x\"\n{}", sections.concat());
        let facts = Facts::parse("t.toml", &text).unwrap();
        facts.problems(Product::Route).join("\n")
    };
    let info = shall.replace("shall", "information");
    let fine = problems(&[
        section("1", "BCP-008-01 v1.0", shall),
        section("2", "BCP-008-02 v1.0", shall),
        section("3", "BCP-008-01 v1.0", shall),
        section("4", "", &info),
    ]);
    assert!(!fine.contains("document"), "{fine}");
    assert!(!fine.contains("`shall`"), "{fine}");
    for (other, why) in [
        (section("2", "", shall), "nmos 2: no `document`"),
        (
            section("2", "IS-08", shall),
            "`IS-08 v1.0` and `IS-08` are one document",
        ),
        (section("2", "AMWA is-08 v1.0", shall), "are one document"),
        (section("2", "IS-08 v1.1", shall), "are one document"),
        (
            section("2", "IS-09", &info),
            "`IS-09` has no `shall` statement",
        ),
    ] {
        let told = problems(&[section("1", "IS-08 v1.0", shall), other]);
        assert!(told.contains(why), "{why}: {told}");
    }
    let empty = section("1", " ", shall);
    let why = Facts::parse(
        "t.toml",
        &format!("standard = \"nmos\"\nform = \"x\"\n{empty}"),
    );
    assert!(
        why.unwrap_err()
            .contains("`document` must be a string with text")
    );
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

/// A yes on a test of the statement's own.
fn yes(id: &str, level: Level) -> Option<String> {
    on(
        id,
        level,
        &format!("test:t{}", id.replace(['.', '-', ',', ' '], "_")),
    )
}

fn on(_: &str, level: Level, evidence: &str) -> Option<String> {
    Some(match level {
        Level::Information => "value = \"v\"".into(),
        _ => format!("answer = \"yes\"\nevidence = [\"{evidence}\"]"),
    })
}

/// The review of #9: 163 answers on one CI step, or on one heading of a
/// record, got "conforms".
#[test]
fn one_piece_of_evidence_does_not_carry_the_whole_form() {
    let claim = |evidence: &dyn Fn(&str) -> String| {
        let body = whole_form(|id, level| on(id, level, &evidence(id)));
        Claim::of(
            &aes67(Product::Control, &body).0,
            Product::Control,
            Mode::Delivered,
        )
    };
    for one in [
        "ci:Any step",
        "ci-test:t in Any step",
        "test:t",
        "base:anyway-dns t",
        // A record is one piece whatever is said of it.
        "hardware:runs.md#bench ID",
    ] {
        let claim = claim(&|id| one.replace("ID", id));
        assert!(
            matches!(claim, Claim::Implements { open: 20.., .. }),
            "{one}: {claim:?}"
        );
    }
    // A document shows a requirement on documents (7.2.0-5) and no other.
    let claim = claim(&|id| format!("doc:docs/{id}.md"));
    let shalls = form(Standard::Aes67)
        .unwrap()
        .iter()
        .filter(|(_, l, _)| *l == Level::Shall);
    // Annex A binds here too: there is no [[section]] that depends.
    let open = shalls.count() - 1;
    assert_eq!(
        claim,
        Claim::Implements {
            departures: 0,
            open,
            unanswered: Some(0)
        }
    );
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
    assert_eq!(problems, Vec::<String>::new());
    let pieces = form(Standard::Aes67)
        .unwrap()
        .iter()
        .filter(|(_, l, _)| *l != Level::Information);
    assert_eq!(
        whole,
        Claim::Conforms {
            evidence: pieces.count()
        }
    );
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
                    let conforms = matches!(Claim::of(&facts, p, mode), Claim::Conforms { .. });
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
