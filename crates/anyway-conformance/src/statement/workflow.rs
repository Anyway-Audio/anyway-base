// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! What a CI workflow's steps run, and whether one runs a test.
//!
//! Not a YAML or shell parser: it knows the plain forms our workflows are
//! written in, and refuses the rest. A step with a key it does not know,
//! a command inside a shell condition, an option of cargo's it does not
//! know: none of them counts as running anything. So a mistake here asks
//! for plainer CI, never lets a test pass for run that was not.
//!
//! It does not look at when the workflow itself runs (`on:`). Of a job's
//! own conditions it knows one, [`READY`], and the statement says so; of a
//! job's other keys it knows those of [`job_key`], and refuses the rest.

use std::borrow::ToOwned;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use super::names::{Place, Test};

/// A named step.
#[derive(Clone, Debug)]
pub(super) struct Step {
    /// Its name.
    pub name: String,
    /// The workflow's file name.
    pub file: String,
    /// Why it does not count, whatever it runs.
    pub refused: Option<String>,
    /// Its job runs for a pull request only once that is ready: [`READY`].
    pub when_ready: bool,
    /// Its shell commands, one a line, continued lines joined.
    run: Vec<String>,
}

/// The one condition a step may have: "also after an earlier step
/// failed".
const NOT_CANCELLED: &str = "${{ !cancelled() }}";

/// The one condition a job may have besides: "not for a draft pull
/// request, nor for one of dependabot's". Word for word, as nothing here
/// reads expressions; any other condition is refused. Outside pull
/// requests such a job runs whenever its workflow does.
const READY: &str = "${{ github.event_name != 'pull_request' || \
                     (!github.event.pull_request.draft && \
                     github.event.pull_request.user.login != 'dependabot[bot]') }}";

/// `key: value`, the key without its quotes.
fn pair(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    if !(value.is_empty() || value.starts_with(' ')) {
        return None;
    }
    Some((key.trim().trim_matches(['"', '\'']), value.trim()))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Whether a step's or a job's key may keep it from failing the build,
/// or from running.
fn condition(key: &str, value: &str) -> Option<String> {
    match key {
        "if" if value != NOT_CANCELLED => Some(format!("has the condition `if: {value}`")),
        "continue-on-error" if value != "false" => Some("may fail (`continue-on-error`)".into()),
        _ => None,
    }
}

/// `[a, b]`: a list on one line with a plain value at least, and nothing
/// that is worked out when the workflow runs.
fn plain_list(value: &str) -> bool {
    let inner = value.strip_prefix('[').and_then(|v| v.strip_suffix(']'));
    inner.is_some_and(|inner| {
        inner.split(',').all(|item| {
            let item = item.trim();
            !item.is_empty() && !item.contains(['$', '[', ']', '{', '}', '"', '\''])
        })
    })
}

/// `defaults:` that only says the shell is bash: `run:` and `shell: bash`
/// under it, and no more. Another shell or directory changes what every
/// `run:` means, as it does on a step.
fn bash_only(block: &[&str]) -> bool {
    let keys: Vec<_> = block.iter().map(|l| pair(l.trim())).collect();
    keys == [
        Some(("defaults", "")),
        Some(("run", "")),
        Some(("shell", "bash")),
    ] && indent(block[0]) < indent(block[1])
        && indent(block[1]) < indent(block[2])
}

/// `strategy:` under which the job runs once at least: `fail-fast`, and a
/// `matrix` of names that each have a plain list on their line. A matrix
/// with `exclude` can be empty, and so can one that is worked out when the
/// workflow runs, and a job with an empty matrix does not run: those, and
/// `include` and every other key, are not known here.
fn runs_once_at_least(block: &[&str]) -> bool {
    let Some(at) = block.get(1).map(|l| indent(l)) else {
        return false;
    };
    pair(block[0].trim()).is_some_and(|(_, value)| value.is_empty())
        && blocks(&block[1..], at)
            .iter()
            .all(|b| match pair(b[0].trim()) {
                Some(("fail-fast", "true" | "false")) => b.len() == 1,
                Some(("matrix", "")) => {
                    b.len() > 1
                        && b[1..].iter().all(|l| {
                            pair(l.trim()).is_some_and(|(name, list)| {
                                !matches!(name, "include" | "exclude") && plain_list(list)
                            })
                        })
                }
                _ => false,
            })
}

/// Why a job with this key does not count, if it does not. `steps`, `if`
/// and `continue-on-error` are judged elsewhere. The keys known here are
/// those the test jobs of Anyway's repositories have, and none of them
/// can keep the job from running, or let it pass without its steps:
///
/// - `name`: what the job is called on the page.
/// - `runs-on`: the machine. With one that does not exist the job waits
///   and the run does not pass.
/// - `permissions`: what the job's token may do.
/// - `timeout-minutes`: can only fail the job.
/// - `env`: variables for the steps, as a step may set its own.
/// - `container`: the image the steps run in. One that cannot be pulled
///   fails the job.
/// - `defaults`: only as [`bash_only`].
/// - `strategy`: only as [`runs_once_at_least`].
///
/// Every other is refused: `needs` (the job is skipped when the other is,
/// and that one's conditions are not followed here), `uses` (another
/// workflow's jobs, not these steps), `environment` (may wait for an
/// approval for ever), `concurrency` (may cancel it), and any key not
/// known when this was written.
fn job_key(block: &[&str], key: &str) -> Option<String> {
    match key {
        "name" | "runs-on" | "permissions" | "timeout-minutes" | "env" | "container" | "steps"
        | "if" | "continue-on-error" => None,
        "defaults" if bash_only(block) => None,
        "defaults" => Some("has `defaults` other than `run:` with `shell: bash`".into()),
        "strategy" if runs_once_at_least(block) => None,
        "strategy" => Some(
            "has a `strategy` this cannot judge: `fail-fast`, and a `matrix` of plain \
             lists, each on its name's line, are known"
                .into(),
        ),
        _ => Some(format!("has `{key}`, which this cannot judge")),
    }
}

/// The named steps of a workflow, whose file's name is `file`.
pub(super) fn steps_in(text: &str, file: &str, into: &mut Vec<Step>) {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    // What the workflow sets for every job's `run:`.
    let for_all = blocks(&lines, 0)
        .into_iter()
        .find(|b| pair(b[0]).is_some_and(|(key, _)| key == "defaults"))
        .filter(|b| !bash_only(b))
        .map(|_| "is in a workflow that has `defaults` other than `run:` with `shell: bash`");
    let mut at = lines.iter().position(|l| pair(l) == Some(("jobs", "")));
    let Some(jobs) = at.take() else { return };
    let body = &lines[jobs + 1..];
    let end = body
        .iter()
        .position(|l| indent(l) == 0)
        .unwrap_or(body.len());
    let body = &body[..end];
    let Some(job_at) = body.first().map(|l| indent(l)) else {
        return;
    };
    for job in blocks(body, job_at) {
        let Some(key_at) = job.get(1).map(|l| indent(l)) else {
            continue;
        };
        let mut refused = for_all.map(ToOwned::to_owned);
        let mut when_ready = false;
        let mut steps: &[&str] = &[];
        for block in blocks(&job[1..], key_at) {
            match pair(block[0].trim()) {
                Some(("steps", "")) => steps = &block[1..],
                Some(("if", READY)) => when_ready = true,
                Some((key, value)) => {
                    if let Some(why) = condition(key, value).or_else(|| job_key(block, key)) {
                        refused = Some(format!("is in a job that {why}"));
                    }
                }
                None => refused = Some("is in a job this cannot read".into()),
            }
        }
        let Some(item_at) = steps.first().map(|l| indent(l)) else {
            continue;
        };
        for item in blocks(steps, item_at) {
            if let Some(mut step) = step(item) {
                step.refused = refused.clone().or(step.refused);
                step.when_ready = when_ready;
                file.clone_into(&mut step.file);
                into.push(step);
            }
        }
    }
}

/// `lines` cut before each line at indent `at`.
fn blocks<'a>(lines: &'a [&'a str], at: usize) -> Vec<&'a [&'a str]> {
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| indent(lines[i]) <= at)
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(n, &from)| &lines[from..starts.get(n + 1).copied().unwrap_or(lines.len())])
        .collect()
}

/// One `- ` item of `steps:`; `None` when it has no name.
fn step(item: &[&str]) -> Option<Step> {
    let first = item[0].trim_start().strip_prefix("- ")?;
    let keys_at = indent(item[0]) + 2 + indent(first);
    let mut out = Step {
        name: String::new(),
        file: String::new(),
        refused: None,
        when_ready: false,
        run: Vec::new(),
    };
    let padded = format!("{}{}", " ".repeat(keys_at), first.trim_start());
    let mut lines: Vec<&str> = Vec::from([padded.as_str()]);
    lines.extend(&item[1..]);
    for block in blocks(&lines, keys_at) {
        let Some((key, value)) = pair(block[0].trim()) else {
            out.refused = Some("has a line this cannot read".into());
            continue;
        };
        if let Some(why) = condition(key, value) {
            out.refused = Some(why);
        }
        match (key, value) {
            ("name", _) => out.name = value.trim_matches(['"', '\'']).to_string(),
            ("run", "|" | "|-" | "|+") => out.run = commands(&block[1..]),
            ("run", _) if block.len() == 1 && !value.starts_with(['>', '"', '\'', '|']) => {
                out.run = commands(&[value]);
            }
            ("shell", "bash") => {}
            (
                "if" | "continue-on-error" | "env" | "id" | "uses" | "with" | "timeout-minutes",
                _,
            ) => {}
            _ => out.refused = Some(format!("has `{key}: {value}`, which this cannot judge")),
        }
    }
    (!out.name.is_empty()).then_some(out)
}

/// The commands of a script that run for certain, and whose failure fails
/// the step: those outside every condition, loop and function, up to the
/// first that ends the script or changes what the next ones mean. A script
/// with a here-document has none.
fn commands(lines: &[&str]) -> Vec<String> {
    let mut joined: Vec<String> = Vec::new();
    let mut more = false;
    for line in lines {
        let line = line.trim();
        let (part, continued) = match line.strip_suffix('\\') {
            Some(part) => (part, true),
            None => (line, false),
        };
        match joined.last_mut() {
            Some(last) if more => last.push_str(part),
            _ => joined.push(part.to_string()),
        }
        more = continued;
    }
    if joined.iter().any(|l| l.contains("<<")) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    for line in joined {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(&first), Some(&last)) = (words.first(), words.last()) else {
            continue;
        };
        let opens = matches!(first, "if" | "for" | "while" | "until" | "case" | "select")
            || last.ends_with('{')
            || last.ends_with('(')
            || line.contains("()");
        let closes = matches!(
            last.trim_end_matches(';'),
            "fi" | "done" | "esac" | "}" | ")"
        );
        match (opens, closes) {
            // A function by cargo's name, say, whole on one line.
            (true, true) if line.contains("()") => break,
            (true, false) => depth += 1,
            (false, true) => depth = depth.saturating_sub(1),
            _ if depth > 0 || opens => {}
            _ if matches!(
                first,
                "exit"
                    | "exec"
                    | "return"
                    | "set"
                    | "alias"
                    | "shopt"
                    | "trap"
                    | "source"
                    | "."
                    | "eval"
                    | "function"
                    | "export"
            ) =>
            {
                break;
            }
            _ => out.push(line),
        }
    }
    out
}

impl Step {
    /// Whether one of its commands runs the ignored test `name` at
    /// `test`.
    pub(super) fn runs(&self, test: &Test, name: &str) -> bool {
        self.refused.is_none() && self.run.iter().any(|c| command_runs(c, test, name))
    }
}

/// Whether `cargo test` or `cargo nextest run`, as `command` has it, runs
/// the ignored test `name`: the test's package, a target with the test in
/// it, the features the target asks for and none the package lacks, the
/// ignored tests asked for, and no filter that leaves this one out.
fn command_runs(command: &str, test: &Test, name: &str) -> bool {
    // Nothing that could make the line's end another command's, or its
    // words other words.
    if command.contains([
        '|', '&', ';', '<', '>', '$', '`', '(', '*', '?', '\'', '"', '#', '\\',
    ]) {
        return false;
    }
    let mut words = command.split_whitespace();
    let nextest = match (words.next(), words.next()) {
        (Some("cargo"), Some("test")) => false,
        (Some("cargo"), Some("nextest")) if words.next() == Some("run") => true,
        _ => return false,
    };
    let Some(krate) = &test.krate else {
        return false;
    };
    let (mut package, mut everything) = (false, false);
    let (mut target, mut hit) = (false, false);
    let mut features: Vec<&str> = Vec::new();
    let (mut all_features, mut ignored, mut exact) = (false, false, false);
    let mut filters: Vec<&str> = Vec::new();
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if !word.starts_with('-') {
            filters.push(word);
            continue;
        }
        let (option, inline) = match word.split_once('=') {
            Some((o, v)) if o.starts_with("--") => (o, Some(v)),
            _ => (word, None),
        };
        match (option, inline) {
            (
                "--release"
                | "--locked"
                | "--offline"
                | "--frozen"
                | "-q"
                | "--quiet"
                | "-v"
                | "--verbose"
                | "--no-fail-fast"
                | "--no-default-features",
                None,
            ) => continue,
            ("--all-features", None) => all_features = true,
            ("--workspace" | "--all", None) => everything = true,
            ("--lib", None) => {
                target = true;
                hit |= test.place == Place::Library;
            }
            ("--tests" | "--all-targets", None) => {
                target = true;
                hit = true;
            }
            _ => {
                let Some(value) = inline.or_else(|| words.next()) else {
                    return false;
                };
                match option {
                    "-p" | "--package" => package |= value == krate.name,
                    "--test" => {
                        target = true;
                        hit |= test.place == Place::Integration(value.to_owned());
                    }
                    "-F" | "--features" => features.extend(value.split(',')),
                    "--target" | "--profile" | "-j" | "--jobs" => {}
                    "--run-ignored" if nextest => {
                        ignored = matches!(value, "all" | "only" | "ignored-only");
                    }
                    _ => return false,
                }
            }
        }
    }
    while let Some(word) = words.next() {
        match word {
            "--ignored" | "--include-ignored" => ignored = true,
            "--exact" => exact = true,
            "--nocapture" | "--no-capture" | "--show-output" => {}
            "--test-threads" => {
                words.next();
            }
            _ if word.starts_with("--test-threads=") => {}
            _ if word.starts_with('-') => return false,
            _ => filters.push(word),
        }
    }
    let known = features
        .iter()
        .all(|f| krate.features.iter().any(|k| k == f));
    let enough = all_features || test.features.iter().all(|f| features.contains(&f.as_str()));
    // A filter may give the test's modules too. With --exact it is the
    // whole of its path, so its last part is the whole of its name.
    let chosen = filters.is_empty()
        || filters.iter().any(|f| {
            let last = f.rsplit("::").next().unwrap_or(f);
            if exact {
                last == name
            } else {
                name.contains(last)
            }
        });
    (package || everything) && (hit || !target) && known && enough && ignored && chosen
}
