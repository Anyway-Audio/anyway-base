// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! `anyway-conformance statement`: writes a product's conformance
//! statements, or checks that the committed ones are current.

use std::path::PathBuf;
use std::process::ExitCode;

use anyway_conformance::Product;
use anyway_conformance::statement::{Job, registry_only};

const USAGE: &str = "\
usage: anyway-conformance statement --facts DIR --out DIR [--source DIR] [--check]
       anyway-conformance statement --product stream|clock|control|route|phone

  --facts DIR    product.toml, and a <standard>.toml for each statement
  --out DIR      where the statements are: <standard>.md each, and README.md
  --source DIR   the product's repository, where the tests, CI steps and
                 files named as evidence are looked up (default: .)
  --check        write nothing; exit 1 when a committed statement is stale
  --product P    print what the registry knows of a product, with no claim";

enum Command {
    Job(Job, bool),
    Registry(Product),
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Command, String> {
    if args.next().as_deref() != Some("statement") {
        return Err("the one command is `statement`".into());
    }
    let (mut facts, mut out, mut source, mut product) = (None, None, None, None);
    let mut check = false;
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--check" => {
                check = true;
                continue;
            }
            "--facts" => &mut facts,
            "--out" => &mut out,
            "--source" => &mut source,
            "--product" => &mut product,
            _ => return Err(format!("unknown argument `{arg}`")),
        };
        *slot = Some(args.next().ok_or(format!("{arg} needs a value"))?);
    }
    match (facts, out, product) {
        (Some(facts), Some(out), None) => Ok(Command::Job(
            Job {
                facts: facts.into(),
                out: out.into(),
                source: source.map_or_else(|| PathBuf::from("."), PathBuf::from),
            },
            check,
        )),
        (None, None, Some(name)) if !check && source.is_none() => Product::ALL
            .into_iter()
            .find(|p| p.name() == name)
            .map(Command::Registry)
            .ok_or(format!("no product named `{name}`")),
        _ => Err("give --facts and --out, or --product alone".into()),
    }
}

fn main() -> ExitCode {
    let command = match parse(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(why) => {
            eprintln!("anyway-conformance: {why}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let done = match command {
        Command::Job(job, true) => job.check(),
        Command::Job(job, false) => job.write(),
        Command::Registry(product) => {
            print!("{}", registry_only(product));
            Ok(())
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
