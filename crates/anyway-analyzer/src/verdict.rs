// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A verdict: one check's outcome, with the clause that defines it.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

/// How a check came out, least to most serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Level {
    /// The check could not be made from what was seen; the text says what
    /// was missing.
    NotMeasured,
    /// The requirement is met.
    Pass,
    /// A fact worth reading that is neither met nor broken (a guess, or a
    /// figure no clause bounds).
    Info,
    /// A recommendation ("should") is not met, or something is unusual.
    Warn,
    /// A requirement ("shall") is not met.
    Fail,
}

impl Level {
    /// The word printed in the text report.
    pub fn word(self) -> &'static str {
        match self {
            Level::NotMeasured => "n/a ",
            Level::Pass => "pass",
            Level::Info => "info",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        }
    }
}

/// What a report as a whole says, of a capture or of a stream as it is
/// received. It is [`Outcome::Good`] only through evidence: something
/// was judged, and nothing that had to be judged was left out
/// ([`Judgement`]). Good does not say that every check was made: the
/// checks that were not are listed beside it
/// ([`crate::Report::checks_not_made`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Outcome {
    /// Nothing was judged, or something that was there could not be:
    /// not a pass, and not a warning.
    NotJudged,
    /// Something was judged, all of it met its requirement or was
    /// information, and every check that had to be made was made
    /// ([`Verdict::required`](Verdict#structfield.required)).
    Good,
    /// The worst verdict is a warning.
    Warn,
    /// A verdict failed.
    Fail,
}

impl Outcome {
    /// The words printed in the text report.
    pub fn word(self) -> &'static str {
        match self {
            Outcome::NotJudged => "not judged",
            Outcome::Good => "good",
            Outcome::Warn => "WARN",
            Outcome::Fail => "FAIL",
        }
    }
}

/// The one place an [`Outcome`] is made. A judgement begins as "not
/// judged" and is good only when it was shown a verdict that passed or
/// informed ([`Judgement::saw`]) and was never told that something went
/// unjudged ([`Judgement::unjudged`]); a warning or a failure it was
/// shown stands whatever else it saw. There is no way to make it good
/// but to show it evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Judgement {
    good: bool,
    unjudged: bool,
    warn: bool,
    fail: bool,
}

impl Judgement {
    /// A judgement of nothing yet: [`Outcome::NotJudged`].
    pub fn new() -> Judgement {
        Judgement::default()
    }

    /// Takes one verdict's level. A check that was not measured is no
    /// evidence either way.
    pub fn saw(&mut self, level: Level) {
        match level {
            Level::NotMeasured => {}
            Level::Pass | Level::Info => self.good = true,
            Level::Warn => self.warn = true,
            Level::Fail => self.fail = true,
        }
    }

    /// Something that was there was not judged: whatever else passes,
    /// the whole is not good.
    pub fn unjudged(&mut self) {
        self.unjudged = true;
    }

    /// Takes one verdict: its level, and, when the check could not be
    /// made and the whole cannot be good without it
    /// ([`Verdict::required`](Verdict#structfield.required)), that something went unjudged.
    pub fn verdict(&mut self, verdict: &Verdict) {
        self.saw(verdict.level);
        if verdict.level == Level::NotMeasured && verdict.required {
            self.unjudged();
        }
    }

    /// Takes all that another judgement was shown.
    pub fn all(&mut self, other: &Judgement) {
        self.good |= other.good;
        self.unjudged |= other.unjudged;
        self.warn |= other.warn;
        self.fail |= other.fail;
    }

    /// Takes the outcome of a part (a window, say) into the whole.
    pub fn part(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::NotJudged => self.unjudged = true,
            Outcome::Good => self.good = true,
            Outcome::Warn => self.warn = true,
            Outcome::Fail => self.fail = true,
        }
    }

    /// What it comes to.
    pub fn outcome(&self) -> Outcome {
        match self {
            Judgement { fail: true, .. } => Outcome::Fail,
            Judgement { warn: true, .. } => Outcome::Warn,
            Judgement {
                good: true,
                unjudged: false,
                ..
            } => Outcome::Good,
            _ => Outcome::NotJudged,
        }
    }
}

/// One check's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Verdict {
    /// The check's stable name, such as `sender_timing`
    /// (docs/design/analyzer.md lists them).
    pub check: String,
    /// How it came out.
    pub level: Level,
    /// The clauses that define the check, such as `AES67-2023 7.5`. Empty
    /// when the threshold is this project's own; the text then says so.
    pub clauses: Vec<String>,
    /// What was measured and what it was held against, in one sentence.
    pub text: String,
    /// The bound the level was given by is this tool's own choice, not
    /// a figure from the clauses named: they define what is measured.
    #[serde(default)]
    pub own_bound: bool,
    /// The whole cannot be good without this check: when it could not
    /// be made ([`Level::NotMeasured`]) the outcome is "not judged",
    /// whatever else passed. A check that is not required and was not
    /// made is listed beside the outcome, and does not change it.
    #[serde(default)]
    pub required: bool,
}

impl Verdict {
    pub(crate) fn new(check: &str, level: Level, clauses: &[&str], text: String) -> Verdict {
        Verdict {
            check: check.to_string(),
            level,
            clauses: clauses.iter().map(|c| c.to_string()).collect(),
            text,
            own_bound: false,
            required: false,
        }
    }

    /// Marks the check as one the whole cannot be good without.
    pub(crate) fn required(mut self) -> Verdict {
        self.required = true;
        self
    }

    /// Marks the level as given by a bound of this tool's own when
    /// `own`: for the checks of [`OWN_BOUNDS_IN_PART`].
    pub(crate) fn own_if(mut self, own: bool) -> Verdict {
        self.own_bound |= own;
        self
    }
}

/// The checks whose level is given by a bound of this tool's own: no
/// standard sets the figure (any loss fails; 2 % of the sampling rate;
/// 1 ms of a step; 1.5 times the stated Sync rate; three changes of
/// leader in ten minutes; and the rest). [`Verdict::own_bound`] is set
/// on each, and its text says what the bound is.
pub const OWN_BOUNDS: [&str; 23] = [
    "streams_left_out",
    "described_traffic",
    "described_sources",
    "described_absent",
    "described_pair",
    "frames_truncated",
    "ended_early",
    "began_late",
    "source_changed",
    "frames_not_read",
    "format_constant",
    "sequence",
    "continuity",
    "rtp_timestamp",
    "sdp_sample_rate",
    "ttl",
    "ptp_excess_traffic",
    "ptp_delay_responses",
    "ptp_leader_changes",
    "ptp_master_contested",
    "ptp_path_delay_jumps",
    "ptp_time_steps",
    "st2022_7_recovery",
];

/// The checks that a clause's figure gives some levels of and a bound
/// of this tool's own the others: [`Verdict::own_bound`] is set on a
/// verdict of one of these only when its level is the tool's.
///
/// - `packet_time`: FAIL for any packet in order whose timestamp
///   advanced by another amount.
/// - `sender_timing`: not judged on less than one whole period.
/// - `ptp_announce_interval`, `ptp_sync_interval`: WARN for an interval
///   over twice the stated one; the share within 30 % not judged on
///   fewer than 10 intervals.
/// - `ptp_leader`: WARN for a port that sends Sync and no Announce.
pub const OWN_BOUNDS_IN_PART: [&str; 5] = [
    "packet_time",
    "sender_timing",
    "ptp_announce_interval",
    "ptp_sync_interval",
    "ptp_leader",
];

/// Sets [`Verdict::own_bound`] on the checks of [`OWN_BOUNDS`]; a
/// verdict already marked ([`OWN_BOUNDS_IN_PART`]) stays so.
pub(crate) fn mark_own(mut verdicts: Vec<Verdict>) -> Vec<Verdict> {
    for v in &mut verdicts {
        v.own_bound |= OWN_BOUNDS.contains(&v.check.as_str());
    }
    verdicts
}

/// The most serious level among `verdicts`; [`Level::NotMeasured`] for none.
pub fn worst(verdicts: &[Verdict]) -> Level {
    verdicts
        .iter()
        .map(|v| v.level)
        .max()
        .unwrap_or(Level::NotMeasured)
}

#[cfg(test)]
mod judgement_tests {
    use super::*;

    #[test]
    fn a_judgement_is_good_only_by_evidence_and_never_with_something_unjudged() {
        assert_eq!(Judgement::new().outcome(), Outcome::NotJudged);
        // Every set of things it may be shown, in every order of two.
        let shown = [
            (Some(Level::NotMeasured), None),
            (Some(Level::Pass), None),
            (Some(Level::Info), None),
            (Some(Level::Warn), None),
            (Some(Level::Fail), None),
            (None, Some(Outcome::NotJudged)),
            (None, Some(Outcome::Good)),
            (None, Some(Outcome::Warn)),
            (None, Some(Outcome::Fail)),
        ];
        for set in 0u32..1 << shown.len() {
            let mut judgement = Judgement::new();
            let (mut good, mut warn, mut fail, mut unjudged) = (false, false, false, false);
            for (n, (level, part)) in shown.iter().enumerate() {
                if set & (1 << n) == 0 {
                    continue;
                }
                if let Some(level) = level {
                    judgement.saw(*level);
                    good |= matches!(level, Level::Pass | Level::Info);
                    warn |= *level == Level::Warn;
                    fail |= *level == Level::Fail;
                }
                if let Some(part) = part {
                    judgement.part(*part);
                    good |= *part == Outcome::Good;
                    warn |= *part == Outcome::Warn;
                    fail |= *part == Outcome::Fail;
                    unjudged |= *part == Outcome::NotJudged;
                }
            }
            let expected = if fail {
                Outcome::Fail
            } else if warn {
                Outcome::Warn
            } else if good && !unjudged {
                Outcome::Good
            } else {
                Outcome::NotJudged
            };
            assert_eq!(judgement.outcome(), expected, "set {set:#b}");
            if judgement.outcome() == Outcome::Good {
                assert!(good && !unjudged && !warn && !fail);
            }
        }
        let mut judgement = Judgement::new();
        judgement.saw(Level::Pass);
        judgement.unjudged();
        assert_eq!(judgement.outcome(), Outcome::NotJudged);
    }

    #[test]
    fn a_required_check_that_was_not_made_keeps_the_whole_from_good() {
        let pass = Verdict::new("a", Level::Pass, &[], String::new());
        let not_made = Verdict::new("b", Level::NotMeasured, &[], String::new());
        let mut judgement = Judgement::new();
        judgement.verdict(&pass);
        judgement.verdict(&not_made);
        assert_eq!(judgement.outcome(), Outcome::Good);
        judgement.verdict(&not_made.clone().required());
        assert_eq!(judgement.outcome(), Outcome::NotJudged);
        // A required check that was made is evidence like any other.
        let mut judgement = Judgement::new();
        judgement.verdict(&pass.clone().required());
        assert_eq!(judgement.outcome(), Outcome::Good);
        // What one judgement was shown, another takes whole.
        let mut whole = Judgement::new();
        whole.saw(Level::Pass);
        let mut part = Judgement::new();
        part.saw(Level::Fail);
        whole.all(&part);
        assert_eq!(whole.outcome(), Outcome::Fail);
    }
}
