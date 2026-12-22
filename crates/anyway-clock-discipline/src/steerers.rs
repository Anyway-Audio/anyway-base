// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Whether another program already steers the clock, looked for by name
//! in Linux's `/proc`: two programs steering one clock fight each other.
//!
//! Moved out of `anyway-stream`'s `phc_tools::linux`. Reads `/proc` only.

/// A program already steering a clock, found by name in `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Steerer {
    /// Its process id.
    pub pid: u32,
    /// Its name (`/proc/PID/comm`, at most 15 characters).
    pub name: String,
}

/// Programs that steer the system clock: NTP daemons (chronyd but with
/// `-x`, which leaves the clock alone), linuxptp's (phc2sys, timemaster,
/// and ptp4l with `-S`, software timestamps, where the system clock is
/// its port's clock; a ptp4l on hardware timestamps steers its card's
/// clock, not this one, and is phc2sys's usual partner), and another
/// `anyway phc sys` or `anyway ptp sys` (not observing).
///
/// Not found: a ptp4l whose configuration file, not its command line,
/// asks for software timestamps; a hypervisor's guest agent that sets
/// the clock (Hyper-V's `hv_utils` time sync, in the kernel, VMware's
/// `vmtoolsd`, QEMU's `qemu-ga` when asked); a program in another PID
/// namespace (outside this container).
///
/// Each entry is a program's name (`/proc/PID/comm`), then words that
/// must follow in its arguments, in order, and words after `!` that
/// must not be there; see [`is_steerer`].
pub const SYSTEM_CLOCK_STEERERS: &[&str] = &[
    "chronyd !-x",
    "ntpd",
    "ntpsec",
    "openntpd",
    "systemd-timesyn",
    "timemaster",
    "phc2sys",
    "ptp4l -S",
    "anyway phc sys",
    "anyway ptp sys",
];

/// Programs that may steer a PHC: linuxptp's (ptp4l steers its card's
/// clock when it follows a grandmaster, phc2sys can steer one from
/// another, ts2phc from a pulse, timemaster runs them), and another
/// `anyway phc gnss` that is not only observing. Some of them may not be
/// steering this PHC: `--alongside` is for then.
pub const PHC_STEERERS: &[&str] = &[
    "ts2phc",
    "ptp4l",
    "phc2sys",
    "timemaster",
    "anyway phc gnss",
];

/// Whether argument `arg` is `word`: the same, or, for a one-letter
/// option (`-S`), a cluster of one-letter options that holds it (`-mS`).
fn arg_is(arg: &str, word: &str) -> bool {
    if arg == word {
        return true;
    }
    let (Some(letter), Some(cluster)) = (word.strip_prefix('-'), arg.strip_prefix('-')) else {
        return false;
    };
    letter.len() == 1
        && !cluster.starts_with('-')
        && cluster.len() > 1
        && cluster.chars().all(|c| c.is_ascii_alphabetic())
        && cluster.contains(letter)
}

/// The name an entry is shown by: its words less those after `!`.
pub fn entry_name(entry: &str) -> String {
    entry
        .split(' ')
        .filter(|w| !w.starts_with('!'))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether a process (its `comm` and arguments, the program first) is
/// the one `entry` names: the name, then each further word of the entry
/// among the arguments, in that order, and none of the words after `!`.
/// An `anyway` run with `--observe` steers nothing and is not one.
pub fn is_steerer(entry: &str, comm: &str, args: &[&str]) -> bool {
    let mut words = entry.split(' ');
    if words.next() != Some(comm) {
        return false;
    }
    let (not, rest): (Vec<&str>, Vec<&str>) = words.partition(|w| w.starts_with('!'));
    let given = || args.iter().skip(1);
    if not.iter().any(|w| given().any(|a| arg_is(a, &w[1..]))) {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    if comm == "anyway" && args.contains(&"--observe") {
        return false;
    }
    let mut at = given();
    rest.iter().all(|w| at.any(|a| arg_is(a, w)))
}

/// The running programs `entries` name (other than this process); see
/// [`is_steerer`]. Nothing found when it cannot look: see
/// [`look_for_steerers`] for why.
pub fn steerers(entries: &[&str]) -> Vec<Steerer> {
    look_for_steerers(entries).0
}

/// [`steerers`], and why the answer may be incomplete, if it may: `/proc`
/// unreadable, or hiding other users' processes (mounted `hidepid`).
pub fn look_for_steerers(entries: &[&str]) -> (Vec<Steerer>, Option<String>) {
    let own = std::process::id();
    let dir = match std::fs::read_dir("/proc") {
        Ok(dir) => dir,
        Err(e) => {
            return (
                Vec::new(),
                Some(format!(
                    "could not read /proc ({e}): no other program steering the clock could be \
                     looked for"
                )),
            )
        }
    };
    let mut found = Vec::new();
    let mut saw_init = false;
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == own {
            continue;
        }
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        saw_init |= pid == 1;
        let name = comm.trim_end();
        let cmdline = if entries
            .iter()
            .any(|e| e.contains(' ') && e.split(' ').next() == Some(name))
        {
            std::fs::read(entry.path().join("cmdline")).unwrap_or_default()
        } else {
            Vec::new()
        };
        let cmdline = String::from_utf8_lossy(&cmdline);
        let args: Vec<&str> = cmdline.split('\0').filter(|a| !a.is_empty()).collect();
        if let Some(e) = entries.iter().find(|e| is_steerer(e, name, &args)) {
            found.push(Steerer {
                pid,
                name: entry_name(e),
            });
        }
    }
    found.sort_by_key(|s| s.pid);
    let unknown = (!saw_init).then(|| {
        "/proc does not show every process (mounted hidepid, or a container): another \
         program steering the clock may be there unseen"
            .to_string()
    });
    (found, unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steerers_are_known_by_name_and_arguments() {
        assert!(is_steerer("ptp4l", "ptp4l", &["ptp4l", "-i", "eth0"]));
        assert!(!is_steerer("ptp4l", "ptp4l-x", &[]));
        let gnss = ["anyway", "phc", "gnss", "--phc", "0"];
        assert!(is_steerer("anyway phc gnss", "anyway", &gnss));
        assert!(!is_steerer("anyway phc sys", "anyway", &gnss));
        assert!(!is_steerer(
            "anyway phc gnss",
            "anyway",
            &["anyway", "phc", "offset"]
        ));
        assert!(!is_steerer(
            "anyway phc gnss",
            "anyway",
            &["anyway", "gnss", "phc"]
        ));
        assert!(!is_steerer(
            "anyway phc gnss",
            "anyway",
            &["anyway", "phc", "gnss", "--observe"]
        ));
        assert!(!is_steerer("anyway phc gnss", "anyway-x", &gnss));
        for entry in [
            "ts2phc",
            "ptp4l",
            "phc2sys",
            "timemaster",
            "anyway phc gnss",
        ] {
            assert!(PHC_STEERERS.contains(&entry), "{entry}");
        }
        assert!(SYSTEM_CLOCK_STEERERS.contains(&"anyway phc sys"));
        assert!(SYSTEM_CLOCK_STEERERS.contains(&"anyway ptp sys"));
        // chronyd steers unless -x; ptp4l only with -S (software stamps).
        let chrony = |args: &[&str]| {
            SYSTEM_CLOCK_STEERERS
                .iter()
                .any(|e| is_steerer(e, "chronyd", args))
        };
        assert!(chrony(&["chronyd", "-u", "chrony"]));
        assert!(!chrony(&["chronyd", "-x"]));
        assert!(!chrony(&["chronyd", "-dx", "-f", "/etc/chrony.conf"]));
        assert!(chrony(&["chronyd", "-f", "x.conf"]));
        let ptp4l = |args: &[&str]| {
            SYSTEM_CLOCK_STEERERS
                .iter()
                .any(|e| is_steerer(e, "ptp4l", args))
        };
        assert!(ptp4l(&["ptp4l", "-i", "eth0", "-S", "-s"]));
        assert!(ptp4l(&["ptp4l", "-i", "eth0", "-mS"]));
        assert!(!ptp4l(&["ptp4l", "-i", "eth0", "-H", "-s"]));
        assert!(!ptp4l(&["ptp4l", "--summary_interval", "4"]));
        assert_eq!(entry_name("chronyd !-x"), "chronyd");
        assert_eq!(entry_name("ptp4l -S"), "ptp4l -S");
        let ptp_sys = ["anyway", "--domain", "0", "ptp", "sys"];
        assert!(is_steerer("anyway ptp sys", "anyway", &ptp_sys));
        assert!(!is_steerer(
            "anyway ptp sys",
            "anyway",
            &["anyway", "ptp", "sys", "--observe"]
        ));
        assert!(!is_steerer("anyway ptp sys", "anyway", &["anyway", "ptp"]));
        assert!(!is_steerer("anyway phc sys", "anyway", &ptp_sys));
    }

    #[test]
    fn this_process_is_not_its_own_steerer() {
        let me = std::fs::read_to_string("/proc/self/comm").unwrap();
        let me = me.trim_end();
        assert!(steerers(&[me]).iter().all(|s| s.pid != std::process::id()));
    }
}
