// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Whether another program already steers the clock, looked for by name
//! in Linux's `/proc`: two programs steering one clock fight each other.
//!
//! A look is of one moment, and by name. It cannot see:
//!
//! * a program started later. Look again after taking the clock over (two
//!   may start at once) and from time to time, and have the service
//!   manager keep the others away too (systemd's `Conflicts=`);
//! * a program under another name (a renamed or wrapped binary), or one
//!   not in the list;
//! * a program outside this container. [`Look::unseen`] says so.
//!
//! Moved out of `anyway-stream`'s `phc_tools::linux`. Reads `/proc` only.

use std::io;
use std::path::Path;

/// A program already steering a clock, found by name in `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Steerer {
    /// Its process id.
    pub pid: u32,
    /// Its name, and the arguments it was known by.
    pub name: String,
}

/// What [`look_for_steerers`] saw.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
#[must_use = "`unseen` says when nothing found does not mean nothing there"]
pub struct Look {
    /// The programs found, by process id.
    pub found: Vec<Steerer>,
    /// Why another may be there all the same, if it may: processes hidden
    /// or unreadable, or a container that shows its own only.
    pub unseen: Option<String>,
}

/// Programs that steer the system clock: NTP daemons (chronyd but with
/// `-x`, which leaves the clock alone; `anyway-ntpd` where it may set the
/// clock; `ntp-daemon` is ntpd-rs's), linuxptp's (phc2sys unless `-c`
/// names another clock, timemaster, and ptp4l with software timestamps,
/// where the system clock is its port's clock; a ptp4l on hardware
/// timestamps steers its card's clock, not this one, and is phc2sys's
/// usual partner), and another `anyway phc sys` or `anyway ptp sys` (not
/// observing).
///
/// Not found, besides what no look by name can see (the module's
/// documentation): a ptp4l whose configuration file, not its command line,
/// asks for software timestamps; a hypervisor's guest agent that sets
/// the clock (Hyper-V's `hv_utils` time sync, in the kernel, VMware's
/// `vmtoolsd`, QEMU's `qemu-ga` when asked).
///
/// Each entry is a program's name (`/proc/PID/comm`), then words that
/// must follow in its arguments, in order, and words after `!` that
/// must not be there; see [`is_steerer`].
pub const SYSTEM_CLOCK_STEERERS: &[&str] = &[
    "chronyd !-x",
    "ntpd",
    "ntpsec",
    "openntpd",
    "ntp-daemon",
    "busybox ntpd",
    "anyway-ntpd run",
    "systemd-timesyn",
    "timemaster",
    "phc2sys !-c",
    "phc2sys -c=CLOCK_REALTIME",
    "ptp4l -S",
    "ptp4l --time_stamping=software",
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

/// The one-letter options of `comm` that take a value, from its manual
/// page; none for a program whose arguments are taken as they are.
fn options_with_value(comm: &str) -> Option<&'static str> {
    match comm {
        "chronyd" => Some("FLNPfltu"),
        "phc2sys" => Some("EFILMNOPRScdfilnstuz"),
        "ptp4l" => Some("filp"),
        _ => None,
    }
}

/// The arguments one option each, as getopt reads them: `-mS` is `-m`
/// and `-S`, and an option's value stays with it, `-c eth1` and `-ceth1`
/// both `-c=eth1`. A long option's is the next argument, or after its `=`.
fn options(comm: &str, args: &[&str]) -> Vec<String> {
    let mut args = args.get(1..).unwrap_or_default().iter();
    let Some(with_value) = options_with_value(comm) else {
        return args.map(|a| a.to_string()).collect();
    };
    let mut out = Vec::new();
    while let Some(arg) = args.next() {
        if *arg == "--" {
            break;
        } else if arg.starts_with("--") {
            match args.as_slice().first() {
                Some(v) if !arg.contains('=') && !v.starts_with('-') => {
                    out.push(format!("{arg}={v}"));
                    args.next();
                }
                _ => out.push(arg.to_string()),
            }
        } else if let Some(cluster) = arg.strip_prefix('-') {
            for (i, letter) in cluster.char_indices() {
                if !with_value.contains(letter) {
                    out.push(format!("-{letter}"));
                    continue;
                }
                let rest = &cluster[i + letter.len_utf8()..];
                let value = match rest {
                    "" => args.next().copied().unwrap_or_default(),
                    rest => rest,
                };
                out.push(format!("-{letter}={value}"));
                break;
            }
        } else {
            out.push(arg.to_string());
        }
    }
    out
}

/// The name an entry is shown by: its words less those after `!`.
pub fn entry_name(entry: &str) -> String {
    entry
        .split(' ')
        .filter(|w| !w.starts_with('!'))
        .collect::<Vec<_>>()
        .join(" ")
        .replace('=', " ")
}

/// Whether a process (its `comm` and arguments, the program first) is
/// the one `entry` names: the name, then each further word of the entry
/// among the arguments, in that order, and none of the words after `!`.
/// An option with its value is one word, `-c=eth1`; `!-c` is `-c` with
/// any value. An `anyway` run with `--observe` steers nothing and is not
/// one.
pub fn is_steerer(entry: &str, comm: &str, args: &[&str]) -> bool {
    let mut words = entry.split(' ');
    if words.next() != Some(comm) {
        return false;
    }
    let (not, rest): (Vec<&str>, Vec<&str>) = words.partition(|w| w.starts_with('!'));
    let given = options(comm, args);
    let name = |a: &str| a.split('=').next().unwrap_or_default().to_string();
    if not.iter().any(|w| given.iter().any(|a| name(a) == w[1..])) {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    if comm == "anyway" && args.contains(&"--observe") {
        return false;
    }
    let mut at = given.iter();
    rest.iter().all(|w| at.any(|a| a == w))
}

/// Looks once for the running programs `entries` name (other than this
/// process); see [`is_steerer`]. An error when `/proc` cannot be read:
/// then nothing is known.
pub fn look_for_steerers(entries: &[&str]) -> io::Result<Look> {
    look_in(Path::new("/proc"), entries)
}

/// The initial PID namespace's own inode number, the same on every Linux
/// (`PROC_PID_INIT_INO` in `linux/proc_ns.h`).
const HOST_PID_NAMESPACE: &str = "pid:[4026531836]";

/// `CAP_SYS_TIME`'s bit in the capability sets of `/proc/PID/status`.
const CAP_SYS_TIME: u32 = 25;

/// Whether an error on a file of a process is that the process has ended.
fn gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

fn look_in(proc_dir: &Path, entries: &[&str]) -> io::Result<Look> {
    let own = std::process::id();
    let failed = |e: io::Error| {
        let why = format!(
            "could not read {} ({e}): not known whether another program steers the clock",
            proc_dir.display()
        );
        io::Error::new(e.kind(), why)
    };
    let mut found = Vec::new();
    let mut unread = Vec::new();
    let mut saw_init = false;
    for entry in std::fs::read_dir(proc_dir).map_err(failed)? {
        let entry = entry.map_err(failed)?;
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
        match look_at(&entry.path(), entries) {
            Ok(name) => {
                saw_init |= pid == 1;
                found.extend(name.map(|name| Steerer { pid, name }));
            }
            Err(e) if gone(&e) => {}
            Err(_) => unread.push(pid),
        }
    }
    found.sort_by_key(|s| s.pid);
    unread.sort_unstable();
    let namespace = std::fs::read_link(proc_dir.join("self/ns/pid"));
    let unseen = if !namespace.is_ok_and(|n| n.as_os_str() == HOST_PID_NAMESPACE) {
        Some("this is a container, or may be one, and sees its own processes only".to_string())
    } else if !saw_init {
        Some("/proc does not show every process (mounted hidepid)".to_string())
    } else {
        unread.first().map(|pid| {
            let n = unread.len();
            format!("{n} processes could not be looked at (pid {pid} the first)")
        })
    };
    Ok(Look {
        found,
        unseen: unseen
            .map(|why| format!("{why}: another program steering the clock may be there unseen")),
    })
}

/// The name of the process at `dir` if one of `entries` names it and it
/// can steer.
fn look_at(dir: &Path, entries: &[&str]) -> io::Result<Option<String>> {
    let comm = std::fs::read(dir.join("comm"))?;
    let comm = String::from_utf8_lossy(&comm);
    let comm = comm.trim_end();
    if !entries.iter().any(|e| e.split(' ').next() == Some(comm)) {
        return Ok(None);
    }
    // Ended but not yet reaped by its parent: it does nothing any more.
    let stat = std::fs::read(dir.join("stat"))?;
    let stat = String::from_utf8_lossy(&stat);
    let state = stat.rsplit(')').next().unwrap_or_default().trim_start();
    if state.starts_with(['Z', 'X']) {
        return Ok(None);
    }
    let cmdline = std::fs::read(dir.join("cmdline"))?;
    let cmdline = String::from_utf8_lossy(&cmdline);
    let args: Vec<&str> = cmdline.split('\0').filter(|a| !a.is_empty()).collect();
    let Some(entry) = entries.iter().find(|e| is_steerer(e, comm, &args)) else {
        return Ok(None);
    };
    // Whether an anyway-ntpd steers is in its settings, not its arguments;
    // one that only serves runs without the right to.
    if comm == "anyway-ntpd" {
        let status = std::fs::read(dir.join("status"))?;
        let status = String::from_utf8_lossy(&status);
        let caps = status
            .lines()
            .find_map(|l| u64::from_str_radix(l.strip_prefix("CapEff:")?.trim(), 16).ok());
        if caps.is_some_and(|c| c >> CAP_SYS_TIME & 1 == 0) {
            return Ok(None);
        }
    }
    Ok(Some(entry_name(entry)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn steers(args: &[&str]) -> bool {
        let comm = args[0].rsplit('/').next().unwrap();
        SYSTEM_CLOCK_STEERERS
            .iter()
            .any(|e| is_steerer(e, &comm[..comm.len().min(15)], args))
    }

    #[test]
    fn programs_that_steer_the_system_clock() {
        for args in [
            &["chronyd", "-u", "chrony"][..],
            &["chronyd", "-f", "x.conf"],
            // The value of an option is not an option.
            &["chronyd", "-uproxy"],
            &["chronyd", "-nu", "-x"],
            &["chronyd", "-F", "-1"],
            &["/usr/sbin/ntpd", "-g"],
            &["busybox", "ntpd", "-n"],
            &["ntp-daemon", "--config", "/etc/ntpd-rs/ntp.toml"],
            &["anyway-ntpd", "run", "--config", "x.toml"],
            &["systemd-timesyncd"],
            &["ptp4l", "-i", "eth0", "-S", "-s"],
            &["ptp4l", "-i", "eth0", "-mS"],
            &["ptp4l", "-i", "eth0", "--time_stamping", "software"],
            &["ptp4l", "--time_stamping=software", "-i", "eth0"],
            &["phc2sys", "-a", "-r"],
            &["phc2sys", "-s", "eth0", "-w"],
            &["phc2sys", "-s", "eth0", "-c", "CLOCK_REALTIME"],
            &["phc2sys", "-s", "eth0", "-mcCLOCK_REALTIME"],
            &["anyway", "phc", "sys"],
            &["anyway", "--domain", "0", "ptp", "sys"],
        ] {
            assert!(steers(args), "{args:?}");
        }
    }

    #[test]
    fn programs_that_do_not() {
        for args in [
            &["chronyd", "-x"][..],
            &["chronyd", "-dx", "-f", "/etc/chrony.conf"],
            &["chronyd", "-uproxy", "-x"],
            &["ptp4l", "-i", "eth0", "-H", "-s"],
            &["ptp4l", "-iS0"],
            &["ptp4l", "--summary_interval", "4"],
            &["ptp4l", "--time_stamping", "hardware"],
            &["phc2sys", "-c", "eth1", "-s", "CLOCK_REALTIME"],
            &["phc2sys", "-ceth1", "-s", "eth0"],
            &["busybox", "sh"],
            &["anyway-ntpd", "sources"],
            &["anyway", "ptp", "sys", "--observe"],
            &["anyway", "ptp"],
            &["anyway", "phc", "offset"],
            &["ts2phc"],
        ] {
            assert!(!steers(args), "{args:?}");
        }
    }

    #[test]
    fn steerers_of_a_card() {
        let is = |args: &[&str]| PHC_STEERERS.iter().any(|e| is_steerer(e, args[0], args));
        for args in [
            &["ts2phc"][..],
            &["ptp4l", "-i", "eth0"],
            &["phc2sys", "-c", "eth1", "-s", "CLOCK_REALTIME"],
            &["timemaster"],
            &["anyway", "phc", "gnss", "--phc", "0"],
        ] {
            assert!(is(args), "{args:?}");
        }
        for args in [
            &["ptp4l-x"][..],
            &["anyway", "gnss", "phc"],
            &["anyway", "phc", "gnss", "--observe"],
            &["anyway-x", "phc", "gnss"],
        ] {
            assert!(!is(args), "{args:?}");
        }
        assert_eq!(entry_name("chronyd !-x"), "chronyd");
        assert_eq!(entry_name("ptp4l -S"), "ptp4l -S");
        assert_eq!(
            entry_name("phc2sys -c=CLOCK_REALTIME"),
            "phc2sys -c CLOCK_REALTIME"
        );
    }

    /// A made-up `/proc`.
    struct Proc(PathBuf);

    impl Proc {
        fn new(name: &str) -> Proc {
            let dir = std::env::temp_dir().join(format!("steerers-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("self/ns")).unwrap();
            let p = Proc(dir);
            p.namespace("pid:[4026531836]");
            p.add(1, "systemd", 'S', &["/sbin/init"]);
            p
        }
        fn namespace(&self, id: &str) {
            let link = self.0.join("self/ns/pid");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(id, link).unwrap();
        }
        fn add(&self, pid: u32, comm: &str, state: char, args: &[&str]) {
            let dir = self.0.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(dir.join("stat"), format!("{pid} ({comm}) {state} 1 1")).unwrap();
            std::fs::write(dir.join("cmdline"), args.join("\0")).unwrap();
            self.caps(pid, "0000000002000000");
        }
        fn caps(&self, pid: u32, eff: &str) {
            let status = format!("Name:\tx\nCapEff:\t{eff}\n");
            std::fs::write(self.0.join(format!("{pid}/status")), status).unwrap();
        }
        fn look(&self) -> std::io::Result<Look> {
            look_in(&self.0, SYSTEM_CLOCK_STEERERS)
        }
    }

    impl Drop for Proc {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_look_at_the_whole_machine() {
        let p = Proc::new("whole");
        let look = p.look().unwrap();
        assert!(look.found.is_empty() && look.unseen.is_none(), "{look:?}");
        p.add(70, "chronyd", 'S', &["/usr/sbin/chronyd", "-F", "2"]);
        p.add(60, "phc2sys", 'S', &["phc2sys", "-c", "eth1"]);
        let look = p.look().unwrap();
        assert_eq!(look.found.len(), 1);
        assert_eq!(
            (look.found[0].pid, look.found[0].name.as_str()),
            (70, "chronyd")
        );
        assert_eq!(look.unseen, None);
    }

    #[test]
    fn a_container_is_not_the_whole_machine() {
        let p = Proc::new("container");
        p.namespace("pid:[4026532786]");
        assert!(p.look().unwrap().unseen.unwrap().contains("container"));
        std::fs::remove_file(p.0.join("self/ns/pid")).unwrap();
        assert!(p.look().unwrap().unseen.is_some());
        // Hidden processes: no process 1.
        let p = Proc::new("hidepid");
        std::fs::remove_dir_all(p.0.join("1")).unwrap();
        assert!(p.look().unwrap().unseen.unwrap().contains("hidepid"));
    }

    #[test]
    fn what_cannot_be_read_is_said() {
        let p = Proc::new("unreadable");
        p.add(70, "chronyd", 'S', &["chronyd"]);
        // A directory in its place: an error that is not "gone", for root
        // too.
        std::fs::remove_file(p.0.join("70/cmdline")).unwrap();
        std::fs::create_dir(p.0.join("70/cmdline")).unwrap();
        let look = p.look().unwrap();
        assert!(look.unseen.unwrap().contains("70"));
        // Gone between the listing and the look: not there, not unknown.
        std::fs::remove_dir(p.0.join("70/cmdline")).unwrap();
        assert_eq!(p.look().unwrap(), Look::default());
        let nowhere = p.0.join("none");
        assert!(look_in(&nowhere, SYSTEM_CLOCK_STEERERS).is_err());
    }

    #[test]
    fn the_dead_and_the_powerless_steer_nothing() {
        let p = Proc::new("dead");
        // Not yet reaped: it has no arguments any more.
        p.add(70, "chronyd", 'Z', &[]);
        p.add(71, "ntpd", 'Z', &[]);
        // Serves only: it has no right to set the clock.
        p.add(72, "anyway-ntpd", 'S', &["anyway-ntpd", "run"]);
        p.caps(72, "0000000000000400");
        assert_eq!(p.look().unwrap(), Look::default());
        p.caps(72, "0000000002000000");
        assert_eq!(p.look().unwrap().found.len(), 1);
    }

    #[test]
    fn this_process_is_not_its_own_steerer() {
        let me = std::fs::read_to_string("/proc/self/comm").unwrap();
        let look = look_for_steerers(&[me.trim_end()]).unwrap();
        assert!(look.found.iter().all(|s| s.pid != std::process::id()));
    }
}
