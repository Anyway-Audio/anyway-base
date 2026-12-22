// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The hosts a listener serves beside its rule's own, changeable while
//! it runs (feature `tokio`).

use std::prelude::rust_2024::*;
use std::sync::{Arc, RwLock};

/// The most hosts a list holds.
pub const MAX_HOSTS: usize = 64;

/// Hosts a listener serves beside those of its
/// [`HostRule`](crate::authority::HostRule): the computer's own names, a
/// name given by the person. A handle to one shared list, cheap to clone;
/// every clone sees every change, and a change applies to the next
/// request. Each entry is one exact host as written in a `Host` without
/// its port (a name, or an address literal, IPv6 in its brackets): no
/// wildcard, no range. Stored in lower case. At most [`MAX_HOSTS`].
#[derive(Clone, Debug, Default)]
pub struct HostList {
    inner: Arc<RwLock<Vec<String>>>,
}

impl HostList {
    /// An empty list.
    pub fn new() -> HostList {
        HostList::default()
    }

    /// A list of `hosts`.
    pub fn of<'a>(hosts: impl IntoIterator<Item = &'a str>) -> HostList {
        let list = HostList::new();
        for host in hosts {
            list.insert(host);
        }
        list
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<String>> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds `host`; false when the list is full or `host` is empty.
    /// Adding a host twice keeps one.
    pub fn insert(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let mut list = self.write();
        if host.is_empty() {
            return false;
        }
        if list.contains(&host) {
            return true;
        }
        if list.len() >= MAX_HOSTS {
            return false;
        }
        list.push(host);
        true
    }

    /// Takes `host` out; whether it was there.
    pub fn remove(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let mut list = self.write();
        let before = list.len();
        list.retain(|h| *h != host);
        list.len() != before
    }

    /// The hosts now.
    pub fn to_vec(&self) -> Vec<String> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_shared_lower_case_and_bounded() {
        let list = HostList::of(["Desk.Example"]);
        let other = list.clone();
        assert!(other.insert("203.0.113.9") && other.insert("desk.example"));
        assert_eq!(list.to_vec(), ["desk.example", "203.0.113.9"]);
        assert!(list.remove("DESK.example") && !list.remove("desk.example"));
        assert!(!list.insert(""));
        for n in 0..MAX_HOSTS {
            list.insert(&format!("h{n}.example"));
        }
        assert_eq!(list.to_vec().len(), MAX_HOSTS);
        assert!(!list.insert("one-more.example"));
    }
}
