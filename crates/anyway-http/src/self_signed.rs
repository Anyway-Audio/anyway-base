// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A certificate a device makes for itself (feature `self-signed`), for a
//! LAN with no certificate authority.
//!
//! **What it is worth.** The connection is private from who only listens.
//! It does not say who the device is: a browser shows a full-page warning
//! the first time (Chromium: `ERR_CERT_AUTHORITY_INVALID`), and somebody
//! in between can show a certificate of their own and get the same
//! warning. Only a person who compares the
//! [fingerprint](SelfMade::fingerprint) with the one the device shows by
//! another way knows the difference. A WebSocket or a `fetch` to such a
//! device fails without a word until the warning has been passed in a tab
//! of its own. BCP-003-01 allows self-signed certificates only where no
//! authority can be had, exchanged by hand; an NMOS controller refuses one
//! it was not given.
//!
//! So this is never put in by itself: a program asks for it. It is an
//! ECDSA P-256 one, so TLS 1.2 clients that have only RSA suites are
//! refused.

use std::io::Write;
use std::path::Path;
use std::prelude::rust_2024::*;
use std::time::{Duration, SystemTime};

use base64ct::{Base64, Encoding};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};

use crate::authority::{Key, authority};
use crate::tls::{Identity, TlsError};

/// How long a certificate made here is good for: 820 days. Apple's systems
/// refuse a server's certificate good for more than 825.
pub const LIFETIME: Duration = Duration::from_secs(820 * 86_400);
/// How long before now it begins, for a client whose clock is behind.
const EARLIER: Duration = Duration::from_secs(86_400);
/// The most names in one.
pub const MAX_NAMES: usize = 16;

/// A certificate just made and its key. Its `Debug` shows only the
/// fingerprint.
pub struct SelfMade {
    certificate: Vec<u8>,
    key: Vec<u8>,
}

impl std::fmt::Debug for SelfMade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfMade")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl SelfMade {
    /// A new key, and a certificate for `names` (DNS names, `.local` ones
    /// among them; no addresses, as BCP-003-01 has it) good from a day
    /// before `now` for [`LIFETIME`]. `now` must be right within a day: a
    /// device that does not know the time should wait until it does. Keep
    /// it, and make a new one before its time is up: every new one is a new
    /// warning in every browser.
    pub fn new(names: &[&str], now: SystemTime) -> Result<SelfMade, TlsError> {
        if names.is_empty() || names.len() > MAX_NAMES {
            return Err(TlsError::BadName);
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        for name in names {
            let name = match authority(name) {
                Some(a) if a.text.eq_ignore_ascii_case(name) => match a.host {
                    Key::Name(name) => name,
                    _ => return Err(TlsError::BadName),
                },
                _ => return Err(TlsError::BadName),
            };
            // The first is the common name too, where it fits (64
            // characters at most, RFC 5280).
            if params.subject_alt_names.is_empty() && name.len() <= 64 {
                params
                    .distinguished_name
                    .push(DnType::CommonName, name.as_str());
            }
            let name = name.try_into().map_err(|_| TlsError::BadName)?;
            params.subject_alt_names.push(SanType::DnsName(name));
        }
        let from = now.checked_sub(EARLIER).ok_or(TlsError::NotMade)?;
        params.not_before = from.into();
        params.not_after = (from + LIFETIME).into();
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Said, not left to rcgen, whose own choice is P-384: dearer some
        // twenty times to sign with on a small device.
        let key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| TlsError::NotMade)?;
        let certificate = params.self_signed(&key).map_err(|_| TlsError::NotMade)?;
        Ok(SelfMade {
            certificate: certificate.der().to_vec(),
            key: key.serialize_der(),
        })
    }

    /// The certificate, DER: to keep, and for a person to import.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The private key, PKCS #8 DER: to keep where only this program reads.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// SHA-256 of the certificate as browsers show it (`AB:CD:…`), for a
    /// person to compare.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.certificate)
    }

    /// Keeps it in two PEM files, for [`Identity::from_files`] at the next
    /// start: each written anew beside the old one and put in its place
    /// whole. On Unix only the owner may read the key's (mode 0600), from
    /// its first byte. **On Windows it gets the rights of its folder**: use
    /// one that only the program's user can read.
    pub fn store(&self, chain: &Path, key: &Path) -> Result<(), TlsError> {
        // The key first: with the old certificate it does not match, which
        // the next start sees, should this one end between the two.
        write(key, &pem("PRIVATE KEY", &self.key))?;
        write(chain, &pem("CERTIFICATE", &self.certificate))
    }

    /// For [`Tls::new`](crate::tls::Tls::new).
    pub fn identity(&self) -> Result<Identity, TlsError> {
        Identity::from_der(vec![self.certificate.clone()], self.key.clone())
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.extend(line.iter().copied().map(char::from));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Writes `text` to a new file of the owner's alone, then gives it the name
/// `path`.
fn write(path: &Path, text: &str) -> Result<(), TlsError> {
    let failed = |e: std::io::Error| TlsError::Unwritable(e.kind());
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    // One left by a start that ended in the middle.
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed(e)),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&new).map_err(failed)?;
    file.write_all(text.as_bytes()).map_err(failed)?;
    file.sync_all().map_err(failed)?;
    drop(file);
    std::fs::rename(&new, path).map_err(failed)
}

/// SHA-256 of a certificate (DER), as browsers show it.
pub fn fingerprint(certificate: &[u8]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, certificate);
    let bytes: Vec<String> = hash.as_ref().iter().map(|b| format!("{b:02X}")).collect();
    bytes.join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_is_made_for_names_only() {
        let now = SystemTime::now();
        let made = SelfMade::new(&["stage-1.example", "Desk.example"], now).unwrap();
        assert!(made.identity().is_ok());
        // P-256, as this module says (ring takes a key only as what it is).
        let p256 = &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let rng = ring::rand::SystemRandom::new();
        assert!(ring::signature::EcdsaKeyPair::from_pkcs8(p256, made.key(), &rng).is_ok());
        assert_eq!(made.fingerprint().len(), 32 * 3 - 1);
        let other = SelfMade::new(&["stage-1.example"], now).unwrap();
        assert_ne!(made.key(), other.key());
        for bad in [
            "192.0.2.1",
            "[2001:db8::1]",
            "*.local",
            "",
            "a:80",
            "a b",
            "a/b",
        ] {
            assert_eq!(
                SelfMade::new(&["a.example", bad], now).err(),
                Some(TlsError::BadName),
                "{bad}"
            );
        }
        assert!(SelfMade::new(&[], now).is_err());
        assert!(SelfMade::new(&["a.example"; MAX_NAMES + 1], now).is_err());
    }

    #[test]
    fn it_is_kept_between_starts() {
        let dir = std::env::temp_dir().join(format!("anyway-http-made-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (chain, key) = (dir.join("chain.pem"), dir.join("key.pem"));
        // One a start left behind, which others can read.
        std::fs::write(dir.join("key.pem.new"), "old").unwrap();
        let made = SelfMade::new(&["a.example"], SystemTime::now()).unwrap();
        let stored = [made.store(&chain, &key), made.store(&chain, &key)];
        let kept = Identity::from_files(&chain, &key);
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777
        };
        let left = std::fs::read_dir(&dir).unwrap().count();
        let nowhere = made.store(&dir.join("none/a"), &dir.join("none/b"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(stored, [Ok(()), Ok(())]);
        assert!(!kept.unwrap().key_readable_by_group());
        #[cfg(unix)]
        assert_eq!(mode, 0o600);
        assert_eq!(left, 2);
        assert!(matches!(nowhere, Err(TlsError::Unwritable(_))));
    }

    #[test]
    fn its_key_is_in_no_debug() {
        let made = SelfMade::new(&["a.example"], SystemTime::now()).unwrap();
        let shown = format!("{made:?} {:?}", made.identity().unwrap());
        // Eight bytes of it, as Debug or as hexadecimal would show them.
        for part in made.key().windows(8) {
            let list = format!("{part:?}");
            assert!(!shown.contains(list.trim_matches(['[', ']'])));
        }
        assert!(shown.len() < 400, "{shown}");
    }
}
