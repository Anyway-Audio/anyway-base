// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! A device's identity: one long-lived ECDSA P-256 key, known to others by
//! its fingerprint.

use crate::rand_core::CryptoRng;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A key that does not read: not P-256, not the format, or not a point of
/// the curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a P-256 key in the expected format")
    }
}

impl core::error::Error for KeyError {}

/// The SHA-256 of a public key's SubjectPublicKeyInfo (DER, the point
/// uncompressed): what a peer is known by. Of the key, not of a
/// certificate, so a new certificate on the same key stays paired. Public,
/// not a secret.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint(pub [u8; 32]);

/// A P-256 SubjectPublicKeyInfo up to its point (RFC 5480), which follows
/// uncompressed, 65 bytes.
const SPKI_HEAD: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

impl Fingerprint {
    /// The fingerprint a key with this uncompressed point has. Two hashes'
    /// work and no curve arithmetic: whether it is a point at all is not
    /// looked at.
    pub(crate) fn of_point(point: &[u8; 65]) -> Fingerprint {
        let hash = Sha256::new().chain_update(SPKI_HEAD).chain_update(point);
        Fingerprint(hash.finalize().into())
    }

    /// The first 16 hex digits in four groups, for people:
    /// `1a2b 3c4d 5e6f 7081`. To recognise a device in a list, never to
    /// decide trust.
    pub fn short(&self) -> String {
        let mut s = String::with_capacity(19);
        for (i, b) in self.0.iter().take(8).enumerate() {
            if i > 0 && i % 2 == 0 {
                s.push(' ');
            }
            let _ = fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
        }
        s
    }
}

/// 64 lower-case hex digits.
impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Exactly what `Display` writes: 64 lower-case hex digits.
impl FromStr for Fingerprint {
    type Err = KeyError;

    fn from_str(s: &str) -> Result<Fingerprint, KeyError> {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(KeyError),
        };
        let mut out = [0; 32];
        if s.len() != 64 {
            return Err(KeyError);
        }
        for (o, pair) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
            *o = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Ok(Fingerprint(out))
    }
}

/// A peer's public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// From a SubjectPublicKeyInfo in DER (what a certificate holds).
    pub fn from_spki_der(der: &[u8]) -> Result<PublicKey, KeyError> {
        VerifyingKey::from_public_key_der(der)
            .map(PublicKey)
            .map_err(|_| KeyError)
    }

    /// From an uncompressed point (65 bytes, SEC 1).
    pub(crate) fn from_point(point: &[u8; 65]) -> Result<PublicKey, KeyError> {
        if point[0] != 4 {
            return Err(KeyError);
        }
        VerifyingKey::from_sec1_bytes(point)
            .map(PublicKey)
            .map_err(|_| KeyError)
    }

    pub(crate) fn point(&self) -> [u8; 65] {
        let mut out = [0; 65];
        out.copy_from_slice(self.0.as_affine().to_sec1_point(false).as_bytes());
        out
    }

    /// Its fingerprint, always over the uncompressed form, so one key has
    /// one fingerprint however it was written.
    pub fn fingerprint(&self) -> Fingerprint {
        let der = self
            .0
            .to_public_key_der()
            .expect("a P-256 key has a DER form");
        Fingerprint(Sha256::digest(der.as_bytes()).into())
    }

    /// Whether `signature` (64 bytes, r then s) is this key's over `message`.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        Signature::from_slice(signature).is_ok_and(|s| self.0.verify(message, &s).is_ok())
    }
}

/// A device's own key pair. The private half leaves only through
/// [`DeviceKey::to_pkcs8_der`], for the host's key file and its TLS stack;
/// it is wiped from memory when this is dropped, and never printed.
#[derive(Clone)]
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    /// A new key from `rng`, the system's generator.
    pub fn generate(rng: &mut (impl CryptoRng + ?Sized)) -> DeviceKey {
        DeviceKey(SigningKey::generate_from_rng(rng))
    }

    /// From PKCS #8 DER (unencrypted), as [`DeviceKey::to_pkcs8_der`]
    /// writes it.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<DeviceKey, KeyError> {
        SigningKey::from_pkcs8_der(der)
            .map(DeviceKey)
            .map_err(|_| KeyError)
    }

    /// The private key as PKCS #8 DER, unencrypted: keep it where only this
    /// device's program can read it.
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        self.0
            .to_pkcs8_der()
            .expect("a P-256 key has a PKCS #8 form")
            .to_bytes()
    }

    /// The public half.
    pub fn public(&self) -> PublicKey {
        PublicKey(*self.0.verifying_key())
    }

    /// The public half's fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.public().fingerprint()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        let s: Signature = self.0.sign(message);
        s.to_bytes().into()
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKey({})", self.fingerprint().short())
    }
}
