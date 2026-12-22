// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! HTTPS for this crate's listeners, as AMWA BCP-003-01 (v1.0) asks of a
//! server (feature `tls`), with rustls and ring.
//!
//! **Versions and suites.** TLS 1.3 and 1.2, nothing older. The suites are
//! the ones BCP-003-01 lists that rustls has, in the document's order, and
//! the server's order decides:
//!
//! - TLS 1.3: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (all it lists);
//! - TLS 1.2: ECDHE with ECDSA, then with RSA, each with AES-128-GCM, then
//!   AES-256-GCM. The mandatory one (ECDHE, RSA, AES-128-GCM) needs an RSA
//!   certificate: a device with only an ECDSA one does not meet it.
//!
//! Left out: the CBC and the finite-field DHE suites the document says a
//! server SHOULD have. rustls has neither, on purpose, and every client
//! must have the mandatory suite. Keys are agreed on X25519 or P-256.
//! ChaCha20 under TLS 1.2 is left out too:
//! rustls has it, the document does not list it. There is no compression,
//! no early data (a request sent in it could be replayed) and no
//! renegotiation.
//!
//! **HTTP, HTTPS or both** is said per listener: a listener given a [`Tls`]
//! ([`crate::api::Server::tls`], [`crate::page::Pool::with_tls`]) speaks
//! only HTTPS, and one without speaks only HTTP. For both, bind two ports.
//! One port never guesses which it is, and nothing redirects.
//!
//! **Certificates** come as [`Identity`]s, more than one if wanted: BCP-003-01
//! asks for an RSA and an ECDSA one. Each connection gets the first its
//! client can check. [`Tls::replace`] changes them while the listener runs.
//!
//! **HSTS** is off until asked for ([`Hsts`]), as it can lock a browser
//! out of a device.

use std::fmt;
use std::io;
use std::path::Path;
use std::prelude::rust_2024::*;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::{cipher_suite, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SignatureAlgorithm, SupportedCipherSuite};
use tokio::net::TcpStream;

use crate::conn::Conn;

/// How long a client has, from the accept, to finish its TLS handshake on
/// an API listener. A page listener counts the handshake in its
/// [`crate::page::WebOptions::head_timeout`].
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// The most certificates and keys read from one file, in bytes.
const MAX_PEM_BYTES: u64 = 256 * 1024;

/// The suites, in the order BCP-003-01 gives for each version.
static SUITES: [SupportedCipherSuite; 7] = [
    cipher_suite::TLS13_AES_128_GCM_SHA256,
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

/// The versions BCP-003-01 allows.
static VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS13, &rustls::version::TLS12];

/// ring's part of rustls. rustls calls it deprecated (0.23.48) for having
/// no post-quantum key exchange: what is recorded today could be read by a
/// large quantum computer of some later day. Control traffic does not stay
/// secret that long, and the other library would be a second one beside
/// the ring that Anyway's secure transport already has.
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn provider() -> Arc<CryptoProvider> {
    let ring = ring_provider();
    Arc::new(CryptoProvider {
        cipher_suites: SUITES.to_vec(),
        // Not P-384, ring's third: rustls takes it before the other two
        // whenever a client has it at all (seen with testssl.sh in every
        // browser it imitates), which costs a second round trip, as no
        // client begins with it, and the dearest arithmetic of the three.
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
        ..ring
    })
}

/// Why a certificate, a key or a name was not taken. It never holds any
/// part of what was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsError {
    /// The file could not be read.
    Unreadable(io::ErrorKind),
    /// The key's file can be read by every user of this machine.
    KeyReadableByAll,
    /// No certificate in the text, or a damaged one.
    BadCertificate,
    /// No private key in the text, or one of a kind not taken (taken:
    /// ECDSA P-256 and P-384, Ed25519, RSA of 2048 to 4096 bits).
    BadKey,
    /// The key is not the certificate's.
    KeyMismatch,
    /// No certificate at all was given.
    NoIdentity,
    /// Not a DNS name: an address, a wildcard, or not a name.
    BadName,
    /// The system gave no random numbers, or no certificate could be made.
    NotMade,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TlsError::Unreadable(kind) => return write!(f, "the file cannot be read: {kind}"),
            TlsError::KeyReadableByAll => {
                "the private key's file can be read by every user of this machine (chmod o-rwx)"
            }
            TlsError::BadCertificate => "no certificate could be read (PEM, the device's own first)",
            TlsError::BadKey => {
                "no private key could be read (PEM; ECDSA P-256 or P-384, Ed25519, or RSA of 2048 to 4096 bits)"
            }
            TlsError::KeyMismatch => "the private key is not the certificate's",
            TlsError::NoIdentity => "HTTPS needs at least one certificate",
            TlsError::BadName => "a certificate names DNS names only, no address and no wildcard",
            TlsError::NotMade => "the certificate could not be made",
        })
    }
}

impl std::error::Error for TlsError {}

/// A certificate with its chain and its private key. Its `Debug` shows the
/// kind of key and how many certificates, never the key.
#[derive(Clone)]
pub struct Identity {
    key: Arc<CertifiedKey>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("algorithm", &self.key.key.algorithm())
            .field("certificates", &self.key.cert.len())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// From DER: the device's certificate first, then the authorities that
    /// signed it up to (and best without) the root; and the key, PKCS #8.
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8: Vec<u8>) -> Result<Identity, TlsError> {
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        Identity::new(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
    }

    /// From PEM: the certificates as in [`Identity::from_der`], and the
    /// first private key in `key` (PKCS #8, PKCS #1 or SEC 1, not
    /// encrypted).
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Identity, TlsError> {
        // The parser's errors quote what they read: dropped, not passed on.
        let chain = CertificateDer::pem_slice_iter(chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| TlsError::BadCertificate)?;
        let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| TlsError::BadKey)?;
        Identity::new(chain, key)
    }

    /// From two PEM files the operator gives. On Unix a key's file that
    /// every user may read is refused.
    pub fn from_files(chain: &Path, key: &Path) -> Result<Identity, TlsError> {
        let chain = read(chain, false)?;
        let key = read(key, true)?;
        Identity::from_pem(&chain, &key)
    }

    /// The same, sending `response` (an OCSP response, DER) to clients that
    /// ask for one. Getting it from the authority, and a new one in time
    /// ([`Tls::replace`]), is the program's.
    pub fn with_ocsp(self, response: Vec<u8>) -> Identity {
        let mut key = (*self.key).clone();
        key.ocsp = Some(response);
        Identity { key: Arc::new(key) }
    }

    fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Identity, TlsError> {
        if chain.is_empty() {
            return Err(TlsError::BadCertificate);
        }
        let key = ring_provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| TlsError::BadKey)?;
        let key = CertifiedKey::new(chain, key);
        match key.keys_match() {
            Ok(()) => Ok(Identity { key: Arc::new(key) }),
            Err(rustls::Error::InconsistentKeys(_)) => Err(TlsError::KeyMismatch),
            Err(_) => Err(TlsError::BadCertificate),
        }
    }
}

fn read(path: &Path, secret: bool) -> Result<Vec<u8>, TlsError> {
    use std::io::Read;
    let unreadable = |e: io::Error| TlsError::Unreadable(e.kind());
    let file = std::fs::File::open(path).map_err(unreadable)?;
    // Asked of the open file, so that it is the one read.
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(unreadable)?.permissions().mode();
        if mode & 0o007 != 0 {
            return Err(TlsError::KeyReadableByAll);
        }
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    Ok(bytes)
}

/// Whether a browser is told to use only HTTPS with this host
/// (`Strict-Transport-Security`, RFC 6797). Off by default.
///
/// BCP-003-01 says a server SHOULD send it, for a year in production, and
/// SHOULD let the user turn it off. On a LAN it can do harm, and the device
/// cannot take it back, since the browser keeps it:
///
/// - it holds for the **host name, on every port** (RFC 6797 section 8.3):
///   a page the same name serves over plain HTTP on another port, the
///   routing page say, can no longer be opened by that name;
/// - with it a browser lets nobody pass a certificate it does not trust
///   (section 12.1): a device that later falls back to its own certificate
///   is shut to that browser for the rest of the year.
///
/// So ask for it where the plant's authority signs the certificates and
/// nothing on that name is plain HTTP. A browser ignores it for an address
/// and for a certificate it does not trust.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hsts {
    /// Not sent.
    #[default]
    Off,
    /// Sent, for this time. Zero makes a browser forget it.
    For(Duration),
}

impl Hsts {
    /// Twelve months: the least BCP-003-01 recommends in production.
    pub const YEAR: Hsts = Hsts::For(Duration::from_secs(31_536_000));

    /// The header's value.
    pub(crate) fn value(self) -> Option<String> {
        match self {
            Hsts::Off => None,
            Hsts::For(time) => Some(format!("max-age={}", time.as_secs())),
        }
    }
}

/// What makes a listener an HTTPS one: its certificates, changeable while
/// it runs. A handle, cheap to clone; every clone sees every change.
#[derive(Clone)]
pub struct Tls {
    config: Arc<RwLock<Arc<ServerConfig>>>,
    hsts: Hsts,
}

impl fmt::Debug for Tls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls")
            .field("hsts", &self.hsts)
            .finish_non_exhaustive()
    }
}

impl Tls {
    /// HTTPS with these certificates, the one liked best first (ECDSA
    /// before RSA is BCP-003-01's order, and the cheaper for a small
    /// device).
    pub fn new(identities: Vec<Identity>) -> Result<Tls, TlsError> {
        Ok(Tls {
            config: Arc::new(RwLock::new(config(identities)?)),
            hsts: Hsts::Off,
        })
    }

    /// The same with `hsts`. Read [`Hsts`] first.
    pub fn with_hsts(mut self, hsts: Hsts) -> Tls {
        self.hsts = hsts;
        self
    }

    /// Puts these certificates in the place of the ones held: for every
    /// connection accepted from now on, with no restart. Connections open
    /// keep theirs, and no session of before can be resumed. On an error
    /// nothing changes.
    pub fn replace(&self, identities: Vec<Identity>) -> Result<(), TlsError> {
        let new = config(identities)?;
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = new;
        Ok(())
    }

    pub(crate) fn hsts(&self) -> Hsts {
        self.hsts
    }

    /// The server's side of the handshake. **No deadline**: the caller
    /// owes one, and a bound on how many run ([`crate::api::Server`] and
    /// [`crate::page::Pool`] have both).
    pub async fn accept(&self, stream: TcpStream) -> io::Result<Conn> {
        let config = Arc::clone(&self.config.read().unwrap_or_else(|e| e.into_inner()));
        let stream = tokio_rustls::TlsAcceptor::from(config).accept(stream);
        Ok(Conn::tls(stream.await?))
    }
}

fn config(identities: Vec<Identity>) -> Result<Arc<ServerConfig>, TlsError> {
    if identities.is_empty() {
        return Err(TlsError::NoIdentity);
    }
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&VERSIONS)
        // Only suites without a version in common are an error here.
        .map_err(|_| TlsError::NotMade)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Choice(identities)));
    // The document's order, not the client's.
    config.ignore_client_order = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Gives each client the first certificate it can check.
#[derive(Debug)]
struct Choice(Vec<Identity>);

impl ResolvesServerCert for Choice {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // rustls has already left out the schemes that none of the suites
        // offered goes with.
        let schemes = hello.signature_schemes();
        let fits = |i: &&Identity| i.key.key.choose_scheme(schemes).is_some();
        self.0.iter().find(fits).map(|i| Arc::clone(&i.key))
    }
}

/// Whether one of these is an RSA certificate, which the mandatory suite
/// of TLS 1.2 needs: for a program to warn at its start.
pub fn meets_the_mandatory_suite(identities: &[Identity]) -> bool {
    identities
        .iter()
        .any(|i| i.key.key.algorithm() == SignatureAlgorithm::RSA)
}

/// The client's side, for what this crate itself fetches: the same
/// versions and suites, and only these authorities (PEM).
#[cfg(feature = "auth")]
pub(crate) fn client(roots: &[u8]) -> Result<Arc<rustls::ClientConfig>, TlsError> {
    let mut store = rustls::RootCertStore::empty();
    for root in CertificateDer::pem_slice_iter(roots) {
        let root = root.map_err(|_| TlsError::BadCertificate)?;
        store.add(root).map_err(|_| TlsError::BadCertificate)?;
    }
    if store.is_empty() {
        return Err(TlsError::BadCertificate);
    }
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&VERSIONS)
        .map_err(|_| TlsError::NotMade)?
        .with_root_certificates(store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
#[path = "tls_tests.rs"]
pub(crate) mod tests;
