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
//! **How many handshakes.** Each costs the device a signature, with an RSA
//! key some 11 to 15 ms of a small ARM core, and who asks for one pays
//! nothing. So one [`Tls`] begins at most [`HANDSHAKES_PER_SECOND`], and
//! [`HANDSHAKES_AT_ONCE`] after a quiet time ([`Tls::with_limit`]),
//! whatever the number of its listeners. A connection's turn is taken when
//! its first message is there and before anything is computed for it; one
//! that says nothing takes none, and one turn is for one connection, also
//! when it is asked to begin again. Past the limit a connection waits. The
//! turns go
//!
//! - to the addresses that lately (10 minutes) finished a handshake and had
//!   a good request answered before all others, but for every fourth turn;
//! - among these and among those, to the address whose last turn is the
//!   longest ago, so one that asks much delays mostly itself;
//! - for loopback from a budget of its own of the same size.
//!
//! What stays possible: LAN addresses by the dozen that ask without end
//! make a stranger wait for all of theirs, some fifty of them 5 s at 10 a
//! second, and hundreds longer than it is given (10 s on an API listener,
//! what is left of 5 s on a page's). An address that was served lately
//! still gets through, until as many as these have been served too. A
//! registry, which hundreds of nodes come back to after a power cut, wants
//! a higher limit: 100 a second, say.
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
use crate::turns::Turns;

/// How long a client of an API listener has to send its first message,
/// from the accept, and again to finish its handshake, from its turn. A
/// page listener counts both, and the wait between them, in its
/// [`crate::page::WebOptions::head_timeout`].
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection of an API listener waits for its turn.
pub const TURN_TIMEOUT: Duration = Duration::from_secs(10);
/// The most handshakes begun in one second ([`Tls::with_limit`]).
pub const HANDSHAKES_PER_SECOND: u32 = 10;
/// The most handshakes begun at once after a quiet time
/// ([`Tls::with_limit`]).
pub const HANDSHAKES_AT_ONCE: u32 = 20;
/// The most of a first message that is waited for before its turn: a
/// ClientHello with a post-quantum key is under 2 KiB.
const FIRST_MESSAGE_BYTES: usize = 4096;
/// How often a first message begun is looked at again.
const LOOK: Duration = Duration::from_millis(10);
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
pub(crate) static VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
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

pub(crate) fn provider() -> Arc<CryptoProvider> {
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
    /// The file could not be written.
    Unwritable(io::ErrorKind),
    /// The key's file can be read by every user of this machine.
    KeyReadableByAll,
    /// The key's file can be changed by its group or by every user.
    KeyWritableByOthers,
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
            TlsError::Unwritable(kind) => return write!(f, "the file cannot be written: {kind}"),
            TlsError::KeyWritableByOthers => {
                "the private key's file can be changed by others than its owner (chmod go-w)"
            }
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
    group_reads: bool,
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
    /// every user may read, or that others than its owner may write, is
    /// refused; one that its group may read is taken
    /// ([`Identity::key_readable_by_group`]).
    ///
    /// **On Windows nothing of that is checked**: who may read the file is
    /// for its installer to see to.
    pub fn from_files(chain: &Path, key: &Path) -> Result<Identity, TlsError> {
        let (chain, _) = read(chain, false)?;
        let (key, group_reads) = read(key, true)?;
        let identity = Identity::from_pem(&chain, &key)?;
        Ok(Identity {
            group_reads,
            ..identity
        })
    }

    /// Whether the key came from a file that its group may read, for the
    /// program to warn of: right where a group exists for that, and else
    /// a mistake.
    pub fn key_readable_by_group(&self) -> bool {
        self.group_reads
    }

    /// The same, sending `response` (an OCSP response, DER) to clients that
    /// ask for one. Getting it from the authority, and a new one in time
    /// ([`Tls::replace`]), is the program's.
    pub fn with_ocsp(self, response: Vec<u8>) -> Identity {
        let mut key = (*self.key).clone();
        key.ocsp = Some(response);
        Identity {
            key: Arc::new(key),
            ..self
        }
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
            Ok(()) => Ok(Identity {
                key: Arc::new(key),
                group_reads: false,
            }),
            Err(rustls::Error::InconsistentKeys(_)) => Err(TlsError::KeyMismatch),
            Err(_) => Err(TlsError::BadCertificate),
        }
    }
}

/// A file's bytes, and whether its group may read it (asked only of a
/// `secret` one).
fn read(path: &Path, secret: bool) -> Result<(Vec<u8>, bool), TlsError> {
    use std::io::Read;
    let unreadable = |e: io::Error| TlsError::Unreadable(e.kind());
    let file = std::fs::File::open(path).map_err(unreadable)?;
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut group_reads = false;
    // Asked of the open file, so that it is the one read.
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(unreadable)?.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(TlsError::KeyWritableByOthers);
        }
        if mode & 0o007 != 0 {
            return Err(TlsError::KeyReadableByAll);
        }
        group_reads = mode & 0o040 != 0;
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    Ok((bytes, group_reads))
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
    turns: Turns,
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
            turns: Turns::new(HANDSHAKES_PER_SECOND, HANDSHAKES_AT_ONCE),
        })
    }

    /// The same, beginning at most `per_second` handshakes a second and
    /// `at_once` after a quiet time (each at least 1). See the module: what
    /// a device can pay for is one thing, how many clients it has another.
    pub fn with_limit(mut self, per_second: u32, at_once: u32) -> Tls {
        self.turns = Turns::new(per_second, at_once);
        self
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

    pub(crate) fn turns(&self) -> &Turns {
        &self.turns
    }

    /// The server's side of a connection's beginning: waits for its first
    /// message, then for its turn, then does the handshake. **No
    /// deadline**: the caller owes one, and a bound on how many wait
    /// ([`crate::api::Server`] and [`crate::page::Pool`] have both).
    pub async fn accept(&self, stream: TcpStream) -> io::Result<Conn> {
        if first_message(&stream).await? {
            self.turns.turn(stream.peer_addr()?.ip()).await;
        }
        self.handshake(stream).await
    }

    /// The handshake itself, whose turn it is.
    pub(crate) async fn handshake(&self, stream: TcpStream) -> io::Result<Conn> {
        let config = Arc::clone(&self.config.read().unwrap_or_else(|e| e.into_inner()));
        let stream = tokio_rustls::TlsAcceptor::from(config).accept(stream.into());
        Ok(Conn::tls(stream.await?))
    }
}

/// Waits until the first message of a connection is there, or as much of it
/// as is waited for, without taking it: whether it can be a TLS handshake
/// (RFC 8446 section 5.1). One that cannot is refused by its first byte, at
/// no cost.
pub(crate) async fn first_message(stream: &TcpStream) -> io::Result<bool> {
    let mut seen = [0; 5 + FIRST_MESSAGE_BYTES];
    loop {
        match stream.peek(&mut seen).await? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            _ if seen[0] != 0x16 => return Ok(false),
            n => {
                let length = usize::from(u16::from_be_bytes([seen[3], seen[4]]));
                if n >= 5 && n >= 5 + length.min(FIRST_MESSAGE_BYTES) {
                    return Ok(true);
                }
            }
        }
        // What is there was not taken, so the stream does not say when more
        // of it comes.
        tokio::time::sleep(LOOK).await;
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
