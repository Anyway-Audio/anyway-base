// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use super::*;
use crate::api::{ApiOptions, Limits, Server};
use crate::guard::Request;
use crate::head::Response;
use crate::page::{File, Pool, Upgraded, WebOptions};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::ServerName;
use rustls::{CipherSuite, ClientConfig, ProtocolVersion, RootCertStore};
use std::net::SocketAddr;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout};
use tokio_rustls::client::TlsStream;

pub(crate) const NAME: &str = "node-1.studio.example";

/// A certificate authority of the tests' own, made anew each time.
pub(crate) struct Ca {
    issuer: Issuer<'static, KeyPair>,
    root: Vec<u8>,
}

/// A new ECDSA P-256 key: rcgen's own choice would be P-384.
fn p256() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
}

impl Ca {
    pub(crate) fn new() -> Ca {
        let key = p256();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        let root = params.self_signed(&key).unwrap().der().to_vec();
        Ca {
            issuer: Issuer::new(params, key),
            root,
        }
    }

    fn sign(&self, key: &KeyPair, name: &str) -> CertificateDer<'static> {
        let params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.signed_by(key, &self.issuer).unwrap().der().clone()
    }

    pub(crate) fn ecdsa(&self, name: &str) -> Identity {
        let key = p256();
        let certificate = self.sign(&key, name).to_vec();
        Identity::from_der(vec![certificate], key.serialize_der()).unwrap()
    }

    fn rsa(&self) -> Identity {
        let key = PrivateKeyDer::Pkcs8(crate::test_keys::rsa_pkcs8().into());
        let pair =
            KeyPair::from_der_and_sign_algo(&key, &rcgen::PKCS_RSA_SHA256).expect("an RSA key");
        Identity::new(vec![self.sign(&pair, NAME)], key).unwrap()
    }

    /// The root, as PEM.
    #[cfg(any(feature = "auth", feature = "client"))]
    pub(crate) fn pem(&self) -> String {
        pem("CERTIFICATE", &self.root)
    }

    /// A client that trusts this authority.
    pub(crate) fn client(&self) -> ClientConfig {
        self.client_with(
            ring_provider(),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )
    }

    fn client_with(
        &self,
        provider: CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone().into()).unwrap();
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64ct::Encoding;
    let text = base64ct::Base64::encode_string(der);
    let lines: Vec<&str> = (0..text.len())
        .step_by(64)
        .map(|i| &text[i..text.len().min(i + 64)])
        .collect();
    let lines = lines.join("\n");
    format!("-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n")
}

/// What accepts with the certificates of `tls`, for a test's own server.
#[cfg(feature = "client")]
pub(crate) fn acceptor(tls: &Tls) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(Arc::clone(&tls.config.read().unwrap()))
}

pub(crate) async fn connect(
    at: SocketAddr,
    client: ClientConfig,
) -> io::Result<TlsStream<TcpStream>> {
    let stream = TcpStream::connect(at).await?;
    let name = ServerName::try_from(NAME).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(name, stream)
        .await
}

/// What the server sends until it closes, and that it closed as TLS asks.
pub(crate) async fn ask(mut stream: impl AsyncRead + AsyncWrite + Unpin, head: &str) -> String {
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("a clean end");
    String::from_utf8(out).unwrap()
}

const GET: &str = "GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

async fn listen(tls: Tls, options: ApiOptions) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let service = Arc::new(|r: &Request, _: SocketAddr| {
        let mut answer = Response::new(200);
        answer.body = r.target().as_bytes().to_vec();
        answer
    });
    let server = Server::new(options, service).tls(tls);
    (at, tokio::spawn(server.serve(listener)))
}

/// The version, the suite and the certificate a client offering these ends
/// up with.
async fn agreed(
    at: SocketAddr,
    ca: &Ca,
    suites: &[SupportedCipherSuite],
) -> Option<(ProtocolVersion, CipherSuite, Vec<u8>)> {
    let provider = CryptoProvider {
        cipher_suites: suites.to_vec(),
        ..ring_provider()
    };
    let versions: Vec<_> = VERSIONS
        .iter()
        .copied()
        .filter(|v| suites.iter().any(|s| s.version() == *v))
        .collect();
    let stream = connect(at, ca.client_with(provider, &versions))
        .await
        .ok()?;
    let c = stream.get_ref().1;
    Some((
        c.protocol_version().unwrap(),
        c.negotiated_cipher_suite().unwrap().suite(),
        c.peer_certificates().unwrap()[0].to_vec(),
    ))
}

#[tokio::test]
async fn versions_and_suites_are_the_documents() {
    let ca = Ca::new();
    let (ecdsa, rsa) = (ca.ecdsa(NAME), ca.rsa());
    let certificate = |i: &Identity| i.key.cert[0].to_vec();
    let (ec, rs) = (certificate(&ecdsa), certificate(&rsa));
    assert!(meets_the_mandatory_suite(std::slice::from_ref(&rsa)));
    assert!(!meets_the_mandatory_suite(std::slice::from_ref(&ecdsa)));
    let tls = Tls::new(vec![ecdsa, rsa]).unwrap();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    // Every suite rustls has, offered alone: the seven, and no more. (The
    // CBC and DHE suites it does not have cannot be offered from here:
    // docs/design/http-tls.md has testssl.sh's result.)
    for suite in ring_provider().cipher_suites {
        let got = agreed(at, &ca, &[suite]).await;
        let wanted = SUITES.contains(&suite);
        assert_eq!(got.is_some(), wanted, "{suite:?}");
        if let Some((_, name, certificate)) = got {
            assert_eq!(name, suite.suite());
            // Each kind of key with its suites.
            let name = format!("{name:?}");
            assert_eq!(certificate == rs, name.contains("ECDHE_RSA"), "{name}");
            assert_eq!(certificate == ec, !name.contains("ECDHE_RSA"), "{name}");
        }
    }
    // The server's order, whatever the client's.
    let offered = |tls13: bool| -> Vec<SupportedCipherSuite> {
        let of = |s: &&SupportedCipherSuite| s.tls13().is_some() == tls13;
        SUITES.iter().rev().filter(of).copied().collect()
    };
    let (version, suite, _) = agreed(at, &ca, &offered(true)).await.unwrap();
    assert_eq!(version, ProtocolVersion::TLSv1_3);
    assert_eq!(suite, CipherSuite::TLS13_AES_128_GCM_SHA256);
    let (version, suite, _) = agreed(at, &ca, &offered(false)).await.unwrap();
    assert_eq!(version, ProtocolVersion::TLSv1_2);
    assert_eq!(suite, CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    task.abort();
}

/// A client that has P-384 too, as browsers do, is not sent back to begin
/// again with it.
#[tokio::test]
async fn keys_are_agreed_on_the_two_groups_clients_begin_with() {
    let ca = Ca::new();
    let tls = Tls::new(vec![ca.ecdsa(NAME)]).unwrap();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    let stream = connect(at, ca.client()).await.unwrap();
    let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_ne!(group.name(), rustls::NamedGroup::secp384r1);
    task.abort();
}

/// SSL 3 to TLS 1.1, asked for by a ClientHello of their form.
#[tokio::test]
async fn older_versions_are_refused() {
    let ca = Ca::new();
    let tls = Tls::new(vec![ca.ecdsa(NAME), ca.rsa()]).unwrap();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    for minor in 0..=2u8 {
        // The version, 32 random bytes, no session, two suites (ECDHE
        // with RSA or ECDSA, AES-128-CBC, SHA-1), no compression.
        let mut hello = vec![3, minor];
        hello.extend([7; 32]);
        hello.extend([0, 0, 4, 0xc0, 0x13, 0xc0, 0x09, 1, 0]);
        let mut message = vec![1, 0, 0, hello.len() as u8];
        message.extend(hello);
        let mut record = vec![0x16, 3, minor, 0, message.len() as u8];
        record.extend(message);
        let mut stream = TcpStream::connect(at).await.unwrap();
        stream.write_all(&record).await.unwrap();
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer).await;
        // An alert, fatal, and no ServerHello.
        assert_eq!(answer.first(), Some(&0x15), "3.{minor}: {answer:?}");
        assert_eq!(answer.get(5), Some(&2), "3.{minor}: {answer:?}");
    }
    task.abort();
}

#[tokio::test]
async fn an_https_port_speaks_no_http() {
    let ca = Ca::new();
    let tls = Tls::new(vec![ca.ecdsa(NAME)]).unwrap();
    let (at, task) = listen(tls.clone(), ApiOptions::default()).await;
    let mut plain = TcpStream::connect(at).await.unwrap();
    plain.write_all(GET.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = plain.read_to_end(&mut out).await;
    assert!(!out.starts_with(b"HTTP"), "{out:?}");
    // Under TLS the same is answered, with no HSTS unless it was asked for.
    let answer = ask(connect(at, ca.client()).await.unwrap(), GET).await;
    assert!(answer.starts_with("HTTP/1.1 200 ") && answer.ends_with("/x"));
    assert!(!answer.contains("Strict-Transport"));
    task.abort();
    let (at, task) = listen(tls.with_hsts(Hsts::YEAR), ApiOptions::default()).await;
    // On every answer, a refusal too.
    for head in [GET, "GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n"] {
        let answer = ask(connect(at, ca.client()).await.unwrap(), head).await;
        let hsts = "\r\nStrict-Transport-Security: max-age=31536000\r\n";
        assert!(answer.contains(hsts), "{answer}");
    }
    task.abort();
}

/// Clients that open connections and say nothing, or stop in the middle of
/// their first message, take no seat and do not keep others out.
#[tokio::test]
async fn silent_clients_take_nobodys_seat() {
    let ca = Ca::new();
    let tls = Tls::new(vec![ca.ecdsa(NAME)]).unwrap();
    let mut options = ApiOptions::default();
    // One seat in all: a connection that took it before its handshake was
    // done would shut the listener.
    options.seats.total = 1;
    let (at, task) = listen(tls, options).await;
    let mut held = Vec::new();
    for i in 0..3 * Limits::default().waiting_per_address {
        let mut c = TcpStream::connect(at).await.unwrap();
        if i % 2 == 0 {
            c.write_all(&[0x16, 3, 1, 1, 0, 1]).await.unwrap();
        }
        held.push(c);
    }
    let started = Instant::now();
    let answer = ask(connect(at, ca.client()).await.unwrap(), GET).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(started.elapsed() < Duration::from_secs(2));
    // The first of them were closed for the later ones.
    let mut byte = [0];
    let first = timeout(Duration::from_secs(2), held[1].read(&mut byte)).await;
    assert!(matches!(first, Ok(Ok(0) | Err(_))), "{first:?}");
    // The last one goes when its time is up.
    let mut last = held.pop().unwrap();
    let wait = HANDSHAKE_TIMEOUT + Duration::from_secs(2);
    let end = timeout(wait, last.read(&mut byte)).await;
    assert!(matches!(end, Ok(Ok(0) | Err(_))), "{end:?}");
    assert!(started.elapsed() > HANDSHAKE_TIMEOUT - Duration::from_secs(1));
    // Past the handshake a connection has its seat, and the next is told.
    let seated = connect(at, ca.client()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut late = connect(at, ca.client()).await.unwrap();
    let mut answer = Vec::new();
    late.read_to_end(&mut answer).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 503 "));
    drop(seated);
    task.abort();
}

/// Thirty connections at once from one address, more than begin at once:
/// the rest wait for their turn, and none is lost.
#[tokio::test]
async fn past_the_limit_a_handshake_waits() {
    let ca = Ca::new();
    let tls = Tls::new(vec![ca.ecdsa(NAME)]).unwrap();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    let started = Instant::now();
    let all: Vec<_> = (0..30)
        .map(|_| {
            let client = ca.client();
            tokio::spawn(async move { ask(connect(at, client).await.unwrap(), GET).await })
        })
        .collect();
    for one in all {
        assert!(one.await.unwrap().starts_with("HTTP/1.1 200 "));
    }
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(900), "{took:?}");
    // What was never a handshake waits for no turn: refused at once.
    let mut plain = TcpStream::connect(at).await.unwrap();
    let started = Instant::now();
    plain.write_all(GET.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = plain.read_to_end(&mut out).await;
    assert!(started.elapsed() < Duration::from_millis(90) && !out.starts_with(b"HTTP"));
    task.abort();
}

#[tokio::test]
async fn certificates_change_with_no_restart() {
    let (old, new) = (Ca::new(), Ca::new());
    let tls = Tls::new(vec![old.ecdsa(NAME)]).unwrap();
    let handle = tls.clone();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    let mut open = connect(at, old.client()).await.unwrap();
    assert!(connect(at, new.client()).await.is_err());
    // Nothing to put there: nothing changes.
    assert_eq!(handle.replace(Vec::new()), Err(TlsError::NoIdentity));
    assert!(connect(at, old.client()).await.is_ok());
    // One client's configuration, which remembers its session.
    let remembers = old.client();
    let answer = ask(connect(at, remembers.clone()).await.unwrap(), GET).await;
    assert!(answer.starts_with("HTTP/1.1 200 "));
    handle.replace(vec![new.ecdsa(NAME)]).unwrap();
    assert!(connect(at, new.client()).await.is_ok());
    assert!(connect(at, remembers).await.is_err(), "resumed");
    // The connection from before goes on.
    open.write_all(GET.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    open.read_to_end(&mut out).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200 "));
    task.abort();
}

/// A key shows in no `Debug` and no error, whole or in part, whatever is
/// wrong with it.
#[test]
fn a_key_is_shown_nowhere() {
    let ca = Ca::new();
    let key = p256();
    let certificate = pem("CERTIFICATE", &ca.sign(&key, NAME));
    let secret = pem("PRIVATE KEY", &key.serialize_der());
    let line = secret.lines().nth(1).unwrap();
    let identity = Identity::from_pem(certificate.as_bytes(), secret.as_bytes()).unwrap();
    let tls = Tls::new(vec![identity.clone()]).unwrap();
    let mut shown = format!("{identity:?} {tls:?} {:?}", Choice(vec![identity.clone()]));
    let from = |c: &str, k: &str| Identity::from_pem(c.as_bytes(), k.as_bytes()).err();
    let other = pem("PRIVATE KEY", &p256().serialize_der());
    for (c, k, want) in [
        (certificate.as_str(), other.as_str(), TlsError::KeyMismatch),
        (&certificate, "", TlsError::BadKey),
        (&certificate, &certificate, TlsError::BadKey),
        (
            &certificate,
            &secret.replace("-----END", "END"),
            TlsError::BadKey,
        ),
        (
            &certificate,
            &secret.replace(line, &format!("-----BEGIN {line}")),
            TlsError::BadKey,
        ),
        (
            &certificate,
            &secret.replace(&line[..4], "!!!!"),
            TlsError::BadKey,
        ),
        (&certificate, &secret.replace(line, ""), TlsError::BadKey),
        ("", &secret, TlsError::BadCertificate),
        (&secret, &secret, TlsError::BadCertificate),
        (
            &pem("CERTIFICATE", b"none"),
            &secret,
            TlsError::BadCertificate,
        ),
    ] {
        let error = from(c, k);
        assert_eq!(error, Some(want));
        shown.push_str(&format!("{error:?} {want}"));
    }
    for i in 0..line.len() - 8 {
        assert!(!shown.contains(&line[i..i + 8]), "{shown}");
    }
    let bytes = key.serialize_der();
    for part in bytes.windows(6) {
        let list = format!("{part:?}");
        assert!(!shown.contains(list.trim_matches(['[', ']'])), "{shown}");
    }
}

#[cfg(unix)]
#[test]
fn a_key_everybody_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let ca = Ca::new();
    let key = p256();
    let dir = std::env::temp_dir().join(format!("anyway-http-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (c, k) = (dir.join("chain.pem"), dir.join("key.pem"));
    std::fs::write(&c, pem("CERTIFICATE", &ca.sign(&key, NAME))).unwrap();
    std::fs::write(&k, pem("PRIVATE KEY", &key.serialize_der())).unwrap();
    let with = |mode| {
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(mode)).unwrap();
        Identity::from_files(&c, &k).map(|i| i.key_readable_by_group())
    };
    let got = [0o644, 0o660, 0o620, 0o640, 0o600].map(with);
    let missing = Identity::from_files(&c, &dir.join("none")).err();
    std::fs::remove_dir_all(&dir).unwrap();
    let (read, written) = (TlsError::KeyReadableByAll, TlsError::KeyWritableByOthers);
    let got = got.each_ref().map(|g| g.as_ref().copied().map_err(|e| *e));
    let wanted = [Err(read), Err(written), Err(written), Ok(true), Ok(false)];
    assert_eq!(got, wanted);
    let not_found = TlsError::Unreadable(io::ErrorKind::NotFound);
    assert_eq!(missing, Some(not_found));
}

static FILES: [File; 1] = [File::new("/index.html", "text/html", b"<p>a page</p>")];

/// The page listener: its files, its policy and its WebSocket under TLS.
#[tokio::test]
async fn a_page_is_served_under_tls() {
    let ca = Ca::new();
    let tls = Tls::new(vec![ca.ecdsa(NAME)])
        .unwrap()
        .with_hsts(Hsts::YEAR);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let (tx, mut upgrades) = tokio::sync::mpsc::unbounded_channel::<Upgraded>();
    let task = tokio::spawn(async move {
        let mut pool = Pool::with_tls(WebOptions::new(&FILES), tls);
        std::future::poll_fn(|cx| {
            loop {
                let mut progressed = pool.poll(cx, |u, _| drop(tx.send(u)));
                if pool.accepting()
                    && let Poll::Ready(Ok((stream, peer))) = listener.poll_accept(cx)
                {
                    pool.offer(stream, peer);
                    progressed = true;
                }
                if !progressed {
                    return Poll::<()>::Pending;
                }
            }
        })
        .await;
    });
    // Silent ones give way, as on a plain listener.
    let mut silent = Vec::new();
    for _ in 0..40 {
        silent.push(TcpStream::connect(at).await.unwrap());
    }
    let index = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let answer = ask(connect(at, ca.client()).await.unwrap(), index).await;
    assert!(answer.starts_with("HTTP/1.1 200 ") && answer.ends_with("<p>a page</p>"));
    assert!(answer.contains("connect-src 'self' wss:;"), "{answer}");
    assert!(answer.contains("\r\nStrict-Transport-Security: max-age=31536000\r\n"));
    let upgrade = |origin: &str| {
        format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
    };
    // Its own page over plain HTTP is another origin, which anybody on
    // the way can write.
    for origin in [
        "http://localhost",
        "https://localhost:80",
        "https://evil.example",
    ] {
        let answer = ask(connect(at, ca.client()).await.unwrap(), &upgrade(origin)).await;
        assert!(answer.starts_with("HTTP/1.1 403 "), "{origin}: {answer}");
    }
    for origin in ["https://localhost", "https://localhost:443"] {
        let mut c = connect(at, ca.client()).await.unwrap();
        c.write_all(upgrade(origin).as_bytes()).await.unwrap();
        let mut u = upgrades.recv().await.unwrap();
        assert_eq!(u.origin.as_deref(), Some(origin));
        // The program's bytes go under TLS too.
        u.stream.write_all(b"hello").await.unwrap();
        u.stream.flush().await.unwrap();
        let mut got = [0; 5];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }
    task.abort();
}

/// A device's own certificate: refused by who has not been given it, good
/// for who has.
#[cfg(feature = "self-signed")]
#[tokio::test]
async fn a_self_made_certificate() {
    let made = crate::self_signed::SelfMade::new(&[NAME], std::time::SystemTime::now()).unwrap();
    let tls = Tls::new(vec![made.identity().unwrap()]).unwrap();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    assert!(connect(at, Ca::new().client()).await.is_err());
    let given = Ca {
        root: made.certificate().to_vec(),
        ..Ca::new()
    };
    let answer = ask(connect(at, given.client()).await.unwrap(), GET).await;
    assert!(answer.starts_with("HTTP/1.1 200 "));
    task.abort();
}

/// A first message that never ends is not kept as it grows: the TLS library
/// would take 64 KiB of it.
#[tokio::test]
async fn a_handshake_has_a_limit() {
    let tls = Tls::new(vec![Ca::new().ecdsa(NAME)]).unwrap();
    let (at, task) = listen(tls, ApiOptions::default()).await;
    let started = Instant::now();
    let mut c = TcpStream::connect(at).await.unwrap();
    // A ClientHello of 65,000 bytes, in records of 1,000.
    let mut first = vec![22, 3, 1, 3, 232, 1, 0, 0xfd, 0xe8];
    first.resize(1005, 0);
    c.write_all(&first).await.unwrap();
    let mut more = vec![22, 3, 1, 3, 232];
    more.resize(1005, 0);
    let mut sent = 1;
    while sent < 64 && c.write_all(&more).await.is_ok() {
        sent += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!((8..40).contains(&sent), "{sent}");
    assert!(started.elapsed() < HANDSHAKE_TIMEOUT);
    task.abort();
}
