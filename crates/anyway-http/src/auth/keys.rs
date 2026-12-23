// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! The issuers a device trusts and their keys: fetched, kept, renewed.

use std::fmt;
use std::prelude::rust_2024::*;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::Reason;
use super::token::{KeySet, MAX_KEY_SET_BYTES, Malformed, Unverified};
use crate::authority::authority_or;
use crate::tls::TlsError;

/// How long one fetch may take, from the look-up of the name to the last
/// byte.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long keys are used before they are fetched again; up to a minute
/// more, so that a plant's devices do not all ask at once.
const RENEW: Duration = Duration::from_secs(3600);
/// After a fetch, how long before a token signed by an unknown key brings
/// about another: what a stranger can make this device ask is one fetch in
/// this time.
const AGAIN: Duration = Duration::from_secs(10);
/// What a refused client is told to wait.
pub const RETRY_AFTER: Duration = Duration::from_secs(10);
/// The waits after failures: from this, doubled each time, to this.
const BACK_OFF: (Duration, Duration) = (Duration::from_secs(5), Duration::from_secs(300));
/// How long keys fetched from an issuer are used while it is away, counted
/// from when it last gave them ([`Keys::keep_while_away`]). Not for keys the
/// program gives itself ([`Keys::insert`]).
pub const KEPT_WHILE_AWAY: Duration = Duration::from_secs(24 * 3600);
/// The most issuers.
pub const MAX_SERVERS: usize = 8;
/// The longest head of an answer.
const MAX_HEAD: usize = 16 * 1024;

/// An authorization server that is trusted: its issuer, an `https` URL as
/// its tokens name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthServer {
    issuer: String,
    metadata: Url,
    /// Where to connect in place of the issuer's own host and port.
    found: Option<(String, u16)>,
}

/// Not an `https` URL with a host and, if anything, a port and a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadServer;

impl fmt::Display for BadServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an authorization server is an https URL: https://host[:port][/path]")
    }
}

impl std::error::Error for BadServer {}

impl AuthServer {
    /// The server whose tokens say `issuer`. Its description is where RFC
    /// 8414 (section 3) puts it.
    ///
    /// Whoever is named here can let anybody in. IS-10's servers can be
    /// found by DNS-SD (`_nmos-auth._tcp`), which anybody on the network
    /// can answer: a program that looks there should take only issuers its
    /// operator named, or say plainly that it trusts every server the
    /// plant's authority has given a certificate.
    pub fn new(issuer: &str) -> Result<AuthServer, BadServer> {
        let mut url = Url::parse(issuer).ok_or(BadServer)?;
        if url.path.contains('?') {
            return Err(BadServer);
        }
        let selector = url.path.trim_end_matches('/');
        url.path = format!("/.well-known/oauth-authorization-server{selector}");
        Ok(AuthServer {
            issuer: issuer.to_string(),
            metadata: url,
            found: None,
        })
    }

    /// The same, reached at another host and port, as DNS-SD gives them.
    /// They are only where to connect: **the certificate must still be for
    /// the issuer's own host**, the one the operator named, since what
    /// DNS-SD says is anybody's word and every device of the plant has
    /// some certificate.
    pub fn found_at(mut self, host: &str, port: u16) -> Result<AuthServer, BadServer> {
        let at = Url::parse(&format!("https://{host}:{port}")).ok_or(BadServer)?;
        self.found = Some((at.host, at.port));
        Ok(self)
    }

    /// Where to connect for `url`. Another port of the issuer's own host is
    /// that port of where the issuer was found; another host is itself.
    fn reached_at<'a>(&'a self, url: &'a Url) -> (&'a str, u16) {
        match &self.found {
            Some((host, port)) if url.host == self.metadata.host => {
                let same = url.port == self.metadata.port;
                (host, if same { *port } else { url.port })
            }
            _ => (&url.host, url.port),
        }
    }
}

/// An `https` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    /// As in `Host`, without the port.
    host: String,
    port: u16,
    /// With its query, if any.
    path: String,
}

impl Url {
    fn parse(text: &str) -> Option<Url> {
        let rest = text.strip_prefix("https://")?;
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let host = authority_or(host, 443)?;
        if !path.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
            return None;
        }
        Some(Url {
            host: host.text,
            port: host.port,
            path: if path.is_empty() { "/" } else { path }.to_string(),
        })
    }
}

/// Why keys were not fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchError {
    /// No answer in time, or no connection.
    Unreachable,
    /// Its certificate is not one the given authorities signed for that
    /// name, or there is no TLS.
    Certificate,
    /// An answer other than 200, too long, or damaged.
    Answer,
    /// The description is of another issuer, or names no `https` keys.
    Description,
    /// The keys are not a JWK set.
    KeySet,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FetchError::Unreachable => "the authorization server does not answer",
            FetchError::Certificate => "the authorization server's certificate is not trusted",
            FetchError::Answer => "the authorization server's answer is not usable",
            FetchError::Description => "the description is not of this issuer",
            FetchError::KeySet => "the keys are not a JWK set",
        })
    }
}

impl std::error::Error for FetchError {}

/// The trusted issuers and their keys. A handle, cheap to clone.
///
/// A program runs [`Keys::run`] beside its server, which fetches the keys
/// at the start and then each hour. A token signed by a key not held makes
/// the check fetch once more itself, at most every ten seconds. While an
/// issuer is away the keys it gave are kept, but not for ever
/// ([`Keys::keep_while_away`]); an answer from it replaces them all, so a
/// key it no longer shows is a key no longer taken.
///
/// Keys the program gives itself ([`Keys::insert`]) are held apart from
/// those: no fetch replaces them, and by default they have no age. A key is
/// taken when it is good among the ones or among the others, so the same
/// key identifier (`kid`) in both means nothing.
///
/// **Ages are counted on the system's monotonic clock**, which nobody can
/// turn back, and which on Linux and macOS stands still while the machine
/// sleeps: on one that sleeps, 24 h are longer by that time. On a device
/// that is always on there is no difference.
#[derive(Clone)]
pub struct Keys(Arc<Shared>);

struct Shared {
    client: Arc<ClientConfig>,
    servers: RwLock<Vec<Arc<Issuer>>>,
    times: Mutex<Times>,
}

#[derive(Clone, Copy)]
struct Times {
    /// See [`KEPT_WHILE_AWAY`].
    kept: Duration,
    /// See [`AGAIN`].
    again: Duration,
}

struct Issuer {
    server: AuthServer,
    state: Mutex<State>,
    /// One fetch at a time; the others wait for what it brings.
    fetching: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct State {
    /// The keys the issuer gave, and when.
    fetched: Option<(Arc<KeySet>, Instant)>,
    /// The keys the program gave, and until when they are good, if they
    /// have an end.
    given: Option<(Arc<KeySet>, Option<Instant>)>,
    /// When the last fetch ended, and whether it brought keys.
    last: Option<(Instant, bool)>,
}

impl State {
    /// The issuer's keys, unless they came `kept` ago or longer.
    fn fetched(&self, now: Instant, kept: Duration) -> Option<Arc<KeySet>> {
        let (keys, came) = self.fetched.as_ref()?;
        (now.saturating_duration_since(*came) < kept).then(|| Arc::clone(keys))
    }

    /// The program's keys, unless their end has come.
    fn given(&self, now: Instant) -> Option<Arc<KeySet>> {
        let (keys, end) = self.given.as_ref()?;
        end.is_none_or(|end| now < end).then(|| Arc::clone(keys))
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for i in self.servers() {
            let state = i.state();
            let fetched = state.fetched.as_ref().map(|(k, _)| k.len());
            let given = state.given.as_ref().map(|(k, _)| k.len());
            map.entry(&i.server.issuer, &(fetched, given));
        }
        map.finish()
    }
}

/// Whether two issuers are one: IS-10 writes the same one with a slash at
/// its end and without.
fn same(a: &str, b: &str) -> bool {
    a.strip_suffix('/').unwrap_or(a) == b.strip_suffix('/').unwrap_or(b)
}

impl Issuer {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_fetched(&self, keys: KeySet) {
        let mut state = self.state();
        let now = Instant::now();
        state.fetched = Some((Arc::new(keys), now));
        state.last = Some((now, true));
    }

    fn set_given(&self, keys: KeySet, age: Option<Duration>) {
        let mut state = self.state();
        let now = Instant::now();
        // An end past what the clock can count is none.
        let end = age.and_then(|age| now.checked_add(age));
        state.given = Some((Arc::new(keys), end));
        // As good as an answer: the issuer is not asked at once.
        state.last = Some((now, true));
    }

    async fn fetch(&self, client: &Arc<ClientConfig>) -> Result<usize, FetchError> {
        let got = tokio::time::timeout(FETCH_TIMEOUT, async {
            // Whoever answers has a certificate for the issuer's host, so what
            // it says of the keys is the issuer's word. They too are only
            // taken from who has a certificate for the host it names.
            let at = &self.server.metadata;
            let text = get(client, at, self.server.reached_at(at)).await?;
            let about: Value =
                serde_json::from_slice(&text).map_err(|_| FetchError::Description)?;
            let part = |name: &str| about.get(name).and_then(Value::as_str);
            if !part("issuer").is_some_and(|i| same(i, &self.server.issuer)) {
                return Err(FetchError::Description);
            }
            let at = part("jwks_uri").and_then(Url::parse);
            let at = at.ok_or(FetchError::Description)?;
            let text = get(client, &at, self.server.reached_at(&at)).await?;
            KeySet::parse(&text).map_err(|_| FetchError::KeySet)
        })
        .await
        .unwrap_or(Err(FetchError::Unreachable));
        match got {
            Ok(keys) => {
                let held = keys.len();
                self.set_fetched(keys);
                Ok(held)
            }
            Err(e) => {
                self.state().last = Some((Instant::now(), false));
                Err(e)
            }
        }
    }
}

impl Keys {
    /// Trusting these servers (at most [`MAX_SERVERS`]; more are dropped),
    /// and for their certificates only the authorities in `roots` (PEM):
    /// the plant's, not the system's list.
    pub fn new(servers: Vec<AuthServer>, roots: &[u8]) -> Result<Keys, TlsError> {
        let keys = Keys(Arc::new(Shared {
            client: crate::tls::client(roots)?,
            servers: RwLock::default(),
            times: Mutex::new(Times {
                kept: KEPT_WHILE_AWAY,
                again: AGAIN,
            }),
        }));
        keys.set_servers(servers);
        Ok(keys)
    }

    /// Puts these servers in the place of the ones trusted. One that stays
    /// keeps its keys; a token of one that goes is refused from now on.
    pub fn set_servers(&self, servers: Vec<AuthServer>) {
        let mut held = self
            .0
            .servers
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let new = servers.into_iter().take(MAX_SERVERS).map(|server| {
            let old = held.iter().find(|i| i.server == server);
            old.cloned().unwrap_or_else(|| {
                Arc::new(Issuer {
                    server,
                    state: Mutex::default(),
                    fetching: tokio::sync::Mutex::new(()),
                })
            })
        });
        *held = new.collect();
    }

    /// How long fetched keys are used after their issuer last gave them
    /// (default [`KEPT_WHILE_AWAY`], 24 h). From then on its tokens get 503,
    /// but for those of a key the program gave, until it answers again, which it is asked to at each token (at most every ten
    /// seconds) and by [`Keys::run`].
    ///
    /// IS-10 says that a device SHOULD go on with the keys it holds, and
    /// gives no end. Without one, who has stolen a signing key and keeps
    /// the device from its issuer is let in for ever, whatever the issuer
    /// does. Longer is right where the issuer may be down for a weekend.
    pub fn keep_while_away(&self, kept: Duration) {
        self.times().kept = kept;
    }

    fn times(&self) -> std::sync::MutexGuard<'_, Times> {
        self.0.times.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets the tests ask an issuer again sooner.
    #[cfg(test)]
    pub(crate) fn ask_again_after(&self, again: Duration) {
        self.times().again = again;
    }

    /// Gives keys of a trusted issuer (a JWK set) that came another way,
    /// from a file of the operator's say, in the place of any given before;
    /// false when the issuer is not trusted.
    ///
    /// They have **no age**, whether the issuer can be reached or not, and
    /// no answer of the issuer takes them away: a key of these that is
    /// stolen, or that the issuer has withdrawn, is taken until the program
    /// gives others (an empty set takes them all out). For keys with an
    /// end, see [`Keys::insert_for`].
    pub fn insert(&self, issuer: &str, key_set: &[u8]) -> Result<bool, Malformed> {
        self.give(issuer, key_set, None)
    }

    /// The same, for `age` from now and no longer.
    pub fn insert_for(
        &self,
        issuer: &str,
        key_set: &[u8],
        age: Duration,
    ) -> Result<bool, Malformed> {
        self.give(issuer, key_set, Some(age))
    }

    fn give(&self, issuer: &str, key_set: &[u8], age: Option<Duration>) -> Result<bool, Malformed> {
        let keys = KeySet::parse(key_set)?;
        let issuer = self.issuer(issuer);
        if let Some(issuer) = &issuer {
            issuer.set_given(keys, age);
        }
        Ok(issuer.is_some())
    }

    /// Fetches the keys of every issuer now, and again each hour (after a
    /// failure sooner, with waits that grow and vary), until the future is
    /// dropped. `report` is told how each fetch went: the number of keys,
    /// or why there are none new.
    pub async fn run(self, mut report: impl FnMut(&str, Result<usize, FetchError>)) {
        let mut failures = 0;
        loop {
            let mut failed = false;
            for issuer in self.servers() {
                let _one = issuer.fetching.lock().await;
                let result = issuer.fetch(&self.0.client).await;
                failed |= result.is_err();
                report(&issuer.server.issuer, result);
            }
            failures = if failed { failures + 1 } else { 0 };
            tokio::time::sleep(pause(failures, random())).await;
        }
    }

    fn servers(&self) -> Vec<Arc<Issuer>> {
        let held = self.0.servers.read();
        held.unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn issuer(&self, name: &str) -> Option<Arc<Issuer>> {
        let mut all = self.servers().into_iter();
        all.find(|i| same(&i.server.issuer, name))
    }

    pub(super) fn trusts(&self, issuer: &str) -> bool {
        self.issuer(issuer).is_some()
    }

    /// Whether one of its issuer's keys signed `token`, fetching them once
    /// more if none held did.
    pub(super) async fn check(&self, token: &Unverified) -> Result<(), Reason> {
        let issuer = self.issuer(&token.claimed().issuer).ok_or(Reason::Issuer)?;
        let Times { kept, again } = *self.times();
        let usable = || {
            let (state, now) = (issuer.state(), Instant::now());
            [state.fetched(now, kept), state.given(now)]
        };
        let signed = || {
            let mut keys = usable().into_iter().flatten();
            keys.any(|k| token.verify(&k).is_some())
        };
        if signed() {
            return Ok(());
        }
        {
            let _one = issuer.fetching.lock().await;
            let last = issuer.state().last;
            if last.is_none_or(|(at, _)| at.elapsed() >= again) {
                let _ = issuer.fetch(&self.0.client).await;
            }
        }
        if signed() {
            return Ok(());
        }
        // The issuer's own answer says that the key is not its, or the
        // program's keys do, where the issuer never answered: or nobody
        // knows.
        let [fetched, given] = usable();
        let (last, ever) = {
            let state = issuer.state();
            (state.last, state.fetched.is_some())
        };
        let answered = last.is_some_and(|(_, ok)| ok) && (fetched.is_some() || given.is_some());
        if answered || (given.is_some() && !ever) {
            Err(Reason::Signature)
        } else {
            Err(Reason::NoKeys)
        }
    }
}

/// The wait before the next round of fetches, after so many failed ones;
/// `random` from 0 to 1.
fn pause(failures: u32, random: f64) -> Duration {
    if failures == 0 {
        return RENEW + Duration::from_secs(60).mul_f64(random);
    }
    let (first, most) = BACK_OFF;
    let wait = first.saturating_mul(1 << (failures - 1).min(16)).min(most);
    // Half of it certain, half of it by chance.
    wait.mul_f64(0.5 + random / 2.0)
}

/// From 0 to 1; 0 if the system has no random numbers.
fn random() -> f64 {
    use ring::rand::SecureRandom;
    let mut bytes = [0; 4];
    let _ = ring::rand::SystemRandom::new().fill(&mut bytes);
    f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX)
}

/// The body of a 200 answer to a `GET`, from the host and port `at`, whose
/// certificate must be for the host of `url`. No redirect is followed.
async fn get(
    client: &Arc<ClientConfig>,
    url: &Url,
    at: (&str, u16),
) -> Result<Vec<u8>, FetchError> {
    let bare = |host: &str| host.trim_matches(['[', ']']).to_string();
    let server = ServerName::try_from(bare(&url.host)).map_err(|_| FetchError::Description)?;
    let stream = TcpStream::connect((bare(at.0), at.1))
        .await
        .map_err(|_| FetchError::Unreachable)?;
    let mut stream = tokio_rustls::TlsConnector::from(Arc::clone(client))
        .connect(server, stream)
        .await
        .map_err(|_| FetchError::Certificate)?;
    let Url { host, port, path } = url;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    let failed = |_| FetchError::Unreachable;
    stream.write_all(request.as_bytes()).await.map_err(failed)?;
    stream.flush().await.map_err(failed)?;
    let mut answer = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        if let Some(body) = body(&answer, false)? {
            return Ok(body);
        }
        if answer.len() > MAX_HEAD + 2 * MAX_KEY_SET_BYTES {
            return Err(FetchError::Answer);
        }
        // An end that TLS did not announce is an error here, not an end.
        match stream
            .read(&mut chunk)
            .await
            .map_err(|_| FetchError::Answer)?
        {
            0 => return body(&answer, true)?.ok_or(FetchError::Answer),
            n => answer.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The body of a whole answer; `None` while more must come (`ended`: no
/// more will).
fn body(answer: &[u8], ended: bool) -> Result<Option<Vec<u8>>, FetchError> {
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut head = httparse::Response::new(&mut fields);
    let from = match head.parse(answer) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) if answer.len() <= MAX_HEAD => return Ok(None),
        _ => return Err(FetchError::Answer),
    };
    if head.code != Some(200) {
        return Err(FetchError::Answer);
    }
    let field = |name: &str| {
        let mut all = head
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        match (all.next(), all.next()) {
            (None, _) => Ok(None),
            (Some(h), None) => std::str::from_utf8(h.value)
                .map(|v| Some(v.trim()))
                .map_err(|_| FetchError::Answer),
            _ => Err(FetchError::Answer),
        }
    };
    let rest = &answer[from..];
    let whole = match (field("transfer-encoding")?, field("content-length")?) {
        (Some(coding), None) if coding.eq_ignore_ascii_case("chunked") => unchunk(rest)?,
        (Some(_), _) => return Err(FetchError::Answer),
        (None, Some(length)) => {
            let length: usize = length.parse().map_err(|_| FetchError::Answer)?;
            if length > MAX_KEY_SET_BYTES {
                return Err(FetchError::Answer);
            }
            rest.get(..length).map(<[u8]>::to_vec)
        }
        (None, None) => ended.then(|| rest.to_vec()),
    };
    match whole {
        Some(body) if body.len() > MAX_KEY_SET_BYTES => Err(FetchError::Answer),
        whole => Ok(whole),
    }
}

/// A chunked body (RFC 9112 section 7.1) put together, its trailers left
/// out; `None` while more must come.
fn unchunk(mut rest: &[u8]) -> Result<Option<Vec<u8>>, FetchError> {
    let mut body = Vec::new();
    loop {
        let (from, size) = match httparse::parse_chunk_size(rest) {
            Ok(httparse::Status::Complete(found)) => found,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(_) => return Err(FetchError::Answer),
        };
        if size == 0 {
            return Ok(Some(body));
        }
        let size = usize::try_from(size).map_err(|_| FetchError::Answer)?;
        if size > MAX_KEY_SET_BYTES - body.len() {
            return Err(FetchError::Answer);
        }
        let Some(chunk) = rest.get(from..from + size + 2) else {
            return Ok(None);
        };
        let Some(data) = chunk.strip_suffix(b"\r\n") else {
            return Err(FetchError::Answer);
        };
        body.extend_from_slice(data);
        rest = &rest[from + size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issuer_is_an_https_url() {
        let at = |issuer: &str| AuthServer::new(issuer).map(|s| s.metadata);
        let url = |host: &str, port, path: &str| {
            Ok(Url {
                host: host.into(),
                port,
                path: path.into(),
            })
        };
        let known = "/.well-known/oauth-authorization-server";
        assert_eq!(at("https://auth.example"), url("auth.example", 443, known));
        assert_eq!(
            at("https://auth.example:8443/x-nmos/auth/v1.0/"),
            url("auth.example", 8443, &format!("{known}/x-nmos/auth/v1.0"))
        );
        for bad in [
            "http://auth.example",
            "auth.example",
            "https://",
            "https://a@auth.example",
            "https://auth.example/a?b",
            "https://auth.example/a#b",
            "https://auth.example/a b",
            "https://auth.example:0",
        ] {
            assert_eq!(at(bad), Err(BadServer), "{bad}");
        }
        let found = AuthServer::new("https://auth.example").unwrap();
        let found = found.found_at("as-1.example", 5010).unwrap();
        assert_eq!(Ok(found.metadata.clone()), url("auth.example", 443, known));
        for (at, want) in [
            ("https://auth.example/a", ("as-1.example", 5010)),
            ("https://AUTH.example:8443/a", ("as-1.example", 8443)),
            ("https://other.example/a", ("other.example", 443)),
        ] {
            assert_eq!(found.reached_at(&Url::parse(at).unwrap()), want, "{at}");
        }
    }

    #[tokio::test]
    async fn fetched_keys_age_and_given_ones_only_if_asked() {
        let came = Instant::now();
        let day = Duration::from_secs(86_400);
        assert_eq!(KEPT_WHILE_AWAY, day);
        let just_before = day - Duration::from_nanos(1);
        let issuer = Issuer {
            server: AuthServer::new("https://auth.example").unwrap(),
            state: Mutex::default(),
            fetching: tokio::sync::Mutex::new(()),
        };
        let set = |s: State| *issuer.state() = s;
        // Which are good so long after: the fetched, the given.
        let good = |after: Duration| {
            let (state, now) = (issuer.state(), came + after);
            (
                state.fetched(now, day).is_some(),
                state.given(now).is_some(),
            )
        };
        assert_eq!(good(Duration::ZERO), (false, false));
        let fetched = || Some((Arc::default(), came));
        for (end, late) in [(None, true), (Some(came + day), false)] {
            set(State {
                fetched: fetched(),
                given: Some((Arc::default(), end)),
                last: None,
            });
            assert_eq!(good(Duration::ZERO), (true, true));
            assert_eq!(good(just_before), (true, true));
            assert_eq!(good(day), (false, late));
            assert_eq!(good(day * 1000), (false, late));
        }
        // One does not replace the other.
        issuer.set_given(KeySet::default(), None);
        assert!(issuer.state().fetched.as_ref().is_some_and(|f| f.1 == came));
        issuer.set_fetched(KeySet::default());
        assert!(issuer.state().given.as_ref().is_some_and(|g| g.1.is_none()));
        // An age no clock can count is none.
        issuer.set_given(KeySet::default(), Some(Duration::MAX));
        assert!(issuer.state().given.as_ref().is_some_and(|g| g.1.is_none()));
    }

    #[test]
    fn answers_are_put_together() {
        let read = |text: &str, ended| body(text.as_bytes(), ended);
        let ok = |s: &str| Ok(Some(s.as_bytes().to_vec()));
        let head = "HTTP/1.1 200 OK\r\n";
        let length = format!("{head}Content-Length: 2\r\n\r\n");
        assert_eq!(read(&format!("{length}{{}}"), false), ok("{}"));
        assert_eq!(read(&format!("{length}{{"), false), Ok(None));
        assert_eq!(read(&format!("{length}{{"), true), Ok(None));
        assert_eq!(read(&format!("{head}\r\n{{}}"), false), Ok(None));
        assert_eq!(read(&format!("{head}\r\n{{}}"), true), ok("{}"));
        let chunked = format!("{head}Transfer-Encoding: chunked\r\n\r\n");
        assert_eq!(
            read(&format!("{chunked}1\r\n{{\r\n1\r\n}}\r\n0\r\n\r\n"), false),
            ok("{}")
        );
        assert_eq!(read(&format!("{chunked}5\r\n{{"), false), Ok(None));
        let bad = Err(FetchError::Answer);
        assert_eq!(read(&format!("{chunked}1\r\n{{}}\r\n"), false), bad);
        assert_eq!(read(&format!("{chunked}ffffffffffffffff\r\n"), false), bad);
        assert_eq!(read(&format!("{chunked}10001\r\n"), false), bad);
        for refused in [
            "HTTP/1.1 302 Found\r\nLocation: https://a.example\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "nonsense\r\n\r\n",
        ] {
            assert_eq!(read(refused, false), bad, "{refused}");
        }
    }

    #[test]
    fn the_waits() {
        let s = Duration::from_secs;
        assert_eq!((pause(0, 0.0), pause(0, 1.0)), (s(3600), s(3660)));
        assert_eq!((pause(1, 0.0), pause(1, 1.0)), (s(5) / 2, s(5)));
        assert_eq!(pause(3, 1.0), s(20));
        assert_eq!((pause(9, 0.0), pause(u32::MAX, 1.0)), (s(150), s(300)));
        let r = random();
        assert!((0.0..=1.0).contains(&r));
    }
}
