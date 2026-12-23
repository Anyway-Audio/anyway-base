// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Access tokens, the resource server's side of AMWA IS-10 (v1.0) and of
//! BCP-003-02 (feature `auth`). There is no authorization server here, and
//! no client that asks one for tokens.
//!
//! An [`Authorizer`] given to [`crate::api::Server::tls_and_tokens`]
//! checks every request after the guard and before the service:
//!
//! 1. its path is in its plain form (400 otherwise): with no `.` or `..`
//!    segment, no empty one, no encoded separator, nothing encoded that
//!    needs no encoding. So the path checked is the path the service sees;
//! 2. `/` and `/x-nmos` may be read by anybody (IS-10, "Path Validation"),
//!    and so may what the program opened ([`Authorizer::open`]). A CORS
//!    preflight of a page the server lists passes too: a browser sends no
//!    token with one;
//! 3. any other needs a token: `Authorization: Bearer`, or `access_token`
//!    in the query of a WebSocket upgrade only. None: 401;
//! 4. the token is one of a trusted issuer, signed `RS512` by a key of
//!    that issuer, good now, and not for too long: else 401
//!    `invalid_token`;
//! 5. it is for this device (`aud`) and allows the method on the path (its
//!    `x-nmos-*` claims): else 403 `insufficient_scope`.
//!
//! **When it cannot tell, it refuses**: with no keys yet, or a signature by
//! none of the keys held while the issuer does not answer, or a clock that
//! is not set, 503 with `Retry-After`. Keys once fetched are used while the
//! issuer is away, as IS-10 has it, but for [`KEPT_WHILE_AWAY`] at most;
//! and a token that would be good for longer than [`LONGEST_TOKEN`] is
//! refused. So who has stolen a signing key, and keeps the device from the
//! issuer, is let in for a day and not for ever.
//!
//! What the service must still do: a WebSocket stays open past its token's
//! end unless the program closes it ([`Access::ended`] says when); one that
//! takes commands must be named ([`Authorizer::write_to_open`]), or a token
//! that may only read opens it; and where
//! BCP-003-02 asks for a claim on what is **behind** a path (a query
//! subscription's resource, an event source), only the service knows it:
//! [`Access`] in [`crate::guard::Request::access`] answers.
//!
//! **The log.** IS-10 requires a record of each request authorized or
//! refused: an [`Authorizer`] is not made without a function that takes
//! each [`Audit`].

mod keys;
mod token;

pub use keys::{
    AuthServer, BadServer, FETCH_TIMEOUT, FetchError, KEPT_WHILE_AWAY, Keys, MAX_SERVERS,
    RETRY_AFTER,
};
pub use token::{
    Claims, KeySet, MAX_KEY_SET_BYTES, MAX_KEYS, MAX_TOKEN_BYTES, Malformed, Permission, Unverified,
};

use std::fmt;
use std::net::SocketAddr;
use std::ops::Deref;
use std::prelude::rust_2024::*;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::guard::{Cors, Request};
use crate::hosts::HostList;

/// A clock before this (2026-01-01) is one that nobody has set.
const NOT_BEFORE: u64 = 1_767_225_600;
/// The longest a token may still be good for ([`Authorizer::longest_token`]).
pub const LONGEST_TOKEN: Duration = Duration::from_secs(24 * 3600);
/// How far ahead of this device's clock a token's `iat` and `nbf` may be
/// ([`Authorizer::leeway`]).
pub const LEEWAY: Duration = Duration::from_secs(5);
/// The most characters of one value in a line of the log.
const LOGGED: usize = 128;

/// The claims of a token that was checked: its signature, its time, its
/// audience. Cheap to clone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access(Arc<Claims>);

impl Access {
    /// Waits until the token is no longer good: for a WebSocket, which
    /// stays open past its token's end unless the program closes it then.
    /// It goes by the device's clock, looked at anew at least every 30 s,
    /// so a clock that is set meanwhile counts.
    pub async fn ended(&self) {
        while let Some(left) = self.left(SystemTime::now()) {
            tokio::time::sleep(left.min(Duration::from_secs(30))).await;
        }
    }

    /// For how long the token is still good at `now`; `None` when it is not.
    fn left(&self, now: SystemTime) -> Option<Duration> {
        let end = UNIX_EPOCH.checked_add(Duration::from_secs(self.expires))?;
        end.duration_since(now).ok().filter(|d| !d.is_zero())
    }
}

impl Deref for Access {
    type Target = Claims;

    fn deref(&self) -> &Claims {
        &self.0
    }
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The path is not in its plain form.
    Path,
    /// A token in the header and one in the query, or two in the query.
    TwoTokens,
    /// No token.
    NoToken,
    /// Not a token IS-10 has.
    Malformed,
    /// An issuer that is not trusted.
    Issuer,
    /// Expired, or not good yet.
    Time,
    /// Good for longer than any token is taken here.
    TooLong,
    /// Signed by none of the issuer's keys.
    Signature,
    /// For another device.
    Audience,
    /// It does not allow this method on this path.
    Scope,
    /// The issuer's keys could not be had.
    NoKeys,
    /// This device does not know the time.
    NoClock,
}

impl Reason {
    /// The status, and RFC 6750's error code if it has one.
    fn answer(self) -> (u16, Option<&'static str>) {
        match self {
            Reason::Path | Reason::TwoTokens => (400, Some("invalid_request")),
            Reason::NoToken => (401, None),
            Reason::Malformed
            | Reason::Issuer
            | Reason::Time
            | Reason::TooLong
            | Reason::Signature => (401, Some("invalid_token")),
            Reason::Audience | Reason::Scope => (403, Some("insufficient_scope")),
            Reason::NoKeys | Reason::NoClock => (503, None),
        }
    }

    fn text(self) -> &'static str {
        match self {
            Reason::Path => "the path is not in its plain form",
            Reason::TwoTokens => "more than one access token",
            Reason::NoToken => "an access token is required",
            Reason::Malformed => "not an access token of IS-10",
            Reason::Issuer => "the token's issuer is not trusted here",
            Reason::Time => "the token has expired, or is not valid yet",
            Reason::TooLong => "the token would be valid for too long",
            Reason::Signature => "the token's signature is not its issuer's",
            Reason::Audience => "the token is for another device",
            Reason::Scope => "the token does not allow this",
            Reason::NoKeys => "the authorization server's keys are not known now",
            Reason::NoClock => "this device does not know the time",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// A refusal, for the answer.
pub(crate) struct Denied {
    pub(crate) status: u16,
    pub(crate) reason: &'static str,
    pub(crate) headers: Vec<(&'static str, String)>,
}

/// One request authorized or refused, for the log IS-10 requires. Its
/// `Display` is one line: control characters escaped, long values cut, and
/// never the token.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Audit<'a> {
    /// When, by this device's clock.
    pub time: SystemTime,
    /// Who asked.
    pub peer: SocketAddr,
    /// The method.
    pub method: &'a str,
    /// The path, without its query.
    pub path: &'a str,
    /// `None`: let through. Else why not.
    pub refused: Option<Reason>,
    /// What the token claims, when there was one that could be read.
    pub claims: Option<&'a Claims>,
    /// Whether the token's signature was checked and good: without it
    /// anybody can have written the claims.
    pub verified: bool,
}

impl fmt::Display for Audit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cut = |s: &str| s.chars().take(LOGGED).collect::<String>();
        let time = self.time.duration_since(UNIX_EPOCH).unwrap_or_default();
        write!(f, "{}.{:03} ", time.as_secs(), time.subsec_millis())?;
        match self.refused {
            None => f.write_str("allowed")?,
            Some(why) => write!(f, "refused ({why})")?,
        }
        let (method, path) = (cut(self.method), cut(self.path));
        write!(f, " {method:?} {path:?} from {}", self.peer)?;
        if let Some(c) = self.claims {
            let (sub, client, iss) = (cut(&c.subject), cut(&c.client), cut(&c.issuer));
            write!(f, " sub={sub:?} client={client:?} iss={iss:?}")?;
            write!(f, " exp={}", c.expires)?;
            if !self.verified {
                f.write_str(" (claimed only)")?;
            }
        }
        Ok(())
    }
}

type Log = dyn Fn(&Audit<'_>) + Send + Sync;

/// Decides, for each request, whether its access token allows it. Cheap to
/// clone.
#[derive(Clone)]
pub struct Authorizer {
    names: HostList,
    keys: Keys,
    log: Arc<Log>,
    open: Vec<String>,
    any_token: Vec<String>,
    write_to_open: Vec<String>,
    longest: Duration,
    leeway: Duration,
    clock: fn() -> SystemTime,
}

impl fmt::Debug for Authorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorizer")
            .field("names", &self.names)
            .field("keys", &self.keys)
            .field("open", &self.open)
            .field("any_token", &self.any_token)
            .field("write_to_open", &self.write_to_open)
            .finish_non_exhaustive()
    }
}

/// What a path needs.
enum Need<'a> {
    Nothing,
    /// A token, whatever it allows: the service checks the rest.
    Token,
    /// This permission on this path of this API.
    Permission(Permission, &'a str, &'a str),
    /// Something no token gives.
    Never,
}

impl Authorizer {
    /// For a device of these full names (the ones its certificate has; a
    /// token for none of them is refused, so with an empty list every one
    /// is), trusting the issuers of `keys`. `log` is told of every request
    /// let through or refused; it is called on the connection's task and
    /// must return quickly.
    pub fn new(
        names: HostList,
        keys: Keys,
        log: impl Fn(&Audit<'_>) + Send + Sync + 'static,
    ) -> Authorizer {
        Authorizer {
            names,
            keys,
            log: Arc::new(log),
            open: Vec::new(),
            any_token: Vec::new(),
            write_to_open: Vec::new(),
            longest: LONGEST_TOKEN,
            leeway: LEEWAY,
            clock: SystemTime::now,
        }
    }

    /// Lets everybody read `path` and what is below it, with no token.
    ///
    /// Paths are compared byte by byte, so the program's own router must
    /// tell upper case from lower too: after `open("/")` anybody may read
    /// `/X-NMOS/...`, which is another path than `/x-nmos/...` here, and
    /// must be one there.
    ///
    /// Paths outside `/x-nmos/` that are not named here or in
    /// [`Authorizer::any_token`] are refused to everybody.
    pub fn open(mut self, path: &str) -> Authorizer {
        self.open.push(path.trim_end_matches('/').to_string());
        self
    }

    /// Lets any token that is good and for this device at `path` and
    /// below it: for a path whose rule only the service knows (a WebSocket
    /// of the Query API). The service then **must** check
    /// [`crate::guard::Request::access`].
    pub fn any_token(mut self, path: &str) -> Authorizer {
        self.any_token.push(path.trim_end_matches('/').to_string());
        self
    }

    /// Asks for the right to **write** `path`, or what is below it, where a
    /// WebSocket is opened there: for one that takes commands (IS-12's,
    /// at `/x-nmos/ncp`). The upgrade itself is a `GET`, which a token that
    /// may only read allows. For paths of an API; a WebSocket at another
    /// path is the program's to check ([`Authorizer::any_token`]).
    pub fn write_to_open(mut self, path: &str) -> Authorizer {
        let path = path.trim_end_matches('/').to_string();
        self.write_to_open.push(path);
        self
    }

    /// Takes a token whose `iat` or `nbf` is up to `leeway` ahead of this
    /// device's clock (default [`LEEWAY`], 5 s; whole seconds count).
    ///
    /// **This departs from IS-10**, which has a device refuse a token whose
    /// `iat` is later than now, however little. A small device whose clock
    /// is a second behind would refuse every token just made. Zero is
    /// IS-10's letter. `exp` has no grace whatever is said here.
    pub fn leeway(mut self, leeway: Duration) -> Authorizer {
        self.leeway = leeway;
        self
    }

    /// Refuses a token that would still be good after `longest` from now
    /// (default [`LONGEST_TOKEN`], 24 h): one made to outlive every change
    /// of rights. IS-10 says that a token SHOULD be good for an hour at
    /// most, so a plant that keeps to it can set an hour here, and a little
    /// more for clocks that differ.
    pub fn longest_token(mut self, longest: Duration) -> Authorizer {
        self.longest = longest;
        self
    }

    #[cfg(test)]
    fn at(mut self, clock: fn() -> SystemTime) -> Authorizer {
        self.clock = clock;
        self
    }

    /// The request with its access and without its token, or the refusal.
    pub(crate) async fn authorize(
        &self,
        request: Request,
        peer: SocketAddr,
        cors: &Cors,
    ) -> Result<Request, Denied> {
        let time = (self.clock)();
        let mut token = None;
        let mut verified = false;
        let decided = self
            .decide(&request, cors, time, &mut token, &mut verified)
            .await;
        let path = request.target().split('?').next().unwrap_or("");
        (self.log)(&Audit {
            time,
            peer,
            method: request.method(),
            path,
            refused: decided.as_ref().err().copied(),
            claims: token.as_ref().map(Unverified::claimed),
            verified,
        });
        match decided {
            Ok(access) => Ok(request.authorized(access)),
            Err(why) => Err(denied(why, &request, cors)),
        }
    }

    async fn decide(
        &self,
        request: &Request,
        cors: &Cors,
        time: SystemTime,
        token: &mut Option<Unverified>,
        verified: &mut bool,
    ) -> Result<Option<Access>, Reason> {
        let (path, query) = match request.target().split_once('?') {
            Some((path, query)) => (path, query),
            None => (request.target(), ""),
        };
        if !is_plain(path) {
            return Err(Reason::Path);
        }
        let need = self.need(request, path);
        if matches!(need, Need::Nothing) {
            return Ok(None);
        }
        let listed = |o: &str| cors.allows(o, "GET").is_some();
        if request.method() == "OPTIONS"
            && request.authorization().is_none()
            && request.origin().is_some_and(listed)
        {
            return Ok(None);
        }
        let text = credentials(request, query)?;
        let unverified = token.insert(Unverified::parse(&text).map_err(|_| Reason::Malformed)?);
        let claims = unverified.claimed();
        if !self.keys.trusts(&claims.issuer) {
            return Err(Reason::Issuer);
        }
        let now = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if now < NOT_BEFORE {
            return Err(Reason::NoClock);
        }
        if !claims.good_at(now, self.leeway.as_secs()) {
            return Err(Reason::Time);
        }
        if claims.expires - now > self.longest.as_secs() {
            return Err(Reason::TooLong);
        }
        self.keys.check(unverified).await?;
        *verified = true;
        let names = self.names.to_vec();
        if !claims.is_for(names.iter().map(String::as_str)) {
            return Err(Reason::Audience);
        }
        let allowed = match need {
            Need::Nothing | Need::Token => true,
            Need::Permission(permission, api, path) => claims.allows(permission, api, path),
            Need::Never => false,
        };
        if !allowed {
            return Err(Reason::Scope);
        }
        Ok(Some(Access(Arc::new(claims.clone()))))
    }

    fn need<'a>(&self, request: &Request, path: &'a str) -> Need<'a> {
        let trimmed = path.trim_end_matches('/');
        let below = |roots: &[String]| {
            roots.iter().any(|root| {
                trimmed
                    .strip_prefix(root.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        };
        let commands = request.websocket_key().is_some() && below(&self.write_to_open);
        let permission = match Permission::of(request.method()) {
            Permission::Read if commands => Permission::Write,
            of_method => of_method,
        };
        // First, so that nothing opened by mistake opens an API.
        if let Some(rest) = trimmed.strip_prefix("/x-nmos/") {
            let mut parts = rest.splitn(3, '/');
            let api = parts.next().unwrap_or("");
            let _version = parts.next();
            return Need::Permission(permission, api, parts.next().unwrap_or(""));
        }
        let base = trimmed.is_empty() || trimmed == "/x-nmos" || below(&self.open);
        if base && permission == Permission::Read {
            Need::Nothing
        } else if below(&self.any_token) {
            Need::Token
        } else {
            Need::Never
        }
    }
}

fn denied(why: Reason, request: &Request, cors: &Cors) -> Denied {
    let (status, code) = why.answer();
    let mut challenge = String::from("Bearer ");
    // The code first: some clients read only the first parameter.
    if let Some(code) = code {
        challenge.push_str(&format!("error=\"{code}\", "));
    }
    challenge.push_str("realm=\"nmos\"");
    let mut headers = vec![("WWW-Authenticate", challenge)];
    if status == 503 {
        headers.push(("Retry-After", RETRY_AFTER.as_secs().to_string()));
    }
    // So that a page that may use the API can read why it was refused.
    if let Some(origin) = request.origin()
        && let Some(allowed) = cors.allows(origin, request.method())
    {
        headers.push(("Access-Control-Allow-Origin", allowed));
        headers.push(("Access-Control-Expose-Headers", "WWW-Authenticate".into()));
        headers.push(("Vary", "Origin".into()));
    }
    Denied {
        status,
        reason: why.text(),
        headers,
    }
}

/// The one token of a request.
fn credentials(request: &Request, query: &str) -> Result<String, Reason> {
    let mut in_query = query
        .split('&')
        .filter(|p| crate::head::is_token_parameter(p));
    let from_query = in_query.next();
    if in_query.next().is_some() || (from_query.is_some() && request.authorization().is_some()) {
        return Err(Reason::TwoTokens);
    }
    if let Some(header) = request.authorization() {
        let (scheme, token) = header.expose().split_once(' ').ok_or(Reason::NoToken)?;
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return Err(Reason::NoToken);
        }
        return Ok(token.trim_start_matches(' ').to_string());
    }
    // In a URL a token ends in histories and logs: only where a browser
    // has no other way (IS-10, "Operation with WebSocket").
    match from_query.and_then(|p| p.split_once('=')) {
        Some((_, token)) if request.websocket_key().is_some() => Ok(token.to_string()),
        _ => Err(Reason::NoToken),
    }
}

/// Whether a path is written as RFC 3986 (section 6.2.2) normalises it,
/// and has no segment that another reader could take for a separator or
/// for a step up.
fn is_plain(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let bytes = rest.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let digit = |at: usize| {
                    let b = *bytes.get(at)?;
                    // Upper case, as the normal form has it.
                    (!b.is_ascii_lowercase()).then_some(())?;
                    char::from(b).to_digit(16)
                };
                let (Some(high), Some(low)) = (digit(i + 1), digit(i + 2)) else {
                    return false;
                };
                let byte = (high * 16 + low) as u8;
                if byte.is_ascii_alphanumeric()
                    || byte.is_ascii_control()
                    || b"-._~/\\%".contains(&byte)
                {
                    return false;
                }
                i += 3;
            }
            b'\\' => return false,
            b if !b.is_ascii_graphic() => return false,
            _ => i += 1,
        }
    }
    // One slash at the end is allowed; none doubled.
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    (rest.is_empty() && path == "/")
        || rest
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

#[cfg(test)]
#[path = "../auth_tests.rs"]
mod tests;
