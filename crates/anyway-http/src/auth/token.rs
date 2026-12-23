// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Access tokens and key sets read, with no I/O: the JWT of AMWA IS-10
//! (RFC 7519, in the compact form of RFC 7515) and the JWK set of RFC
//! 7517. The one signature there is, RS512, is checked by ring.
//!
//! Where a member is written twice, the last counts, as RFC 7515 (section
//! 4) and RFC 7519 (section 4) allow.

use std::fmt;
use std::prelude::rust_2024::*;

use base64ct::{Base64UrlUnpadded, Encoding};
use ring::signature::{RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents};
use serde_json::{Map, Value};

use crate::guard::changes_state;
use crate::head::MAX_HEAD_BYTES;

/// The longest token read: it came in a request head, which is no longer.
pub const MAX_TOKEN_BYTES: usize = MAX_HEAD_BYTES;
/// The longest key set read.
pub const MAX_KEY_SET_BYTES: usize = 64 * 1024;
/// The most keys kept of one set; each may be tried for one token.
pub const MAX_KEYS: usize = 16;

/// Not a token, or not a key set, as IS-10 has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed")
    }
}

impl std::error::Error for Malformed {}

/// The public keys of an authorization server.
#[derive(Clone, Default)]
pub struct KeySet {
    keys: Vec<Key>,
}

#[derive(Clone)]
struct Key {
    id: Option<String>,
    n: Vec<u8>,
    e: Vec<u8>,
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeySet({} keys)", self.keys.len())
    }
}

impl KeySet {
    /// Reads a JWK set. Keys of other kinds and other uses are passed
    /// over, as RFC 7517 (section 5) has it, and so are RSA keys of fewer
    /// than 2048 or more than 8192 bits; at most [`MAX_KEYS`] are kept.
    /// A set with none left is a set: no token passes it.
    pub fn parse(json: &[u8]) -> Result<KeySet, Malformed> {
        if json.len() > MAX_KEY_SET_BYTES {
            return Err(Malformed);
        }
        let set: Map<String, Value> = serde_json::from_slice(json).map_err(|_| Malformed)?;
        let keys = set.get("keys").and_then(Value::as_array).ok_or(Malformed)?;
        let keys = keys.iter().filter_map(Key::read).take(MAX_KEYS).collect();
        Ok(KeySet { keys })
    }

    /// How many keys it has.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Whether one of the keys made this signature: the one the token
    /// names first, then every other (IS-10, "Public keys").
    fn verifies(&self, id: Option<&str>, message: &[u8], signature: &[u8]) -> bool {
        let named = |k: &&Key| id.is_some() && k.id.as_deref() == id;
        let first = self.keys.iter().filter(named);
        let others = self.keys.iter().filter(|k| !named(k));
        first.chain(others).any(|k| {
            let (n, e) = (&k.n, &k.e);
            RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA512, message, signature)
                .is_ok()
        })
    }
}

impl Key {
    fn read(jwk: &Value) -> Option<Key> {
        let text = |name: &str| jwk.get(name).map(|v| v.as_str().unwrap_or(""));
        if text("kty") != Some("RSA")
            || text("use").is_some_and(|u| u != "sig")
            || text("alg").is_some_and(|a| a != "RS512")
        {
            return None;
        }
        let number = |name: &str, longest: usize| {
            let bytes = Base64UrlUnpadded::decode_vec(text(name)?).ok()?;
            let from = bytes.iter().position(|&b| b != 0)?;
            (bytes.len() - from <= longest).then(|| bytes[from..].to_vec())
        };
        let n = number("n", 1024)?;
        if n.len() < 256 {
            return None;
        }
        Some(Key {
            id: text("kid").map(String::from),
            e: number("e", 8)?,
            n,
        })
    }
}

/// A token as read: **nobody says yet that any of it is true**.
/// [`Unverified::verify`] is the only way to its [`Claims`].
#[derive(Clone)]
pub struct Unverified {
    signed: String,
    signature: Vec<u8>,
    key_id: Option<String>,
    claims: Claims,
}

impl fmt::Debug for Unverified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unverified")
            .field("claims", &self.claims)
            .finish_non_exhaustive()
    }
}

impl Unverified {
    /// Reads a token: three parts, a header that says `RS512` and nothing
    /// critical, and the claims IS-10 requires, each of its type.
    pub fn parse(token: &str) -> Result<Unverified, Malformed> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(Malformed);
        }
        let (signed, signature) = token.rsplit_once('.').ok_or(Malformed)?;
        let (header, claims) = signed.split_once('.').ok_or(Malformed)?;
        let part = |text: &str| Base64UrlUnpadded::decode_vec(text).map_err(|_| Malformed);
        let object = |text: &str| -> Result<Map<String, Value>, Malformed> {
            serde_json::from_slice(&part(text)?).map_err(|_| Malformed)
        };
        // A dot too many is in `claims`, and no base64.
        let header = object(header)?;
        if header.get("alg").and_then(Value::as_str) != Some("RS512")
            // An extension that must be understood, and none is (RFC 7515
            // section 4.1.11).
            || header.contains_key("crit")
        {
            return Err(Malformed);
        }
        match header.get("typ") {
            None => {}
            Some(Value::String(t))
                if t.eq_ignore_ascii_case("JWT") || t.eq_ignore_ascii_case("at+jwt") => {}
            Some(_) => return Err(Malformed),
        }
        let key_id = match header.get("kid") {
            None => None,
            Some(Value::String(id)) => Some(id.clone()),
            Some(_) => return Err(Malformed),
        };
        Ok(Unverified {
            claims: Claims::read(object(claims)?)?,
            signature: part(signature)?,
            signed: signed.to_string(),
            key_id,
        })
    }

    /// What it claims, for a log that says it is only claimed, and to
    /// find whose keys to check it with.
    pub fn claimed(&self) -> &Claims {
        &self.claims
    }

    /// Its claims, if one of `keys` signed it.
    pub fn verify(&self, keys: &KeySet) -> Option<&Claims> {
        let signed = self.signed.as_bytes();
        keys.verifies(self.key_id.as_deref(), signed, &self.signature)
            .then_some(&self.claims)
    }
}

/// What a request does with a resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    /// `GET`, `HEAD`, `OPTIONS`.
    Read,
    /// Every other method.
    Write,
}

impl Permission {
    /// The one a method needs.
    pub fn of(method: &str) -> Permission {
        if changes_state(method) {
            Permission::Write
        } else {
            Permission::Read
        }
    }
}

/// The claims of a token that IS-10 speaks of.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Claims {
    /// `iss`: the authorization server.
    pub issuer: String,
    /// `sub`: the user.
    pub subject: String,
    /// `client_id`, or `azp` when that is absent.
    pub client: String,
    /// `aud`: the devices it is for, as written.
    pub audience: Vec<String>,
    /// `exp`, in seconds since 1970 UTC: not good from then on.
    pub expires: u64,
    /// `nbf`.
    pub not_before: Option<u64>,
    /// `iat`.
    pub issued: Option<u64>,
    /// `scope`, its words.
    pub scopes: Vec<String>,
    /// The `x-nmos-*` claims.
    apis: Vec<Api>,
}

/// One `x-nmos-<name>` claim: the paths that may be read and written.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Api {
    name: String,
    read: Vec<String>,
    write: Vec<String>,
}

fn texts(value: &Value) -> Result<Vec<String>, Malformed> {
    let list = value.as_array().ok_or(Malformed)?;
    list.iter()
        .map(|v| v.as_str().map(String::from).ok_or(Malformed))
        .collect()
}

/// A time (RFC 7519's NumericDate). A fraction is cut off `exp` and
/// rounded up for the others by the caller's `up`: the stricter of the two.
fn time(value: &Value, up: bool) -> Result<u64, Malformed> {
    if let Some(n) = value.as_u64() {
        return Ok(n);
    }
    let n = value.as_f64().ok_or(Malformed)?;
    let n = if up { n.ceil() } else { n.floor() };
    // Past 2^53 a float no longer counts seconds.
    (0.0..=9_007_199_254_740_992.0)
        .contains(&n)
        .then_some(n as u64)
        .ok_or(Malformed)
}

impl Claims {
    fn read(all: Map<String, Value>) -> Result<Claims, Malformed> {
        let text = |name: &str| match all.get(name) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(Malformed),
        };
        let audience = match all.get("aud") {
            // One written alone is a list of one (RFC 7519 section 4.1.3).
            Some(Value::String(one)) => vec![one.clone()],
            Some(list) => texts(list)?,
            None => return Err(Malformed),
        };
        let date = |name: &str| all.get(name).map(|v| time(v, true)).transpose();
        let mut apis = Vec::new();
        for (name, value) in &all {
            let Some(name) = name.strip_prefix("x-nmos-") else {
                continue;
            };
            let value = value.as_object().ok_or(Malformed)?;
            let paths = |key: &str| value.get(key).map_or(Ok(Vec::new()), texts);
            apis.push(Api {
                name: name.to_string(),
                read: paths("read")?,
                write: paths("write")?,
            });
        }
        let client = match text("client_id")? {
            Some(id) => Some(id),
            None => text("azp")?,
        };
        Ok(Claims {
            issuer: text("iss")?.ok_or(Malformed)?,
            subject: text("sub")?.ok_or(Malformed)?,
            client: client.ok_or(Malformed)?,
            audience,
            expires: time(all.get("exp").ok_or(Malformed)?, false)?,
            not_before: date("nbf")?,
            issued: date("iat")?,
            scopes: text("scope")?
                .unwrap_or_default()
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            apis,
        })
    }

    /// Whether it is good at `now` (seconds since 1970 UTC). `iat` and `nbf`
    /// may be `leeway` seconds ahead, for clocks that differ; `exp` has no
    /// grace. IS-10 gives none for any of them: 0 is its letter.
    pub fn good_at(&self, now: u64, leeway: u64) -> bool {
        let latest = now.saturating_add(leeway);
        now < self.expires
            && self.issued.is_none_or(|t| t <= latest)
            && self.not_before.is_none_or(|t| t <= latest)
    }

    /// Whether it is for a device of one of these names. An `aud` of `*`
    /// is for every device there is: that is the issuer's to say, and is
    /// taken as said.
    pub fn is_for<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> bool {
        names
            .into_iter()
            .any(|name| self.audience.iter().any(|a| audience_is(a, name)))
    }

    /// Whether it allows `permission` on `path` of the API `api`: `path`
    /// is what follows `/x-nmos/<api>/<version>/`, and empty for that path
    /// itself and `/x-nmos/<api>`, which may be read with a scope or a
    /// claim for the API, whatever its paths.
    ///
    /// The `path` must be free of `.` and `..` segments and of encoded
    /// separators; the paths of requests this crate lets through are.
    pub fn allows(&self, permission: Permission, api: &str, path: &str) -> bool {
        let claim = self.apis.iter().find(|a| a.name == api);
        let path = path.trim_matches('/');
        if path.is_empty() {
            let named = claim.is_some() || self.scopes.iter().any(|s| s == api);
            return permission == Permission::Read && named;
        }
        let Some(claim) = claim else {
            return false;
        };
        let list = match permission {
            Permission::Read => &claim.read,
            Permission::Write => &claim.write,
        };
        // With its slash and without: BCP-003-02's own example gives
        // `receivers/*` for the resource `receivers`.
        let slashed = format!("{path}/");
        list.iter()
            .any(|p| wildcard(p, path) || wildcard(p, &slashed))
    }
}

/// Whether `text` is `pattern`, where each `*` stands for any characters or
/// none. In time proportional to the two lengths multiplied, at most.
fn wildcard(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut i, mut j) = (0, 0);
    // The last star, and where in the text it ends as tried now.
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        if p.get(i) == Some(&b'*') {
            star = Some((i, j));
            i += 1;
        } else if p.get(i) == Some(&t[j]) {
            i += 1;
            j += 1;
        } else if let Some((at, end)) = star {
            star = Some((at, end + 1));
            i = at + 1;
            j = end + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&b| b == b'*')
}

/// Whether an `aud` entry names the device `name`: a DNS name, or an `http`
/// or `https` URI with nothing but one and perhaps the slash at its end
/// (IS-10 forbids a port, a path and a query there). A first label `*` stands for one label or more (RFC 4592);
/// a `*` within a label, as in IS-10's own example `node-*.example.com`,
/// for characters of that label only.
fn audience_is(entry: &str, name: &str) -> bool {
    let entry = entry.to_ascii_lowercase();
    let uri = entry
        .strip_prefix("https://")
        .or_else(|| entry.strip_prefix("http://"));
    let entry = match uri {
        Some(host) => host.strip_suffix('/').unwrap_or(host),
        None => &entry,
    };
    if entry.contains([':', '/', '?', '#', '@']) {
        return false;
    }
    let name = name.to_ascii_lowercase();
    let labels = |s: &str| -> Vec<String> {
        let s = s.strip_suffix('.').unwrap_or(s);
        s.split('.').map(String::from).collect()
    };
    let (entry, name) = (labels(entry), labels(&name));
    if entry.iter().chain(&name).any(String::is_empty) {
        return false;
    }
    let (entry, name) = match entry.split_first() {
        Some((first, rest)) if first == "*" => {
            // At least one label for the star.
            let Some(from) = name.len().checked_sub(rest.len()).filter(|&n| n >= 1) else {
                return false;
            };
            (rest, &name[from..])
        }
        _ => (&entry[..], &name[..]),
    };
    entry.len() == name.len() && entry.iter().zip(name).all(|(e, n)| wildcard(e, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        for (pattern, text, want) in [
            ("*", "", true),
            ("*", "single/senders", true),
            ("single*", "single/senders/a/constraints", true),
            (
                "single/senders/*/constraints",
                "single/senders/a/constraints",
                true,
            ),
            (
                "single/senders/*/constraints",
                "single/senders/a/staged",
                false,
            ),
            ("a*b*c", "a-b-b-c", true),
            ("a*b*c", "a-c-b", false),
            ("a", "ab", false),
            ("ab", "a", false),
            ("", "", true),
            ("", "a", false),
            ("**a**", "a", true),
        ] {
            assert_eq!(wildcard(pattern, text), want, "{pattern} {text}");
        }
    }

    #[test]
    fn audiences() {
        let name = "node-7.studio.example";
        for (entry, want) in [
            ("node-7.studio.example", true),
            ("https://node-7.studio.example", true),
            ("HTTPS://Node-7.Studio.Example.", true),
            ("http://node-7.studio.example", true),
            ("https://node-*.studio.example", true),
            ("*.example", true),
            ("*.studio.example", true),
            ("*", true),
            ("node-*.example", false),
            ("*.node-7.studio.example", false),
            ("example", false),
            ("studio.example", false),
            ("https://node-7.studio.example:443", false),
            ("https://node-7.studio.example/", true),
            ("https://node-7.studio.example//", false),
            ("https://node-7.studio.example/a", false),
            ("node-7.studio.example/", false),
            ("https:///", false),
            ("https://a@node-7.studio.example", false),
            ("ftp://node-7.studio.example", false),
            ("node-7.studio.example.evil.example", false),
            ("", false),
            (".", false),
        ] {
            assert_eq!(audience_is(entry, name), want, "{entry}");
        }
        assert!(!audience_is("*", ""));
    }
}
