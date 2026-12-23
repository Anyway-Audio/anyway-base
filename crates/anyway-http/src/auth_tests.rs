// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

use super::*;
use crate::api::{ApiOptions, Server};
use crate::authority::Reach;
use crate::guard::{Policy, admit};
use crate::head::{Response, Secret, UncheckedRequest};
use crate::tls::Tls;
use crate::tls::tests::{Ca, NAME, ask, connect};
use base64ct::{Base64UrlUnpadded, Encoding};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RsaKeyPair, RsaPublicKeyComponents};
use serde_json::{Value, json};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;

const ISSUER: &str = "https://auth.studio.example";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    Base64UrlUnpadded::encode_string(bytes.as_ref())
}

fn key() -> RsaKeyPair {
    RsaKeyPair::from_der(&crate::test_keys::rsa()).unwrap()
}

fn sign(message: &str, with: &'static dyn ring::signature::RsaEncoding) -> Vec<u8> {
    let key = key();
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        with,
        &SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .unwrap();
    signature
}

fn token_with(header: &Value, claims: &Value) -> String {
    let signed = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
    let signature = b64(sign(&signed, &RSA_PKCS1_SHA512));
    format!("{signed}.{signature}")
}

fn token(claims: &Value) -> String {
    token_with(&json!({"typ": "JWT", "alg": "RS512"}), claims)
}

/// The test key's public half, with `more` put in.
fn jwk(more: Value) -> Value {
    let RsaPublicKeyComponents::<Vec<u8>> { n, .. } = key().public().into();
    let mut jwk = json!({"kty": "RSA", "n": b64(n), "e": "AQAB"});
    let all = jwk.as_object_mut().unwrap();
    all.extend(more.as_object().unwrap().clone());
    jwk
}

/// A public key nobody has the private half of.
fn other_jwk() -> Value {
    let n = [&[0xc5][..], &[0x5a; 254], &[1]].concat();
    json!({"kty": "RSA", "use": "sig", "n": b64(n), "e": "AQAB"})
}

fn set(keys: &[Value]) -> Vec<u8> {
    json!({ "keys": keys }).to_string().into_bytes()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Good claims, with `change` over them (`null` takes one out).
fn claims(change: Value) -> Value {
    let mut all = json!({
        "iss": ISSUER,
        "sub": "operator@studio.example",
        "aud": ["https://node-*.studio.example"],
        "iat": now(),
        "exp": now() + 60,
        "client_id": "a-controller",
        "scope": "connection",
        "x-nmos-connection": {"read": ["*"], "write": ["single/senders/*"]},
    });
    let map = all.as_object_mut().unwrap();
    for (name, value) in change.as_object().unwrap() {
        if value.is_null() {
            map.remove(name);
        } else {
            map.insert(name.clone(), value.clone());
        }
    }
    all
}

type Lines = Arc<Mutex<Vec<String>>>;

/// An authorizer that holds the test key, and its log.
fn authorizer(ca: &Ca) -> (Authorizer, Keys, Lines) {
    let server = AuthServer::new(ISSUER).unwrap();
    let keys = Keys::new(vec![server], ca.pem().as_bytes()).unwrap();
    assert_eq!(keys.insert(ISSUER, &set(&[jwk(json!({}))])), Ok(true));
    let lines = Lines::default();
    let log = lines.clone();
    let authorizer = Authorizer::new(HostList::of([NAME]), keys.clone(), move |a| {
        log.lock().unwrap().push(a.to_string());
    });
    (authorizer, keys, lines)
}

fn request(method: &str, target: &str, token: Option<&str>) -> UncheckedRequest {
    UncheckedRequest {
        method: method.into(),
        target: target.into(),
        host: Some("localhost".into()),
        content_type: Some("application/json".into()),
        authorization: token.map(|t| Secret::new(format!("Bearer {t}"))),
        ..UncheckedRequest::default()
    }
}

/// 200 and what the service would see, or the status and the challenge.
async fn outcome(
    authorizer: &Authorizer,
    request: UncheckedRequest,
    cors: &Cors,
) -> Result<Request, (u16, String)> {
    let policy = Policy {
        cors: cors.clone(),
        reach: Reach::Narrow,
        hosts: Vec::new(),
    };
    let request = admit(request, &policy, None).expect("the guard lets it through");
    let peer = SocketAddr::from(([192, 0, 2, 7], 4000));
    let done = authorizer.authorize(request, peer, cors).await;
    done.map_err(|d| {
        let challenge = d.headers.iter().find(|h| h.0 == "WWW-Authenticate");
        (d.status, challenge.unwrap().1.clone())
    })
}

async fn status(authorizer: &Authorizer, request: UncheckedRequest) -> u16 {
    match outcome(authorizer, request, &Cors::default()).await {
        Ok(_) => 200,
        Err((status, _)) => status,
    }
}

const SENDER: &str = "/x-nmos/connection/v1.1/single/senders/ea388089/staged";

#[tokio::test]
async fn each_claim_is_checked() {
    let (authorizer, _, _) = authorizer(&Ca::new());
    let far = now() + 1000;
    for (change, want) in [
        (json!({}), 200),
        (json!({"iss": format!("{ISSUER}/")}), 200),
        (json!({"iss": "https://auth.evil.example"}), 401),
        (json!({"iss": null}), 401),
        (json!({"iss": 1}), 401),
        (json!({"sub": null}), 401),
        (json!({"exp": null}), 401),
        (json!({"exp": now() - 1}), 401),
        (json!({"exp": now()}), 401),
        (json!({"exp": far.to_string()}), 401),
        (json!({"exp": -1}), 401),
        (json!({"exp": 1e300}), 401),
        (json!({"exp": far as f64 + 0.5}), 200),
        (json!({"iat": far}), 401),
        (json!({"iat": null}), 200),
        (json!({"iat": now() + 3, "nbf": now() + 3}), 200),
        (json!({"nbf": far}), 401),
        (json!({"nbf": now()}), 200),
        (json!({"nbf": "now"}), 401),
        (json!({"client_id": null}), 401),
        (json!({"client_id": null, "azp": "a-controller"}), 200),
        (json!({"aud": null}), 401),
        (json!({"aud": []}), 403),
        (json!({"aud": [NAME, 1]}), 401),
        (json!({"aud": NAME}), 200),
        (json!({"aud": ["https://other.example", NAME]}), 200),
        (json!({"aud": ["https://*.nmos.example.com"]}), 403),
        (json!({"x-nmos-connection": null}), 403),
        (json!({"x-nmos-connection": {"write": ["*"]}}), 403),
        (json!({"x-nmos-connection": {"read": "*"}}), 401),
        (json!({"x-nmos-connection": ["*"]}), 401),
        (json!({"x-nmos-other": 1}), 401),
        (
            json!({"x-nmos-connection": {"read": ["*"], "later": [1]}}),
            200,
        ),
    ] {
        let t = token(&claims(change.clone()));
        let got = status(&authorizer, request("GET", SENDER, Some(&t))).await;
        assert_eq!(got, want, "{change}");
    }
}

#[tokio::test]
async fn only_an_rs512_token_of_the_issuers_key_is_taken() {
    let (authorizer, keys, _) = authorizer(&Ca::new());
    let get = |t: String| {
        let authorizer = &authorizer;
        async move { status(authorizer, request("GET", SENDER, Some(&t))).await }
    };
    let claims = claims(json!({}));
    for (header, want) in [
        (json!({"alg": "RS512"}), 200),
        (
            json!({"alg": "RS512", "typ": "at+jwt", "kid": "unknown"}),
            200,
        ),
        (json!({"alg": "RS256"}), 401),
        (json!({"alg": "HS512"}), 401),
        (json!({"alg": "none"}), 401),
        (json!({}), 401),
        (json!({"alg": "RS512", "crit": ["exp"]}), 401),
        (json!({"alg": "RS512", "typ": "logout+jwt"}), 401),
        (json!({"alg": "RS512", "kid": 1}), 401),
        // A key brought along is not the issuer's: not looked at.
        (json!({"alg": "RS512", "jwk": other_jwk()}), 200),
    ] {
        assert_eq!(get(token_with(&header, &claims)).await, want, "{header}");
    }
    let good = token(&claims);
    let parts: Vec<&str> = good.split('.').collect();
    // Other claims under the same signature; a signature by another hash;
    // none; the public key's bytes as an HMAC's; parts too many and few.
    let mut raised = claims.clone();
    raised["x-nmos-connection"]["write"] = json!(["*"]);
    let signed = format!("{}.{}", parts[0], parts[1]);
    for bad in [
        format!("{}.{}.{}", parts[0], b64(raised.to_string()), parts[2]),
        format!("{signed}.{}", b64(sign(&signed, &RSA_PKCS1_SHA256))),
        format!("{signed}."),
        signed.clone(),
        format!("{good}."),
        format!("{good}="),
        format!("{good}.{}", parts[2]),
        format!(" {good} x"),
        String::new(),
        "a-uuid-say".into(),
    ] {
        assert_eq!(get(bad.clone()).await, 401, "{bad}");
    }
    // The key among others, whatever it is called; not for another use.
    for (key_set, want) in [
        (vec![other_jwk(), jwk(json!({"kid": "b"}))], 200),
        (vec![other_jwk()], 401),
        (vec![], 401),
        (vec![jwk(json!({"use": "enc"}))], 401),
        (vec![jwk(json!({"alg": "RS256"}))], 401),
        (vec![jwk(json!({"alg": "RS512", "use": "sig"}))], 200),
        (vec![jwk(json!({"kty": "EC"}))], 401),
        (vec![json!(1), json!({}), jwk(json!({}))], 200),
        (vec![jwk(json!({"n": "AQAB"}))], 401),
    ] {
        keys.insert(ISSUER, &set(&key_set)).unwrap();
        assert_eq!(get(good.clone()).await, want, "{key_set:?}");
    }
    assert!(keys.insert(ISSUER, b"{}").is_err());
    let too_many: Vec<Value> = (0..MAX_KEYS + 5).map(|_| other_jwk()).collect();
    assert_eq!(KeySet::parse(&set(&too_many)).unwrap().len(), MAX_KEYS);
}

#[tokio::test]
async fn paths_and_methods() {
    let (authorizer, _, _) = authorizer(&Ca::new());
    let authorizer = authorizer.open("/sdp/").any_token("/ws");
    let good = token(&claims(json!({})));
    let scope_only = token(&claims(json!({"x-nmos-connection": null})));
    let base = "/x-nmos/connection";
    for (method, target, with, want) in [
        // IS-10's table.
        ("GET", "/", None, 200),
        ("GET", "/x-nmos", None, 200),
        ("GET", "/x-nmos/", None, 200),
        ("POST", "/x-nmos", None, 401),
        ("POST", "/x-nmos", Some(&good), 403),
        ("GET", base, None, 401),
        ("GET", base, Some(&good), 200),
        ("GET", "/x-nmos/connection/v1.1/", Some(&scope_only), 200),
        (
            "GET",
            "/x-nmos/connection/v1.1/single",
            Some(&scope_only),
            403,
        ),
        ("POST", "/x-nmos/connection/v1.1/", Some(&good), 403),
        ("GET", "/x-nmos/node/v1.3/", Some(&good), 403),
        ("GET", "/x-nmos/node/v1.3/self", Some(&good), 403),
        // Reading everything, writing the senders only.
        ("HEAD", SENDER, Some(&good), 200),
        ("OPTIONS", SENDER, Some(&good), 200),
        ("PATCH", SENDER, Some(&good), 200),
        ("DELETE", SENDER, Some(&good), 200),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/receivers/a/staged",
            Some(&good),
            403,
        ),
        (
            "POST",
            "/x-nmos/connection/v1.1/bulk/senders",
            Some(&good),
            403,
        ),
        (
            "BREW",
            "/x-nmos/connection/v1.1/bulk/senders",
            Some(&good),
            403,
        ),
        (
            "GET",
            "/x-nmos/connection/v1.1/single/senders?a=/../b",
            Some(&good),
            200,
        ),
        // Paths another reader could read another way.
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/../receivers/a",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/%2E%2E/receivers",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/..%2Freceivers",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/%5c../a",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders//a",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/./a",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/%41",
            Some(&good),
            400,
        ),
        (
            "PATCH",
            "/x-nmos/connection/v1.1/single/senders/%zz",
            Some(&good),
            400,
        ),
        ("GET", "/sdp/../x-nmos/connection/v1.1/single", None, 400),
        ("GET", "//x-nmos", None, 400),
        ("GET", "/sdp/a%20b", None, 200),
        // Outside the APIs: only what the program named.
        ("GET", "/sdp/send-1", None, 200),
        ("GET", "/sdpx", None, 401),
        ("PUT", "/sdp/send-1", Some(&good), 403),
        ("GET", "/ws", None, 401),
        ("GET", "/ws/?uid=1", Some(&scope_only), 200),
        ("GET", "/metrics", Some(&good), 403),
        ("GET", "/X-NMOS/connection/v1.1/single", Some(&good), 403),
    ] {
        let got = status(
            &authorizer,
            request(method, target, with.map(String::as_str)),
        )
        .await;
        assert_eq!(got, want, "{method} {target}");
    }
}

#[tokio::test]
async fn where_a_token_may_be() {
    let (authorizer, _, lines) = authorizer(&Ca::new());
    let good = token(&claims(json!({})));
    let in_query = format!("{SENDER}?a=1&access_token={good}");
    let cors = Cors::default();
    // In the query of an upgrade: taken, and gone from what the service
    // sees.
    let mut upgrade = request("GET", &in_query, None);
    upgrade.websocket_key = Some("dGhlIHNhbXBsZSBub25jZQ==".into());
    let seen = outcome(&authorizer, upgrade.clone(), &cors).await.unwrap();
    assert_eq!(seen.target(), format!("{SENDER}?a=1"));
    assert_eq!(seen.access().unwrap().client, "a-controller");
    // Of anything else: not taken.
    let plain = request("GET", &in_query, None);
    let no_code = (401, "Bearer realm=\"nmos\"".to_string());
    assert_eq!(
        outcome(&authorizer, plain, &cors).await,
        Err(no_code.clone())
    );
    // Twice.
    upgrade.authorization = Some(Secret::new(format!("Bearer {good}")));
    assert_eq!(status(&authorizer, upgrade.clone()).await, 400);
    upgrade.authorization = None;
    upgrade.target = format!("{in_query}&access_token={good}");
    assert_eq!(status(&authorizer, upgrade).await, 400);
    // The header: its scheme in any case, no other scheme.
    for (value, want) in [
        (format!("bearer {good}"), Ok(())),
        (format!("Basic {good}"), Err(no_code.clone())),
        (good.clone(), Err(no_code.clone())),
    ] {
        let mut r = request("GET", SENDER, None);
        r.authorization = Some(Secret::new(value));
        let got = outcome(&authorizer, r, &cors).await;
        if let Ok(seen) = &got {
            assert_eq!(seen.authorization(), None);
        }
        assert_eq!(got.map(drop), want);
    }
    // A listed page's preflight has none; another program's OPTIONS needs
    // one.
    let page = Cors::Listed(vec!["https://desk.example".into()]);
    let mut preflight = request("OPTIONS", SENDER, None);
    assert_eq!(status(&authorizer, preflight.clone()).await, 401);
    preflight.origin = Some("https://desk.example".into());
    assert!(outcome(&authorizer, preflight.clone(), &page).await.is_ok());
    preflight.origin = Some("https://evil.example".into());
    assert!(outcome(&authorizer, preflight, &page).await.is_err());
    // No line of the log has a token, whole or its signature.
    let signature = good.rsplit('.').next().unwrap();
    for line in lines.lock().unwrap().iter() {
        assert!(!line.contains(&signature[..16]) && !line.contains("access_token"));
    }
}

#[tokio::test]
async fn the_log_has_a_line_for_each_and_nothing_can_forge_one() {
    let (authorizer, _, lines) = authorizer(&Ca::new());
    let mut wanted = Vec::new();
    let good = token(&claims(json!({})));
    status(&authorizer, request("GET", SENDER, Some(&good))).await;
    wanted.push([
        "allowed",
        "sub=\"operator@studio.example\"",
        "client=\"a-controller\"",
    ]);
    let forged = claims(json!({"sub": format!("x\n1.000 allowed {}", "y".repeat(500))}));
    let forged = format!(
        "{}.{}.AAAA",
        b64(r#"{"alg":"RS512"}"#),
        b64(forged.to_string())
    );
    status(&authorizer, request("GET", SENDER, Some(&forged))).await;
    wanted.push([
        "refused (the token's signature",
        "sub=\"x\\n1.000",
        "(claimed only)",
    ]);
    status(&authorizer, request("GET", SENDER, None)).await;
    wanted.push([
        "refused (an access token is required)",
        "192.0.2.7",
        "\"GET\"",
    ]);
    status(&authorizer, request("GET", "/", None)).await;
    wanted.push(["allowed", "\"/\"", "GET"]);
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), wanted.len());
    for (line, parts) in lines.iter().zip(wanted) {
        for part in parts {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert!(!line.contains('\n') && line.len() < 1000);
    }
}

#[tokio::test]
async fn a_clock_nobody_set_lets_nothing_in() {
    let (authorizer, _, _) = authorizer(&Ca::new());
    let authorizer = authorizer.at(|| UNIX_EPOCH + Duration::from_secs(1000));
    // Good at that time, and long over.
    let old = token(&claims(json!({"iat": 900, "exp": 2000})));
    let got = outcome(
        &authorizer,
        request("GET", SENDER, Some(&old)),
        &Cors::default(),
    )
    .await;
    assert_eq!(got.map(drop).unwrap_err().0, 503);
}

/// An authorization server's two documents, served by this crate itself.
struct Mock {
    keys: Mutex<Vec<u8>>,
    asked: AtomicUsize,
    issuer: Mutex<String>,
    jwks_uri: Mutex<String>,
}

async fn mock(ca: &Ca) -> (String, Arc<Mock>, tokio::task::JoinHandle<()>) {
    let (issuer, _, mock, task) = mock_as(ca, "localhost", "localhost").await;
    (issuer, mock, task)
}

/// One that says it is the issuer at `host`, with a certificate for
/// `certificate`: its issuer, its port, itself.
async fn mock_as(
    ca: &Ca,
    host: &str,
    certificate: &str,
) -> (String, u16, Arc<Mock>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mock = Arc::new(Mock {
        keys: Mutex::new(set(&[other_jwk()])),
        asked: AtomicUsize::new(0),
        issuer: Mutex::new(format!("https://{host}:{port}/x-nmos/auth/v1.0/")),
        jwks_uri: Mutex::new(format!("https://{host}:{port}/jwks")),
    });
    let of = mock.clone();
    let service = Arc::new(move |r: &Request, _: SocketAddr| {
        of.asked.fetch_add(1, Ordering::Relaxed);
        let mut answer = Response::new(200);
        answer.body = match r.target() {
            "/.well-known/oauth-authorization-server/x-nmos/auth/v1.0" => json!({
                "issuer": *of.issuer.lock().unwrap(),
                "jwks_uri": *of.jwks_uri.lock().unwrap(),
            })
            .to_string()
            .into_bytes(),
            "/jwks" => of.keys.lock().unwrap().clone(),
            _ => return Response::error(404),
        };
        answer
    });
    let tls = Tls::new(vec![ca.ecdsa(certificate)]).unwrap();
    let options = ApiOptions {
        hosts: HostList::of([host]),
        ..ApiOptions::default()
    };
    let server = Server::new(options, service).tls(tls);
    let task = tokio::spawn(server.serve(listener));
    (
        format!("https://{host}:{port}/x-nmos/auth/v1.0"),
        port,
        mock,
        task,
    )
}

/// What DNS-SD finds is anybody's word: a holder of a certificate of the
/// plant's that answers as the issuer, from an address of its own, is not
/// believed. The issuer itself is, wherever it is found.
#[tokio::test]
async fn a_server_found_must_be_the_issuer() {
    const HOST: &str = "auth.studio.example";
    let ca = Ca::new();
    let ask = async |issuer: &str, port: u16| {
        let server = AuthServer::new(issuer).unwrap();
        let server = server.found_at("localhost", port).unwrap();
        let keys = Keys::new(vec![server], ca.pem().as_bytes()).unwrap();
        let authorizer = Authorizer::new(HostList::of([NAME]), keys, |_| {});
        let token = token(&claims(json!({ "iss": issuer })));
        status(&authorizer, request("GET", SENDER, Some(&token))).await
    };
    let ours = || set(&[jwk(json!({}))]);

    // Its certificate is good, for the host it was found at.
    let (issuer, port, stranger, _task) = mock_as(&ca, HOST, "localhost").await;
    *stranger.keys.lock().unwrap() = ours();
    *stranger.jwks_uri.lock().unwrap() = format!("https://localhost:{port}/jwks");
    assert_eq!(ask(&issuer, port).await, 503);

    // The issuer, whose name nothing here resolves: its keys too are
    // fetched where it was found.
    let (issuer, port, genuine, _task) = mock_as(&ca, HOST, HOST).await;
    *genuine.keys.lock().unwrap() = ours();
    assert_eq!(ask(&issuer, port).await, 200);

    // Keys it says are on another host: believed, if that is the host.
    let (_, elsewhere, other, _task) = mock_as(&ca, "localhost", "localhost").await;
    *other.keys.lock().unwrap() = ours();
    *genuine.jwks_uri.lock().unwrap() = format!("https://localhost:{elsewhere}/jwks");
    assert_eq!(ask(&issuer, port).await, 200);
    let (_, elsewhere, other, _task) = mock_as(&ca, "localhost", NAME).await;
    *other.keys.lock().unwrap() = ours();
    *genuine.jwks_uri.lock().unwrap() = format!("https://localhost:{elsewhere}/jwks");
    assert_eq!(ask(&issuer, port).await, 503);
}

#[tokio::test]
async fn keys_are_fetched_and_kept_while_the_server_is_away() {
    let ca = Ca::new();
    let (issuer, mock, task) = mock(&ca).await;
    let trust = |ca: &Ca| {
        let server = AuthServer::new(&issuer).unwrap();
        let keys = Keys::new(vec![server], ca.pem().as_bytes()).unwrap();
        (
            Authorizer::new(HostList::of([NAME]), keys.clone(), |_| {}),
            keys,
        )
    };
    let good = token(&claims(json!({ "iss": issuer })));
    let get = || request("GET", SENDER, Some(&good));

    // Fetched when first needed; the set has not the key: refused, and
    // not asked for again at once.
    let (authorizer, _) = trust(&ca);
    assert_eq!(status(&authorizer, get()).await, 401);
    assert_eq!(status(&authorizer, get()).await, 401);
    assert_eq!(mock.asked.load(Ordering::Relaxed), 2);

    // With the key. Many at once, one fetch.
    *mock.keys.lock().unwrap() = set(&[other_jwk(), jwk(json!({}))]);
    let (authorizer, keys) = trust(&ca);
    let (a, b, c) = tokio::join!(
        status(&authorizer, get()),
        status(&authorizer, get()),
        status(&authorizer, get())
    );
    assert_eq!((a, b, c), (200, 200, 200));
    assert_eq!(mock.asked.load(Ordering::Relaxed), 4);

    // A server with a certificate of another authority, and a description
    // of another issuer: no keys, nobody in, and the client is told when
    // to come back.
    let (stranger, _) = trust(&Ca::new());
    assert_eq!(status(&stranger, get()).await, 503);
    *mock.issuer.lock().unwrap() = "https://auth.evil.example".into();
    let (misled, misled_keys) = trust(&ca);
    assert_eq!(status(&misled, get()).await, 503);
    // The same said by run().
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let run = tokio::spawn(misled_keys.run(move |_, result| {
        let _ = tx.send(result);
    }));
    assert_eq!(rx.recv().await, Some(Err(FetchError::Description)));
    run.abort();

    // Away: the keys held go on, and a device that has none lets nobody in.
    task.abort();
    let _ = task.await;
    assert_eq!(status(&authorizer, get()).await, 200);
    let (late, _) = trust(&ca);
    assert_eq!(status(&late, get()).await, 503);
    // An issuer taken out is trusted no more, at once.
    keys.set_servers(Vec::new());
    assert_eq!(status(&authorizer, get()).await, 401);
}

/// The whole way: TLS, the guard, the token, the service.
#[tokio::test]
async fn a_server_that_asks_for_tokens() {
    let ca = Ca::new();
    let (authorizer, _, _) = authorizer(&ca);
    let tls = Tls::new(vec![ca.ecdsa(NAME)]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let service = Arc::new(move |r: &Request, _: SocketAddr| {
        count.fetch_add(1, Ordering::Relaxed);
        assert!(r.access().is_some() && r.authorization().is_none());
        Response::new(200)
    });
    let options = ApiOptions {
        cors: Cors::Listed(vec!["https://desk.example".into()]),
        ..ApiOptions::default()
    };
    let server = Server::new(options, service).tls_and_tokens(tls, authorizer);
    let task = tokio::spawn(server.serve(listener));
    let head = |more: &str| {
        format!("GET {SENDER} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{more}\r\n")
    };
    let get = async |more: &str| ask(connect(at, ca.client()).await.unwrap(), &head(more)).await;
    let answer = get("Origin: https://desk.example\r\n").await;
    assert!(
        answer.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{answer}"
    );
    for line in [
        "WWW-Authenticate: Bearer realm=\"nmos\"",
        "Access-Control-Allow-Origin: https://desk.example",
    ] {
        assert!(answer.contains(&format!("\r\n{line}\r\n")), "{answer}");
    }
    let old = token(&claims(json!({"exp": now() - 5})));
    let answer = get(&format!("Authorization: Bearer {old}\r\n")).await;
    let line = "WWW-Authenticate: Bearer error=\"invalid_token\", realm=\"nmos\"";
    assert!(answer.starts_with("HTTP/1.1 401 ") && answer.contains(line));
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    let good = token(&claims(json!({})));
    let answer = get(&format!("Authorization: Bearer {good}\r\n")).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert_eq!(asked.load(Ordering::Relaxed), 1);
    task.abort();
}

/// A token is taken for so long ahead and no longer.
#[tokio::test]
async fn a_token_for_ten_years_is_refused() {
    const NOW: u64 = 1_800_000_000;
    let (authorizer, _, _) = authorizer(&Ca::new());
    let authorizer = authorizer.at(|| UNIX_EPOCH + Duration::from_secs(NOW));
    let ask = async |authorizer: &Authorizer, ahead: u64| {
        let t = token(&claims(json!({"iat": NOW, "exp": NOW + ahead})));
        status(authorizer, request("GET", SENDER, Some(&t))).await
    };
    assert_eq!(ask(&authorizer, 86_400).await, 200);
    assert_eq!(ask(&authorizer, 86_401).await, 401);
    assert_eq!(ask(&authorizer, 10 * 366 * 86_400).await, 401);
    let hour = authorizer.longest_token(Duration::from_secs(3600));
    assert_eq!(ask(&hour, 3600).await, 200);
    assert_eq!(ask(&hour, 3601).await, 401);
}

/// Keys held while the issuer is away are good for so long and no longer,
/// and it is asked again by itself.
#[tokio::test]
async fn held_keys_age_and_come_back() {
    let ca = Ca::new();
    let (issuer, mock, _task) = mock(&ca).await;
    *mock.keys.lock().unwrap() = set(&[jwk(json!({}))]);
    let server = AuthServer::new(&issuer).unwrap();
    let keys = Keys::new(vec![server], ca.pem().as_bytes()).unwrap();
    let kept = Duration::from_millis(1500);
    keys.keep_while_away(kept);
    keys.ask_again_after(Duration::from_millis(100));
    let authorizer = Authorizer::new(HostList::of([NAME]), keys, |_| {});
    let good = token(&claims(json!({ "iss": issuer })));
    let ask = async || status(&authorizer, request("GET", SENDER, Some(&good))).await;
    assert_eq!(ask().await, 200);
    let came = tokio::time::Instant::now();
    // It no longer answers as itself, which is as good as away.
    let itself = std::mem::take(&mut *mock.issuer.lock().unwrap());
    assert_eq!(ask().await, 200);
    tokio::time::sleep_until(came + kept).await;
    assert_eq!(ask().await, 503);
    *mock.issuer.lock().unwrap() = itself;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(ask().await, 200);
}

/// Keys fetched and keys given, with the issuer away: each by its own
/// rule, whatever they are called.
#[tokio::test]
async fn given_keys_do_not_age_and_lend_that_to_no_other() {
    let ca = Ca::new();
    let (issuer, mock, _task) = mock(&ca).await;
    let good = token_with(
        &json!({"alg": "RS512", "kid": "a"}),
        &claims(json!({ "iss": issuer })),
    );
    let ours = set(&[jwk(json!({"kid": "a"}))]);
    let mut other = other_jwk();
    other["kid"] = json!("a");
    let other = set(&[other]);
    let kept = Duration::from_millis(1200);
    let trust = || {
        let server = AuthServer::new(&issuer).unwrap();
        let keys = Keys::new(vec![server], ca.pem().as_bytes()).unwrap();
        keys.keep_while_away(kept);
        keys.ask_again_after(Duration::ZERO);
        let names = HostList::of([NAME]);
        (Authorizer::new(names, keys.clone(), |_| {}), keys)
    };
    let get = || request("GET", SENDER, Some(&good));

    // The key that signs is the issuer's; one of the same name is given.
    let (fetched, keys) = trust();
    *mock.keys.lock().unwrap() = ours.clone();
    assert_eq!(status(&fetched, get()).await, 200);
    assert_eq!(keys.insert(&issuer, &other), Ok(true));
    assert_eq!(status(&fetched, get()).await, 200);
    // The other way round: an answer of the issuer's takes no given key
    // away.
    let (given, keys) = trust();
    *mock.keys.lock().unwrap() = other.clone();
    assert_eq!(status(&given, get()).await, 401);
    assert_eq!(keys.insert(&issuer, &ours), Ok(true));
    assert_eq!(status(&given, get()).await, 200);
    // Given for a time.
    let (lent, keys) = trust();
    assert_eq!(keys.insert_for(&issuer, &ours, kept), Ok(true));
    assert_eq!(status(&lent, get()).await, 200);

    // The issuer is away for longer than its keys are kept.
    mock.issuer.lock().unwrap().clear();
    tokio::time::sleep(kept).await;
    assert_eq!(status(&fetched, get()).await, 503);
    assert_eq!(status(&given, get()).await, 200);
    assert_ne!(status(&lent, get()).await, 200);
    // Taken out by the program.
    let (given, keys) = trust();
    assert_eq!(keys.insert(&issuer, &ours), Ok(true));
    assert_eq!(status(&given, get()).await, 200);
    assert_eq!(keys.insert(&issuer, &set(&[])), Ok(true));
    assert_eq!(status(&given, get()).await, 401);
}

/// A clock a little behind the issuer's: `iat` and `nbf` have five seconds,
/// `exp` none; nothing has any where IS-10's letter is asked for.
#[tokio::test]
async fn clocks_may_differ_a_little() {
    const NOW: u64 = 1_800_000_000;
    let (authorizer, _, _) = authorizer(&Ca::new());
    let usual = authorizer.at(|| UNIX_EPOCH + Duration::from_secs(NOW));
    let strict = usual.clone().leeway(Duration::ZERO);
    for (change, by_default, strictly) in [
        (json!({"iat": NOW}), 200, 200),
        (json!({"iat": NOW + 1}), 200, 401),
        (json!({"iat": NOW + 5}), 200, 401),
        (json!({"iat": NOW + 6}), 401, 401),
        (json!({"iat": NOW, "nbf": NOW + 5}), 200, 401),
        (json!({"iat": NOW, "nbf": NOW + 6}), 401, 401),
        (json!({"iat": NOW - 9, "exp": NOW + 1}), 200, 200),
        (json!({"iat": NOW - 9, "exp": NOW}), 401, 401),
    ] {
        let mut all = claims(json!({"exp": NOW + 60}));
        for (name, value) in change.as_object().unwrap() {
            all[name] = value.clone();
        }
        let t = token(&all);
        for (authorizer, want) in [(&usual, by_default), (&strict, strictly)] {
            let got = status(authorizer, request("GET", SENDER, Some(&t))).await;
            assert_eq!(got, want, "{change}");
        }
    }
}

/// A WebSocket that takes commands wants the right to write, though it is
/// opened by a GET; and its token's end can be waited for.
#[tokio::test]
async fn a_websocket_for_commands() {
    const CONNECT: &str = "/x-nmos/ncp/v1.0/connect";
    let (authorizer, _, _) = authorizer(&Ca::new());
    let named = authorizer.clone().write_to_open("/x-nmos/ncp/");
    let open = |path: &str, rights: Value, exp: u64| {
        let t = token(&claims(json!({"x-nmos-ncp": rights, "exp": exp})));
        let mut r = request("GET", path, Some(&t));
        r.websocket_key = Some("dGhlIHNhbXBsZSBub25jZQ==".into());
        r
    };
    let (read, write) = (json!({"read": ["*"]}), json!({"write": ["*"]}));
    let later = now() + 60;
    assert_eq!(
        status(&authorizer, open(CONNECT, read.clone(), later)).await,
        200
    );
    assert_eq!(
        status(&named, open(CONNECT, read.clone(), later)).await,
        403
    );
    assert_eq!(
        status(&named, open(CONNECT, write.clone(), later)).await,
        200
    );
    // A GET that opens nothing reads, there as elsewhere.
    let mut plain = open(CONNECT, read.clone(), later);
    plain.websocket_key = None;
    assert_eq!(status(&named, plain).await, 200);
    let elsewhere = "/x-nmos/ncp2/v1.0/connect";
    assert_eq!(
        status(&named, open(elsewhere, write.clone(), later)).await,
        403
    );

    let soon = open(CONNECT, write, now() + 2);
    let seen = outcome(&named, soon, &Cors::default()).await.unwrap();
    let access = seen.access().unwrap().clone();
    assert!(!access.left(SystemTime::now()).unwrap().is_zero());
    tokio::time::timeout(Duration::from_secs(5), access.ended())
        .await
        .expect("the token has ended");
    assert!(now() >= access.expires);
    // And at once when it is over.
    access.ended().await;
}
