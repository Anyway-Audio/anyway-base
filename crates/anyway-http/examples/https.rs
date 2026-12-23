// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! An HTTPS server of nothing much, to point a tester at (testssl.sh, the
//! AMWA NMOS Testing Tool's BCP-003-01 suite, a browser):
//!
//! `https ADDRESS:PORT HOST CHAIN.pem KEY.pem [CHAIN.pem KEY.pem [OCSP.der ...]]`
//!
//! With no files it makes a certificate for HOST and says its
//! fingerprint; with `--keep FOLDER` in their place it keeps that one there
//! and has it again at the next start. It sends HSTS for a year with the
//! files, and none without.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use anyway_http::api::{ApiOptions, Server};
use anyway_http::guard::Request;
use anyway_http::head::Response;
use anyway_http::hosts::HostList;
use anyway_http::self_signed::SelfMade;
use anyway_http::tls::{Hsts, Identity, Tls, meets_the_mandatory_suite};

type Failure = Box<dyn std::error::Error>;

fn answer(request: &Request, _: SocketAddr) -> Response {
    if request.method() != "GET" && request.method() != "HEAD" {
        return Response::error(405);
    }
    let mut answer = match request.target().trim_end_matches('/') {
        "" => Response::new(200),
        _ => return Response::error(404),
    };
    answer
        .headers
        .push(("Content-Type", "application/json".into()));
    answer.body = b"[\"x-nmos/\"]".to_vec();
    answer.send_body = request.method() != "HEAD";
    answer
}

/// The certificate kept in `keep`, or a new one. (A device would make a
/// new one before `LIFETIME` is over, and when its name changes.)
fn own(host: &str, keep: Option<&Path>) -> Result<Identity, Failure> {
    let files = keep.map(|k| (k.join("chain.pem"), k.join("key.pem")));
    if let Some((chain, key)) = &files
        && chain.exists()
    {
        println!("the certificate of {}", chain.display());
        return Ok(Identity::from_files(chain, key)?);
    }
    let made = SelfMade::new(&[host], SystemTime::now())?;
    println!("SHA-256 {}", made.fingerprint());
    if let Some((chain, key)) = &files {
        made.store(chain, key)?;
    }
    Ok(made.identity()?)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [at, host, files @ ..] = &args[..] else {
        return Err("https ADDRESS:PORT HOST [CHAIN.pem KEY.pem [OCSP.der]]...".into());
    };
    let (keep, files) = match files {
        [flag, folder] if flag == "--keep" => (Some(Path::new(folder)), &[][..]),
        _ => (None, files),
    };
    let mut identities = Vec::new();
    let mut hsts = Hsts::YEAR;
    let mut files = files.iter().map(Path::new).peekable();
    while let (Some(chain), Some(key)) = (files.next(), files.next()) {
        let mut identity = Identity::from_files(chain, key)?;
        if let Some(ocsp) = files.next_if(|f| f.extension().is_some_and(|e| e == "der")) {
            identity = identity.with_ocsp(std::fs::read(ocsp)?);
        }
        if identity.key_readable_by_group() {
            println!("{}: its group can read this key", key.display());
        }
        identities.push(identity);
    }
    if identities.is_empty() {
        identities.push(own(host, keep)?);
        hsts = Hsts::Off;
    }
    if !meets_the_mandatory_suite(&identities) {
        println!("no RSA certificate: BCP-003-01's mandatory TLS 1.2 suite is not offered");
    }
    let tls = Tls::new(identities)?.with_hsts(hsts);
    let options = ApiOptions {
        hosts: HostList::of([host.as_str()]),
        ..ApiOptions::default()
    };
    let listener = tokio::net::TcpListener::bind(at).await?;
    println!("https://{host} at {}", listener.local_addr()?);
    Server::new(options, Arc::new(answer))
        .tls(tls)
        .serve(listener)
        .await;
    Ok(())
}
