// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Chase Fiore

//! Whose certificates the client believes (feature `tls`).

use std::prelude::rust_2024::*;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::authority::authority_or;
use crate::tls::{TlsError, VERSIONS, provider};

/// What the operator trusts, and nothing else: the system's list of
/// authorities is never used.
#[derive(Clone, Debug, Default)]
pub struct Trust {
    roots: Vec<u8>,
    pins: Vec<Pin>,
}

/// One host's own key.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pin {
    host: ServerName<'static>,
    /// SHA-256 of the certificate's public key (its
    /// `SubjectPublicKeyInfo`).
    key: [u8; 32],
}

impl Trust {
    /// Nobody yet.
    pub fn none() -> Trust {
        Trust::default()
    }

    /// The certificates that these authorities (PEM) sign, for the name
    /// they are for.
    #[must_use]
    pub fn roots(mut self, pem: &[u8]) -> Trust {
        self.roots.extend_from_slice(pem);
        self.roots.push(b'\n');
        self
    }

    /// For `host` (a name or an address, no port), a certificate with this
    /// public key: the SHA-256 of its `SubjectPublicKeyInfo`. Such a host
    /// is believed by its key alone, whoever signed the certificate,
    /// whatever name is in it and whenever it ends; and **with no other
    /// key**, also not one an authority above has signed. Give two while a
    /// device changes its key.
    pub fn pin(mut self, host: &str, key: [u8; 32]) -> Result<Trust, TlsError> {
        let host = authority_or(host, 1)
            .filter(|h| h.port == 1)
            .and_then(|h| server_name(&h.text))
            .ok_or(TlsError::BadCertificate)?;
        self.pins.push(Pin { host, key });
        Ok(self)
    }

    pub(super) fn config(&self) -> Result<Arc<ClientConfig>, TlsError> {
        let provider = provider();
        let mut store = rustls::RootCertStore::empty();
        for root in CertificateDer::pem_slice_iter(&self.roots) {
            let root = root.map_err(|_| TlsError::BadCertificate)?;
            store.add(root).map_err(|_| TlsError::BadCertificate)?;
        }
        if store.is_empty() && (self.pins.is_empty() || self.roots.iter().any(|b| *b > b' ')) {
            return Err(TlsError::BadCertificate);
        }
        let signed = if store.is_empty() {
            None
        } else {
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
                    .build()
                    .map_err(|_| TlsError::BadCertificate)?,
            )
        };
        let verifier = Verifier {
            pins: self.pins.clone(),
            signed,
            provider: Arc::clone(&provider),
        };
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&VERSIONS)
            .map_err(|_| TlsError::NotMade)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        // rustls would keep sessions by the server's name alone, for all of
        // its ports, and take one up again without looking at the
        // certificate. A `Session` keeps its connection instead.
        config.resumption = Resumption::disabled();
        Ok(Arc::new(config))
    }
}

/// The name a certificate must be for, from a host as in `Host`.
pub(super) fn server_name(host: &str) -> Option<ServerName<'static>> {
    let bare = host.trim_matches(['[', ']']).to_string();
    ServerName::try_from(bare).ok()
}

/// rustls's own check against the authorities, but for the hosts that
/// have a key pinned. That a server holds its key is checked for both.
#[derive(Debug)]
struct Verifier {
    pins: Vec<Pin>,
    signed: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut pins = self
            .pins
            .iter()
            .filter(|p| p.host == *server_name)
            .peekable();
        if pins.peek().is_some() {
            let key = ParsedCertificate::try_from(end_entity)?.subject_public_key_info();
            let key = ring::digest::digest(&ring::digest::SHA256, &key);
            return if pins.any(|p| p.key == *key.as_ref()) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(CertificateError::ApplicationVerificationFailure.into())
            };
        }
        match &self.signed {
            Some(signed) => signed.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
            None => Err(CertificateError::UnknownIssuer.into()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
