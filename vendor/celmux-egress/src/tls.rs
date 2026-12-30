//! TLS client configuration shared by the TLS-based exits.
//!
//! Trojan and VLESS both ride TLS and both have the same two answers to the same
//! question - verify the chain, or do not - so the choice lives here instead of
//! being reimplemented per protocol. A protocol that adds a third answer (a pinned
//! certificate, say) should extend this module rather than grow its own copy.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

/// Build the client configuration for an exit.
///
/// Root certificates come from the bundled Mozilla set, the same source
/// `celmux-notice` uses for HTTPS notifications, so this crate adds no platform
/// trust-store dependency.
pub(crate) fn client_config(skip_verify: bool) -> ClientConfig {
    client_config_with_alpn(skip_verify, &[])
}

/// The same configuration with an ALPN protocol list.
///
/// An HTTP/2 exit selects `h2` through ALPN and, without it, answers HTTP/1.1 - which a
/// gRPC transport reads as a corrupt frame.
pub(crate) fn client_config_with_alpn(skip_verify: bool, alpn: &[&[u8]]) -> ClientConfig {
    let mut config = build_client_config(skip_verify);
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config
}

fn build_client_config(skip_verify: bool) -> ClientConfig {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("default TLS versions");
    if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate::new()))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    }
}

/// Accept any certificate chain and any hostname, while still verifying that the
/// peer holds the private key for the certificate it presented.
///
/// This is the shape `skip_verify` has to take. Returning `assertion()` from every
/// method would also accept a peer that cannot sign, which is not what "the exit
/// uses a self-signed certificate" means: a self-signed exit can still prove it
/// owns its key.
#[derive(Debug)]
struct AcceptAnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl AcceptAnyCertificate {
    fn new() -> Self {
        Self {
            provider: Arc::new(rustls_rustcrypto::provider()),
        }
    }
}

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
