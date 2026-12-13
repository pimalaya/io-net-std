//! # TLS rustls
//!
//! The rustls configurations of the [TLS settings](crate::tls), and the
//! verifier pinning a server certificate.

use std::{path::PathBuf, sync::Arc};

use log::trace;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{self, CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use rustls_platform_verifier::{BuilderVerifierExt, Verifier};

use crate::tls::{RustlsCrypto, Tls, TlsAccept, error::TlsError, read};

/// A verifier trusting one server certificate when the server presents it
/// verbatim as its leaf, the pin also being an extra trust anchor.
///
/// A self-signed server certificate is often a CA, which a chain build
/// refuses as a leaf. Handshake signatures are always verified.
#[derive(Debug)]
struct PinnedServerCertVerifier {
    pinned: CertificateDer<'static>,
    fallback: Arc<Verifier>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if end_entity.as_ref() == self.pinned.as_ref() {
            return Ok(ServerCertVerified::assertion());
        }

        self.fallback
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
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

/// The client configuration of `tls` offering `alpn`: crypto provider,
/// pinned or platform trust, client certificate. Installs the crypto
/// provider as the process default when none is.
pub fn client_config(tls: &Tls, alpn: &[String]) -> Result<ClientConfig, TlsError> {
    let crypto_provider = crypto_provider(tls.rustls.crypto.as_ref())?;

    let builder = if let Some(server) = &tls.server {
        trace!("using TLS server cert at {}", server.cert.display());

        let pem = read(&server.cert)?;
        let Some(cert) = CertificateDer::pem_slice_iter(&pem).next() else {
            return Err(TlsError::CertEmpty(server.cert.clone()));
        };
        let cert = cert.map_err(|source| TlsError::Pem {
            path: server.cert.clone(),
            source,
        })?;

        let roots = vec![cert.clone()];
        let fallback = Verifier::new_with_extra_roots(roots, crypto_provider.clone())?;
        let verifier = PinnedServerCertVerifier {
            pinned: cert,
            fallback: Arc::new(fallback),
            provider: crypto_provider,
        };

        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    } else {
        trace!("using platform TLS certs");
        ClientConfig::builder().with_platform_verifier()?
    };

    let mut config = if let Some(client) = &tls.client {
        trace!(
            "using TLS client cert at {} with key at {}",
            client.cert.display(),
            client.key.display()
        );

        let chain = chain(&client.cert)?;
        let key = key(&client.key)?;
        builder.with_client_auth_cert(chain, key)?
    } else {
        builder.with_no_client_auth()
    };

    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();

    Ok(config)
}

/// The server configuration of `accept` accepting `alpn`. Installs the
/// crypto provider as the process default when none is.
pub fn server_config(accept: &TlsAccept, alpn: &[String]) -> Result<ServerConfig, TlsError> {
    trace!(
        "using TLS server cert at {} with key at {}",
        accept.cert.display(),
        accept.key.display()
    );

    let crypto_provider = crypto_provider(accept.crypto.as_ref())?;
    let chain = chain(&accept.cert)?;
    let key = key(&accept.key)?;

    let mut config = ServerConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;

    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();

    Ok(config)
}

/// The crypto provider `crypto` names, else the one compiled in, ring
/// first, installed as the process default when none is.
fn crypto_provider(crypto: Option<&RustlsCrypto>) -> Result<Arc<CryptoProvider>, TlsError> {
    let provider = match crypto {
        #[cfg(feature = "rustls-aws")]
        Some(RustlsCrypto::Aws) => crypto::aws_lc_rs::default_provider(),
        #[cfg(not(feature = "rustls-aws"))]
        Some(RustlsCrypto::Aws) => return Err(TlsError::MissingFeature("`rustls-aws`")),
        #[cfg(feature = "rustls-ring")]
        Some(RustlsCrypto::Ring) => crypto::ring::default_provider(),
        #[cfg(not(feature = "rustls-ring"))]
        Some(RustlsCrypto::Ring) => return Err(TlsError::MissingFeature("`rustls-ring`")),
        #[cfg(feature = "rustls-ring")]
        None => crypto::ring::default_provider(),
        #[cfg(not(feature = "rustls-ring"))]
        #[cfg(feature = "rustls-aws")]
        None => crypto::aws_lc_rs::default_provider(),
    };

    let provider = match provider.install_default() {
        Ok(()) => CryptoProvider::get_default().unwrap().clone(),
        Err(provider) => provider,
    };

    Ok(provider)
}

/// The certificate chain of the PEM file at `path`, leaf first.
fn chain(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let pem = read(path)?;
    let chain = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>();
    let chain = chain.map_err(|source| TlsError::Pem {
        path: path.clone(),
        source,
    })?;

    if chain.is_empty() {
        return Err(TlsError::CertEmpty(path.clone()));
    }

    Ok(chain)
}

/// The private key of the PEM file at `path`.
fn key(path: &PathBuf) -> Result<PrivateKeyDer<'static>, TlsError> {
    let pem = read(path)?;

    PrivateKeyDer::from_pem_slice(&pem).map_err(|source| TlsError::Pem {
        path: path.clone(),
        source,
    })
}
