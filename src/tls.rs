//! # TLS
//!
//! The TLS settings an application fills in, whatever the provider: [`Tls`]
//! for a client, [`TlsAccept`] for a server. An application names what it
//! wants, never the library doing it.
//!
//! The hosts build the provider's own configurations from these settings
//! (`tls_provider`, then the rustls and native-tls submodules, each
//! behind its feature): public so that the net hosts of other runtimes
//! build theirs the same way.

pub mod error;
#[cfg(feature = "native-tls")]
pub mod native_tls;
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
pub mod rustls;

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
use std::fs;
use std::path::PathBuf;

#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
use crate::tls::error::TlsError;

/// The TLS settings of a client.
#[derive(Clone, Debug, Default)]
pub struct Tls {
    /// The provider, else the first compiled in: `rustls-ring`,
    /// `rustls-aws`, then `native-tls`.
    pub provider: Option<TlsProvider>,
    /// Options read under rustls only.
    pub rustls: Rustls,
    /// A certificate to trust in the server, beside the platform store.
    pub server: Option<TlsServer>,
    /// The certificate presented when the server asks for one.
    pub client: Option<TlsClient>,
}

/// A certificate the client trusts in the server.
#[derive(Clone, Debug)]
pub struct TlsServer {
    /// The PEM certificate: pinned to the server's leaf under rustls, a
    /// root certificate under native-tls.
    pub cert: PathBuf,
}

/// The certificate a client presents, with its private key.
#[derive(Clone, Debug)]
pub struct TlsClient {
    /// The PEM certificate, intermediates after the leaf.
    pub cert: PathBuf,
    /// The PEM private key: PKCS#8, or PKCS#1 and SEC1 under rustls.
    pub key: PathBuf,
}

/// The TLS settings of a server: the certificate it presents, with its
/// private key.
#[derive(Clone, Debug)]
pub struct TlsAccept {
    /// The provider, falling back as [`Tls::provider`] does.
    pub provider: Option<TlsProvider>,
    /// The rustls crypto provider, falling back as [`Rustls::crypto`] does.
    pub crypto: Option<RustlsCrypto>,
    /// The PEM certificate, intermediates after the leaf.
    pub cert: PathBuf,
    /// The PEM private key: PKCS#8, or PKCS#1 and SEC1 under rustls.
    pub key: PathBuf,
}

/// A TLS provider.
#[derive(Clone, Debug)]
pub enum TlsProvider {
    /// Rustls.
    Rustls,
    /// The platform library, through native-tls.
    NativeTls,
}

/// The options of the rustls provider.
#[derive(Clone, Debug, Default)]
pub struct Rustls {
    /// The crypto provider, else `ring` when compiled in, then `aws-lc-rs`.
    pub crypto: Option<RustlsCrypto>,
}

/// A rustls crypto provider.
#[derive(Clone, Debug)]
pub enum RustlsCrypto {
    /// aws-lc-rs.
    Aws,
    /// ring.
    Ring,
}

/// The provider `provider` names, else the first compiled in.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
pub fn tls_provider(provider: Option<&TlsProvider>) -> Result<TlsProvider, TlsError> {
    let provider = match provider {
        #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
        Some(TlsProvider::Rustls) => TlsProvider::Rustls,
        #[cfg(not(feature = "rustls-aws"))]
        #[cfg(not(feature = "rustls-ring"))]
        Some(TlsProvider::Rustls) => {
            return Err(TlsError::MissingFeature("`rustls-aws` or `rustls-ring`"));
        }
        #[cfg(feature = "native-tls")]
        Some(TlsProvider::NativeTls) => TlsProvider::NativeTls,
        #[cfg(not(feature = "native-tls"))]
        Some(TlsProvider::NativeTls) => return Err(TlsError::MissingFeature("`native-tls`")),
        #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
        None => TlsProvider::Rustls,
        #[cfg(not(feature = "rustls-aws"))]
        #[cfg(not(feature = "rustls-ring"))]
        #[cfg(feature = "native-tls")]
        None => TlsProvider::NativeTls,
    };

    Ok(provider)
}

/// The bytes of the TLS file at `path`.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
fn read(path: &PathBuf) -> Result<Vec<u8>, TlsError> {
    fs::read(path).map_err(|source| TlsError::Read {
        path: path.clone(),
        source,
    })
}
