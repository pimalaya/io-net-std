//! # TLS error
//!
//! [`TlsError`], why the TLS settings could not build a session.

use std::{error::Error, fmt, io, path::PathBuf};

/// Why the TLS settings could not build a session.
#[derive(Debug)]
pub enum TlsError {
    /// The provider asked for is not compiled in; names the cargo features
    /// bringing it.
    MissingFeature(&'static str),
    /// A certificate or key file could not be read.
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        source: io::Error,
    },
    /// A certificate file holds no certificate.
    CertEmpty(PathBuf),
    /// A certificate or key file is not valid PEM.
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    Pem {
        /// The file.
        path: PathBuf,
        /// Why.
        source: rustls::pki_types::pem::Error,
    },
    /// Rustls refused the configuration.
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    Rustls(rustls::Error),
    /// Native TLS refused the configuration.
    #[cfg(feature = "native-tls")]
    NativeTls(native_tls::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFeature(features) => write!(f, "missing cargo feature: {features}"),
            Self::Read { path, .. } => write!(f, "read TLS file {}", path.display()),
            Self::CertEmpty(path) => write!(f, "empty TLS certificate at {}", path.display()),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Pem { path, .. } => write!(f, "parse PEM at {}", path.display()),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(_) => f.write_str("rustls failed"),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(_) => f.write_str("native TLS failed"),
        }
    }
}

impl Error for TlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Pem { source, .. } => Some(source),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(err) => Some(err),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(err) => Some(err),
            Self::MissingFeature(_) | Self::CertEmpty(_) => None,
        }
    }
}

#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
impl From<rustls::Error> for TlsError {
    fn from(err: rustls::Error) -> Self {
        Self::Rustls(err)
    }
}

#[cfg(feature = "native-tls")]
impl From<native_tls::Error> for TlsError {
    fn from(err: native_tls::Error) -> Self {
        Self::NativeTls(err)
    }
}
