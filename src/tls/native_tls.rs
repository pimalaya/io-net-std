//! # TLS native-tls
//!
//! The native-tls connector and acceptor of the
//! [TLS settings](crate::tls).

use log::trace;
use native_tls::{Certificate, Identity, TlsAcceptor, TlsConnector, TlsConnectorBuilder};

use crate::tls::{Tls, TlsAccept, error::TlsError, read};

/// Starts the connector of `tls`: pinned or platform trust, client
/// certificate.
pub fn connector_builder(tls: &Tls) -> Result<TlsConnectorBuilder, TlsError> {
    let mut builder = TlsConnector::builder();

    if let Some(server) = &tls.server {
        trace!("using TLS server cert at {}", server.cert.display());
        let cert = Certificate::from_pem(&read(&server.cert)?)?;
        builder.add_root_certificate(cert);
    } else {
        trace!("using platform TLS certs");
    }

    if let Some(client) = &tls.client {
        trace!(
            "using TLS client cert at {} with key at {}",
            client.cert.display(),
            client.key.display()
        );
        let cert = read(&client.cert)?;
        let key = read(&client.key)?;
        builder.identity(Identity::from_pkcs8(&cert, &key)?);
    }

    Ok(builder)
}

/// The acceptor of `accept` accepting `alpn`.
pub fn acceptor(accept: &TlsAccept, alpn: &[String]) -> Result<TlsAcceptor, TlsError> {
    trace!(
        "using TLS server cert at {} with key at {}",
        accept.cert.display(),
        accept.key.display()
    );

    let cert = read(&accept.cert)?;
    let key = read(&accept.key)?;
    let identity = Identity::from_pkcs8(&cert, &key)?;

    Ok(TlsAcceptor::builder(identity).accept_alpn(alpn).build()?)
}
