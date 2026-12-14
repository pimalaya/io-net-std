//! # Secure
//!
//! The TLS answers of [`NetHostStd`]: securing a plain TCP stream in place
//! as the client ([`NetHostStd::tls_upgrade`], also run by the connect of a
//! TLS endpoint) or as the server ([`NetHostStd::tls_accept`]).

#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
use std::{collections::BTreeMap, sync::Arc};
use std::{io, mem, time::Duration};

use io_free::buffer::Handle;
use io_net::NetError;
use log::{debug, trace};

#[cfg(not(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
)))]
use crate::tls::error::TlsError;
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
use crate::tls::rustls::{client_config, server_config};
use crate::{
    NetHostStd, NetSettings, settings,
    socket::{NetRawSocket, NetSocket, socket_timeout},
    tls::TlsAccept,
    transport::NetTransport,
};

impl NetHostStd {
    /// Secures a plain TCP stream in place as the client, with the TLS of
    /// its profile, verifying the certificate against `host`.
    ///
    /// `host` is the name asked, whatever the stream connected to: through
    /// a proxy, the target's. A stream attached names no host and is
    /// refused. The connect timeout of its profile bounds the handshake,
    /// else its read timeout.
    pub fn tls_upgrade(
        &mut self,
        handle: Handle,
        host: &str,
        alpn: Vec<String>,
    ) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let deadlines = self.deadlines(self.streams[i].profile);
        let timeout = deadlines.handshake().map(socket_timeout);
        let stream = &mut self.streams[i];
        let settings = settings(&mut self.profiles, stream.profile)?;

        if stream.host.is_empty() {
            let err = "TLS upgrade of a stream naming no host";
            let err = io::Error::new(io::ErrorKind::InvalidInput, err);
            return Err(NetError::failed(err));
        }

        debug!("upgrade stream to tls");
        trace!("host: {host}");

        match mem::replace(&mut stream.transport, NetTransport::Broken) {
            NetTransport::Plain(socket) if matches!(socket.raw, NetRawSocket::Tcp(_)) => {
                stream.transport = secure(settings, socket, host, alpn, timeout)?;
                Ok(())
            }
            transport => {
                stream.transport = transport;
                Err(not_plain_tcp())
            }
        }
    }

    /// Secures a plain TCP stream in place as the server, presenting the
    /// view's certificate (`NetView::tls_accept`) and accepting `alpn`.
    ///
    /// Without a certificate it fails as [`io::ErrorKind::Unsupported`].
    /// The connect timeout of its profile bounds the handshake, else its
    /// read timeout.
    pub fn tls_accept(&mut self, handle: Handle, alpn: Vec<String>) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let deadlines = self.deadlines(self.streams[i].profile);
        let timeout = deadlines.handshake().map(socket_timeout);

        let accept = net_acceptor(&mut self.accept)?;

        let stream = &mut self.streams[i];

        debug!("accept tls on stream");

        match mem::replace(&mut stream.transport, NetTransport::Broken) {
            NetTransport::Plain(socket) if matches!(socket.raw, NetRawSocket::Tcp(_)) => {
                stream.transport = accept_tls(accept, socket, alpn, timeout)?;
                Ok(())
            }
            transport => {
                stream.transport = transport;
                Err(not_plain_tcp())
            }
        }
    }
}

#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
impl NetSettings {
    /// The rustls configuration offering `alpn`, built once then shared.
    pub(crate) fn rustls_config(
        &mut self,
        alpn: Vec<String>,
    ) -> Result<Arc<rustls::ClientConfig>, NetError> {
        if let Some(config) = self.rustls.get(&alpn) {
            return Ok(config.clone());
        }

        let config = client_config(&self.tls, &alpn);
        let config = Arc::new(config.map_err(NetError::failed)?);
        self.rustls.insert(alpn, config.clone());

        Ok(config)
    }
}

/// The certificate presented when accepting TLS, with the rustls
/// configurations built for it, one per ALPN list.
#[derive(Debug)]
pub(crate) struct NetAccept {
    #[cfg_attr(
        not(any(
            feature = "rustls-aws",
            feature = "rustls-ring",
            feature = "native-tls"
        )),
        expect(dead_code)
    )]
    pub(crate) tls: TlsAccept,
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    pub(crate) rustls: BTreeMap<Vec<String>, Arc<rustls::ServerConfig>>,
}

#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
impl NetAccept {
    /// The rustls configuration accepting `alpn`, built once then shared.
    fn rustls_config(&mut self, alpn: &[String]) -> Result<Arc<rustls::ServerConfig>, NetError> {
        if let Some(config) = self.rustls.get(alpn) {
            return Ok(config.clone());
        }

        let config = server_config(&self.tls, alpn);
        let config = Arc::new(config.map_err(NetError::failed)?);
        self.rustls.insert(alpn.to_vec(), config.clone());

        Ok(config)
    }
}

/// Runs a client handshake for `host` over `socket`, offering `alpn`, with
/// the provider the TLS of `settings` picks.
///
/// Each socket operation waits `timeout` at most, which the socket keeps.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
pub(crate) fn secure(
    settings: &mut NetSettings,
    socket: NetSocket,
    host: &str,
    alpn: Vec<String>,
    timeout: Option<Duration>,
) -> Result<NetTransport, NetError> {
    use crate::{
        socket::NetSocketWait,
        tls::{self, TlsProvider},
    };

    let mut socket = socket;
    let wait = NetSocketWait::within(timeout);
    socket.wait(wait).map_err(NetError::failed)?;

    match tls::tls_provider(settings.tls.provider.as_ref()).map_err(NetError::failed)? {
        #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
        TlsProvider::Rustls => {
            use rustls::{ClientConnection, pki_types::ServerName};

            let config = settings.rustls_config(alpn)?;
            let name = ServerName::try_from(host.to_owned()).map_err(NetError::failed)?;
            let session = ClientConnection::new(config, name).map_err(NetError::failed)?;

            rustls_handshake(socket, session.into(), timeout)
        }

        #[cfg(feature = "native-tls")]
        TlsProvider::NativeTls => {
            let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
            let connector = tls::native_tls::connector_builder(&settings.tls)
                .map_err(NetError::failed)?
                .request_alpns(&alpn)
                .build()
                .map_err(NetError::failed)?;
            let session = connector.connect(host, socket);
            let session = session.map_err(|err| native_tls_failed(err, timeout))?;

            debug!("tls stream connected");
            Ok(NetTransport::NativeTls(session))
        }

        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    }
}

/// Refuses a TLS request when no provider is compiled in.
#[cfg(not(feature = "rustls-aws"))]
#[cfg(not(feature = "rustls-ring"))]
#[cfg(not(feature = "native-tls"))]
pub(crate) fn secure(
    _: &mut NetSettings,
    _: NetSocket,
    _: &str,
    _: Vec<String>,
    _: Option<Duration>,
) -> Result<NetTransport, NetError> {
    Err(missing_provider())
}

/// Runs a server handshake over `socket` with the provider `accept` picks,
/// accepting `alpn`, under `timeout` as [`secure`] does.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
fn accept_tls(
    accept: &mut NetAccept,
    socket: NetSocket,
    alpn: Vec<String>,
    timeout: Option<Duration>,
) -> Result<NetTransport, NetError> {
    use crate::{
        socket::NetSocketWait,
        tls::{self, TlsProvider},
    };

    let mut socket = socket;
    let wait = NetSocketWait::within(timeout);
    socket.wait(wait).map_err(NetError::failed)?;

    match tls::tls_provider(accept.tls.provider.as_ref()).map_err(NetError::failed)? {
        #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
        TlsProvider::Rustls => {
            use rustls::ServerConnection;

            let config = accept.rustls_config(&alpn)?;
            let session = ServerConnection::new(config).map_err(NetError::failed)?;

            rustls_handshake(socket, session.into(), timeout)
        }

        #[cfg(feature = "native-tls")]
        TlsProvider::NativeTls => {
            let acceptor = tls::native_tls::acceptor(&accept.tls, &alpn);
            let acceptor = acceptor.map_err(NetError::failed)?;
            let session = acceptor.accept(socket);
            let session = session.map_err(|err| native_tls_failed(err, timeout))?;

            debug!("tls stream accepted");
            Ok(NetTransport::NativeTls(session))
        }

        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    }
}

/// Refuses a TLS accept when no provider is compiled in.
#[cfg(not(feature = "rustls-aws"))]
#[cfg(not(feature = "rustls-ring"))]
#[cfg(not(feature = "native-tls"))]
fn accept_tls(
    _: &mut NetAccept,
    _: NetSocket,
    _: Vec<String>,
    _: Option<Duration>,
) -> Result<NetTransport, NetError> {
    Err(missing_provider())
}

/// Runs the handshake of `session` over `socket` to its end, each step
/// waiting `timeout` anew.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_handshake(
    socket: NetSocket,
    session: rustls::Connection,
    timeout: Option<Duration>,
) -> Result<NetTransport, NetError> {
    use crate::socket::NetSocketWait;

    let mut socket = socket;
    let mut session = session;
    let wait = NetSocketWait::within(timeout);

    while session.is_handshaking() {
        let step = wait.restarted().retry(|wait| {
            socket.wait(wait)?;
            session.complete_io(&mut socket)
        });

        step.map_err(|err| handshake_failed(err, timeout))?;
    }

    debug!("tls stream secured");
    Ok(NetTransport::Rustls(socket, Box::new(session)))
}

/// The answer to a handshake failing with `err`, a timeout passing under
/// `timeout` being [`NetError::TimedOut`].
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
fn handshake_failed(err: io::Error, timeout: Option<Duration>) -> NetError {
    use crate::socket::is_timeout;

    match timeout {
        Some(_) if is_timeout(&err) => NetError::TimedOut,
        _ => NetError::failed(err),
    }
}

/// The answer to a native-tls handshake failing with `err`, a timeout at
/// any depth of its sources being [`NetError::TimedOut`].
#[cfg(feature = "native-tls")]
fn native_tls_failed(
    err: native_tls::HandshakeError<NetSocket>,
    timeout: Option<Duration>,
) -> NetError {
    use std::error::Error;

    use native_tls::HandshakeError;

    use crate::socket::is_timeout;

    match err {
        HandshakeError::Failure(err) if timeout.is_some() => {
            let mut source = err.source();

            while let Some(cause) = source {
                if cause.downcast_ref::<io::Error>().is_some_and(is_timeout) {
                    return NetError::TimedOut;
                }

                source = cause.source();
            }

            NetError::failed(err)
        }
        HandshakeError::Failure(err) => NetError::failed(err),
        HandshakeError::WouldBlock(_) => {
            handshake_failed(io::Error::from(io::ErrorKind::WouldBlock), timeout)
        }
    }
}

/// The refusal of a handshake on a stream that is not plain TCP.
fn not_plain_tcp() -> NetError {
    let err = "Only a plain TCP stream can be secured with TLS";
    NetError::failed(io::Error::new(io::ErrorKind::InvalidInput, err))
}

/// What accepts TLS on a stream: the server certificate of the view, an
/// accept refused as `Unsupported` without one.
fn net_acceptor(accept: &mut Option<NetAccept>) -> Result<&mut NetAccept, NetError> {
    accept.as_mut().ok_or_else(|| {
        let err = "No server certificate to accept TLS with";
        NetError::failed(io::Error::new(io::ErrorKind::Unsupported, err))
    })
}

/// The refusal of a handshake when no TLS provider is compiled in.
#[cfg(not(feature = "rustls-aws"))]
#[cfg(not(feature = "rustls-ring"))]
#[cfg(not(feature = "native-tls"))]
fn missing_provider() -> NetError {
    let features = "`rustls-aws`, `rustls-ring` or `native-tls`";
    NetError::failed(TlsError::MissingFeature(features))
}

#[cfg(test)]
mod tests {
    use std::io;

    use io_net::NetError;

    use crate::secure::net_acceptor;

    /// A view without a server certificate refuses an accept before any
    /// byte, as unsupported.
    #[test]
    fn an_accept_without_a_certificate_is_refused() {
        let mut accept = None;
        let refused = net_acceptor(&mut accept);

        let Err(NetError::Failed(err)) = refused else {
            panic!("expected a refusal, got {refused:?}");
        };
        let kind = err.downcast_ref::<io::Error>().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::Unsupported));
    }

    /// A build with no TLS feature fails a handshake naming the features
    /// that would bring a provider.
    #[cfg(not(any(
        feature = "rustls-aws",
        feature = "rustls-ring",
        feature = "native-tls"
    )))]
    #[test]
    fn a_missing_provider_names_the_features() {
        use std::error::Error;

        use crate::secure::missing_provider;

        let err = missing_provider();
        let mut message = err.to_string();
        let mut source = err.source();

        while let Some(cause) = source {
            message.push_str(&format!(": {cause}"));
            source = cause.source();
        }

        assert!(message.contains("`rustls-aws`"), "{message}");
        assert!(message.contains("`rustls-ring`"), "{message}");
        assert!(message.contains("`native-tls`"), "{message}");
    }

    #[cfg(feature = "rustls-ring")]
    mod rustls {
        use std::sync::Arc;

        use io_net::connect::NetProfile;

        use crate::{NetHostStd, settings, view::NetView};

        /// Two handshakes of one profile offering the same ALPN list share one
        /// rustls configuration; another list or another host takes its own.
        #[test]
        fn the_handshakes_of_a_profile_share_one_rustls_configuration() {
            let profile = NetProfile::default();
            let view = Arc::new(NetView::default());
            let mut host = NetHostStd::new(view.clone());

            let settings_of = |host: &mut NetHostStd, alpn: &str| {
                let settings = settings(&mut host.profiles, profile).unwrap();
                settings.rustls_config(vec![alpn.into()]).unwrap()
            };

            let first = settings_of(&mut host, "imap");
            let next = settings_of(&mut host, "imap");
            let other = settings_of(&mut host, "smtp");
            assert!(Arc::ptr_eq(&first, &next));
            assert!(!Arc::ptr_eq(&first, &other));
            assert_eq!(other.alpn_protocols, [b"smtp".to_vec()]);

            let mut host = NetHostStd::new(view.clone());
            let reset = settings_of(&mut host, "imap");
            assert!(!Arc::ptr_eq(&first, &reset));
        }
    }
}
