//! # Open
//!
//! The streams [`NetHostStd`] opens, answering `NetOpen`: TCP, secured at
//! once for a TLS endpoint, or Unix-domain; and the TCP streams an
//! application attaches.

#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

use io_free::buffer::Handle;
use io_net::{
    NetError,
    connect::{NetEndpoint, NetProfile},
};
use log::{debug, trace};
#[cfg(windows)]
use uds_windows::UnixStream;

use crate::{
    NetHostStd, NetStream,
    connect::NetConnectError,
    proxy::host_unbracketed,
    secure::secure,
    settings,
    socket::{NetRawSocket, NetSocket, is_timeout, socket_timeout},
    transport::NetTransport,
};

impl NetHostStd {
    /// Opens a stream with the settings of `profile`, running the TLS
    /// handshake for a TLS endpoint.
    ///
    /// Handles count from 0. An unknown profile fails before any socket
    /// opens. An IPv6 literal is taken with or without brackets. A TCP
    /// connect failing names its address ([`NetConnectError`]), but for the
    /// connect timeout passing, [`NetError::TimedOut`].
    pub fn connect(
        &mut self,
        endpoint: NetEndpoint,
        profile: NetProfile,
    ) -> Result<Handle, NetError> {
        let timeout = self.deadlines(profile).connect.map(socket_timeout);
        let settings = settings(&mut self.profiles, profile)?;
        let connect_failed = |host: &str, port: u16, err: io::Error| match timeout {
            Some(timeout) if is_timeout(&err) => {
                debug!("connect {host}:{port} timed out after {timeout:?}");
                NetError::TimedOut
            }
            _ => NetConnectError::target(host, port, err),
        };

        let (transport, host) = match endpoint {
            NetEndpoint::Tcp { host, port } => {
                debug!("connect tcp stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = tcp_connect(&host, port, timeout);
                let tcp = tcp.map_err(|err| connect_failed(&host, port, err))?;
                let socket = NetSocket::opened(tcp, timeout).map_err(NetError::failed)?;
                (NetTransport::Plain(socket), host)
            }
            NetEndpoint::Tls { host, port, alpn } => {
                debug!("connect tls stream");
                trace!("host: {host}");
                trace!("port: {port}");

                let tcp = tcp_connect(&host, port, timeout);
                let tcp = tcp.map_err(|err| connect_failed(&host, port, err))?;
                let socket = NetSocket::opened(tcp, timeout).map_err(NetError::failed)?;
                (secure(settings, socket, &host, alpn, timeout)?, host)
            }
            NetEndpoint::Unix(path) => {
                debug!("connect unix stream");
                trace!("path: {path}");

                let unix = UnixStream::connect(&path).map_err(NetError::failed)?;
                let socket = NetSocket::new(NetRawSocket::Unix(unix));
                (NetTransport::Plain(socket), String::new())
            }
        };

        Ok(self.store(transport, host, profile))
    }

    /// Gives a handle to a TCP stream the application opened, such as a
    /// server's accepted connection.
    ///
    /// The stream keeps its timeouts until a request asks others. It names
    /// no host, so only [`Self::tls_accept`] can secure it.
    pub fn attach(&mut self, tcp: TcpStream) -> io::Result<Handle> {
        let socket = NetSocket::attached(tcp)?;
        let transport = NetTransport::Plain(socket);

        Ok(self.store(transport, String::new(), NetProfile::default()))
    }

    /// Keeps `transport` behind the next handle.
    fn store(&mut self, transport: NetTransport, host: String, profile: NetProfile) -> Handle {
        let handle = self.handle();

        self.streams.push(NetStream {
            handle,
            transport,
            host,
            profile,
        });

        handle
    }
}

/// Connects to `host:port`, each resolved address waiting `timeout` at
/// most, the last failure answering when none connects.
fn tcp_connect(host: &str, port: u16, timeout: Option<Duration>) -> io::Result<TcpStream> {
    let host = host_unbracketed(host);

    let Some(timeout) = timeout else {
        return TcpStream::connect((host, port));
    };

    let mut last = None;

    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(err) => last = Some(err),
        }
    }

    Err(last.unwrap_or_else(|| {
        let err = "Could not resolve to any address";
        io::Error::new(io::ErrorKind::InvalidInput, err)
    }))
}
