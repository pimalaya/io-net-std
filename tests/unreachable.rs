//! # Unreachable peers
//!
//! What a connection that could not be opened tells: the net module of a
//! real catalogue connects to loopback ports nobody listens on, directly
//! and through each kind of proxy, and the chain of its error names what it
//! tried to reach in the words of pimalaya-stream 0.4.

use std::{
    error::Error,
    io,
    net::{Ipv4Addr, TcpListener},
    sync::Arc,
    time::Duration,
};

mod env_std;

use io_free::{app, io::Io, run::Run};
use io_net::{
    NetAsk, NetError, NetIo,
    connect::{NetEndpoint, NetProfile},
};
use io_net_std::{
    proxy::{NetProxy, NetProxyCredentials, NetProxyServer},
    view::{NetProfileView, NetView},
};
use secrecy::SecretString;

app! {
    net: io_net_std;
    env: env_std;
}

/// The application's configuration.
struct Config {
    net: Arc<NetView>,
}

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.net
    }
}

/// A loopback port nobody listens on: bound, then given back.
fn closed_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// The proxy server at `port` on loopback, with credentials.
fn server(port: u16) -> NetProxyServer {
    NetProxyServer {
        host: "127.0.0.1".into(),
        port,
        credentials: Some(NetProxyCredentials {
            user: "alice".into(),
            pass: SecretString::from("hunter2"),
        }),
    }
}

fn tcp(host: &str, port: u16) -> NetEndpoint {
    NetEndpoint::Tcp {
        host: host.into(),
        port,
    }
}

fn tls(host: &str, port: u16) -> NetEndpoint {
    NetEndpoint::Tls {
        host: host.into(),
        port,
        alpn: Vec::new(),
    }
}

/// The failure of a connection to `endpoint` through `proxy`, under a
/// connect deadline when `deadline`.
fn unreachable(proxy: NetProxy, endpoint: NetEndpoint, deadline: bool) -> NetError {
    let mut net = NetView {
        connect_timeout: deadline.then_some(Duration::from_secs(10)),
        read_timeout: Some(Duration::from_secs(10)),
        ..NetView::default()
    };

    let profile = NetProfileView {
        proxy,
        ..Default::default()
    };

    net.profiles.insert(NetProfile::default(), profile);

    let config = Config { net: Arc::new(net) };
    let connected = App::new(&config).run(|io| connect(io, endpoint));
    connected.expect_err("nothing listens there")
}

async fn connect<V: NetIo>(io: Io<V>, endpoint: NetEndpoint) -> Result<(), NetError> {
    let handle = io.connect(endpoint, NetProfile::default()).await?;
    io.close(handle).await
}

/// The messages of the sources of `err`, the outermost first.
fn sources(err: &NetError) -> Vec<String> {
    let mut messages = Vec::new();
    let mut source = err.source();

    while let Some(err) = source {
        messages.push(err.to_string());
        source = err.source();
    }

    messages
}

/// The kind callers read, on the first source of `err`.
fn kind(err: &NetError) -> Option<io::ErrorKind> {
    let source = err.source()?.downcast_ref::<io::Error>()?;
    Some(source.kind())
}

/// The refusal of the system, as it words it.
fn refusal() -> String {
    let refused = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, closed_port()));
    refused.unwrap_err().to_string()
}

#[test]
fn a_refused_connection_names_its_address() {
    for deadline in [false, true] {
        for endpoint in [tcp, tls] {
            let port = closed_port();
            let err = unreachable(NetProxy::None, endpoint("127.0.0.1", port), deadline);

            let expected = [format!("connect 127.0.0.1:{port}"), refusal()];
            assert_eq!(sources(&err), expected);
            assert_eq!(kind(&err), Some(io::ErrorKind::ConnectionRefused));
        }
    }
}

/// A proxy that is down reads as such, never as the target being down, and
/// shows no credential.
#[test]
fn a_refused_proxy_names_the_proxy() {
    type Proxy = fn(NetProxyServer) -> NetProxy;
    let proxies: [(&str, Proxy); 2] = [("socks5", NetProxy::Socks5), ("http", NetProxy::Http)];

    for (name, proxy) in proxies {
        for endpoint in [tcp, tls] {
            let port = closed_port();
            let err = unreachable(proxy(server(port)), endpoint("mail.test", 993), true);

            let expected = [format!("connect {name} proxy 127.0.0.1:{port}"), refusal()];
            assert_eq!(sources(&err), expected);
            assert_eq!(kind(&err), Some(io::ErrorKind::ConnectionRefused));

            let shown = format!("{err:?}");
            assert!(!shown.contains("alice"), "{shown}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }
}

/// The label is longer than a name allows, so the resolver refuses it
/// without asking anyone.
#[test]
fn an_unresolved_name_is_named() {
    let host = format!("{}.test", "a".repeat(64));

    for deadline in [false, true] {
        let err = unreachable(NetProxy::None, tcp(&host, 143), deadline);
        let sources = sources(&err);

        assert_eq!(sources[0], format!("connect {host}:143"));
        assert_eq!(sources.len(), 2, "{sources:?}");
        assert!(kind(&err).is_some(), "{err:?}");
    }

    let err = unreachable(
        NetProxy::Socks5(server_at(&host)),
        tcp("mail.test", 143),
        true,
    );
    let sources = sources(&err);

    assert_eq!(sources[0], format!("connect socks5 proxy {host}:1080"));
    assert_eq!(sources.len(), 2, "{sources:?}");
}

/// The proxy server at `host:1080`.
fn server_at(host: &str) -> NetProxyServer {
    NetProxyServer {
        host: host.into(),
        ..server(1080)
    }
}

/// An IPv6 literal is shown without its brackets, as pimalaya-stream did.
#[test]
fn an_ipv6_literal_is_named_without_its_brackets() {
    let err = unreachable(NetProxy::None, tcp("[::1]", 1), true);
    assert_eq!(sources(&err)[0], "connect ::1:1");
}

/// A server that answers no TLS was reached: the failure of the handshake
/// names no address, as in pimalaya-stream.
#[cfg(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
))]
#[test]
fn a_failed_tls_handshake_is_no_failed_connect() {
    use std::io::Write;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let peer = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.write_all(b"220 mail.test ESMTP\r\n").unwrap();
        let _ = io::copy(&mut tcp, &mut io::sink());
    });

    let err = unreachable(NetProxy::None, tls("127.0.0.1", port), true);
    peer.join().unwrap();

    let sources = sources(&err);
    assert!(!sources.is_empty(), "{err:?}");
    assert!(!sources[0].starts_with("connect "), "{sources:?}");
}
