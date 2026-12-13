//! # Net module
//!
//! The net module on real loopback sockets, through `app!`: a direct
//! connect, SOCKS5 and HTTP `CONNECT` tunnels through in-process proxies,
//! the system's proxy read through a scripted env module overriding the
//! process's, and a TLS profile of the view secured past each tunnel.

#![cfg(feature = "rustls-ring")]

mod env_std;

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};

use io_free::{buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError, NetIo,
    connect::{NetEndpoint, NetProfile},
};
use io_net_std::{
    NetProfileAddError,
    proxy::{NetProxy, NetProxyCredentials, NetProxyServer},
    tls::{Tls, TlsProvider, TlsServer},
    view::{NetProfileView, NetView},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use secrecy::SecretString;
use tempfile::TempDir;

/// An env module answering from the configuration, overriding the
/// process's.
mod env_map {
    use io_env::{EnvGet, EnvSlot};
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };

    use crate::Config;

    pub struct EnvMap<'a>(&'a Config);

    impl<'a> app::Module<'a> for EnvMap<'a> {
        type Vocab = EnvGet;
        type View = &'a Config;

        fn new(config: &'a Config) -> Self {
            Self(config)
        }
    }

    impl<V: Yields<EnvGet>> Serve<EnvGet, V> for EnvMap<'_> {
        fn serve<B: HostBuffers>(&mut self, name: String, answer: Answer<'_, V, B>) {
            answer.reply(V::reply(Ok(self.0.env.get(name.as_str()).cloned())));
        }
    }

    /// The module `app!` reads.
    pub type Module<'a> = EnvMap<'a>;

    /// Its slot.
    pub type Slot = EnvSlot;
}

/// The catalogue of an application, its env module reading the process's
/// environment.
mod real {
    io_free::app! {
        net: io_net_std;
        env: crate::env_std;
    }
}

/// The same catalogue, its env module overridden.
mod scripted {
    io_free::app! {
        net: io_net_std;
        env: crate::env_map;
    }
}

/// The application's configuration, projected onto each module's view.
pub struct Config {
    net: Arc<NetView>,
    env: BTreeMap<&'static str, String>,
}

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.net
    }
}

impl AsRef<Config> for Config {
    fn as_ref(&self) -> &Config {
        self
    }
}

/// What a fake server saw.
type Seen = Arc<Mutex<Vec<String>>>;

/// A server answering `echo: <line>` to the first line of each connection.
fn line_server() -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();

    thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let mut out = stream.try_clone().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            let line = line.trim_end().to_string();
            log.lock().unwrap().push(line.clone());
            out.write_all(format!("echo: {line}\n").as_bytes()).unwrap();
        }
    });

    (port, seen)
}

/// A SOCKS5 proxy asking no authentication, tunnelling to the target it is
/// asked, a name of `names` to its loopback port; records each target.
fn socks5_server(names: &[(&'static str, u16)]) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    let names = names.to_vec();

    thread::spawn(move || {
        for stream in listener.incoming() {
            let log = log.clone();
            let names = names.clone();
            thread::spawn(move || socks5_session(stream.unwrap(), &names, log));
        }
    });

    (port, seen)
}

fn socks5_session(mut client: TcpStream, names: &[(&str, u16)], log: Seen) {
    let mut head = [0; 2];
    client.read_exact(&mut head).unwrap();
    let mut methods = vec![0; head[1] as usize];
    client.read_exact(&mut methods).unwrap();
    client.write_all(&[5, 0]).unwrap();

    let mut request = [0; 4];
    client.read_exact(&mut request).unwrap();
    assert_eq!(&request[..3], &[5, 1, 0]);

    let host = match request[3] {
        1 => {
            let mut ip = [0; 4];
            client.read_exact(&mut ip).unwrap();
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        3 => {
            let mut len = [0];
            client.read_exact(&mut len).unwrap();
            let mut name = vec![0; len[0] as usize];
            client.read_exact(&mut name).unwrap();
            String::from_utf8(name).unwrap()
        }
        atyp => panic!("address type {atyp}"),
    };

    let mut port = [0; 2];
    client.read_exact(&mut port).unwrap();
    let port = u16::from_be_bytes(port);
    log.lock().unwrap().push(format!("{host}:{port}"));

    let target = match names.iter().find(|(name, _)| *name == host) {
        Some((_, port)) => TcpStream::connect(("127.0.0.1", *port)),
        None => TcpStream::connect((host.as_str(), port)),
    };

    let target = target.unwrap();
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();

    let (mut up_from, mut up_to) = (client.try_clone().unwrap(), target.try_clone().unwrap());
    let up = thread::spawn(move || {
        let _ = std::io::copy(&mut up_from, &mut up_to);
        let _ = up_to.shutdown(Shutdown::Write);
    });

    let (mut down_from, mut down_to) = (target, client);
    let _ = std::io::copy(&mut down_from, &mut down_to);
    let _ = down_to.shutdown(Shutdown::Write);
    let _ = up.join();
}

/// An HTTP `CONNECT` proxy granting every tunnel, a name of `names` to its
/// loopback port; records each request head, up to its blank line.
fn http_server(names: &[(&'static str, u16)]) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let log = seen.clone();
    let names = names.to_vec();

    thread::spawn(move || {
        for stream in listener.incoming() {
            let log = log.clone();
            let names = names.clone();
            thread::spawn(move || http_session(stream.unwrap(), &names, log));
        }
    });

    (port, seen)
}

fn http_session(mut client: TcpStream, names: &[(&str, u16)], log: Seen) {
    let mut head = Vec::new();
    let mut byte = [0];

    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }

    let head = String::from_utf8(head).unwrap();
    let authority = head.split(' ').nth(1).unwrap().to_owned();
    log.lock().unwrap().push(head);

    let (host, port) = authority.rsplit_once(':').unwrap();
    let port: u16 = port.parse().unwrap();

    let target = match names.iter().find(|(name, _)| *name == host) {
        Some((_, port)) => TcpStream::connect(("127.0.0.1", *port)),
        None => TcpStream::connect((host, port)),
    };

    let target = target.unwrap();
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .unwrap();

    let (mut up_from, mut up_to) = (client.try_clone().unwrap(), target.try_clone().unwrap());
    let up = thread::spawn(move || {
        let _ = std::io::copy(&mut up_from, &mut up_to);
        let _ = up_to.shutdown(Shutdown::Write);
    });

    let (mut down_from, mut down_to) = (target, client);
    let _ = std::io::copy(&mut down_from, &mut down_to);
    let _ = down_to.shutdown(Shutdown::Write);
    let _ = up.join();
}

fn http(port: u16, credentials: Option<(&str, &str)>) -> NetProxy {
    let credentials = credentials.map(|(user, pass)| NetProxyCredentials {
        user: user.into(),
        pass: SecretString::from(pass),
    });

    NetProxy::Http(NetProxyServer {
        host: String::from("127.0.0.1"),
        port,
        credentials,
    })
}

/// A configuration whose profile 0 goes through `proxy`, with `tls`, and
/// an empty environment.
fn view(proxy: NetProxy, tls: Tls) -> Config {
    let profile = NetProfileView {
        tls,
        proxy,
        ..Default::default()
    };

    let mut view = NetView::default();
    view.profiles.insert(NetProfile::default(), profile);
    Config {
        net: Arc::new(view),
        env: BTreeMap::new(),
    }
}

fn socks5(port: u16) -> NetProxy {
    NetProxy::Socks5(NetProxyServer {
        host: String::from("127.0.0.1"),
        port,
        credentials: None,
    })
}

/// Connects to `endpoint`, says `hello`, and reads the reply line.
async fn ping<V: NetIo>(io: Io<V>, endpoint: NetEndpoint) -> Result<String, NetError> {
    ping_as(io, endpoint, NetProfile::default()).await
}

/// [`ping`] with `profile`.
async fn ping_as<V: NetIo>(
    io: Io<V>,
    endpoint: NetEndpoint,
    profile: NetProfile,
) -> Result<String, NetError> {
    let handle = io.connect(endpoint, profile).await?;
    io.write(handle, &[b"hello\n"]).await?;
    let reply = line(io, handle).await?;
    io.close(handle).await?;
    Ok(reply)
}

async fn line<V: NetIo>(io: Io<V>, handle: Handle) -> Result<String, NetError> {
    io.read_until(handle, |mut view| {
        let end = view.data().iter().position(|byte| *byte == b'\n')?;
        let line = String::from_utf8_lossy(&view.data()[..end]).into_owned();
        view.consume(end + 1);
        Some(line)
    })
    .await
}

fn tcp(host: &str, port: u16) -> NetEndpoint {
    NetEndpoint::Tcp {
        host: String::from(host),
        port,
    }
}

#[test]
fn a_loopback_target_is_reached_directly() {
    let (line, seen) = line_server();
    let view = view(NetProxy::System, Tls::default());
    let mut app = real::App::new(&view);

    let reply = app.run(|io| ping(io, tcp("127.0.0.1", line))).unwrap();

    assert_eq!(reply, "echo: hello");
    assert_eq!(*seen.lock().unwrap(), ["hello"]);
}

#[test]
fn a_socks5_profile_tunnels_through_its_proxy() {
    let (line, seen) = line_server();
    let (proxy, asked) = socks5_server(&[]);
    let view = view(socks5(proxy), Tls::default());
    let mut app = real::App::new(&view);

    let reply = app.run(|io| ping(io, tcp("127.0.0.1", line))).unwrap();

    assert_eq!(reply, "echo: hello");
    assert_eq!(*seen.lock().unwrap(), ["hello"]);
    assert_eq!(*asked.lock().unwrap(), [format!("127.0.0.1:{line}")]);
}

/// A profile added once the App is built connects through its own proxy,
/// the configuration left as it was; added again, it is refused and kept.
#[test]
fn a_profile_added_to_a_built_app_connects_through_its_proxy() {
    let (line, seen) = line_server();
    let (proxy, asked) = socks5_server(&[]);
    let config = view(NetProxy::None, Tls::default());
    let mut app = real::App::new(&config);
    let late = NetProfile(1);

    let unknown = app.run(|io| ping_as(io, tcp("127.0.0.1", line), late));
    assert!(matches!(unknown, Err(NetError::Failed(_))), "{unknown:?}");

    let settings = NetProfileView {
        proxy: socks5(proxy),
        ..Default::default()
    };
    app.modules.net.profile_add(late, settings).unwrap();

    let again = app.modules.net.profile_add(late, NetProfileView::default());
    assert_eq!(again, Err(NetProfileAddError::Exists(late)));

    let reply = app.run(|io| ping_as(io, tcp("127.0.0.1", line), late));
    assert_eq!(reply.unwrap(), "echo: hello");
    assert_eq!(*seen.lock().unwrap(), ["hello"]);
    assert_eq!(*asked.lock().unwrap(), [format!("127.0.0.1:{line}")]);
    assert!(!config.net.profiles.contains_key(&late));
}

/// A profile of the view cannot be added again, its settings kept.
#[test]
fn a_profile_of_the_view_is_refused() {
    let (line, seen) = line_server();
    let (proxy, _) = socks5_server(&[]);
    let config = view(NetProxy::None, Tls::default());
    let mut app = real::App::new(&config);
    let profile = NetProfile::default();

    let settings = NetProfileView {
        proxy: socks5(proxy),
        ..Default::default()
    };
    let refused = app.modules.net.profile_add(profile, settings);
    assert_eq!(refused, Err(NetProfileAddError::Exists(profile)));

    let reply = app.run(|io| ping(io, tcp("127.0.0.1", line))).unwrap();
    assert_eq!(reply, "echo: hello");
    assert_eq!(*seen.lock().unwrap(), ["hello"]);
}

/// The proxy resolves the target's name: one only it knows still connects.
#[test]
fn the_system_proxy_comes_from_the_env_module() {
    let (line, seen) = line_server();
    let (proxy, asked) = socks5_server(&[("echo.test", line)]);
    let config = Config {
        net: view(NetProxy::System, Tls::default()).net,
        env: BTreeMap::from([("ALL_PROXY", format!("socks5h://127.0.0.1:{proxy}"))]),
    };
    let mut app = scripted::App::new(&config);

    let reply = app.run(|io| ping(io, tcp("echo.test", 7))).unwrap();

    assert_eq!(reply, "echo: hello");
    assert_eq!(*seen.lock().unwrap(), ["hello"]);
    assert_eq!(*asked.lock().unwrap(), ["echo.test:7"]);
}

/// The proxy is asked the tunnel with the profile's credentials as Basic,
/// and resolves the target's name itself.
#[test]
fn an_http_profile_tunnels_through_its_proxy() {
    let (line, seen) = line_server();
    let (proxy, asked) = http_server(&[("echo.test", line)]);
    let view = view(http(proxy, Some(("test", "secret"))), Tls::default());
    let mut app = real::App::new(&view);

    let reply = app.run(|io| ping(io, tcp("echo.test", 7))).unwrap();

    assert_eq!(reply, "echo: hello");
    assert_eq!(*seen.lock().unwrap(), ["hello"]);
    assert_eq!(
        *asked.lock().unwrap(),
        ["CONNECT echo.test:7 HTTP/1.1\r\nHost: echo.test:7\r\n\
          Proxy-Authorization: Basic dGVzdDpzZWNyZXQ=\r\n\r\n"],
    );
}

/// A TLS server for `localhost` signed by a CA of the run, greeting with
/// the ALPN it negotiated; gives its port and the CA's directory.
fn tls_server() -> (u16, TempDir) {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".into()]).unwrap();
    let leaf = leaf.signed_by(&leaf_key, &issuer).unwrap();

    let chain = CertificateDer::pem_slice_iter(leaf.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"imap".to_vec()];

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ca.pem"), ca_cert.pem()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(config);

    thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);

        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }

        let alpn = tls.conn.alpn_protocol().unwrap_or_default().to_vec();
        let alpn = String::from_utf8(alpn).unwrap();
        tls.write_all(format!("* OK {alpn}\n").as_bytes()).unwrap();
        tls.flush().unwrap();
    });

    (port, dir)
}

/// The TLS of the profile, a CA of the view's, secures the stream past the
/// tunnel, verified against the target's name and offering its ALPN.
#[test]
fn a_tls_profile_secures_the_tunnel_to_the_target() {
    let (port, ca) = tls_server();
    let (proxy, asked) = socks5_server(&[]);
    let tls = Tls {
        provider: Some(TlsProvider::Rustls),
        server: Some(TlsServer {
            cert: ca.path().join("ca.pem"),
        }),
        ..Default::default()
    };
    let view = view(socks5(proxy), tls);
    let mut app = real::App::new(&view);

    let endpoint = NetEndpoint::Tls {
        host: String::from("localhost"),
        port,
        alpn: vec![String::from("imap")],
    };
    let greeting = app.run(|io| async move {
        let handle = io.connect(endpoint, NetProfile::default()).await?;
        line(io, handle).await
    });

    assert_eq!(greeting.unwrap(), "* OK imap");
    assert_eq!(*asked.lock().unwrap(), [format!("localhost:{port}")]);
}

/// The same past an HTTP tunnel.
#[test]
fn a_tls_profile_secures_the_http_tunnel_to_the_target() {
    let (port, ca) = tls_server();
    let (proxy, asked) = http_server(&[]);
    let tls = Tls {
        provider: Some(TlsProvider::Rustls),
        server: Some(TlsServer {
            cert: ca.path().join("ca.pem"),
        }),
        ..Default::default()
    };
    let view = view(http(proxy, None), tls);
    let mut app = real::App::new(&view);

    let endpoint = NetEndpoint::Tls {
        host: String::from("localhost"),
        port,
        alpn: vec![String::from("imap")],
    };
    let greeting = app.run(|io| async move {
        let handle = io.connect(endpoint, NetProfile::default()).await?;
        line(io, handle).await
    });

    assert_eq!(greeting.unwrap(), "* OK imap");
    let asked = asked.lock().unwrap();
    assert!(asked[0].starts_with(&format!("CONNECT localhost:{port} HTTP/1.1\r\n")));
}
