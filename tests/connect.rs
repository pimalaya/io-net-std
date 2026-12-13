//! # Connect
//!
//! The route [`net_connect`] decides, on a catalogue whose net module
//! fronts each `NetConnect` with it over a scripted peer, and whose env
//! module answers from the test: direct, SOCKS5 and HTTP `CONNECT` with and
//! without credentials, an implicit TLS endpoint upgraded past each tunnel,
//! the system's proxy (`all_proxy` then `https_proxy` for every target),
//! its bypass, and the failures.

use std::error::Error;

use env_script::NOT_UNICODE;
use io_free::{app, buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError, NetIo,
    connect::{NetConnectTo, NetEndpoint, NetProfile},
};
use io_net_std::{
    connect::net_connect,
    proxy::{NetProxy, NetProxyCredentials, NetProxyError, NetProxyServer},
    view::{NetProfileView, NetView},
};
use secrecy::SecretString;

/// A net module fronting `NetConnect` with [`net_connect`] over a peer
/// replying what the script says, one entry per read.
mod net_script {
    use std::{collections::VecDeque, future::Future};

    use io_env::EnvGet;
    use io_free::{
        app::{self, Serve},
        buffer::{Handle, HostBuffers},
        io::Io,
        pump::Answer,
        vocab::{Vocab, Yields},
    };
    use io_net::{
        Net, NetAnswer, NetClose, NetIo, NetOpenIo, NetSlot, NetWrite, NetYield,
        connect::{NetConnect, NetEndpoint, NetOpen},
        tls::NetTlsUpgrade,
    };
    use io_net_std::connect::net_connect;

    use crate::Script;

    /// The peer's state and what it saw.
    pub struct NetScript<'a> {
        script: &'a Script,
        reads: VecDeque<&'static [u8]>,
        next: u32,
        pub seen: Vec<String>,
        pub written: Vec<Vec<u8>>,
    }

    impl<'a> app::Module<'a> for NetScript<'a> {
        type Vocab = Net;
        type View = &'a Script;

        fn new(script: &'a Script) -> Self {
            Self {
                script,
                reads: script.reads.iter().copied().collect(),
                next: 0,
                seen: Vec::new(),
                written: Vec::new(),
            }
        }
    }

    impl<'a, V> Serve<Net, V> for NetScript<'a>
    where
        V: NetIo + NetOpenIo + Yields<EnvGet>,
    {
        fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
            match ask {
                NetYield::Open(to) => {
                    self.next += 1;
                    self.seen.push(format!("open {}", name(&to.endpoint)));
                    answer.reply(<V as Yields<NetOpen>>::reply(Ok(Handle(self.next))));
                }
                NetYield::Write(params) => {
                    self.seen.push(format!("write {}", params.handle.0));
                    self.written.push(params.bytes);
                    answer.reply(<V as Yields<NetWrite>>::reply(Ok(())));
                }
                NetYield::Read(params) => {
                    let handle = params.handle;
                    self.seen.push(format!("read {}", handle.0));
                    let bytes = self.reads.pop_front().expect("peer silent");
                    let spare = answer.spare(handle).unwrap();
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                }
                NetYield::TlsUpgrade(params) => {
                    let upgrade = format!("upgrade {} {}", params.handle.0, params.host);
                    self.seen.push(format!("{upgrade} {:?}", params.alpn));
                    answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(())));
                }
                NetYield::Close(handle) => {
                    self.seen.push(format!("close {}", handle.0));
                    answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
                }
                NetYield::Connect(_) => panic!("connect served without the front"),
                _ => panic!("a request no connect asks"),
            }
        }

        fn front(
            &self,
            io: Io<V>,
            ask: NetYield,
        ) -> Result<impl Future<Output = <V as Vocab>::Output<'static>> + use<'a, V>, NetYield>
        {
            match ask {
                NetYield::Connect(to) => {
                    let connect = net_connect(io, &self.script.net, to);
                    Ok(async move { <V as Yields<NetConnect>>::reply(connect.await) })
                }
                ask => Err(ask),
            }
        }
    }

    fn name(endpoint: &NetEndpoint) -> String {
        match endpoint {
            NetEndpoint::Tcp { host, port } => format!("{host}:{port}"),
            NetEndpoint::Tls { host, port, .. } => format!("tls {host}:{port}"),
            NetEndpoint::Unix(path) => format!("unix {path}"),
        }
    }

    /// The module `app!` reads.
    pub type Module<'a> = NetScript<'a>;

    /// Its slot.
    pub type Slot = NetSlot;
}

mod env_script {
    use io_env::{EnvGet, EnvGetError, EnvSlot};
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };

    use crate::Script;

    /// The value of a variable the env module answers as set to a value
    /// that is not valid Unicode: no real value holds a NUL.
    pub const NOT_UNICODE: &str = "\0";

    pub struct EnvScript<'a> {
        script: &'a Script,
        pub asked: Vec<String>,
    }

    impl<'a> app::Module<'a> for EnvScript<'a> {
        type Vocab = EnvGet;
        type View = &'a Script;

        fn new(script: &'a Script) -> Self {
            Self {
                script,
                asked: Vec::new(),
            }
        }
    }

    impl<V: Yields<EnvGet>> Serve<EnvGet, V> for EnvScript<'_> {
        fn serve<B: HostBuffers>(&mut self, name: String, answer: Answer<'_, V, B>) {
            let value = self.script.env.iter().find(|(key, _)| *key == name);

            let value = match value {
                Some((_, value)) if *value == NOT_UNICODE => Err(EnvGetError::NotUnicode),
                value => Ok(value.map(|(_, value)| String::from(*value))),
            };

            self.asked.push(name);
            answer.reply(V::reply(value));
        }
    }

    /// The module `app!` reads.
    pub type Module<'a> = EnvScript<'a>;

    /// Its slot.
    pub type Slot = EnvSlot;
}

app! {
    net: crate::net_script;
    env: crate::env_script;
}

/// The view, what the peer sends, and the environment.
pub struct Script {
    net: NetView,
    reads: Vec<&'static [u8]>,
    env: Vec<(&'static str, &'static str)>,
}

impl AsRef<Script> for Script {
    fn as_ref(&self) -> &Script {
        self
    }
}

/// The SOCKS5 server picking no authentication.
const SOCKS5_NO_AUTH: &[u8] = &[5, 0];

/// The SOCKS5 server picking username and password.
const SOCKS5_USER_PASS: &[u8] = &[5, 2];

/// The SOCKS5 server accepting the credentials.
const SOCKS5_AUTH_OK: &[u8] = &[1, 0];

/// The SOCKS5 server granting the tunnel, bound to 0.0.0.0:0.
const SOCKS5_GRANTED: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

/// A view whose profile 0 goes through `proxy`.
fn view(proxy: NetProxy) -> NetView {
    let mut view = NetView::default();
    let profile = NetProfileView {
        proxy,
        ..Default::default()
    };

    view.profiles.insert(NetProfile::default(), profile);
    view
}

/// The HTTP proxy granting the tunnel.
const HTTP_GRANTED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// A SOCKS5 proxy at `proxy.test:1080`.
fn socks5(credentials: Option<NetProxyCredentials>) -> NetProxy {
    NetProxy::Socks5(NetProxyServer {
        host: String::from("proxy.test"),
        port: 1080,
        credentials,
    })
}

/// An HTTP `CONNECT` proxy at `proxy.test:3128`.
fn http(credentials: Option<NetProxyCredentials>) -> NetProxy {
    NetProxy::Http(NetProxyServer {
        host: String::from("proxy.test"),
        port: 3128,
        credentials,
    })
}

fn imap() -> NetEndpoint {
    NetEndpoint::Tcp {
        host: String::from("imap.example.org"),
        port: 143,
    }
}

/// An HTTPS endpoint, its ALPN offering HTTP/1.1.
fn https() -> NetEndpoint {
    NetEndpoint::Tls {
        host: String::from("dav.example.org"),
        port: 443,
        alpn: vec![String::from("http/1.1")],
    }
}

async fn connect<V: NetIo>(io: Io<V>, endpoint: NetEndpoint) -> Result<Handle, NetError> {
    io.connect(endpoint, NetProfile::default()).await
}

/// The message of `err` followed by those of its sources, each after a
/// colon.
fn chain(err: &dyn Error) -> String {
    let mut shown = err.to_string();
    let mut source = err.source();

    while let Some(err) = source {
        shown.push_str(": ");
        shown.push_str(&err.to_string());
        source = err.source();
    }

    shown
}

#[test]
fn without_proxy_the_endpoint_itself_is_opened() {
    let script = Script {
        net: view(NetProxy::None),
        reads: Vec::new(),
        env: vec![("ALL_PROXY", "socks5://proxy.test")],
    };
    let mut app = App::new(&script);

    app.run(|io| connect(io, imap())).unwrap();

    assert_eq!(app.modules.net.seen, ["open imap.example.org:143"]);
    assert!(app.modules.env.asked.is_empty());
}

/// The proxy is opened, asked the target by name, and the target's first
/// bytes, come with the proxy's reply, reach the session.
#[test]
fn a_socks5_proxy_tunnels_to_the_target() {
    let script = Script {
        net: view(socks5(None)),
        reads: vec![SOCKS5_NO_AUTH, b"\x05\x00\x00\x01\0\0\0\0\0\0* OK\r\n"],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let greeting = app.run(|io| async move {
        let handle = connect(io, imap()).await?;
        io.read_until(handle, |mut view| {
            let line = view.data().to_vec();
            view.consume(line.len());
            Some(line)
        })
        .await
    });

    assert_eq!(greeting.unwrap(), b"* OK\r\n");
    assert_eq!(
        app.modules.net.seen,
        [
            "open proxy.test:1080",
            "write 1",
            "read 1",
            "write 1",
            "read 1"
        ],
    );

    let mut request = vec![5, 1, 0, 3, 16];
    request.extend_from_slice(b"imap.example.org");
    request.extend_from_slice(&143u16.to_be_bytes());
    assert_eq!(app.modules.net.written, [vec![5, 1, 0], request]);
}

#[test]
fn a_socks5_proxy_asking_credentials_gets_them() {
    let credentials = NetProxyCredentials {
        user: String::from("alice"),
        pass: SecretString::from("secret"),
    };
    let script = Script {
        net: view(socks5(Some(credentials))),
        reads: vec![SOCKS5_USER_PASS, SOCKS5_AUTH_OK, SOCKS5_GRANTED],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    app.run(|io| connect(io, imap())).unwrap();

    let written = &app.modules.net.written;
    assert_eq!(written[0], [5, 2, 0, 2]);
    assert_eq!(written[1], b"\x01\x05alice\x06secret");
}

/// The tunnel ends at the target's TLS, verified against its name and
/// offering its ALPN, on the stream opened to the proxy.
#[test]
fn an_implicit_tls_endpoint_is_upgraded_past_the_tunnel() {
    let script = Script {
        net: view(socks5(None)),
        reads: vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let endpoint = NetEndpoint::Tls {
        host: String::from("imap.example.org"),
        port: 993,
        alpn: vec![String::from("imap")],
    };
    app.run(|io| connect(io, endpoint)).unwrap();

    assert_eq!(
        app.modules.net.seen.last().unwrap(),
        "upgrade 1 imap.example.org [\"imap\"]",
    );
    assert_eq!(app.modules.net.seen[0], "open proxy.test:1080");
}

/// A refused handshake closes the stream to the proxy and fails the
/// connect, naming the target.
#[test]
fn a_failed_handshake_closes_the_proxy_stream() {
    let script = Script {
        net: view(socks5(None)),
        reads: vec![&[5, 0xff]],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let err = app.run(|io| connect(io, imap())).unwrap_err();

    assert_eq!(app.modules.net.seen.last().unwrap(), "close 1");
    assert_eq!(
        chain(&err),
        "Network request failed: SOCKS5 handshake to imap.example.org:143 failed: \
         SOCKS5 connect failed: proxy rejected all offered authentication methods",
    );
}

#[test]
fn the_system_proxy_is_read_through_the_env_module() {
    let script = Script {
        net: view(NetProxy::System),
        reads: vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED],
        env: vec![("ALL_PROXY", "socks5h://proxy.test:1080")],
    };
    let mut app = App::new(&script);

    app.run(|io| connect(io, imap())).unwrap();

    assert_eq!(app.modules.net.seen[0], "open proxy.test:1080");
    assert_eq!(
        app.modules.env.asked,
        ["no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"],
    );
}

#[test]
fn no_proxy_sends_its_hosts_direct_before_any_proxy_is_read() {
    let script = Script {
        net: view(NetProxy::System),
        reads: Vec::new(),
        env: vec![
            ("NO_PROXY", "localdomain, example.org"),
            ("all_proxy", "socks5://proxy.test"),
        ],
    };
    let mut app = App::new(&script);

    app.run(|io| connect(io, imap())).unwrap();

    assert_eq!(app.modules.net.seen, ["open imap.example.org:143"]);
    assert_eq!(app.modules.env.asked, ["no_proxy", "NO_PROXY"]);
}

#[test]
fn a_loopback_target_reads_no_environment() {
    let script = Script {
        net: view(NetProxy::System),
        reads: Vec::new(),
        env: vec![("all_proxy", "socks5://proxy.test")],
    };
    let mut app = App::new(&script);

    let endpoint = NetEndpoint::Tcp {
        host: String::from("[::1]"),
        port: 143,
    };
    app.run(|io| connect(io, endpoint)).unwrap();

    assert_eq!(app.modules.net.seen, ["open [::1]:143"]);
    assert!(app.modules.env.asked.is_empty());
}

/// The first variable set is the only one read: a typo fails the connect
/// rather than going direct or through the next variable.
#[test]
fn a_malformed_system_proxy_fails_the_connect() {
    let script = Script {
        net: view(NetProxy::System),
        reads: Vec::new(),
        env: vec![
            ("all_proxy", "htp://alice:secret@proxy.test"),
            ("ALL_PROXY", "socks5://proxy.test"),
        ],
    };
    let mut app = App::new(&script);

    let err = app.run(|io| connect(io, imap())).unwrap_err();

    assert!(app.modules.net.seen.is_empty());
    assert_eq!(
        chain(&err),
        "Network request failed: Invalid all_proxy: Unsupported proxy scheme `htp` \
         in htp://proxy.test",
    );
}

/// The proxy is opened, asked the tunnel in authority form, and the
/// target's first bytes, come with the proxy's answer, reach the session.
#[test]
fn an_http_proxy_tunnels_to_the_target() {
    let script = Script {
        net: view(http(None)),
        reads: vec![b"HTTP/1.1 200 Connection established\r\n\r\n* OK\r\n"],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let greeting = app.run(|io| async move {
        let handle = connect(io, imap()).await?;
        io.read_until(handle, |mut view| {
            let line = view.data().to_vec();
            view.consume(line.len());
            Some(line)
        })
        .await
    });

    assert_eq!(greeting.unwrap(), b"* OK\r\n");
    assert_eq!(
        app.modules.net.seen,
        ["open proxy.test:3128", "write 1", "read 1"],
    );
    assert_eq!(
        app.modules.net.written,
        [b"CONNECT imap.example.org:143 HTTP/1.1\r\nHost: imap.example.org:143\r\n\r\n"],
    );
}

#[test]
fn an_http_proxy_gets_its_credentials_as_basic() {
    let credentials = NetProxyCredentials {
        user: String::from("alice"),
        pass: SecretString::from("secret"),
    };
    let script = Script {
        net: view(http(Some(credentials))),
        reads: vec![HTTP_GRANTED],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    app.run(|io| connect(io, imap())).unwrap();

    let request = String::from_utf8(app.modules.net.written[0].clone()).unwrap();
    assert!(
        request.contains("\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"),
        "{request}",
    );
}

/// The tunnel ends at the target's TLS, verified against its name and
/// offering its ALPN, on the stream opened to the proxy.
#[test]
fn an_implicit_tls_endpoint_is_upgraded_past_the_http_tunnel() {
    let script = Script {
        net: view(http(None)),
        reads: vec![HTTP_GRANTED],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let endpoint = NetEndpoint::Tls {
        host: String::from("imap.example.org"),
        port: 993,
        alpn: vec![String::from("imap")],
    };
    app.run(|io| connect(io, endpoint)).unwrap();

    assert_eq!(
        app.modules.net.seen,
        [
            "open proxy.test:3128",
            "write 1",
            "read 1",
            "upgrade 1 imap.example.org [\"imap\"]",
        ],
    );
}

/// A tunnel refused closes the stream to the proxy and fails the connect,
/// naming the target and the status.
#[test]
fn a_refused_http_tunnel_closes_the_proxy_stream() {
    let script = Script {
        net: view(http(None)),
        reads: vec![b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"],
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let err = app.run(|io| connect(io, imap())).unwrap_err();

    assert_eq!(app.modules.net.seen.last().unwrap(), "close 1");
    assert_eq!(
        chain(&err),
        "Network request failed: HTTP proxy tunnel to imap.example.org:143 failed: \
         HTTP CONNECT failed: proxy refused the tunnel with status 407",
    );
}

/// Credentials Basic cannot carry fail before the proxy is opened.
#[test]
fn an_http_username_holding_a_colon_fails_before_anything_is_opened() {
    let credentials = NetProxyCredentials {
        user: String::from("al:ice"),
        pass: SecretString::from("secret"),
    };
    let script = Script {
        net: view(http(Some(credentials))),
        reads: Vec::new(),
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let err = app.run(|io| connect(io, imap())).unwrap_err();

    assert!(app.modules.net.seen.is_empty());
    let source = err.source().unwrap().downcast_ref::<NetProxyError>();
    assert!(matches!(source, Some(NetProxyError::HttpCredentials(_))));
}

/// An IMAP target over implicit TLS.
fn imaps() -> NetEndpoint {
    NetEndpoint::Tls {
        host: String::from("imap.example.org"),
        port: 993,
        alpn: vec![String::from("imap")],
    }
}

/// The connect of `endpoint` under the system's proxy and `env`: what the
/// net module saw, the variables asked, and the error if it failed.
fn system(
    endpoint: NetEndpoint,
    reads: Vec<&'static [u8]>,
    env: Vec<(&'static str, &'static str)>,
) -> (Vec<String>, Vec<String>, Option<String>) {
    let script = Script {
        net: view(NetProxy::System),
        reads,
        env,
    };
    let mut app = App::new(&script);

    let connected = app.run(|io| connect(io, endpoint));
    let err = connected.err().map(|err| chain(&err));
    let App { modules, .. } = app;

    (modules.net.seen, modules.env.asked, err)
}

/// Every target reads `all_proxy` and `ALL_PROXY` before `https_proxy`
/// and `HTTPS_PROXY`, whatever its protocol.
#[test]
fn every_target_reads_all_proxy_before_https_proxy() {
    for endpoint in [imap(), imaps(), https()] {
        let env = vec![
            ("HTTPS_PROXY", "http://proxy.test:3128"),
            ("all_proxy", "socks5://socks.test"),
        ];
        let reads = vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED];
        let (seen, asked, err) = system(endpoint, reads, env);

        assert_eq!(err, None);
        assert_eq!(seen[0], "open socks.test:1080");
        assert_eq!(asked, ["no_proxy", "NO_PROXY", "all_proxy"]);
    }
}

/// `https_proxy` names the proxy of every target, not of HTTPS alone.
#[test]
fn https_proxy_serves_every_target() {
    for endpoint in [imap(), imaps(), https()] {
        let env = vec![("https_proxy", "http://proxy.test:3128")];
        let (seen, asked, err) = system(endpoint, vec![HTTP_GRANTED], env);

        assert_eq!(err, None);
        assert_eq!(seen[0], "open proxy.test:3128");
        assert_eq!(
            asked,
            [
                "no_proxy",
                "NO_PROXY",
                "all_proxy",
                "ALL_PROXY",
                "https_proxy"
            ],
        );
    }
}

/// A value that is not valid Unicode fails naming its variable, rather
/// than reading as unset and trying the next one.
#[test]
fn a_proxy_variable_not_unicode_fails() {
    let env = vec![
        ("all_proxy", NOT_UNICODE),
        ("https_proxy", "http://proxy.test:3128"),
    ];
    let (seen, asked, err) = system(imap(), Vec::new(), env);

    assert!(seen.is_empty());
    assert_eq!(asked, ["no_proxy", "NO_PROXY", "all_proxy"]);
    assert_eq!(
        err.as_deref(),
        Some("Network request failed: Invalid all_proxy: Value is not UTF-8"),
    );
}

/// A `no_proxy` that is not valid Unicode reads as unset, as `NO_PROXY`
/// is read next.
#[test]
fn a_no_proxy_not_unicode_reads_as_unset() {
    let env = vec![("no_proxy", NOT_UNICODE), ("NO_PROXY", "example.org")];
    let (seen, asked, err) = system(imap(), Vec::new(), env);

    assert_eq!(err, None);
    assert_eq!(seen, ["open imap.example.org:143"]);
    assert_eq!(asked, ["no_proxy", "NO_PROXY"]);
}

/// The first variable set is the only one read: a malformed one fails the
/// connect, naming the variable as spelled, never going direct nor through
/// the next one, and showing no credentials.
#[test]
fn a_malformed_proxy_variable_fails_naming_it() {
    let cases: [(&[(&'static str, &'static str)], &str); 10] = [
        (
            &[
                ("all_proxy", "htp://proxy.corp:3128"),
                ("https_proxy", "http://proxy.corp:3128"),
            ],
            "Invalid all_proxy: Unsupported proxy scheme `htp` in htp://proxy.corp:3128",
        ),
        (
            &[("https_proxy", "https://alice:hunter2@proxy.corp:3128")],
            "Invalid https_proxy: Proxy url https://proxy.corp:3128 asks for TLS to the \
             proxy, which is not supported: a proxy speaking plain HTTP is named `http://`",
        ),
        (
            &[("https_proxy", "sock5://proxy.corp")],
            "Invalid https_proxy: Unsupported proxy scheme `sock5` in sock5://proxy.corp",
        ),
        (
            &[("https_proxy", "alice:hunter2@proxy.corp:3128")],
            "Invalid https_proxy: Proxy url without a `scheme://`",
        ),
        (
            &[("all_proxy", "http://alice:hunter2@proxy.corp:99999")],
            "Invalid all_proxy: Proxy url http://proxy.corp has an invalid port",
        ),
        (
            &[("https_proxy", "https://proxy corp:3128")],
            "Invalid https_proxy: Proxy url https: has no valid host",
        ),
        (
            &[("all_proxy", "socks5://alice@proxy.corp:1080")],
            "Invalid all_proxy: Proxy url socks5://proxy.corp:1080 has invalid SOCKS5 \
             credentials: SOCKS5 password empty (min 1 byte)",
        ),
        (
            &[("https_proxy", "http://al%FFice:hunter2@proxy.corp")],
            "Invalid https_proxy: Proxy url http://proxy.corp has a username that is not UTF-8",
        ),
        (
            &[("HTTPS_PROXY", "socks5://alice:hunt%FFer2@proxy.corp")],
            "Invalid HTTPS_PROXY: Proxy url socks5://proxy.corp has a password that is not \
             UTF-8",
        ),
        (
            &[
                ("all_proxy", "sock5://proxy.corp"),
                ("ALL_PROXY", "socks5://proxy.corp"),
            ],
            "Invalid all_proxy: Unsupported proxy scheme `sock5` in sock5://proxy.corp",
        ),
    ];

    for (env, expected) in cases {
        let (seen, _, err) = system(imap(), Vec::new(), env.to_vec());
        let err = err.unwrap();

        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(err, format!("Network request failed: {expected}"));
        assert!(!err.contains("hunter2"), "{err}");
        assert!(!err.contains("alice"), "{err}");
    }
}

/// An empty variable is unset: the next one is read.
#[test]
fn an_empty_proxy_variable_reads_as_unset() {
    let env = vec![("all_proxy", ""), ("https_proxy", "http://proxy.test:3128")];
    let (seen, _, err) = system(imap(), vec![HTTP_GRANTED], env);
    assert_eq!(err, None);
    assert_eq!(seen[0], "open proxy.test:3128");

    let env = vec![("all_proxy", ""), ("ALL_PROXY", "socks5://socks.test")];
    let reads = vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED];
    let (seen, _, err) = system(imap(), reads, env);
    assert_eq!(err, None);
    assert_eq!(seen[0], "open socks.test:1080");

    let env = vec![("all_proxy", ""), ("HTTPS_PROXY", "")];
    let (seen, asked, err) = system(imap(), Vec::new(), env);
    assert_eq!(err, None);
    assert_eq!(seen, ["open imap.example.org:143"]);
    assert_eq!(asked.len(), 6);
}

/// Once a variable names a proxy, the ones after it are never read.
#[test]
fn only_the_first_proxy_variable_set_is_read() {
    let env = vec![
        ("all_proxy", "socks5://socks.test"),
        ("https_proxy", "htp://alice:hunter2@proxy.corp:3128"),
    ];
    let reads = vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED];
    let (seen, asked, err) = system(imap(), reads, env);

    assert_eq!(err, None);
    assert_eq!(seen[0], "open socks.test:1080");
    assert_eq!(asked, ["no_proxy", "NO_PROXY", "all_proxy"]);
}

/// Loopback is `localhost`, names under it, `127.0.0.1` and `::1`, as
/// spelled: they read no variable. The rest of 127/8 goes through the
/// proxy.
#[test]
fn loopback_is_the_names_and_two_literals() {
    for host in ["localhost", "dev.localhost", "127.0.0.1", "::1", "[::1]"] {
        let endpoint = NetEndpoint::Tcp {
            host: String::from(host),
            port: 143,
        };
        let env = vec![("all_proxy", "socks5://socks.test")];
        let (seen, asked, err) = system(endpoint, Vec::new(), env);

        assert_eq!(err, None);
        assert_eq!(seen, [format!("open {host}:143")]);
        assert!(asked.is_empty(), "{host}: {asked:?}");
    }

    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.1.2.3"),
        port: 143,
    };
    let env = vec![("all_proxy", "socks5://socks.test")];
    let reads = vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED];
    let (seen, _, err) = system(endpoint, reads, env);

    assert_eq!(err, None);
    assert_eq!(seen[0], "open socks.test:1080");
}

#[test]
fn a_unix_socket_never_goes_through_the_proxy() {
    let script = Script {
        net: view(socks5(None)),
        reads: Vec::new(),
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let endpoint = NetEndpoint::Unix(String::from("/run/imap.sock"));
    app.run(|io| connect(io, endpoint)).unwrap();

    assert_eq!(app.modules.net.seen, ["open unix /run/imap.sock"]);
}

#[test]
fn a_profile_the_view_lacks_fails_before_anything_is_asked() {
    let script = Script {
        net: view(NetProxy::System),
        reads: Vec::new(),
        env: Vec::new(),
    };
    let mut app = App::new(&script);

    let err = app.run(|io| io.connect(imap(), NetProfile(7))).unwrap_err();

    assert!(app.modules.net.seen.is_empty());
    assert!(app.modules.env.asked.is_empty());
    assert_eq!(
        chain(&err),
        "Network request failed: Unknown network profile 7"
    );
}

/// The decision coroutine run by hand over the same catalogue, as a net
/// module of another runtime would.
#[test]
fn the_decision_runs_under_any_vocabulary_holding_its_requests() {
    let script = Script {
        net: view(NetProxy::None),
        reads: Vec::new(),
        env: Vec::new(),
    };
    let mut app = App::new(&script);
    let to = NetConnectTo {
        endpoint: imap(),
        profile: NetProfile::default(),
    };

    let handle = app.run(|io| net_connect(io, &script.net, to)).unwrap();

    assert_eq!(handle, Handle(1));
    assert_eq!(app.modules.net.seen, ["open imap.example.org:143"]);
}
