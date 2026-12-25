//! # Connect
//!
//! [`net_connect`], the coroutine answering a library's `NetConnect` as the
//! [`NetView`] says: it decides the route, then asks a plain host to open
//! the streams. Runtime-free, so every net module runs it as its front.

use std::{error::Error, fmt, io, sync::Arc};

use io_env::{EnvAsk, EnvGet, EnvGetError};
use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_http::{
    rfc7617::basic::HttpAuthBasic,
    rfc9112::connect::{Http11ConnectError, http11_connect},
};
use io_net::{
    NetAsk, NetError, NetOpenIo,
    connect::{NetConnectTo, NetEndpoint, NetProfile},
};
use io_socks::{
    rfc1928::{
        address::Socks5Address,
        connect::{Socks5ConnectError, socks5_connect},
    },
    rfc1929::Socks5Credentials,
};
use log::{debug, trace};

use crate::{
    proxy::{NetProxy, NetProxyError, NetProxyServer, host_unbracketed, net_proxy_bypass},
    view::NetView,
};

/// The variables naming the system's proxy, read in turn until one is set,
/// for every target.
const NET_PROXY_VARS: [&str; 4] = ["all_proxy", "ALL_PROXY", "https_proxy", "HTTPS_PROXY"];

/// The variables naming the hosts the system's proxy is bypassed for.
const NET_NO_PROXY_VARS: [&str; 2] = ["no_proxy", "NO_PROXY"];

/// Why a connection could not be opened, naming what was to be reached.
///
/// Shown in the words of pimalaya-stream 0.4, its cause as its source. It
/// holds no credentials.
#[derive(Clone, Debug)]
pub struct NetConnectError {
    /// What the connection was opened to.
    pub peer: NetConnectPeer,
    /// The host, an IPv6 literal without its brackets.
    pub host: String,
    /// The port.
    pub port: u16,
    /// Why.
    pub source: Arc<dyn Error + Send + Sync>,
}

/// What a connection is opened to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetConnectPeer {
    /// The endpoint itself.
    Target,
    /// A SOCKS5 proxy.
    Socks5Proxy,
    /// An HTTP `CONNECT` proxy.
    HttpProxy,
}

impl NetConnectError {
    /// The answer of a host that could not connect to `host:port`.
    ///
    /// The source of the answer is an [`io::Error`] of the kind of `err`,
    /// holding this error.
    pub fn target(host: &str, port: u16, err: io::Error) -> NetError {
        let kind = err.kind();

        let err = Self {
            peer: NetConnectPeer::Target,
            host: host_unbracketed(host).to_owned(),
            port,
            source: Arc::new(err),
        };

        NetError::failed(io::Error::new(kind, err))
    }

    /// The answer `err` to opening the proxy `server`, naming the proxy in
    /// place of the target a host named, its kind kept.
    ///
    /// A timeout and an interruption stay as they came.
    fn proxy(peer: NetConnectPeer, server: &NetProxyServer, err: NetError) -> NetError {
        let NetError::Failed(err) = err else {
            return err;
        };

        let io = err.downcast_ref::<io::Error>();
        let kind = io.map(io::Error::kind);
        let named = io.and_then(io::Error::get_ref);
        let named = named.and_then(|err| err.downcast_ref::<Self>());
        let source = named.map(|named| named.source.clone());

        let err = Self {
            peer,
            host: host_unbracketed(&server.host).to_owned(),
            port: server.port,
            source: source.unwrap_or(err),
        };

        match kind {
            Some(kind) => NetError::failed(io::Error::new(kind, err)),
            None => NetError::failed(err),
        }
    }
}

impl fmt::Display for NetConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { host, port, .. } = self;

        match self.peer {
            NetConnectPeer::Target => write!(f, "connect {host}:{port}"),
            NetConnectPeer::Socks5Proxy => write!(f, "connect socks5 proxy {host}:{port}"),
            NetConnectPeer::HttpProxy => write!(f, "connect http proxy {host}:{port}"),
        }
    }
}

impl Error for NetConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.source)
    }
}

/// Opens a connection to `to` as `view` says, its handle positioned at the
/// target's first byte.
///
/// A Unix-domain endpoint and a profile without proxy open the endpoint
/// itself. Through a SOCKS5 or an HTTP `CONNECT` proxy, it opens the proxy,
/// runs the handshake, then upgrades an implicit TLS endpoint to TLS with
/// its ALPN, verified against the target's name; any failure closes the
/// proxy's stream. A proxy that cannot be reached is named as such
/// ([`NetConnectError`]). A profile the view lacks fails before anything is
/// asked.
///
/// Bounded by [`NetOpenIo`], never by `NetConnect`: the coroutine fronting
/// a connect cannot ask one.
pub async fn net_connect<V>(io: Io<V>, view: &NetView, to: NetConnectTo) -> Result<Handle, NetError>
where
    V: NetOpenIo + Yields<EnvGet>,
{
    let Some(profile) = view.profiles.get(&to.profile) else {
        return Err(unknown_profile(to.profile));
    };

    let (host, port) = match &to.endpoint {
        NetEndpoint::Tcp { host, port } | NetEndpoint::Tls { host, port, .. } => (host, *port),
        NetEndpoint::Unix(_) => return io.open(to.endpoint, to.profile).await,
    };

    let system;
    let (proxy, source) = match &profile.proxy {
        NetProxy::System => {
            let system_proxy = net_proxy_system(io, host).await;
            let (proxy, source) = system_proxy.map_err(NetError::failed)?;
            system = proxy;
            (&system, source)
        }
        proxy => (proxy, "config"),
    };

    match proxy {
        NetProxy::None | NetProxy::System => {
            debug!("connect directly (source: {source})");
            trace!("host: {host}");
            trace!("port: {port}");

            io.open(to.endpoint, to.profile).await
        }
        NetProxy::Socks5(server) => net_connect_socks5(io, server, to, source).await,
        NetProxy::Http(server) => net_connect_http(io, server, to, source).await,
    }
}

/// Opens `to` through the SOCKS5 proxy `server`.
async fn net_connect_socks5<V>(
    io: Io<V>,
    server: &NetProxyServer,
    to: NetConnectTo,
    source: &str,
) -> Result<Handle, NetError>
where
    V: NetOpenIo,
{
    let (host, port, alpn) = match to.endpoint {
        NetEndpoint::Tcp { host, port } => (host, port, None),
        NetEndpoint::Tls { host, port, alpn } => (host, port, Some(alpn)),
        endpoint @ NetEndpoint::Unix(_) => return io.open(endpoint, to.profile).await,
    };

    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let target = Socks5Address::new(literal.unwrap_or(&host), port);
    let target =
        target.map_err(|err| NetError::failed(NetProxyError::Socks5Target(Arc::new(err))))?;

    let credentials = match &server.credentials {
        None => None,
        Some(credentials) => {
            let credentials = Socks5Credentials::new(&credentials.user, credentials.pass.clone());
            let err = |err| NetError::failed(NetProxyError::Socks5Credentials(Arc::new(err)));
            Some(credentials.map_err(err)?)
        }
    };

    debug!("connect through socks5 proxy (source: {source})");
    trace!("proxy host: {}", server.host);
    trace!("proxy port: {}", server.port);
    trace!("host: {host}");
    trace!("port: {port}");

    let proxy = NetEndpoint::Tcp {
        host: server.host.clone(),
        port: server.port,
    };

    let handle = io.open(proxy, to.profile).await;
    let handle =
        handle.map_err(|err| NetConnectError::proxy(NetConnectPeer::Socks5Proxy, server, err))?;
    let tunnel = socks5_connect(io, handle, &target, credentials.as_ref()).await;

    if let Err(err) = tunnel {
        let _ = io.close(handle).await;

        return Err(match err {
            Socks5ConnectError::Net(err @ (NetError::TimedOut | NetError::Interrupted)) => err,
            source => {
                let host = host_unbracketed(&host).to_owned();
                let source = Arc::new(source);
                NetError::failed(NetProxyError::Socks5Handshake { host, port, source })
            }
        });
    }

    net_tunnel_secure(io, handle, host, alpn).await
}

/// Opens `to` through the HTTP `CONNECT` proxy `server`.
async fn net_connect_http<V>(
    io: Io<V>,
    server: &NetProxyServer,
    to: NetConnectTo,
    source: &str,
) -> Result<Handle, NetError>
where
    V: NetOpenIo,
{
    let (host, port, alpn) = match to.endpoint {
        NetEndpoint::Tcp { host, port } => (host, port, None),
        NetEndpoint::Tls { host, port, alpn } => (host, port, Some(alpn)),
        endpoint @ NetEndpoint::Unix(_) => return io.open(endpoint, to.profile).await,
    };

    let credentials = match &server.credentials {
        None => None,
        Some(credentials) => {
            let credentials = HttpAuthBasic::new(&credentials.user, credentials.pass.clone());
            let err = |err| NetError::failed(NetProxyError::HttpCredentials(Arc::new(err)));
            Some(credentials.map_err(err)?)
        }
    };

    debug!("connect through http proxy (source: {source})");
    trace!("proxy host: {}", server.host);
    trace!("proxy port: {}", server.port);
    trace!("host: {host}");
    trace!("port: {port}");

    let proxy = NetEndpoint::Tcp {
        host: server.host.clone(),
        port: server.port,
    };

    let handle = io.open(proxy, to.profile).await;
    let handle =
        handle.map_err(|err| NetConnectError::proxy(NetConnectPeer::HttpProxy, server, err))?;
    let tunnel = http11_connect(io, handle, &host, port, credentials.as_ref()).await;

    if let Err(err) = tunnel {
        let _ = io.close(handle).await;

        return Err(match err {
            Http11ConnectError::Net(err @ (NetError::TimedOut | NetError::Interrupted)) => err,
            source => {
                let host = host_unbracketed(&host).to_owned();
                let source = Arc::new(source);
                NetError::failed(NetProxyError::HttpHandshake { host, port, source })
            }
        });
    }

    net_tunnel_secure(io, handle, host, alpn).await
}

/// Upgrades the tunnel `handle` to TLS for an implicit TLS target, verified
/// against `host` and offering `alpn`, closing it when the upgrade fails.
async fn net_tunnel_secure<V>(
    io: Io<V>,
    handle: Handle,
    host: String,
    alpn: Option<Vec<String>>,
) -> Result<Handle, NetError>
where
    V: NetOpenIo,
{
    if let Some(alpn) = alpn
        && let Err(err) = io.tls_upgrade(handle, host, alpn).await
    {
        let _ = io.close(handle).await;
        return Err(err);
    }

    Ok(handle)
}

/// The proxy the environment names for `host`, with the label of where it
/// was read for the logs: direct when bypassed (see [`net_proxy_bypass`]),
/// labelled `no_proxy`; else the first set of [`NET_PROXY_VARS`], labelled
/// by its name; else direct, labelled `direct`.
///
/// An empty value is unset. The first variable set is the only one read: a
/// value that is not a proxy URL, or not valid Unicode, fails naming the
/// variable, so a typo never bypasses the proxy asked for.
async fn net_proxy_system<V>(
    io: Io<V>,
    host: &str,
) -> Result<(NetProxy, &'static str), NetProxyError>
where
    V: Yields<EnvGet>,
{
    if net_proxy_bypass(host, None) {
        return Ok((NetProxy::None, "no_proxy"));
    }

    let mut no_proxy = None;

    for name in NET_NO_PROXY_VARS {
        if let Ok(Some(value)) = io.env_get(name.into()).await
            && !value.is_empty()
        {
            no_proxy = Some(value);
            break;
        }
    }

    if net_proxy_bypass(host, no_proxy.as_deref()) {
        return Ok((NetProxy::None, "no_proxy"));
    }

    for name in NET_PROXY_VARS {
        let raw = match io.env_get(name.into()).await {
            Ok(Some(raw)) if !raw.is_empty() => Ok(raw),
            Ok(_) => continue,
            Err(EnvGetError::NotUnicode) => Err(NetProxyError::NotUtf8),
        };

        let proxy = raw.and_then(|raw| NetProxy::from_url(&raw));

        let proxy = proxy.map_err(|err| NetProxyError::Var {
            name,
            source: Box::new(err),
        })?;

        return Ok((proxy, name));
    }

    Ok((NetProxy::None, "direct"))
}

/// The error of a connection naming a profile the view lacks.
fn unknown_profile(profile: NetProfile) -> NetError {
    let err = format!("Unknown network profile {}", profile.0);
    NetError::failed(io::Error::new(io::ErrorKind::NotFound, err))
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, error::Error, future::Future, pin::pin};

    use io_env::{EnvGet, EnvGetError};
    use io_free::{
        buffer::{Handle, ReadBuffers},
        io::Io,
        pump::{Answer, Pump, PumpState},
        vocab,
        vocab::Yields,
    };
    use io_net::{
        NetAnswer, NetAsk, NetClose, NetError, NetWrite, NetYield,
        connect::{NetConnectTo, NetEndpoint, NetOpen, NetProfile},
        net_group,
        tls::NetTlsUpgrade,
    };
    use secrecy::SecretString;

    use crate::{
        connect::{NetConnectError, NetConnectPeer, net_connect},
        proxy::{NetProxy, NetProxyCredentials, NetProxyError, NetProxyServer},
        view::{NetProfileView, NetView},
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group net_group),
            Env(EnvGet),
        }
    }

    /// The value of a variable answered as set to a value that is not valid
    /// Unicode: no real value holds a NUL.
    const NOT_UNICODE: &str = "\0";

    /// The SOCKS5 server picking no authentication.
    const SOCKS5_NO_AUTH: &[u8] = &[5, 0];

    /// The SOCKS5 server picking username and password.
    const SOCKS5_USER_PASS: &[u8] = &[5, 2];

    /// The SOCKS5 server accepting the credentials.
    const SOCKS5_AUTH_OK: &[u8] = &[1, 0];

    /// The SOCKS5 server granting the tunnel, bound to 0.0.0.0:0.
    const SOCKS5_GRANTED: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    /// The HTTP proxy granting the tunnel.
    const HTTP_GRANTED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

    /// What the test answers each request with, and what it was asked:
    /// the bytes of each read in turn, the environment's variables.
    struct Answers {
        reads: VecDeque<&'static [u8]>,
        env: Vec<(&'static str, &'static str)>,
        next: u32,
        seen: Vec<String>,
        written: Vec<Vec<u8>>,
        asked: Vec<String>,
    }

    impl Answers {
        fn new(reads: Vec<&'static [u8]>, env: Vec<(&'static str, &'static str)>) -> Self {
            Self {
                reads: reads.into(),
                env,
                next: 0,
                seen: Vec::new(),
                written: Vec::new(),
                asked: Vec::new(),
            }
        }

        /// Runs `coroutine` to its end, answering each of its requests.
        fn drive<T>(&mut self, coroutine: impl Future<Output = T>) -> T {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Hand, _, _>::new(coroutine, ReadBuffers::new(1024, 1024));

            loop {
                match pump.resume() {
                    PumpState::Yielded { request, answer } => self.answer(request, answer),
                    PumpState::Complete(output) => break output,
                }
            }
        }

        fn answer(&mut self, ask: HandYield, mut answer: Answer<'_, Hand, ReadBuffers>) {
            let ask = match ask {
                HandYield::Net(ask) => ask,
                HandYield::Env(name) => {
                    let value = self.env.iter().find(|(key, _)| *key == name);

                    let value = match value {
                        Some((_, value)) if *value == NOT_UNICODE => Err(EnvGetError::NotUnicode),
                        value => Ok(value.map(|(_, value)| String::from(*value))),
                    };

                    self.asked.push(name);
                    return answer.reply(<Hand as Yields<EnvGet>>::reply(value));
                }
            };

            match ask {
                NetYield::Open(to) => {
                    self.next += 1;
                    self.seen.push(format!("open {}", name(&to.endpoint)));
                    answer.reply(<Hand as Yields<NetOpen>>::reply(Ok(Handle(self.next))));
                }
                NetYield::Write(params) => {
                    self.seen.push(format!("write {}", params.handle.0));
                    self.written.push(params.bytes);
                    answer.reply(<Hand as Yields<NetWrite>>::reply(Ok(())));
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
                    answer.reply(<Hand as Yields<NetTlsUpgrade>>::reply(Ok(())));
                }
                NetYield::Close(handle) => {
                    self.seen.push(format!("close {}", handle.0));
                    answer.reply(<Hand as Yields<NetClose>>::reply(Ok(())));
                }
                _ => panic!("a request no connect asks"),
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

    fn alice() -> NetProxyCredentials {
        NetProxyCredentials {
            user: String::from("alice"),
            pass: SecretString::from("secret"),
        }
    }

    fn imap() -> NetEndpoint {
        NetEndpoint::Tcp {
            host: String::from("imap.example.org"),
            port: 143,
        }
    }

    /// An IMAP target over implicit TLS.
    fn imaps() -> NetEndpoint {
        NetEndpoint::Tls {
            host: String::from("imap.example.org"),
            port: 993,
            alpn: vec![String::from("imap")],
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

    /// The connection to `endpoint` under profile 0.
    fn to(endpoint: NetEndpoint) -> NetConnectTo {
        NetConnectTo {
            endpoint,
            profile: NetProfile::default(),
        }
    }

    /// Connects to `endpoint` as `view` says, answered by `answers`.
    fn connect(
        answers: &mut Answers,
        view: &NetView,
        endpoint: NetEndpoint,
    ) -> Result<Handle, NetError> {
        answers.drive(net_connect(Io::<Hand>::new(), view, to(endpoint)))
    }

    /// Connects to `endpoint`, then reads what the target sent first.
    async fn greeting(
        io: Io<Hand>,
        view: &NetView,
        endpoint: NetEndpoint,
    ) -> Result<Vec<u8>, NetError> {
        let handle = net_connect(io, view, to(endpoint)).await?;

        io.read_until(handle, |mut view| {
            let line = view.data().to_vec();
            view.consume(line.len());
            Some(line)
        })
        .await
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

    /// The connect of `endpoint` under the system's proxy and `env`: what
    /// was opened, the variables asked, and the error if it failed.
    fn system(
        endpoint: NetEndpoint,
        reads: Vec<&'static [u8]>,
        env: Vec<(&'static str, &'static str)>,
    ) -> (Vec<String>, Vec<String>, Option<String>) {
        let mut answers = Answers::new(reads, env);
        let connected = connect(&mut answers, &view(NetProxy::System), endpoint);
        let err = connected.err().map(|err| chain(&err));
        (answers.seen, answers.asked, err)
    }

    /// A host naming no address, as one of another runtime may, still has
    /// its failure to reach a proxy named, its error the cause.
    #[test]
    fn a_proxy_is_named_whatever_the_host_answers() {
        let NetProxy::Http(server) = http(Some(alice())) else {
            unreachable!()
        };

        let err = NetConnectError::proxy(
            NetConnectPeer::HttpProxy,
            &server,
            NetError::failed(EnvGetError::NotUnicode),
        );

        assert_eq!(
            chain(&err),
            format!(
                "Network request failed: connect http proxy proxy.test:3128: {}",
                EnvGetError::NotUnicode,
            ),
        );
    }

    /// A deadline passing and an interruption reach the caller as they came.
    #[test]
    fn a_proxy_timing_out_stays_a_timeout() {
        let NetProxy::Socks5(server) = socks5(None) else {
            unreachable!()
        };

        let peer = NetConnectPeer::Socks5Proxy;
        let timed_out = NetConnectError::proxy(peer, &server, NetError::TimedOut);
        assert!(matches!(timed_out, NetError::TimedOut));

        let interrupted = NetConnectError::proxy(peer, &server, NetError::Interrupted);
        assert!(matches!(interrupted, NetError::Interrupted));
    }

    #[test]
    fn without_proxy_the_endpoint_itself_is_opened() {
        let env = vec![("ALL_PROXY", "socks5://proxy.test")];
        let mut answers = Answers::new(Vec::new(), env);

        connect(&mut answers, &view(NetProxy::None), imap()).unwrap();

        assert_eq!(answers.seen, ["open imap.example.org:143"]);
        assert!(answers.asked.is_empty());
    }

    /// The proxy is opened, asked the target by name, and the target's
    /// first bytes, come with the proxy's reply, reach the session.
    #[test]
    fn a_socks5_proxy_tunnels_to_the_target() {
        let reads = vec![SOCKS5_NO_AUTH, b"\x05\x00\x00\x01\0\0\0\0\0\0* OK\r\n"];
        let mut answers = Answers::new(reads, Vec::new());
        let view = view(socks5(None));

        let greeting = answers.drive(greeting(Io::new(), &view, imap()));

        assert_eq!(greeting.unwrap(), b"* OK\r\n");
        assert_eq!(
            answers.seen,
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
        assert_eq!(answers.written, [vec![5, 1, 0], request]);
    }

    #[test]
    fn a_socks5_proxy_asking_credentials_gets_them() {
        let reads = vec![SOCKS5_USER_PASS, SOCKS5_AUTH_OK, SOCKS5_GRANTED];
        let mut answers = Answers::new(reads, Vec::new());

        connect(&mut answers, &view(socks5(Some(alice()))), imap()).unwrap();

        assert_eq!(answers.written[0], [5, 2, 0, 2]);
        assert_eq!(answers.written[1], b"\x01\x05alice\x06secret");
    }

    /// The tunnel ends at the target's TLS, verified against its name and
    /// offering its ALPN, on the stream opened to the proxy.
    #[test]
    fn an_implicit_tls_endpoint_is_upgraded_past_the_tunnel() {
        let reads = vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED];
        let mut answers = Answers::new(reads, Vec::new());

        connect(&mut answers, &view(socks5(None)), imaps()).unwrap();

        assert_eq!(
            answers.seen.last().unwrap(),
            "upgrade 1 imap.example.org [\"imap\"]",
        );
        assert_eq!(answers.seen[0], "open proxy.test:1080");
    }

    /// A refused handshake closes the stream to the proxy and fails the
    /// connect, naming the target.
    #[test]
    fn a_failed_handshake_closes_the_proxy_stream() {
        let mut answers = Answers::new(vec![&[5, 0xff]], Vec::new());

        let err = connect(&mut answers, &view(socks5(None)), imap()).unwrap_err();

        assert_eq!(answers.seen.last().unwrap(), "close 1");
        assert_eq!(
            chain(&err),
            "Network request failed: socks5 handshake to imap.example.org:143: \
             SOCKS5 connect failed: proxy rejected all offered authentication methods",
        );
    }

    #[test]
    fn the_system_proxy_is_read_through_env_get() {
        let reads = vec![SOCKS5_NO_AUTH, SOCKS5_GRANTED];
        let env = vec![("ALL_PROXY", "socks5h://proxy.test:1080")];
        let mut answers = Answers::new(reads, env);

        connect(&mut answers, &view(NetProxy::System), imap()).unwrap();

        assert_eq!(answers.seen[0], "open proxy.test:1080");
        assert_eq!(
            answers.asked,
            ["no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"],
        );
    }

    #[test]
    fn no_proxy_sends_its_hosts_direct_before_any_proxy_is_read() {
        let env = vec![
            ("NO_PROXY", "localdomain, example.org"),
            ("all_proxy", "socks5://proxy.test"),
        ];
        let mut answers = Answers::new(Vec::new(), env);

        connect(&mut answers, &view(NetProxy::System), imap()).unwrap();

        assert_eq!(answers.seen, ["open imap.example.org:143"]);
        assert_eq!(answers.asked, ["no_proxy", "NO_PROXY"]);
    }

    /// The proxy is opened, asked the tunnel in authority form, and the
    /// target's first bytes, come with the proxy's answer, reach the
    /// session.
    #[test]
    fn an_http_proxy_tunnels_to_the_target() {
        let reads: Vec<&[u8]> = vec![b"HTTP/1.1 200 Connection established\r\n\r\n* OK\r\n"];
        let mut answers = Answers::new(reads, Vec::new());
        let view = view(http(None));

        let greeting = answers.drive(greeting(Io::new(), &view, imap()));

        assert_eq!(greeting.unwrap(), b"* OK\r\n");
        assert_eq!(answers.seen, ["open proxy.test:3128", "write 1", "read 1"]);
        assert_eq!(
            answers.written,
            [b"CONNECT imap.example.org:143 HTTP/1.1\r\nHost: imap.example.org:143\r\n\r\n"],
        );
    }

    #[test]
    fn an_http_proxy_gets_its_credentials_as_basic() {
        let mut answers = Answers::new(vec![HTTP_GRANTED], Vec::new());

        connect(&mut answers, &view(http(Some(alice()))), imap()).unwrap();

        let request = String::from_utf8(answers.written[0].clone()).unwrap();
        assert!(
            request.contains("\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"),
            "{request}",
        );
    }

    /// The tunnel ends at the target's TLS, verified against its name and
    /// offering its ALPN, on the stream opened to the proxy.
    #[test]
    fn an_implicit_tls_endpoint_is_upgraded_past_the_http_tunnel() {
        let mut answers = Answers::new(vec![HTTP_GRANTED], Vec::new());

        connect(&mut answers, &view(http(None)), imaps()).unwrap();

        assert_eq!(
            answers.seen,
            [
                "open proxy.test:3128",
                "write 1",
                "read 1",
                "upgrade 1 imap.example.org [\"imap\"]",
            ],
        );
    }

    /// A tunnel refused closes the stream to the proxy and fails the
    /// connect, naming the target and the status.
    #[test]
    fn a_refused_http_tunnel_closes_the_proxy_stream() {
        let refused: &[u8] =
            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
        let mut answers = Answers::new(vec![refused], Vec::new());

        let err = connect(&mut answers, &view(http(None)), imap()).unwrap_err();

        assert_eq!(answers.seen.last().unwrap(), "close 1");
        assert_eq!(
            chain(&err),
            "Network request failed: http connect to imap.example.org:143: \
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
        let mut answers = Answers::new(Vec::new(), Vec::new());

        let err = connect(&mut answers, &view(http(Some(credentials))), imap()).unwrap_err();

        assert!(answers.seen.is_empty());
        let source = err.source().unwrap().downcast_ref::<NetProxyError>();
        assert!(matches!(source, Some(NetProxyError::HttpCredentials(_))));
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

    /// The first variable set is the only one read: a malformed one fails
    /// the connect, naming the variable as spelled, never going direct nor
    /// through the next one, and showing no credentials.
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
                "Invalid https_proxy: Proxy url http://proxy.corp has a username that is not \
                 UTF-8",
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
        let mut answers = Answers::new(Vec::new(), Vec::new());

        let endpoint = NetEndpoint::Unix(String::from("/run/imap.sock"));
        connect(&mut answers, &view(socks5(None)), endpoint).unwrap();

        assert_eq!(answers.seen, ["open unix /run/imap.sock"]);
    }

    #[test]
    fn a_profile_the_view_lacks_fails_before_anything_is_asked() {
        let mut answers = Answers::new(Vec::new(), Vec::new());
        let view = view(NetProxy::System);
        let to = NetConnectTo {
            endpoint: imap(),
            profile: NetProfile(7),
        };

        let err = answers
            .drive(net_connect(Io::<Hand>::new(), &view, to))
            .unwrap_err();

        assert!(answers.seen.is_empty());
        assert!(answers.asked.is_empty());
        assert_eq!(
            chain(&err),
            "Network request failed: Unknown network profile 7"
        );
    }
}
