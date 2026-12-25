//! # Live proxy
//!
//! The net module through real SOCKS5 and HTTP `CONNECT` proxies, spawned in
//! Docker by tests/proxy.sh: each test reads the banner of a target only
//! the proxy can resolve. The catalogue names the real env module; the two
//! system-proxy tests answer the environment from the configuration until
//! the owner rules how they set the process's (question Q4 of the
//! two-level-tests change).
//!
//! ```sh
//! ./tests/proxy.sh up
//! cargo test --test proxy -- --ignored
//! ./tests/proxy.sh down
//! ```

use std::{collections::BTreeMap, error::Error, sync::Arc, time::Duration};

mod env_std;

use io_free::{app, io::Io, run::Run};
use io_http::rfc9112::connect::Http11ConnectError;
use io_net::{
    NetAsk, NetError, NetIo,
    connect::{NetEndpoint, NetProfile},
};
use io_net_std::{
    proxy::{NetProxy, NetProxyCredentials, NetProxyError, NetProxyServer},
    view::{NetProfileView, NetView},
};
use io_socks::rfc1928::connect::Socks5ConnectError;
use secrecy::SecretString;

/// An env module answering from the configuration.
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

app! {
    net: io_net_std;
    env: env_std;
}

/// The catalogue of the system-proxy tests, its environment answered from
/// the configuration.
mod system {
    use io_free::app;

    app! {
        net: io_net_std;
        env: crate::env_map;
    }
}

const PROXY_HOST: &str = "127.0.0.1";
const PROXY_PORT: u16 = 11080;
const PROXY_AUTH_PORT: u16 = 11081;
const HTTP_PORT: u16 = 13128;
const HTTP_AUTH_PORT: u16 = 13129;
const BANNER: &str = "io-net-std-tunnel-ok";

/// The application's configuration.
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

/// A configuration whose profile 0 goes through `proxy`, with an empty
/// environment, its reads bounded so a broken tunnel fails.
fn config(proxy: NetProxy, env: &[(&'static str, &str)]) -> Config {
    let mut net = NetView {
        read_timeout: Some(Duration::from_secs(10)),
        connect_timeout: Some(Duration::from_secs(10)),
        ..NetView::default()
    };

    let profile = NetProfileView {
        proxy,
        ..Default::default()
    };

    net.profiles.insert(NetProfile::default(), profile);

    let env = env.iter().map(|(key, value)| (*key, value.to_string()));

    Config {
        net: Arc::new(net),
        env: env.collect(),
    }
}

fn socks5(port: u16, credentials: Option<(&str, &str)>) -> NetProxy {
    let credentials = credentials.map(|(user, pass)| NetProxyCredentials {
        user: user.into(),
        pass: SecretString::from(pass),
    });

    NetProxy::Socks5(NetProxyServer {
        host: PROXY_HOST.into(),
        port,
        credentials,
    })
}

fn http(port: u16, credentials: Option<(&str, &str)>) -> NetProxy {
    let credentials = credentials.map(|(user, pass)| NetProxyCredentials {
        user: user.into(),
        pass: SecretString::from(pass),
    });

    NetProxy::Http(NetProxyServer {
        host: PROXY_HOST.into(),
        port,
        credentials,
    })
}

/// Connects to the echo target and reads its banner.
async fn banner<V: NetIo>(io: Io<V>) -> Result<String, NetError> {
    let endpoint = NetEndpoint::Tcp {
        host: "echo".into(),
        port: 7,
    };

    let handle = io.connect(endpoint, NetProfile::default()).await?;

    let banner = io
        .read_until(handle, |mut view| {
            let end = view.data().iter().position(|byte| *byte == b'\n')?;
            let line = String::from_utf8_lossy(&view.data()[..end]).into_owned();
            view.consume(end + 1);
            Some(line)
        })
        .await?;

    io.close(handle).await?;
    Ok(banner)
}

#[test]
#[ignore = "needs tests/proxy.sh"]
fn tunnels_without_authentication() {
    let config = config(socks5(PROXY_PORT, None), &[]);
    let banner = App::new(&config).run(banner).unwrap();
    assert_eq!(banner, BANNER);
}

#[test]
#[ignore = "needs tests/proxy.sh"]
fn tunnels_with_credentials() {
    let config = config(socks5(PROXY_AUTH_PORT, Some(("test", "secret"))), &[]);
    let banner = App::new(&config).run(banner).unwrap();
    assert_eq!(banner, BANNER);
}

/// Some proxies reject the sub-negotiation (`AuthRejected`), others, such
/// as 3proxy, deny the request (`Reply(_)`): both fail the connect.
#[test]
#[ignore = "needs tests/proxy.sh"]
fn wrong_credentials_are_rejected() {
    let config = config(socks5(PROXY_AUTH_PORT, Some(("test", "wrong"))), &[]);
    let err = App::new(&config).run(banner).unwrap_err();

    let source = err
        .source()
        .and_then(|err| err.downcast_ref::<NetProxyError>());
    let Some(NetProxyError::Socks5Handshake { source, .. }) = source else {
        panic!("expected a handshake error, got {err:?}");
    };

    let refused = matches!(
        source.downcast_ref::<Socks5ConnectError>(),
        Some(Socks5ConnectError::AuthRejected | Socks5ConnectError::Reply(_))
    );

    assert!(refused, "{source:?}");
}

#[test]
#[ignore = "needs tests/proxy.sh"]
fn the_system_proxy_carries_its_credentials() {
    let url = format!("socks5h://test:secret@{PROXY_HOST}:{PROXY_AUTH_PORT}");
    let config = config(NetProxy::System, &[("all_proxy", &url)]);
    let banner = system::App::new(&config).run(banner).unwrap();
    assert_eq!(banner, BANNER);
}

#[test]
#[ignore = "needs tests/proxy.sh"]
fn http_tunnels_without_authentication() {
    let config = config(http(HTTP_PORT, None), &[]);
    let banner = App::new(&config).run(banner).unwrap();
    assert_eq!(banner, BANNER);
}

#[test]
#[ignore = "needs tests/proxy.sh"]
fn http_tunnels_with_credentials() {
    let config = config(http(HTTP_AUTH_PORT, Some(("test", "secret"))), &[]);
    let banner = App::new(&config).run(banner).unwrap();
    assert_eq!(banner, BANNER);
}

/// The proxy answers 407 to credentials it refuses: the tunnel fails with
/// that status.
#[test]
#[ignore = "needs tests/proxy.sh"]
fn wrong_http_credentials_are_rejected() {
    let config = config(http(HTTP_AUTH_PORT, Some(("test", "wrong"))), &[]);
    let err = App::new(&config).run(banner).unwrap_err();

    let source = err
        .source()
        .and_then(|err| err.downcast_ref::<NetProxyError>());
    let Some(NetProxyError::HttpHandshake { source, .. }) = source else {
        panic!("expected a handshake error, got {err:?}");
    };

    assert!(
        matches!(
            source.downcast_ref::<Http11ConnectError>(),
            Some(Http11ConnectError::Refused(407))
        ),
        "{source:?}"
    );
}

#[test]
#[ignore = "needs tests/proxy.sh"]
fn the_system_http_proxy_carries_its_credentials() {
    let url = format!("http://test:secret@{PROXY_HOST}:{HTTP_AUTH_PORT}");
    let config = config(NetProxy::System, &[("ALL_PROXY", &url)]);
    let banner = system::App::new(&config).run(banner).unwrap();
    assert_eq!(banner, BANNER);
}
