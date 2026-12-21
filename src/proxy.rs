//! # Proxy
//!
//! How a profile's connections reach their endpoint: directly, through a
//! SOCKS5 or an HTTP `CONNECT` tunnel, or as the environment says
//! ([`NetProxy`]). A proxy is parsed from a URL ([`NetProxy::from_url`]);
//! [`net_proxy_bypass`] tells the targets the environment sends direct.
//! The decision itself is a coroutine, in [`crate::connect`].
//!
//! A proxy URL shows only its scheme, host and port: its credentials never
//! reach an error or a log.

use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv6Addr},
    str,
    sync::Arc,
};

use io_http::{rfc7617::basic::HttpAuthBasicError, rfc9112::connect::Http11ConnectError};
use io_socks::{
    rfc1928::{address::Socks5AddressError, connect::Socks5ConnectError},
    rfc1929::{Socks5Credentials, Socks5CredentialsError},
};
use secrecy::SecretString;

/// Why a proxy could not be parsed, read from the environment or tunnelled
/// through.
#[derive(Clone, Debug)]
pub enum NetProxyError {
    /// The proxy URL has no `scheme://`.
    UrlNoScheme,
    /// The proxy URL's scheme names no supported proxy.
    UrlScheme {
        /// The scheme.
        scheme: String,
        /// The proxy URL, as shown.
        location: String,
    },
    /// The proxy URL asks for TLS to the proxy, which is not supported.
    UrlTls(String),
    /// The proxy URL names no valid host.
    UrlHost(String),
    /// The proxy URL's port is not a number from 0 to 65535.
    UrlPort(String),
    /// The proxy URL's username does not decode as UTF-8.
    UrlUser(String),
    /// The proxy URL's password does not decode as UTF-8.
    UrlPass(String),
    /// The proxy URL's credentials could never authenticate to SOCKS5.
    UrlSocks5Credentials {
        /// The proxy URL, as shown.
        location: String,
        /// Why.
        source: Socks5CredentialsError,
    },
    /// The proxy URL's HTTP username holds a colon.
    UrlHttpUser(String),
    /// An environment variable's value is not UTF-8.
    NotUtf8,
    /// An environment variable set does not name a proxy.
    Var {
        /// The variable, as spelled.
        name: &'static str,
        /// Why.
        source: Box<NetProxyError>,
    },
    /// The target cannot be carried by a SOCKS5 request.
    Socks5Target(Socks5AddressError),
    /// The credentials could never authenticate to SOCKS5.
    Socks5Credentials(Socks5CredentialsError),
    /// The SOCKS5 handshake failed.
    Socks5Handshake {
        /// The target host.
        host: String,
        /// The target port.
        port: u16,
        /// Why.
        source: Socks5ConnectError,
    },
    /// The credentials could never authenticate through HTTP Basic.
    HttpCredentials(Arc<HttpAuthBasicError>),
    /// The HTTP `CONNECT` handshake failed.
    HttpHandshake {
        /// The target host.
        host: String,
        /// The target port.
        port: u16,
        /// Why.
        source: Http11ConnectError,
    },
}

impl fmt::Display for NetProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UrlNoScheme => f.write_str("Proxy url without a `scheme://`"),
            Self::UrlScheme { scheme, location } => {
                write!(f, "Unsupported proxy scheme `{scheme}` in {location}")
            }
            Self::UrlTls(location) => write!(
                f,
                "Proxy url {location} asks for TLS to the proxy, which is not \
                 supported: a proxy speaking plain HTTP is named `http://`"
            ),
            Self::UrlHost(location) => write!(f, "Proxy url {location} has no valid host"),
            Self::UrlPort(location) => write!(f, "Proxy url {location} has an invalid port"),
            Self::UrlUser(location) => {
                write!(f, "Proxy url {location} has a username that is not UTF-8")
            }
            Self::UrlPass(location) => {
                write!(f, "Proxy url {location} has a password that is not UTF-8")
            }
            Self::UrlSocks5Credentials { location, .. } => {
                write!(f, "Proxy url {location} has invalid SOCKS5 credentials")
            }
            Self::UrlHttpUser(location) => write!(
                f,
                "Proxy url {location} has a username holding a colon, which Basic \
                 authentication cannot carry"
            ),
            Self::NotUtf8 => f.write_str("Value is not UTF-8"),
            Self::Var { name, .. } => write!(f, "Invalid {name}"),
            Self::Socks5Target(_) => f.write_str("Invalid SOCKS5 target"),
            Self::Socks5Credentials(_) => f.write_str("Invalid SOCKS5 credentials"),
            Self::Socks5Handshake { host, port, .. } => {
                write!(f, "socks5 handshake to {host}:{port}")
            }
            Self::HttpCredentials(_) => f.write_str("Invalid HTTP proxy credentials"),
            Self::HttpHandshake { host, port, .. } => {
                write!(f, "http connect to {host}:{port}")
            }
        }
    }
}

impl Error for NetProxyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UrlSocks5Credentials { source, .. } => Some(source),
            Self::Var { source, .. } => Some(source),
            Self::Socks5Target(err) => Some(err),
            Self::Socks5Credentials(err) => Some(err),
            Self::Socks5Handshake { source, .. } => Some(source),
            Self::HttpCredentials(err) => Some(&**err),
            Self::HttpHandshake { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// How a profile's connections reach their endpoint.
///
/// A proxy is a tunnel: TLS still ends at the target, verified against the
/// target's name, and a SOCKS5 proxy resolves the target's name itself.
#[derive(Clone, Debug, Default)]
pub enum NetProxy {
    /// A direct connection.
    None,
    /// A SOCKS5 tunnel (RFC 1928).
    Socks5(NetProxyServer),
    /// An HTTP `CONNECT` tunnel (RFC 9110 §9.3.6), its credentials sent as
    /// HTTP Basic.
    Http(NetProxyServer),
    /// The proxy the environment names, read at each connection: `no_proxy`
    /// then `NO_PROXY` first ([`net_proxy_bypass`]), then `all_proxy`,
    /// `ALL_PROXY`, `https_proxy` and `HTTPS_PROXY` for every target, the
    /// first set the only one read, a direct connection when none is.
    #[default]
    System,
}

impl NetProxy {
    /// Parses a proxy URL such as `socks5://user:pass@host:1080`.
    ///
    /// `socks5`, `socks5h` and `socks` give [`Self::Socks5`] (port 1080 by
    /// default), `http` gives [`Self::Http`] (port 8080); `https` is
    /// refused. The credentials are percent-decoded, and refused when they
    /// could never authenticate.
    pub fn from_url(raw: &str) -> Result<Self, NetProxyError> {
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(NetProxyError::UrlNoScheme);
        };

        let scheme_chars = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');

        if scheme.is_empty() || !scheme.chars().all(scheme_chars) {
            return Err(NetProxyError::UrlNoScheme);
        }

        let scheme = scheme.to_ascii_lowercase();
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => (Some(userinfo), hostport),
            None => (None, authority),
        };

        let (host, port) = url_host_port(hostport).ok_or_else(|| {
            let location = format!("{scheme}:");
            NetProxyError::UrlHost(location)
        })?;

        let shown = match host.contains(':') {
            true => format!("[{host}]"),
            false => host.to_owned(),
        };

        let location = match port {
            Some(port) => format!("{scheme}://{shown}:{port}"),
            None => format!("{scheme}://{shown}"),
        };

        let port = match port {
            Some(port) => Some(port.parse::<u16>().map_err(|_| {
                let location = format!("{scheme}://{shown}");
                NetProxyError::UrlPort(location)
            })?),
            None => None,
        };

        let credentials = match userinfo {
            None => None,
            Some(userinfo) => {
                let (user, pass) = userinfo.split_once(':').unwrap_or((userinfo, ""));

                let Some(user) = percent_decode(user) else {
                    return Err(NetProxyError::UrlUser(location));
                };

                let Some(pass) = percent_decode(pass) else {
                    return Err(NetProxyError::UrlPass(location));
                };

                match user.is_empty() {
                    true => None,
                    false => Some(NetProxyCredentials {
                        user,
                        pass: SecretString::from(pass),
                    }),
                }
            }
        };

        let host = host.to_owned();

        match scheme.as_str() {
            "socks5" | "socks5h" | "socks" => {
                if let Some(credentials) = &credentials {
                    let socks5 =
                        Socks5Credentials::new(&credentials.user, credentials.pass.clone());
                    socks5.map_err(|source| NetProxyError::UrlSocks5Credentials {
                        location: location.clone(),
                        source,
                    })?;
                }

                let port = port.unwrap_or(1080);

                Ok(Self::Socks5(NetProxyServer {
                    host,
                    port,
                    credentials,
                }))
            }
            "http" => {
                if credentials.as_ref().is_some_and(|c| c.user.contains(':')) {
                    return Err(NetProxyError::UrlHttpUser(location));
                }

                let port = port.unwrap_or(8080);

                Ok(Self::Http(NetProxyServer {
                    host,
                    port,
                    credentials,
                }))
            }
            "https" => Err(NetProxyError::UrlTls(location)),
            _ => Err(NetProxyError::UrlScheme { scheme, location }),
        }
    }
}

/// A proxy server and the credentials it asks.
#[derive(Clone, Debug)]
pub struct NetProxyServer {
    /// The host name or IP literal.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The credentials offered when the proxy asks.
    pub credentials: Option<NetProxyCredentials>,
}

/// The credentials of a proxy, the password redacted from [`Debug`].
#[derive(Clone, Debug)]
pub struct NetProxyCredentials {
    /// The username.
    pub user: String,
    /// The password.
    pub pass: SecretString,
}

/// `host` without the brackets of an IPv6 literal.
pub(crate) fn host_unbracketed(host: &str) -> &str {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));

    match literal {
        Some(ip) if ip.parse::<Ipv6Addr>().is_ok() => ip,
        _ => host,
    }
}

/// Whether a connection to `host` bypasses the environment's proxy.
///
/// An IPv6 literal is taken without its brackets. Loopback targets always
/// bypass: `localhost`, a name under `.localhost`, `127.0.0.1` and `::1`,
/// as spelled. Beyond them, an entry of `no_proxy`, a comma separated
/// list, bypasses `host` when it matches it exactly or as a domain suffix,
/// case and surrounding dots aside, and `*` bypasses every host.
pub fn net_proxy_bypass(host: &str, no_proxy: Option<&str>) -> bool {
    let host = host_unbracketed(host);
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();

    if host == "localhost" || host.ends_with(".localhost") || host == "127.0.0.1" || host == "::1" {
        return true;
    }

    let Some(no_proxy) = no_proxy else {
        return false;
    };

    no_proxy.split(',').any(|entry| {
        let entry = entry
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();

        match entry.as_str() {
            "" => false,
            "*" => true,
            entry => host == entry || host.ends_with(&format!(".{entry}")),
        }
    })
}

/// The host and the port digits of a URL's `host[:port]`, an IPv6 literal
/// between brackets, `None` when the host is not a name or an IP literal.
fn url_host_port(hostport: &str) -> Option<(&str, Option<&str>)> {
    let (host, port) = match hostport.strip_prefix('[') {
        Some(rest) => {
            let (host, rest) = rest.split_once(']')?;
            host.parse::<IpAddr>().ok().filter(IpAddr::is_ipv6)?;

            match rest {
                "" => (host, None),
                rest => (host, Some(rest.strip_prefix(':')?)),
            }
        }
        None => match hostport.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        },
    };

    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');

    if host.is_empty() || !(host.contains(':') || host.chars().all(name)) {
        return None;
    }

    Some((host, port.filter(|port| !port.is_empty())))
}

/// Decodes the `%XX` escapes of `raw` as UTF-8, a `%` not followed by two
/// hex digits taken as itself.
fn percent_decode(raw: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut rest = raw.as_bytes();

    while let Some((&byte, tail)) = rest.split_first() {
        let hex = tail
            .get(..2)
            .and_then(|hex| str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());

        match (byte, hex) {
            (b'%', Some(decoded)) => {
                bytes.push(decoded);
                rest = &tail[2..];
            }
            _ => {
                bytes.push(byte);
                rest = tail;
            }
        }
    }

    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use secrecy::ExposeSecret;

    use crate::proxy::{NetProxy, NetProxyError, net_proxy_bypass};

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
    fn credentials_are_percent_decoded_and_never_shown() {
        let proxy = NetProxy::from_url("socks5://al%40ice:p%3Ass@10.0.0.1").unwrap();

        let NetProxy::Socks5(server) = &proxy else {
            panic!("{proxy:?}");
        };

        let credentials = server.credentials.as_ref().unwrap();
        assert_eq!(server.host, "10.0.0.1");
        assert_eq!(server.port, 1080);
        assert_eq!(credentials.user, "al@ice");
        assert_eq!(credentials.pass.expose_secret(), "p:ss");
        assert!(!format!("{proxy:?}").contains("p:ss"));
    }

    #[test]
    fn a_port_is_the_one_named_else_the_schemes_default() {
        let port = |raw| match NetProxy::from_url(raw).unwrap() {
            NetProxy::Socks5(server) | NetProxy::Http(server) => server.port,
            proxy => panic!("{proxy:?}"),
        };

        assert_eq!(port("http://proxy.corp:80"), 80);
        assert_eq!(port("http://proxy.corp"), 8080);
        assert_eq!(port("http://proxy.corp:/"), 8080);
        assert_eq!(port("SOCKS5H://proxy.corp"), 1080);
        assert_eq!(port("socks://[::1]:9050"), 9050);
    }

    #[test]
    fn a_url_that_names_no_proxy_fails_without_its_credentials() {
        let cases = [
            ("proxy.corp:3128", "Proxy url without a `scheme://`"),
            (
                "alice:hunter2@proxy.corp:3128",
                "Proxy url without a `scheme://`",
            ),
            (
                "htp://alice:hunter2@proxy.corp:3128/p?k=hunter2",
                "Unsupported proxy scheme `htp` in htp://proxy.corp:3128",
            ),
            (
                "https://alice:hunter2@proxy.corp:3128",
                "Proxy url https://proxy.corp:3128 asks for TLS to the proxy, which \
                 is not supported: a proxy speaking plain HTTP is named `http://`",
            ),
            (
                "http://alice:hunter2@proxy.corp:99999",
                "Proxy url http://proxy.corp has an invalid port",
            ),
            (
                "http://alice:hunter2@proxy corp:3128",
                "Proxy url http: has no valid host",
            ),
            (
                "socks5://alice:hunter2@:1080",
                "Proxy url socks5: has no valid host",
            ),
            (
                "socks5://alice@proxy.corp:1080",
                "Proxy url socks5://proxy.corp:1080 has invalid SOCKS5 credentials: \
                 SOCKS5 password empty (min 1 byte)",
            ),
            (
                "http://al%3Aice:hunter2@proxy.corp",
                "Proxy url http://proxy.corp has a username holding a colon, which \
                 Basic authentication cannot carry",
            ),
            (
                "http://al%FFice:hunter2@proxy.corp",
                "Proxy url http://proxy.corp has a username that is not UTF-8",
            ),
            (
                "socks5://alice:hunt%FFer2@proxy.corp",
                "Proxy url socks5://proxy.corp has a password that is not UTF-8",
            ),
        ];

        for (raw, expected) in cases {
            let err = NetProxy::from_url(raw).unwrap_err();
            let shown = format!("{} {err:?}", chain(&err));
            assert_eq!(chain(&err), expected);
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("alice"), "{shown}");
        }
    }

    #[test]
    fn an_environment_variable_names_itself_in_its_error() {
        let source = NetProxy::from_url("sock5://proxy.corp").unwrap_err();
        let err = NetProxyError::Var {
            name: "all_proxy",
            source: Box::new(source),
        };

        assert_eq!(
            chain(&err),
            "Invalid all_proxy: Unsupported proxy scheme `sock5` in sock5://proxy.corp"
        );

        let err = NetProxyError::Var {
            name: "all_proxy",
            source: Box::new(NetProxyError::NotUtf8),
        };

        assert_eq!(chain(&err), "Invalid all_proxy: Value is not UTF-8");
    }

    /// Loopback is the names and the two literals the environment's proxy
    /// always skipped, as spelled: the rest of 127/8 goes through it.
    #[test]
    fn loopback_targets_always_bypass() {
        for host in [
            "localhost",
            "LOCALHOST.",
            "dev.localhost",
            "127.0.0.1",
            "::1",
            "[::1]",
        ] {
            assert!(net_proxy_bypass(host, None), "{host}");
        }

        for host in ["127.1.2.3", "0:0:0:0:0:0:0:1", "[localhost]", "example.org"] {
            assert!(!net_proxy_bypass(host, None), "{host}");
        }
    }

    #[test]
    fn no_proxy_matches_exactly_or_as_a_domain_suffix() {
        let no_proxy = Some(" .Example.com, intranet. ,,");

        assert!(net_proxy_bypass("mail.example.com", no_proxy));
        assert!(net_proxy_bypass("EXAMPLE.COM.", no_proxy));
        assert!(net_proxy_bypass("intranet", no_proxy));
        assert!(!net_proxy_bypass("notexample.com", no_proxy));
        assert!(!net_proxy_bypass("example.org", no_proxy));
        assert!(net_proxy_bypass("example.org", Some("*")));
    }
}
