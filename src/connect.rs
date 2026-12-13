//! # Connect
//!
//! [`net_connect`], the coroutine answering a library's `NetConnect` as the
//! [`NetView`] says: it decides the route, then asks a plain host to open
//! the streams. Runtime-free, so every net module runs it as its front.

use std::{io, sync::Arc};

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
    proxy::{NetProxy, NetProxyError, NetProxyServer, net_proxy_bypass},
    view::NetView,
};

/// The variables naming the system's proxy, read in turn until one is set,
/// for every target.
const NET_PROXY_VARS: [&str; 4] = ["all_proxy", "ALL_PROXY", "https_proxy", "HTTPS_PROXY"];

/// The variables naming the hosts the system's proxy is bypassed for.
const NET_NO_PROXY_VARS: [&str; 2] = ["no_proxy", "NO_PROXY"];

/// Opens a connection to `to` as `view` says, its handle positioned at the
/// target's first byte.
///
/// A Unix-domain endpoint and a profile without proxy open the endpoint
/// itself. Through a SOCKS5 or an HTTP `CONNECT` proxy, it opens the proxy,
/// runs the handshake, then upgrades an implicit TLS endpoint to TLS with
/// its ALPN, verified against the target's name; any failure closes the
/// proxy's stream. A profile the view lacks fails before anything is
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
    let target = target.map_err(|err| NetError::failed(NetProxyError::Socks5Target(err)))?;

    let credentials = match &server.credentials {
        None => None,
        Some(credentials) => {
            let credentials = Socks5Credentials::new(&credentials.user, credentials.pass.clone());
            let err = |err| NetError::failed(NetProxyError::Socks5Credentials(err));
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

    let handle = io.open(proxy, to.profile).await?;
    let tunnel = socks5_connect(io, handle, &target, credentials.as_ref()).await;

    if let Err(err) = tunnel {
        let _ = io.close(handle).await;

        return Err(match err {
            Socks5ConnectError::Net(err @ (NetError::TimedOut | NetError::Interrupted)) => err,
            source => NetError::failed(NetProxyError::Socks5Handshake { host, port, source }),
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

    let handle = io.open(proxy, to.profile).await?;
    let tunnel = http11_connect(io, handle, &host, port, credentials.as_ref()).await;

    if let Err(err) = tunnel {
        let _ = io.close(handle).await;

        return Err(match err {
            Http11ConnectError::Net(err @ (NetError::TimedOut | NetError::Interrupted)) => err,
            source => NetError::failed(NetProxyError::HttpHandshake { host, port, source }),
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
