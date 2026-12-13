//! # View
//!
//! [`NetView`], the network settings an application projects its
//! configuration onto: what the net modules of every runtime are built
//! from. Each [`NetProfile`] names its TLS and its proxy
//! ([`crate::proxy`]) and may replace the view's deadlines.

use std::{collections::BTreeMap, time::Duration};

use io_net::connect::NetProfile;

use crate::{
    proxy::NetProxy,
    tls::{Tls, TlsAccept},
};

/// The network settings of an application.
///
/// The default holds profile 0 alone, with the default TLS and the system's
/// proxy, and no deadline. The deadlines hold for every profile setting
/// none of its own.
#[derive(Clone, Debug)]
pub struct NetView {
    /// The settings of each profile: a connection naming another fails.
    pub profiles: BTreeMap<NetProfile, NetProfileView>,
    /// Bounds each socket operation of opening a stream: the TCP connect
    /// to each address and the TLS handshakes, an upgrade's and an
    /// accept's included. `None` waits for ever.
    pub connect_timeout: Option<Duration>,
    /// Bounds each socket read of a read asking no timeout, and, without a
    /// connect timeout, the handshake of an upgrade or an accept. `None`
    /// waits for ever.
    pub read_timeout: Option<Duration>,
    /// Bounds each socket write; a write timing out drops its stream.
    /// `None` waits for ever.
    pub write_timeout: Option<Duration>,
    /// The certificate presented when accepting TLS as the server, `None`
    /// refusing every accept.
    pub tls_accept: Option<TlsAccept>,
}

impl Default for NetView {
    fn default() -> Self {
        Self {
            profiles: BTreeMap::from([(NetProfile::default(), NetProfileView::default())]),
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            tls_accept: None,
        }
    }
}

/// A configuration that is the view alone lends it to a module borrowing
/// it. [`NetHostStd`](crate::NetHostStd) shares it instead: its
/// configuration is `AsRef<Arc<NetView>>`, which Rust lets no crate
/// implement for an `Arc` itself.
impl AsRef<NetView> for NetView {
    fn as_ref(&self) -> &NetView {
        self
    }
}

/// The settings of one profile.
///
/// Each timeout set replaces the view's for the streams opened with this
/// profile; one left `None` takes the view's, so a profile cannot wait for
/// ever under a view's timeout.
#[derive(Clone, Debug, Default)]
pub struct NetProfileView {
    /// How its streams are secured.
    pub tls: Tls,
    /// How its connections reach their endpoint.
    pub proxy: NetProxy,
    /// The connect timeout of its streams, `None` taking the view's.
    pub connect_timeout: Option<Duration>,
    /// The read timeout of its streams, `None` taking the view's.
    pub read_timeout: Option<Duration>,
    /// The write timeout of its streams, `None` taking the view's.
    pub write_timeout: Option<Duration>,
}
