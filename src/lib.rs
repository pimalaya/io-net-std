#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-net-std
//!
//! The blocking std host of the [io-net] requests: [`NetHostStd`], the net
//! module of an [io-free] application's catalogue. A protocol crate on
//! io-net opens no socket: its coroutines ask to connect, read, write,
//! secure a stream with TLS, close and send datagrams, and the application
//! names this crate in its `app!` to answer them:
//!
//! ```rust,ignore
//! use io_free::app;
//!
//! app! {
//!     net: io_net_std;
//!     env: io_env_std;
//! }
//!
//! let mut app = App::new(&config);
//! let greeting = app.run(|io| session_open(io, &account));
//! ```
//!
//! The crate root exports `Module<'a>` ([`NetHostStd`]) and `Slot`
//! ([`NetSlot`]), which `app!` reads. The module serves io-net's whole
//! [`Net`] group, streams and datagram sockets in one handle table.
//!
//! ## Settings
//!
//! `App::new(&config)` builds the host from a [`view::NetView`] it shares
//! (the configuration is `AsRef<Arc<NetView>>`), so an `App` outlives the
//! configuration it was built from. The view holds the settings of each
//! [`NetProfile`]: its TLS ([`tls::Tls`]), its proxy ([`proxy::NetProxy`])
//! and its deadlines; [`NetHostStd::profile_add`] adds one to a host already
//! built. [`NetHostStd::datagram_buffers`] sizes the buffers of the datagram
//! sockets.
//!
//! ## Coroutines decide, the host executes
//!
//! The host answers a library's `NetConnect` through its front,
//! [`connect::net_connect`], a coroutine run on the same catalogue: it reads
//! the profile's proxy, or the environment's through io-env's `EnvGet`,
//! opens the streams with `NetOpen`, runs the SOCKS5 (io-socks) or HTTP
//! `CONNECT` (io-http) handshake, and upgrades an implicit TLS endpoint to
//! TLS past the tunnel. The host itself knows no proxy, and a catalogue
//! naming this module names an env module too.
//!
//! ## The host
//!
//! [`NetHostStd`] answers every other request plainly, one public method
//! per request, split by concern into private submodules: opening and
//! attaching streams (open), TLS as the client or the server (secure),
//! datagram sockets (datagram), and the sockets with their timeouts and
//! retries (socket, transport). Failures reach the coroutine as
//! [`NetError`], their source chain kept; a deadline passing is
//! [`NetError::TimedOut`]. `NetWait` is answered by a poller (see wait),
//! its deadline on io-time-std's clock, a [`wait::NetNotifier`] ending it
//! from another thread.
//!
//! Handles count from 0, streams and sockets together, and a number is never
//! minted again. A close drops the socket; the pump forgets the stream's
//! read buffer and out-of-step mark as it hands the close out, so the host
//! leaves the buffers alone.
//!
//! ## TLS providers
//!
//! The provider is a cargo feature: `rustls-ring` (the default),
//! `rustls-aws` or `native-tls`, `vendored` building the Native TLS library
//! from source. A library on io-net declares none. Without any, the TLS
//! settings still build and every handshake fails naming the missing
//! features.
//!
//! ## Other runtimes
//!
//! What every net host shares is public here, for the hosts of other
//! runtimes to build on: the [`view`], the [`proxy`] shapes, the
//! [`connect`] front, and the [`tls`] settings with the provider
//! configurations built from them.
//!
//! [io-free]: https://docs.rs/io-free
//! [io-net]: https://docs.rs/io-net

pub mod connect;
mod datagram;
mod open;
pub mod proxy;
mod secure;
mod socket;
pub mod tls;
mod transport;
pub mod view;
pub mod wait;

use std::{
    collections::BTreeMap, error::Error, fmt, future::Future, io, sync::Arc, time::Duration,
};

use io_env::EnvGet;
use io_free::{
    app::{self, Serve},
    buffer::{Handle, HostBuffers},
    io::Io,
    pump::Answer,
    vocab::{Vocab, Yields},
};
use io_net::{
    Net, NetAnswer, NetClose, NetError, NetIo, NetOpenIo, NetRead, NetSlot, NetWrite, NetYield,
    connect::{NetConnect, NetConnectTo, NetOpen, NetProfile},
    datagram::{DatagramIo, NetBind, NetSendTo},
    tls::{NetTlsAccept, NetTlsUpgrade},
};
use log::debug;

use crate::{
    connect::net_connect,
    datagram::NetDatagram,
    secure::NetAccept,
    socket::{NetSocketWait, is_timeout, socket_timeout},
    tls::Tls,
    transport::NetTransport,
    view::{NetProfileView, NetView},
    wait::NetShared,
};

/// The streams and datagram sockets of an application, each behind its
/// handle, opened with the settings of its [`NetView`].
///
/// Failures reach the coroutine as [`NetError`], their source chain kept.
/// A socket operation interrupted by a signal, or not ready before its
/// deadline, runs again.
#[derive(Debug)]
pub struct NetHostStd {
    view: Arc<NetView>,
    profiles: BTreeMap<NetProfile, NetSettings>,
    accept: Option<NetAccept>,
    streams: Vec<NetStream>,
    datagrams: Vec<NetDatagram>,
    shared: Option<Arc<NetShared>>,
    next: u32,
    datagram_recv_buffer: Option<usize>,
    datagram_send_buffer: Option<usize>,
}

impl NetHostStd {
    /// Creates a host holding the profiles, the deadlines and the server
    /// certificate of `view`, which it shares: it borrows nothing, so an
    /// `App` holding it outlives the configuration it was built from.
    ///
    /// Under rustls the certificate files of a profile are read at its
    /// first handshake per ALPN list, then kept for the host's life.
    pub fn new(view: Arc<NetView>) -> Self {
        let profiles: BTreeMap<_, _> = view
            .profiles
            .iter()
            .map(|(profile, settings)| (*profile, NetSettings::new(settings.tls.clone())))
            .collect();

        let accept = view.tls_accept.clone().map(|tls| NetAccept {
            tls,
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            rustls: BTreeMap::new(),
        });

        Self {
            view,
            profiles,
            accept,
            streams: Vec::new(),
            datagrams: Vec::new(),
            shared: None,
            next: 0,
            datagram_recv_buffer: None,
            datagram_send_buffer: None,
        }
    }

    /// Adds `profile` with `settings` to a host already built, for a
    /// connection whose settings are known late.
    ///
    /// A profile the host holds is refused, its settings kept. The host
    /// takes its own copy of the view when it is shared, so the
    /// configuration it was built from does not change. The profile is
    /// secured as those of the view are.
    pub fn profile_add(
        &mut self,
        profile: NetProfile,
        settings: NetProfileView,
    ) -> Result<(), NetProfileAddError> {
        if self.profiles.contains_key(&profile) {
            return Err(NetProfileAddError::Exists(profile));
        }

        debug!("add network profile {}", profile.0);

        let own = NetSettings::new(settings.tls.clone());
        self.profiles.insert(profile, own);
        Arc::make_mut(&mut self.view)
            .profiles
            .insert(profile, settings);

        Ok(())
    }

    /// Sizes the buffers of the datagram sockets [`NetHostStd::bind`] opens
    /// from now on, in bytes (`SO_RCVBUF`, `SO_SNDBUF`), `None` keeping the
    /// system's.
    ///
    /// The system may cap a size (Linux: `net.core.rmem_max` and
    /// `wmem_max`), so a size asked is a request. One it refuses fails the
    /// bind. Sockets already bound are left as they are.
    pub fn datagram_buffers(&mut self, recv: Option<usize>, send: Option<usize>) {
        self.datagram_recv_buffer = recv;
        self.datagram_send_buffer = send;
    }

    /// Reads into `spare`, deciphering when the stream is secured.
    ///
    /// Each socket read waits `timeout` at most, else the read timeout of
    /// the stream's profile. A zero timeout never blocks: it takes what a
    /// TLS session or the socket already holds, else answers
    /// [`NetError::TimedOut`].
    pub fn read(
        &mut self,
        handle: Handle,
        spare: &mut [u8],
        timeout: Option<Duration>,
    ) -> Result<usize, NetError> {
        let i = self.index(handle)?;
        let deadlines = self.deadlines(self.streams[i].profile);
        let transport = &mut self.streams[i].transport;
        let wait = net_read_wait(timeout, deadlines.read);
        let write_timeout = deadlines.write;

        let read = match wait {
            NetSocketWait::Never => transport.read_now(spare),
            wait => transport.read(spare, wait, write_timeout),
        };

        let lost = matches!(transport, NetTransport::Broken);
        let bounded = !matches!(wait, NetSocketWait::Forever);

        read.map_err(|err| match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock if bounded || lost => {
                NetError::TimedOut
            }
            _ => NetError::failed(err),
        })
    }

    /// Writes `bytes` whole, ciphering when the stream is secured.
    pub fn write(&mut self, handle: Handle, bytes: &[u8]) -> Result<(), NetError> {
        let i = self.index(handle)?;
        let timeout = self.deadlines(self.streams[i].profile).write;
        let transport = &mut self.streams[i].transport;

        match transport.write(bytes, NetSocketWait::within(timeout)) {
            Ok(()) => Ok(()),
            Err(err) if timeout.is_some() && is_timeout(&err) => {
                debug!("drop stream whose write timed out");
                *transport = NetTransport::Broken;
                Err(NetError::TimedOut)
            }
            Err(err) => Err(NetError::failed(err)),
        }
    }

    /// Closes a stream or a datagram socket.
    pub fn close(&mut self, handle: Handle) -> Result<(), NetError> {
        if let Some(i) = self.datagrams.iter().position(|d| d.handle == handle) {
            self.datagrams.swap_remove(i);
            return Ok(());
        }

        let i = self.index(handle)?;
        self.streams.swap_remove(i);
        Ok(())
    }

    /// The next handle, streams and datagram sockets counting together.
    fn handle(&mut self) -> Handle {
        let handle = Handle(self.next);
        self.next += 1;
        handle
    }

    fn index(&self, handle: Handle) -> Result<usize, NetError> {
        let i = self.streams.iter().position(|s| s.handle == handle);
        let unknown = || io::Error::new(io::ErrorKind::NotFound, "Unknown stream");
        i.ok_or_else(|| NetError::failed(unknown()))
    }

    /// The deadlines of the streams of `profile`: each its own, else the
    /// view's.
    fn deadlines(&self, profile: NetProfile) -> NetDeadlines {
        net_deadlines(&self.view, profile)
    }
}

/// The deadlines of the streams of `profile` in `view`: each its own, else
/// the view's.
fn net_deadlines(view: &NetView, profile: NetProfile) -> NetDeadlines {
    let own = view.profiles.get(&profile);

    NetDeadlines {
        connect: own.and_then(|p| p.connect_timeout).or(view.connect_timeout),
        read: own.and_then(|p| p.read_timeout).or(view.read_timeout),
        write: own.and_then(|p| p.write_timeout).or(view.write_timeout),
    }
}

/// How long a read waits on its socket: the timeout it `asked`, else the
/// read `deadline` of its profile, else for ever. A zero timeout asked
/// never blocks.
fn net_read_wait(asked: Option<Duration>, deadline: Option<Duration>) -> NetSocketWait {
    match asked.or(deadline.map(socket_timeout)) {
        Some(Duration::ZERO) => NetSocketWait::Never,
        timeout => NetSocketWait::within(timeout),
    }
}

/// Builds the host from the application's [`NetView`], shared: the
/// configuration is `AsRef<Arc<NetView>>`.
impl app::Module<'_> for NetHostStd {
    type Vocab = Net;
    type View = Arc<NetView>;

    fn new(view: Arc<NetView>) -> Self {
        Self::new(view)
    }
}

/// Serves io-net's network group, streams and datagram sockets in one
/// handle table: each `NetConnect` through [`net_connect`] run as the front,
/// the rest plainly. A close drops the socket alone: the pump forgets the
/// stream's read buffer as it hands the close out.
impl<V> Serve<Net, V> for NetHostStd
where
    V: NetIo + NetOpenIo + DatagramIo + Yields<NetTlsAccept> + Yields<EnvGet>,
{
    /// Answers every request but `NetConnect`, which only the front
    /// answers: asked here, it is refused rather than opened directly.
    ///
    /// `NetWait` is answered by [`NetHostStd::wait`], on a poller.
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
        match ask {
            NetYield::Connect(_) => {
                let err = "NetConnect is answered by the net module's front";
                let err = io::Error::new(io::ErrorKind::Unsupported, err);
                answer.fail::<NetConnect>(NetError::failed(err));
            }
            NetYield::Open(NetConnectTo { endpoint, profile }) => {
                match self.connect(endpoint, profile) {
                    Ok(handle) => answer.reply(<V as Yields<NetOpen>>::reply(Ok(handle))),
                    Err(err) => answer.fail::<NetOpen>(err),
                }
            }
            NetYield::TlsUpgrade(params) => {
                match self.tls_upgrade(params.handle, &params.host, params.alpn) {
                    Ok(()) => answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(()))),
                    Err(err) => answer.fail::<NetTlsUpgrade>(err),
                }
            }
            NetYield::Read(params) => {
                let read = match answer.spare(params.handle) {
                    Ok(spare) => self.read(params.handle, spare, params.timeout),
                    Err(err) => Err(err.into()),
                };

                match read {
                    Ok(n) => answer.filled(params.handle, n),
                    Err(err) => answer.fail::<NetRead>(err),
                }
            }
            NetYield::Write(params) => {
                let written = self.write(params.handle, &params.bytes);
                answer.reply(<V as Yields<NetWrite>>::reply(written));
            }
            NetYield::TlsAccept(params) => match self.tls_accept(params.handle, params.alpn) {
                Ok(()) => answer.reply(<V as Yields<NetTlsAccept>>::reply(Ok(()))),
                Err(err) => answer.fail::<NetTlsAccept>(err),
            },
            NetYield::Close(handle) => {
                let closed = self.close(handle);
                answer.reply(<V as Yields<NetClose>>::reply(closed));
            }
            NetYield::Bind(local) => {
                answer.reply(<V as Yields<NetBind>>::reply(self.bind(local)));
            }
            NetYield::SendTo(params) => {
                let sent = self.send_to(params.handle, params.peer, params.datagram);
                answer.reply(<V as Yields<NetSendTo>>::reply(sent));
            }
            NetYield::Wait(params) => self.wait(&params, answer),
        }
    }

    fn front(
        &self,
        io: Io<V>,
        ask: NetYield,
    ) -> Result<impl Future<Output = <V as Vocab>::Output<'static>> + use<V>, NetYield> {
        match ask {
            NetYield::Connect(to) => {
                let view = Arc::clone(&self.view);

                Ok(async move {
                    let connect = net_connect(io, &view, to).await;
                    <V as Yields<NetConnect>>::reply(connect)
                })
            }
            ask => Err(ask),
        }
    }
}

/// The module `app!` reads.
pub type Module<'a> = NetHostStd;

/// Its slot.
pub type Slot = NetSlot;

/// The settings of one profile, with the rustls configurations built for
/// it, one per ALPN list.
#[derive(Debug)]
struct NetSettings {
    #[cfg_attr(
        not(any(
            feature = "rustls-aws",
            feature = "rustls-ring",
            feature = "native-tls"
        )),
        expect(dead_code)
    )]
    tls: Tls,
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    rustls: BTreeMap<Vec<String>, Arc<rustls::ClientConfig>>,
}

impl NetSettings {
    /// The settings securing streams with `tls`, no rustls configuration
    /// built yet.
    fn new(tls: Tls) -> Self {
        Self {
            tls,
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            rustls: BTreeMap::new(),
        }
    }
}

/// Why a profile could not be added to a [`NetHostStd`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetProfileAddError {
    /// The host holds the profile already, its settings kept.
    Exists(NetProfile),
}

impl fmt::Display for NetProfileAddError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists(profile) => write!(f, "Network profile {} already exists", profile.0),
        }
    }
}

impl Error for NetProfileAddError {}

/// The connect, read and write timeouts of the streams of one profile.
#[derive(Clone, Copy, Debug)]
struct NetDeadlines {
    connect: Option<Duration>,
    read: Option<Duration>,
    write: Option<Duration>,
}

impl NetDeadlines {
    /// The deadline of a handshake on an open stream, an upgrade or an
    /// accept: the connect timeout, else the read timeout, under which
    /// pimalaya-stream ran a STARTTLS handshake.
    fn handshake(&self) -> Option<Duration> {
        self.connect.or(self.read)
    }
}

/// A stream: its transport, the host it connected to (none for a stream
/// attached) and its profile.
#[derive(Debug)]
struct NetStream {
    handle: Handle,
    transport: NetTransport,
    host: String,
    profile: NetProfile,
}

/// The settings of `profile`, an unknown one failing.
fn settings(
    profiles: &mut BTreeMap<NetProfile, NetSettings>,
    profile: NetProfile,
) -> Result<&mut NetSettings, NetError> {
    profiles.get_mut(&profile).ok_or_else(|| {
        let err = format!("Unknown network profile {}", profile.0);
        NetError::failed(io::Error::new(io::ErrorKind::NotFound, err))
    })
}

#[cfg(test)]
mod tests {
    use std::{io, pin::pin, sync::Arc, time::Duration};

    use io_env::EnvGet;
    use io_free::{
        app::Serve,
        buffer::{Handle, ReadBuffers},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::{
        NetAsk, NetError,
        connect::NetProfile,
        net_group,
        wait::{NetWaitFor, NetWoken},
    };

    use crate::{
        NetDeadlines, NetHostStd, NetProfileAddError, net_deadlines, net_read_wait,
        proxy::NetProxy,
        settings,
        socket::NetSocketWait,
        view::{NetProfileView, NetView},
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group net_group),
            Env(EnvGet),
        }
    }

    /// A host over the default view.
    fn host() -> NetHostStd {
        NetHostStd::new(Arc::new(NetView::default()))
    }

    /// A profile added to a host already built is known from then on and
    /// refused the second time; the view it was built from stays as it
    /// was.
    #[test]
    fn a_profile_added_late_is_known_and_refused_again() {
        let view = Arc::new(NetView::default());
        let mut host = NetHostStd::new(view.clone());
        let late = NetProfile(1);

        assert!(settings(&mut host.profiles, late).is_err());

        let settings_view = NetProfileView {
            proxy: NetProxy::None,
            ..Default::default()
        };
        host.profile_add(late, settings_view).unwrap();
        assert!(settings(&mut host.profiles, late).is_ok());

        let again = host.profile_add(late, NetProfileView::default());
        assert_eq!(again, Err(NetProfileAddError::Exists(late)));
        assert!(matches!(host.view.profiles[&late].proxy, NetProxy::None));
        assert!(!view.profiles.contains_key(&late));
    }

    /// A profile of the view cannot be added again, its settings kept.
    #[test]
    fn a_profile_of_the_view_is_refused() {
        let mut host = host();
        let profile = NetProfile::default();

        let settings_view = NetProfileView {
            proxy: NetProxy::None,
            ..Default::default()
        };
        let refused = host.profile_add(profile, settings_view);

        assert_eq!(refused, Err(NetProfileAddError::Exists(profile)));
        let proxy = &host.view.profiles[&profile].proxy;
        assert!(matches!(proxy, NetProxy::System), "{proxy:?}");
    }

    /// The settings of a profile the host lacks fail, before a connect
    /// opens anything.
    #[test]
    fn an_unknown_profile_is_refused_before_connecting() {
        let mut host = host();

        let refused = settings(&mut host.profiles, NetProfile(9));

        let Err(NetError::Failed(err)) = refused else {
            panic!("expected a refusal, got {refused:?}");
        };
        let kind = err.downcast_ref::<io::Error>().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::NotFound));
    }

    #[test]
    fn an_unknown_handle_is_refused() {
        let mut host = host();

        assert!(host.write(Handle(7), b"x").is_err());
        assert!(host.read(Handle(7), &mut [0u8; 1], None).is_err());
        assert!(host.close(Handle(7)).is_err());
    }

    /// Streams and datagram sockets take their handles from one counter,
    /// from 0.
    #[test]
    fn datagram_sockets_and_streams_share_no_handle() {
        let mut host = host();

        assert_eq!(host.handle(), Handle(0));
        assert_eq!(host.handle(), Handle(1));
    }

    /// Runs one wait on `host` by hand, answering what ended it by name.
    fn waited(
        host: &mut NetHostStd,
        wait: NetWaitFor,
    ) -> Result<(Option<Duration>, &'static str), NetError> {
        let coroutine = pin!(async move {
            let io = Io::<Hand>::new();

            io.wait(wait, |wake| {
                let ended = match wake.woken {
                    NetWoken::Datagram { .. } => "datagram",
                    NetWoken::Bytes { .. } => "bytes",
                    NetWoken::Deadline => "deadline",
                    NetWoken::Notified => "notified",
                };

                (wake.now, ended)
            })
            .await
        });
        let mut pump = Pump::<Hand, _, _>::new(coroutine, ReadBuffers::new(8, 8));

        let PumpState::Yielded { request, answer } = pump.resume() else {
            panic!("the wait was not asked");
        };
        let HandYield::Net(ask) = request else {
            panic!("an env read was asked");
        };
        host.serve(ask, answer);

        let PumpState::Complete(done) = pump.resume() else {
            panic!("the wait was not answered");
        };
        done
    }

    /// A wait with nothing to watch ends at its deadline, which has passed
    /// on the host's clock, and says what time it is.
    #[test]
    fn a_wait_past_its_deadline_answers_it_with_the_clock() {
        let mut host = host();
        let wait = NetWaitFor {
            deadline: Some(Duration::ZERO),
            ..Default::default()
        };

        let (now, ended) = waited(&mut host, wait).unwrap();
        assert_eq!(ended, "deadline");
        assert!(now.unwrap() > Duration::ZERO);
    }

    /// A notification sent before the wait ends it, and only the next one.
    #[test]
    fn a_notification_ends_the_next_wait_once() {
        let mut host = host();
        let notifier = host.notifier().unwrap();
        notifier.notify().unwrap();

        let wait = NetWaitFor {
            deadline: Some(Duration::ZERO),
            ..Default::default()
        };
        assert_eq!(waited(&mut host, wait).unwrap().1, "notified");
        assert_eq!(waited(&mut host, wait).unwrap().1, "deadline");
    }

    /// A wait on a handle the host does not hold fails as a lost
    /// connection would, naming it unknown.
    #[test]
    fn a_wait_on_an_unknown_handle_fails() {
        let mut host = host();

        let Err(NetError::Failed(err)) = waited(&mut host, NetWaitFor::one(Handle(0), None)) else {
            panic!("the wait did not fail");
        };
        let kind = err.downcast_ref::<io::Error>().map(io::Error::kind);
        assert_eq!(kind, Some(io::ErrorKind::NotFound));
    }

    const DEADLINE: Duration = Duration::from_millis(100);

    /// A read asking no timeout waits the read deadline.
    #[test]
    fn a_read_asking_none_times_out_under_the_read_deadline() {
        let wait = net_read_wait(None, Some(DEADLINE));
        assert!(matches!(wait, NetSocketWait::Until { timeout, .. } if timeout == DEADLINE));
    }

    /// A timeout asked wins over the read deadline.
    #[test]
    fn a_read_asking_a_timeout_keeps_it_under_the_read_deadline() {
        let wait = net_read_wait(Some(DEADLINE), Some(Duration::from_secs(60)));
        assert!(matches!(wait, NetSocketWait::Until { timeout, .. } if timeout == DEADLINE));
    }

    /// A zero timeout asked never blocks, whatever the read deadline.
    #[test]
    fn a_zero_timeout_read_waits_for_none_under_the_read_deadline() {
        let wait = net_read_wait(Some(Duration::ZERO), Some(DEADLINE));
        assert!(matches!(wait, NetSocketWait::Never), "{wait:?}");
    }

    /// Without a timeout asked nor a read deadline, a read waits for ever:
    /// a connect or a write deadline never bounds it.
    #[test]
    fn a_read_asking_none_without_a_read_deadline_waits_for_ever() {
        let wait = net_read_wait(None, None);
        assert!(matches!(wait, NetSocketWait::Forever), "{wait:?}");
    }

    #[test]
    fn a_profile_read_deadline_replaces_the_view_one_for_its_streams() {
        let own = NetProfileView {
            read_timeout: Some(DEADLINE),
            ..Default::default()
        };
        let mut view = NetView {
            read_timeout: Some(Duration::from_secs(60)),
            write_timeout: Some(Duration::from_secs(30)),
            ..NetView::default()
        };
        view.profiles.insert(NetProfile(1), own);

        let replaced = net_deadlines(&view, NetProfile(1));
        assert_eq!(replaced.read, Some(DEADLINE));
        assert_eq!(replaced.write, Some(Duration::from_secs(30)));

        let kept = net_deadlines(&view, NetProfile::default());
        assert_eq!(kept.read, Some(Duration::from_secs(60)));
    }

    /// A handshake on an open stream, an upgrade or an accept, waits the
    /// connect deadline, else the read one.
    #[test]
    fn a_handshake_without_a_connect_deadline_waits_the_read_one() {
        let deadlines = NetDeadlines {
            connect: None,
            read: Some(DEADLINE),
            write: None,
        };
        assert_eq!(deadlines.handshake(), Some(DEADLINE));

        let deadlines = NetDeadlines {
            connect: Some(Duration::from_secs(5)),
            ..deadlines
        };
        assert_eq!(deadlines.handshake(), Some(Duration::from_secs(5)));
    }

    /// Under rustls, a record the session sends while reading (the
    /// ClientHello here) waits the write timeout at most: a peer reading
    /// nothing fails the read within it, and the stream is dropped.
    #[cfg(feature = "rustls-ring")]
    #[test]
    fn a_write_made_by_a_tls_read_waits_the_write_timeout_at_most() {
        use std::{
            io::Write,
            net::{TcpListener, TcpStream},
            sync::mpsc,
            thread,
        };

        use rustls::{
            ClientConfig, ClientConnection, RootCertStore, crypto::ring::default_provider,
        };

        use crate::{
            NetStream,
            socket::{NetRawSocket, NetSocket},
            transport::NetTransport,
        };

        let _ = default_provider().install_default();
        let config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let name = "localhost".try_into().unwrap();
        let session = ClientConnection::new(Arc::new(config), name).unwrap();
        assert!(session.wants_write());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();

        socket.set_nonblocking(true).unwrap();

        let mut full_rounds = 0;

        while full_rounds < 5 {
            let mut wrote = false;

            for size in [64 * 1024, 1] {
                loop {
                    match socket.write(&vec![0; size]) {
                        Ok(_) => wrote = true,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => panic!("{err}"),
                    }
                }
            }

            full_rounds = if wrote { 0 } else { full_rounds + 1 };
            thread::sleep(Duration::from_millis(20));
        }

        socket.set_nonblocking(false).unwrap();
        peer.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a])
            .unwrap();

        let socket = NetSocket::new(NetRawSocket::Tcp(socket));
        let session = Box::new(session.into());
        let (done, reads) = mpsc::channel();

        thread::spawn(move || {
            let view = NetView {
                write_timeout: Some(Duration::from_millis(100)),
                ..NetView::default()
            };
            let mut host = NetHostStd::new(Arc::new(view));
            host.streams.push(NetStream {
                handle: Handle(0),
                transport: NetTransport::Rustls(socket, session),
                host: "localhost".into(),
                profile: NetProfile::default(),
            });

            let mut buf = [0u8; 8];
            let first = host.read(Handle(0), &mut buf, None);
            let next = host.read(Handle(0), &mut buf, None);
            let _ = done.send((first, next));
        });

        let reads = reads.recv_timeout(Duration::from_secs(5));
        let (first, next) = reads.expect("the read still blocks on its write");
        assert!(matches!(first, Err(NetError::TimedOut)), "{first:?}");
        assert!(matches!(next, Err(NetError::Failed(_))), "{next:?}");
        drop(peer);
    }
}
