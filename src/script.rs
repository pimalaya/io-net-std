//! # Scripted network
//!
//! [`NetScript`], an in-memory network answering io-net's requests from a
//! script, for the tests of a library or an application on io-net: no
//! socket opens, each connection plays the steps scripted for it
//! ([`NetScriptStep`]) and the network records what each was written, the
//! test asserting on it once the run is over. It knows bytes only: a test
//! builds the HTTP, IMAP or SMTP answers it scripts.
//!
//! ```rust,ignore
//! use io_free::{app, run::Run};
//! use io_net::{NetAsk, connect::{NetEndpoint, NetProfile}};
//! use io_net_std::script::{NetScript, NetScriptStep};
//!
//! app! {
//!     net: io_net_std::script;
//! }
//!
//! let net = NetScript::default();
//! net.connection([NetScriptStep::reply("* OK ready\r\n")]);
//!
//! let mut app = App::new(&net);
//! let endpoint = NetEndpoint::Tcp { host: "imap.test".into(), port: 143 };
//! let greeting = app.run(|io| async move {
//!     let stream = io.connect(endpoint, NetProfile::default()).await?;
//!     io.read(stream, |view| view.data().to_vec()).await
//! });
//!
//! assert_eq!(greeting.unwrap(), b"* OK ready\r\n");
//! ```
//!
//! ## The module, or a value
//!
//! This module exports `Module<'a>` ([`NetScript`]) and `Slot`, so a test
//! catalogue names it as `net: io_net_std::script;`, built from a
//! configuration that is `AsRef<NetScript>` (the script itself). A
//! [`NetScript`] is a handle: its clones share one network, so the test
//! keeps one to script and inspect while the `App` holds another, and the
//! `App`s of several threads may share it.
//!
//! An application whose own net module wraps [`NetHostStd`] holds a
//! [`NetScript`] in a variant beside it and delegates to its `Serve`, or
//! to the methods it shares with the host: `connect`, `tls_upgrade`,
//! `tls_accept`, `read`, `write`, `close`, `bind` and `send_to`. The
//! script has no front: `NetConnect` and `NetOpen` both open a scripted
//! connection, so a wrapper may front `NetConnect` with
//! [`net_connect`](crate::connect::net_connect) over the script.
//!
//! ## Connections
//!
//! Each connection takes the next one scripted with
//! [`NetScript::connection`] or refused with [`NetScript::refuse`]. Past
//! them a connection opens with no step of its own, unless the network
//! refuses the others ([`NetScript::refuse_others`]). A connection whose
//! own steps ran dry plays the shared steps ([`NetScript::shared`]), which
//! every connection draws from in turn; past those, the responder
//! ([`NetScript::respond`]) answers, else the stream ends as a server
//! closing it. A peer ([`NetScript::peer`]) scripts the connections to
//! one host, or one host and port, apart.
//!
//! A read asking a zero timeout, the probe an HTTP layer sends to find
//! whether an idle connection is still open, sees only what the server
//! did while the connection idled: the bytes a reply left, or a
//! [`Close`](NetScriptStep::Close) or a [`Reset`](NetScriptStep::Reset)
//! scripted next. Anything else answers it `TimedOut`, playing nothing.
//!
//! ## Records
//!
//! The network records every request asked, in order
//! ([`NetScript::events`]), each connection with the requests it was
//! written ([`NetScript::connections`]), a request being the bytes
//! written between two reads answered, and the steps no request played
//! ([`NetScript::left`]).
//!
//! [`NetHostStd`]: crate::NetHostStd

use std::{
    collections::VecDeque,
    future::pending,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::{Handle, HostBuffers},
    pump::Answer,
    vocab::Yields,
};
use io_net::{
    Net, NetAnswer, NetClose, NetError, NetIo, NetOpenIo, NetRead, NetSlot, NetWrite, NetYield,
    connect::{NetConnect, NetConnectTo, NetEndpoint, NetOpen, NetProfile},
    datagram::{DatagramIo, NetBind, NetBindData, NetSendTo},
    tls::{NetTlsAccept, NetTlsUpgrade},
    wait::NetWait,
};

/// The first port a datagram socket bound on port 0 gets.
const NET_SCRIPT_EPHEMERAL_PORT: u16 = 49152;

/// What answers a read once the steps of its connection ran dry: the
/// connection's last request in, the step to play out.
type NetScriptResponder = Box<dyn FnMut(&[u8]) -> NetScriptStep + Send>;

/// An in-memory network answering io-net's requests from a script, and
/// recording them.
///
/// A handle: its clones share one network. Scripting a clone made by
/// [`NetScript::peer`] scripts that peer; the inspections of the network
/// itself see every connection, those of a peer its own.
#[derive(Clone)]
pub struct NetScript {
    net: Arc<Mutex<NetScriptNet>>,
    peer: usize,
}

impl NetScript {
    /// A network whose every connection reads `replies` in turn, from the
    /// shared steps.
    pub fn replies<R: Into<Vec<u8>>>(replies: impl IntoIterator<Item = R>) -> Self {
        let net = Self::default();
        net.shared(replies.into_iter().map(NetScriptStep::reply));
        net
    }

    /// The same network, scripting the connections to `name`: `host`, or
    /// `host:port` for one port only, or the path of a Unix socket.
    ///
    /// A connection goes to the peer naming its host and port, else to the
    /// one naming its host, else to the network itself.
    pub fn peer(&self, name: &str) -> Self {
        let mut net = self.lock();
        let found = net.peers.iter().position(|p| p.name == name);

        let peer = found.unwrap_or_else(|| {
            net.peers.push(NetScriptPeer::new(name));
            net.peers.len() - 1
        });

        Self {
            net: Arc::clone(&self.net),
            peer,
        }
    }

    /// Scripts the next connection: it plays `steps`, then the shared
    /// steps.
    pub fn connection(&self, steps: impl IntoIterator<Item = NetScriptStep>) -> &Self {
        let plan = NetScriptPlan::Steps(steps.into_iter().collect());
        self.lock().peers[self.peer].plans.push_back(plan);
        self
    }

    /// Refuses the next connection with `err`.
    pub fn refuse(&self, err: NetError) -> &Self {
        let plan = NetScriptPlan::Refuse(err);
        self.lock().peers[self.peer].plans.push_back(plan);
        self
    }

    /// Refuses every connection past the scripted ones as a server no
    /// longer listening, rather than opening it on the shared steps.
    pub fn refuse_others(&self) -> &Self {
        self.lock().peers[self.peer].refuse_others = true;
        self
    }

    /// Adds `steps` to the shared steps, played by any connection whose own
    /// ran dry, each by the first that reaches it.
    pub fn shared(&self, steps: impl IntoIterator<Item = NetScriptStep>) -> &Self {
        self.lock().peers[self.peer].shared.extend(steps);
        self
    }

    /// Adds `reply` to the shared steps.
    pub fn reply(&self, reply: impl Into<Vec<u8>>) -> &Self {
        self.shared([NetScriptStep::reply(reply)])
    }

    /// Answers every read past the steps by `responder`, given the last
    /// request of the read's connection, empty when none was written.
    ///
    /// It runs with the network unlocked, so it may script or inspect it.
    pub fn respond(&self, responder: impl FnMut(&[u8]) -> NetScriptStep + Send + 'static) -> &Self {
        let responder = Arc::new(Mutex::new(Box::new(responder) as NetScriptResponder));
        self.lock().peers[self.peer].responder = Some(responder);
        self
    }

    /// Every request asked of the network, in order, whatever its peer.
    pub fn events(&self) -> Vec<NetScriptEvent> {
        self.lock().events.clone()
    }

    /// Every connection asked, refused ones included, in order.
    pub fn connections(&self) -> Vec<NetScriptConnection> {
        let net = self.lock();
        let connections = net.connections.iter();
        let connections = connections.filter(|c| self.sees(c.peer));

        connections
            .map(|c| NetScriptConnection {
                to: c.to.clone(),
                handle: c.handle,
                requests: c.requests.clone(),
                closed: c.closed,
            })
            .collect()
    }

    /// Every request written, in the order each began, whatever its
    /// connection.
    pub fn requests(&self) -> Vec<Vec<u8>> {
        let net = self.lock();

        net.requests
            .iter()
            .map(|&(i, request)| (&net.connections[i], request))
            .filter(|(c, _)| self.sees(c.peer))
            .map(|(c, request)| c.requests[request].clone())
            .collect()
    }

    /// How many steps no request played yet: those of the connections
    /// opened and to open, and the shared ones, a refusal to come counting
    /// one.
    pub fn left(&self) -> usize {
        let net = self.lock();

        let opened: usize = net
            .connections
            .iter()
            .filter(|c| self.sees(c.peer))
            .map(|c| c.steps.len())
            .sum();

        let peers = net.peers.iter().enumerate();
        let peers = peers.filter(|(i, _)| self.sees(*i)).map(|(_, peer)| {
            let plans = peer.plans.iter().map(|plan| match plan {
                NetScriptPlan::Steps(steps) => steps.len(),
                NetScriptPlan::Refuse(_) => 1,
            });

            plans.sum::<usize>() + peer.shared.len()
        });

        opened + peers.sum::<usize>()
    }

    /// Opens a connection to `endpoint`, the next one its peer scripted,
    /// giving its handle; handles count from 0, connections and datagram
    /// sockets together.
    pub fn connect(
        &mut self,
        endpoint: NetEndpoint,
        profile: NetProfile,
    ) -> Result<Handle, NetError> {
        let mut net = self.lock();
        let to = NetConnectTo { endpoint, profile };
        let peer = net.route(&to.endpoint);

        let (steps, refusal) = match net.peers[peer].plans.pop_front() {
            Some(NetScriptPlan::Steps(steps)) => (steps, None),
            Some(NetScriptPlan::Refuse(err)) => (VecDeque::new(), Some(err)),
            None if net.peers[peer].refuse_others => (VecDeque::new(), Some(refused())),
            None => (VecDeque::new(), None),
        };

        let connected = match refusal {
            Some(err) => Err(err),
            None => Ok(net.handle()),
        };

        let handle = connected.as_ref().ok().copied();
        let event = NetScriptEvent::Connect {
            to: to.clone(),
            handle,
        };
        net.events.push(event);

        net.connections.push(NetScriptConn {
            to,
            peer,
            handle,
            steps,
            unread: VecDeque::new(),
            requests: Vec::new(),
            answered: true,
            closed: false,
        });

        connected
    }

    /// Upgrades the connection `handle` to TLS as the client: it succeeds
    /// on any connection open.
    pub fn tls_upgrade(
        &mut self,
        handle: Handle,
        host: &str,
        alpn: Vec<String>,
    ) -> Result<(), NetError> {
        let mut net = self.lock();
        let host = host.to_owned();
        let event = NetScriptEvent::TlsUpgrade { handle, host, alpn };
        net.events.push(event);
        net.index(handle).map(drop)
    }

    /// Accepts TLS on the connection `handle` as the server: it succeeds on
    /// any connection open.
    pub fn tls_accept(&mut self, handle: Handle, alpn: Vec<String>) -> Result<(), NetError> {
        let mut net = self.lock();
        net.events.push(NetScriptEvent::TlsAccept { handle, alpn });
        net.index(handle).map(drop)
    }

    /// Reads the connection `handle` into `spare`: what a reply left, else
    /// its next step played, zero bytes being the end of the stream.
    ///
    /// A zero timeout plays only a [`NetScriptStep::Close`] or a
    /// [`NetScriptStep::Reset`] scripted next, else answers
    /// [`NetError::TimedOut`]. A [`NetScriptStep::Hang`] panics: only an
    /// asynchronous catalogue leaves a read unanswered.
    pub fn read(
        &mut self,
        handle: Handle,
        spare: &mut [u8],
        timeout: Option<Duration>,
    ) -> Result<usize, NetError> {
        let mut net = self.lock();
        net.events.push(NetScriptEvent::Read { handle, timeout });
        let i = net.index(handle)?;

        if !net.connections[i].unread.is_empty() {
            net.connections[i].answered = true;
            return Ok(net.connections[i].fill(spare));
        }

        let probe = timeout == Some(Duration::ZERO);
        let idle = matches!(
            net.front(i),
            Some(NetScriptStep::Close | NetScriptStep::Reset)
        );

        if probe && !idle {
            return Err(NetError::TimedOut);
        }

        let step = match net.pop(i) {
            Some(step) => step,
            None => {
                let peer = net.connections[i].peer;
                let Some(responder) = net.peers[peer].responder.clone() else {
                    net.connections[i].answered = true;
                    return Ok(0);
                };

                let request = net.connections[i].requests.last().cloned();
                drop(net);

                let mut responder = responder.lock().unwrap_or_else(PoisonError::into_inner);
                let step = responder(request.as_deref().unwrap_or_default());
                drop(responder);

                net = self.lock();
                step
            }
        };

        net.connections[i].answered = true;
        net.connections[i].play(step, spare)
    }

    /// Writes `bytes` to the connection `handle`, recorded in its current
    /// request, unless its next step is a [`NetScriptStep::FailWrite`].
    pub fn write(&mut self, handle: Handle, bytes: &[u8]) -> Result<(), NetError> {
        let mut guard = self.lock();
        let net = &mut *guard;
        let event = NetScriptEvent::Write {
            handle,
            bytes: bytes.to_vec(),
        };
        net.events.push(event);
        let i = net.index(handle)?;

        if matches!(net.front(i), Some(NetScriptStep::FailWrite(_)))
            && let Some(NetScriptStep::FailWrite(err)) = net.pop(i)
        {
            return Err(err);
        }

        let connection = &mut net.connections[i];

        match connection.requests.last_mut() {
            Some(request) if !connection.answered => request.extend_from_slice(bytes),
            _ => {
                net.requests.push((i, connection.requests.len()));
                connection.requests.push(bytes.to_vec());
                connection.answered = false;
            }
        }

        Ok(())
    }

    /// Closes a connection or a datagram socket; its next requests fail.
    pub fn close(&mut self, handle: Handle) -> Result<(), NetError> {
        let mut net = self.lock();
        net.events.push(NetScriptEvent::Close(handle));

        if let Some(socket) = net
            .sockets
            .iter_mut()
            .find(|s| s.handle == handle && !s.closed)
        {
            socket.closed = true;
            return Ok(());
        }

        let i = net.index(handle)?;
        net.connections[i].closed = true;
        Ok(())
    }

    /// Binds a datagram socket on `local`, port 0 taking the next port from
    /// 49152 on.
    pub fn bind(&mut self, local: SocketAddr) -> Result<NetBindData, NetError> {
        let mut net = self.lock();
        let handle = net.handle();
        let mut bound = local;

        if bound.port() == 0 {
            let port = NET_SCRIPT_EPHEMERAL_PORT + net.sockets.len() as u16;
            bound.set_port(port);
        }

        net.events.push(NetScriptEvent::Bind { handle, local });
        net.sockets.push(NetScriptSocket {
            handle,
            closed: false,
        });

        Ok(NetBindData {
            handle,
            local: bound,
        })
    }

    /// Sends `datagram` from the socket `handle` to `peer`, recorded only,
    /// handing the buffer back emptied.
    pub fn send_to(
        &mut self,
        handle: Handle,
        peer: SocketAddr,
        datagram: Vec<u8>,
    ) -> Result<Vec<u8>, NetError> {
        let mut net = self.lock();
        let mut datagram = datagram;
        let event = NetScriptEvent::SendTo {
            handle,
            peer,
            datagram: datagram.clone(),
        };
        net.events.push(event);

        if !net.sockets.iter().any(|s| s.handle == handle && !s.closed) {
            let err = io::Error::new(io::ErrorKind::NotFound, "Unknown datagram socket");
            return Err(NetError::failed(err));
        }

        datagram.clear();
        Ok(datagram)
    }

    /// Whether the next read of `handle` asking `timeout` plays a
    /// [`NetScriptStep::Hang`].
    fn hangs(&self, handle: Handle, timeout: Option<Duration>) -> bool {
        let net = self.lock();

        let Ok(i) = net.index(handle) else {
            return false;
        };

        let idle = net.connections[i].unread.is_empty();
        let probe = timeout == Some(Duration::ZERO);
        idle && !probe && matches!(net.front(i), Some(NetScriptStep::Hang))
    }

    /// Whether this handle sees the connections of `peer`: the network
    /// sees every one.
    fn sees(&self, peer: usize) -> bool {
        self.peer == 0 || self.peer == peer
    }

    fn lock(&self) -> MutexGuard<'_, NetScriptNet> {
        self.net.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A network with no connection scripted: each connection opens with no
/// step, so its first read ends the stream.
impl Default for NetScript {
    fn default() -> Self {
        let net = NetScriptNet {
            peers: vec![NetScriptPeer::new("")],
            connections: Vec::new(),
            sockets: Vec::new(),
            requests: Vec::new(),
            events: Vec::new(),
            next: 0,
        };

        Self {
            net: Arc::new(Mutex::new(net)),
            peer: 0,
        }
    }
}

/// A script is the configuration of a catalogue holding it alone.
impl AsRef<NetScript> for NetScript {
    fn as_ref(&self) -> &NetScript {
        self
    }
}

/// Built from the configuration's script, cloned: the `App` holds the
/// same network as the test.
impl<'a> app::Module<'a> for NetScript {
    type Vocab = Net;
    type View = &'a NetScript;

    fn new(script: &'a NetScript) -> Self {
        script.clone()
    }
}

/// Serves io-net's network group from the script, `NetConnect` and
/// `NetOpen` alike: the script has no front.
///
/// `NetWait` is refused as `Unsupported`: the script holds no datagram to
/// receive and no clock.
impl<V> Serve<Net, V> for NetScript
where
    V: NetIo + NetOpenIo + DatagramIo + Yields<NetTlsAccept>,
{
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
        match ask {
            NetYield::Connect(to) => match self.connect(to.endpoint, to.profile) {
                Ok(handle) => answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle))),
                Err(err) => answer.fail::<NetConnect>(err),
            },
            NetYield::Open(to) => match self.connect(to.endpoint, to.profile) {
                Ok(handle) => answer.reply(<V as Yields<NetOpen>>::reply(Ok(handle))),
                Err(err) => answer.fail::<NetOpen>(err),
            },
            NetYield::TlsUpgrade(params) => {
                let upgraded = self.tls_upgrade(params.handle, &params.host, params.alpn);
                answer.reply(<V as Yields<NetTlsUpgrade>>::reply(upgraded));
            }
            NetYield::TlsAccept(params) => {
                let accepted = self.tls_accept(params.handle, params.alpn);
                answer.reply(<V as Yields<NetTlsAccept>>::reply(accepted));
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
            NetYield::Wait(_) => {
                let err = "NetScript answers no wait: it has no datagram and no clock";
                let err = io::Error::new(io::ErrorKind::Unsupported, err);
                answer.fail::<NetWait>(NetError::failed(err));
            }
        }
    }
}

/// Serves as the blocking `Serve` does, a read meeting a
/// [`NetScriptStep::Hang`] left pending for ever.
impl<V> ServeAsync<Net, V> for NetScript
where
    V: NetIo + NetOpenIo + DatagramIo + Yields<NetTlsAccept>,
{
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        if let NetYield::Read(params) = &ask
            && self.hangs(params.handle, params.timeout)
        {
            pending::<()>().await;
        }

        Serve::<Net, V>::serve(self, ask, answer);
    }
}

/// The module `app!` reads.
pub type Module<'a> = NetScript;

/// Its slot.
pub type Slot = NetSlot;

/// What a connection does when a request meets it.
#[derive(Clone, Debug)]
pub enum NetScriptStep {
    /// A read gets these bytes, as many as its buffer takes, the rest
    /// going to the next reads; none ends the stream.
    Reply(Vec<u8>),
    /// The server closed the connection while it idled: a read ends the
    /// stream, a probe included.
    Close,
    /// The server reset the connection while it idled: a read fails with
    /// an `io::Error` of kind `ConnectionReset`, a probe included.
    Reset,
    /// The server closes the connection once the request came: a read ends
    /// the stream, a probe before it finding the connection open.
    End,
    /// A read fails with this error, a probe before it finding the
    /// connection open.
    Fail(NetError),
    /// The next write fails with this error, writing nothing; a read
    /// meeting it ends the stream.
    FailWrite(NetError),
    /// A read is never answered, under an asynchronous catalogue; a
    /// blocking one panics, and so does a responder answering it.
    Hang,
}

impl NetScriptStep {
    /// A [`NetScriptStep::Reply`] of `bytes`.
    pub fn reply(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Reply(bytes.into())
    }
}

/// A request asked of a [`NetScript`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetScriptEvent {
    /// A connection asked, through `NetConnect` or `NetOpen`, and its
    /// handle, none when refused.
    Connect {
        /// Where it connects, and its profile.
        to: NetConnectTo,
        /// Its handle, none when refused.
        handle: Option<Handle>,
    },
    /// A TLS upgrade as the client.
    TlsUpgrade {
        /// The connection upgraded.
        handle: Handle,
        /// The name the certificate would be verified against.
        host: String,
        /// The protocols offered through ALPN.
        alpn: Vec<String>,
    },
    /// A TLS accept as the server.
    TlsAccept {
        /// The connection upgraded.
        handle: Handle,
        /// The protocols accepted through ALPN.
        alpn: Vec<String>,
    },
    /// A write, failed or not.
    Write {
        /// The connection written.
        handle: Handle,
        /// The bytes asked to be written.
        bytes: Vec<u8>,
    },
    /// A read, and the timeout it asked.
    Read {
        /// The connection read.
        handle: Handle,
        /// The timeout it asked.
        timeout: Option<Duration>,
    },
    /// A close of a connection or a datagram socket.
    Close(Handle),
    /// A datagram socket bound.
    Bind {
        /// Its handle.
        handle: Handle,
        /// The address asked.
        local: SocketAddr,
    },
    /// A datagram sent.
    SendTo {
        /// The socket it was sent from.
        handle: Handle,
        /// The peer it was sent to.
        peer: SocketAddr,
        /// The datagram.
        datagram: Vec<u8>,
    },
}

/// A connection asked of a [`NetScript`], and what it was written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetScriptConnection {
    /// Where it connected, and its profile.
    pub to: NetConnectTo,
    /// Its handle, none when refused.
    pub handle: Option<Handle>,
    /// The requests it was written, each the bytes written between two
    /// reads answered.
    pub requests: Vec<Vec<u8>>,
    /// Whether it was closed.
    pub closed: bool,
}

impl NetScriptConnection {
    /// Every byte it was written.
    pub fn written(&self) -> Vec<u8> {
        self.requests.concat()
    }
}

/// The state every clone of a [`NetScript`] shares.
struct NetScriptNet {
    peers: Vec<NetScriptPeer>,
    connections: Vec<NetScriptConn>,
    sockets: Vec<NetScriptSocket>,
    requests: Vec<(usize, usize)>,
    events: Vec<NetScriptEvent>,
    next: u32,
}

impl NetScriptNet {
    /// The next handle, connections and datagram sockets counting together.
    fn handle(&mut self) -> Handle {
        let handle = Handle(self.next);
        self.next += 1;
        handle
    }

    /// The peer `endpoint` goes to: the one naming its host and port, else
    /// its host, else the network itself.
    fn route(&self, endpoint: &NetEndpoint) -> usize {
        let (host, port) = match endpoint {
            NetEndpoint::Tcp { host, port } | NetEndpoint::Tls { host, port, .. } => {
                (host.as_str(), Some(*port))
            }
            NetEndpoint::Unix(path) => (path.as_str(), None),
        };

        let named = |name: &str| self.peers.iter().skip(1).position(|p| p.name == name);
        let exact = port.and_then(|port| named(&format!("{host}:{port}")));
        exact.or_else(|| named(host)).map_or(0, |i| i + 1)
    }

    /// The index of the open connection `handle`.
    fn index(&self, handle: Handle) -> Result<usize, NetError> {
        let connections = self.connections.iter();
        let mut open = connections.map(|c| c.handle == Some(handle) && !c.closed);

        open.position(|open| open).ok_or_else(|| {
            let err = io::Error::new(io::ErrorKind::NotFound, "Unknown stream");
            NetError::failed(err)
        })
    }

    /// The next step of connection `i`: its own, else the shared one.
    fn front(&self, i: usize) -> Option<&NetScriptStep> {
        let connection = &self.connections[i];
        let shared = &self.peers[connection.peer].shared;
        connection.steps.front().or_else(|| shared.front())
    }

    /// Takes the next step of connection `i`: its own, else the shared one.
    fn pop(&mut self, i: usize) -> Option<NetScriptStep> {
        let connection = &mut self.connections[i];
        let shared = &mut self.peers[connection.peer].shared;
        connection.steps.pop_front().or_else(|| shared.pop_front())
    }
}

/// The script of the connections to one name.
struct NetScriptPeer {
    name: String,
    plans: VecDeque<NetScriptPlan>,
    shared: VecDeque<NetScriptStep>,
    responder: Option<Arc<Mutex<NetScriptResponder>>>,
    refuse_others: bool,
}

impl NetScriptPeer {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            plans: VecDeque::new(),
            shared: VecDeque::new(),
            responder: None,
            refuse_others: false,
        }
    }
}

/// What the next connection to a peer does.
enum NetScriptPlan {
    Steps(VecDeque<NetScriptStep>),
    Refuse(NetError),
}

/// A connection, its steps left and what it was written.
struct NetScriptConn {
    to: NetConnectTo,
    peer: usize,
    handle: Option<Handle>,
    steps: VecDeque<NetScriptStep>,
    unread: VecDeque<u8>,
    requests: Vec<Vec<u8>>,
    answered: bool,
    closed: bool,
}

impl NetScriptConn {
    /// Hands `spare` what a reply left, the rest kept.
    fn fill(&mut self, spare: &mut [u8]) -> usize {
        let n = spare.len().min(self.unread.len());

        for (byte, unread) in spare.iter_mut().zip(self.unread.drain(..n)) {
            *byte = unread;
        }

        n
    }

    /// Plays `step` for a read into `spare`.
    fn play(&mut self, step: NetScriptStep, spare: &mut [u8]) -> Result<usize, NetError> {
        match step {
            NetScriptStep::Reply(bytes) => {
                self.unread.extend(bytes);
                Ok(self.fill(spare))
            }
            NetScriptStep::Reset => {
                let err = io::Error::new(io::ErrorKind::ConnectionReset, "Connection reset");
                Err(NetError::failed(err))
            }
            NetScriptStep::Fail(err) => Err(err),
            NetScriptStep::Hang => {
                panic!("A blocking read cannot hang: run the catalogue asynchronously")
            }
            NetScriptStep::Close | NetScriptStep::End | NetScriptStep::FailWrite(_) => Ok(0),
        }
    }
}

/// A datagram socket.
struct NetScriptSocket {
    handle: Handle,
    closed: bool,
}

/// The failure of a connection no server listens for.
fn refused() -> NetError {
    let err = io::Error::new(io::ErrorKind::ConnectionRefused, "Connection refused");
    NetError::failed(err)
}
