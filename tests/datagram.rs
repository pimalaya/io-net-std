//! # Datagram
//!
//! `NetHostStd` datagram sockets over loopback UDP: a bind on port 0, a
//! datagram sent whole to a std peer, a socket closed, and, through the
//! net module of a catalogue, sockets numbered and closed alongside
//! streams and the wait a coroutine asks refused.

mod env_std;

use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::Arc,
    time::Duration,
};

use io_free::{app, buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError,
    connect::{NetEndpoint, NetProfile},
    datagram::DatagramIo,
    wait::NetWaitFor,
};
use io_net_std::{NetHostStd, view::NetView};

/// The application's configuration: the view alone, shared.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

app! {
    net: io_net_std;
    env: env_std;
}

/// A std UDP peer on loopback, reading for 5 s at most.
fn peer() -> UdpSocket {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    peer
}

#[test]
fn a_datagram_reaches_its_peer_whole() {
    let peer = peer();
    let view = NetView::default();
    let mut host = NetHostStd::new(std::sync::Arc::new(view));

    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let bound = host.bind(local).unwrap();
    assert_ne!(bound.local.port(), 0);

    let datagram = b"hello".to_vec();
    let capacity = datagram.capacity();
    let peer_addr = peer.local_addr().unwrap();
    let emptied = host.send_to(bound.handle, peer_addr, datagram).unwrap();
    assert!(emptied.is_empty());
    assert_eq!(emptied.capacity(), capacity);

    let mut buf = [0u8; 16];
    let (n, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");
    assert_eq!(from, bound.local);
}

#[test]
fn a_closed_socket_sends_nothing() {
    let peer = peer();
    let view = NetView::default();
    let mut host = NetHostStd::new(std::sync::Arc::new(view));

    let bound = host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    host.close(bound.handle).unwrap();

    let peer_addr = peer.local_addr().unwrap();
    let sent = host.send_to(bound.handle, peer_addr, b"hello".to_vec());
    assert!(matches!(sent, Err(NetError::Failed(_))), "{sent:?}");
}

#[test]
fn datagram_sockets_and_streams_share_no_handle() {
    let view = NetView::default();
    let mut host = NetHostStd::new(std::sync::Arc::new(view));

    let first = host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let next = host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    assert_eq!(first.handle, Handle(0));
    assert_eq!(next.handle, Handle(1));
}

/// Binds a socket, sends one datagram to `peer`, then waits on it.
async fn bind_send_wait<V: DatagramIo>(io: Io<V>, peer: SocketAddr) -> Result<(), NetError> {
    let bound = io.bind("127.0.0.1:0".parse().unwrap()).await?;
    io.send_to(bound.handle, peer, b"ping".to_vec()).await?;

    let wait = NetWaitFor::one(bound.handle, None);
    io.wait(wait, |_| ()).await
}

#[test]
fn a_wait_is_refused_after_the_requests_answered() {
    let peer = peer();
    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));

    let output = app.run(|io| bind_send_wait(io, peer.local_addr().unwrap()));

    let mut buf = [0u8; 16];
    let (n, _) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"ping");

    let Err(NetError::Failed(err)) = output else {
        panic!("expected the wait refused, got {output:?}");
    };
    let kind = err.downcast_ref::<io::Error>().map(io::Error::kind);
    assert_eq!(kind, Some(io::ErrorKind::Unsupported));
}

/// One module holds streams and sockets: a socket takes the next handle of
/// the stream before it, and the net slot's `NetClose` closes either.
#[test]
fn the_net_module_numbers_and_closes_sockets_and_streams_together() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port: listener.local_addr().unwrap().port(),
    };
    let peer = peer();
    let peer_addr = peer.local_addr().unwrap();
    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));

    let (stream, socket, after_close) = app
        .run(|io| async move {
            let stream = io.connect(endpoint, NetProfile::default()).await?;
            let socket = io.bind("127.0.0.1:0".parse().unwrap()).await?.handle;
            io.close(socket).await?;
            io.close(stream).await?;
            let after_close = io.send_to(socket, peer_addr, b"x".to_vec()).await;
            Ok::<_, NetError>((stream, socket, after_close))
        })
        .unwrap();

    assert_eq!((stream, socket), (Handle(0), Handle(1)));
    assert!(matches!(after_close, Err(NetError::Failed(_))));
}
