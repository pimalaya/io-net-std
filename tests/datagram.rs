//! # Datagram
//!
//! `NetHostStd` datagram sockets over loopback UDP: a bind on port 0, a
//! datagram sent whole to a std peer, a socket closed, and, through the
//! net module of a catalogue, sockets numbered and closed alongside
//! streams.

mod env_std;

use std::{
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::Arc,
    time::Duration,
};

use io_free::{app, buffer::Handle, run::Run};
use io_net::{
    NetAsk, NetError,
    connect::{NetEndpoint, NetProfile},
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
    let mut host = NetHostStd::new(Arc::new(view));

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
    let mut host = NetHostStd::new(Arc::new(view));

    let bound = host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    host.close(bound.handle).unwrap();

    let peer_addr = peer.local_addr().unwrap();
    let sent = host.send_to(bound.handle, peer_addr, b"hello".to_vec());
    assert!(matches!(sent, Err(NetError::Failed(_))), "{sent:?}");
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
