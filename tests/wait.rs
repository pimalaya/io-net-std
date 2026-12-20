//! # Wait
//!
//! `NetWait` answered by the net module of a catalogue on real loopback
//! sockets: a datagram whole on one of several handles, the deadline on
//! io-time-std's clock, a notification from another thread, a stream's
//! bytes, a TLS stream holding decrypted plaintext, a filter dropping a
//! datagram, and two waits in a row losing no datagram.

mod env_std;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use io_free::{app, buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError,
    connect::{NetEndpoint, NetProfile},
    datagram::NetFilter,
    wait::{NetHandles, NetWaitFor, NetWake, NetWoken},
};
use io_net_std::view::NetView;

app! {
    net: io_net_std;
    env: env_std;
}

struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

/// What a wait ended with, owned.
#[derive(Debug, Eq, PartialEq)]
enum Seen {
    Datagram(Handle, SocketAddr, Vec<u8>),
    Bytes(Handle, Vec<u8>, bool),
    Deadline,
    Notified,
}

fn app() -> App<'static> {
    App::new(&Config(Arc::new(NetView::default())))
}

fn seen(wake: NetWake<'_>) -> (Option<Duration>, Seen) {
    let seen = match wake.woken {
        NetWoken::Datagram { handle, from, view } => {
            Seen::Datagram(handle, from, view.data().to_vec())
        }
        NetWoken::Bytes { handle, view } => Seen::Bytes(handle, view.data().to_vec(), view.eof()),
        NetWoken::Deadline => Seen::Deadline,
        NetWoken::Notified => Seen::Notified,
    };

    (wake.now, seen)
}

async fn wait(io: Io<AppVocab>, wait: NetWaitFor) -> Result<(Option<Duration>, Seen), NetError> {
    io.wait(wait, seen).await
}

fn waiting(handles: &[Handle], deadline: Option<Duration>) -> NetWaitFor {
    let mut set = NetHandles::none();

    for handle in handles {
        set.push(*handle);
    }

    NetWaitFor {
        handles: set,
        deadline,
        filter: NetFilter::ANY,
    }
}

fn in_ms(ms: u64) -> Option<Duration> {
    Some(io_time_std::now() + Duration::from_millis(ms))
}

fn bind(app: &mut App<'_>) -> (Handle, SocketAddr) {
    let bound = app
        .run(|io| async move { io.bind("127.0.0.1:0".parse().unwrap()).await })
        .unwrap();

    (bound.handle, bound.local)
}

#[test]
fn a_datagram_comes_whole_on_one_of_several_handles() {
    let mut app = app();
    let (first, _) = bind(&mut app);
    let (second, local) = bind(&mut app);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.send_to(b"hello", local).unwrap();

    let ask = waiting(&[first, second], in_ms(5_000));
    let (now, seen) = app.run(|io| wait(io, ask)).unwrap();

    let from = peer.local_addr().unwrap();
    assert_eq!(seen, Seen::Datagram(second, from, b"hello".to_vec()));
    assert!(now.is_some());
}

#[test]
fn the_deadline_ends_a_wait_with_nothing() {
    let mut app = app();
    let (handle, _) = bind(&mut app);

    let deadline = in_ms(80);
    let start = Instant::now();
    let ask = waiting(&[handle], deadline);
    let (now, seen) = app.run(|io| wait(io, ask)).unwrap();

    assert_eq!(seen, Seen::Deadline);
    assert!(now.unwrap() >= deadline.unwrap(), "{now:?}");
    assert!(start.elapsed() >= Duration::from_millis(80));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_deadline_already_past_answers_at_once() {
    let mut app = app();
    let (handle, _) = bind(&mut app);

    let ask = waiting(&[handle], Some(Duration::ZERO));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();

    assert_eq!(seen, Seen::Deadline);
}

#[test]
fn a_notification_from_another_thread_ends_a_wait() {
    let mut app = app();
    let (handle, _) = bind(&mut app);
    let notifier = app.modules.net.notifier().unwrap();

    let thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        notifier.notify().unwrap();
    });

    let start = Instant::now();
    let ask = waiting(&[handle], None);
    let (now, seen) = app.run(|io| wait(io, ask)).unwrap();
    thread.join().unwrap();

    assert_eq!(seen, Seen::Notified);
    assert!(now.is_some());
    assert!(start.elapsed() >= Duration::from_millis(50));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_notification_sent_before_the_wait_ends_the_next_one_only() {
    let mut app = app();
    let notifier = app.modules.net.notifier().unwrap();
    notifier.notify().unwrap();
    notifier.clone().notify().unwrap();

    let ask = waiting(&[], in_ms(5_000));
    let (_, first) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(first, Seen::Notified);

    let ask = waiting(&[], in_ms(50));
    let (_, second) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(second, Seen::Deadline);
}

fn stream(app: &mut App<'_>, port: u16) -> Handle {
    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port,
    };

    app.run(|io| async move { io.connect(endpoint, NetProfile::default()).await })
        .unwrap()
}

#[test]
fn a_streams_bytes_and_end_end_a_wait() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let peer = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_millis(50));
        tcp.write_all(b"* HELLO\r\n").unwrap();
        thread::sleep(Duration::from_millis(50));
    });

    let mut app = app();
    let (socket, _) = bind(&mut app);
    let handle = stream(&mut app, port);

    let ask = waiting(&[socket, handle], in_ms(5_000));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Bytes(handle, b"* HELLO\r\n".to_vec(), false));

    app.run(|io| async move {
        io.read(handle, |mut view| {
            let n = view.data().len();
            view.consume(n);
        })
        .await
    })
    .unwrap();

    peer.join().unwrap();

    let ask = waiting(&[handle], in_ms(5_000));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Bytes(handle, Vec::new(), true));
}

#[test]
fn a_filter_drops_the_datagrams_it_refuses() {
    let mut app = app();
    let (handle, local) = bind(&mut app);

    let wanted = UdpSocket::bind("127.0.0.1:0").unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    other.send_to(b"noise", local).unwrap();
    other.send_to(b"more noise", local).unwrap();
    wanted.send_to(b"signal", local).unwrap();
    other.send_to(b"late noise", local).unwrap();

    let mut ask = waiting(&[handle], in_ms(5_000));
    ask.filter = NetFilter::ANY.from(wanted.local_addr().unwrap());
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();

    let from = wanted.local_addr().unwrap();
    assert_eq!(seen, Seen::Datagram(handle, from, b"signal".to_vec()));

    let ask = waiting(&[handle], in_ms(100));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    let from = other.local_addr().unwrap();
    assert_eq!(seen, Seen::Datagram(handle, from, b"late noise".to_vec()));
}

#[test]
fn two_waits_in_a_row_lose_no_datagram() {
    let mut app = app();
    let (handle, local) = bind(&mut app);

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = peer.local_addr().unwrap();

    for n in 0..5u8 {
        peer.send_to(&[n; 3], local).unwrap();
    }

    for n in 0..5u8 {
        let ask = waiting(&[handle], in_ms(5_000));
        let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
        assert_eq!(seen, Seen::Datagram(handle, from, vec![n; 3]));
    }

    let ask = waiting(&[handle], in_ms(30));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Deadline);
}

#[test]
fn a_wait_on_an_unknown_handle_fails() {
    let mut app = app();

    let ask = waiting(&[Handle(42)], in_ms(50));
    let waited = app.run(|io| wait(io, ask));

    assert!(matches!(waited, Err(NetError::Failed(_))), "{waited:?}");
}

#[test]
fn a_stream_closed_by_its_peer_ends_the_wait() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut app = app();
    let handle = stream(&mut app, port);
    let (mut tcp, _): (TcpStream, _) = listener.accept().unwrap();
    let mut byte = [0u8; 1];
    tcp.set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let _ = tcp.read(&mut byte);
    drop(tcp);

    let ask = waiting(&[handle], in_ms(5_000));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Bytes(handle, Vec::new(), true));
}

#[cfg(feature = "rustls-ring")]
mod tls {
    use std::{env, fs, io::Write, net::TcpListener, path::PathBuf, process, sync::Arc, thread};

    use io_net::{
        NetAsk,
        connect::{NetEndpoint, NetProfile},
    };
    use io_net_std::{
        tls::{Tls, TlsProvider, TlsServer},
        view::{NetProfileView, NetView},
    };
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::{
        ServerConfig, ServerConnection, StreamOwned,
        crypto::ring::default_provider,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };

    use io_free::run::Run;

    use super::{App, Config, Seen, wait, waiting};

    /// 10 000 bytes in one TLS record: a read of 16 leaves the rest
    /// decrypted in the session, the socket empty.
    const PAYLOAD: usize = 10_000;

    #[test]
    fn plaintext_already_decrypted_ends_a_wait_at_once() {
        let _ = default_provider().install_default();
        let dir: PathBuf = env::temp_dir().join(format!("io-net-std-wait-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "wait CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();

        let chain = CertificateDer::pem_slice_iter(cert.pem().as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, der)
            .unwrap();
        config.send_tls13_tickets = 0;
        let config = Arc::new(config);

        let ca = dir.join("ca.pem");
        fs::write(&ca, ca_cert.pem()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let (done, held) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(config).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            tls.write_all(&vec![7u8; PAYLOAD]).unwrap();
            tls.flush().unwrap();
            let _ = held.recv();
        });

        let tls = Tls {
            provider: Some(TlsProvider::Rustls),
            server: Some(TlsServer { cert: ca }),
            ..Default::default()
        };
        let profile = NetProfileView {
            tls,
            ..Default::default()
        };
        let mut view = NetView::default();
        view.profiles.insert(NetProfile::default(), profile);

        let mut app = App::new(&Config(Arc::new(view)));
        let endpoint = NetEndpoint::Tls {
            host: "localhost".into(),
            port,
            alpn: Vec::new(),
        };
        let handle = app
            .run(|io| async move { io.connect(endpoint, NetProfile::default()).await })
            .unwrap();

        thread::sleep(std::time::Duration::from_millis(200));
        app.buffers = io_free::buffer::ReadBuffers::new(16, 16);
        let first = app
            .run(|io| async move {
                io.read(handle, |mut view| {
                    let n = view.data().len();
                    view.consume(n);
                    n
                })
                .await
            })
            .unwrap();
        assert!(first < PAYLOAD, "read {first} bytes");

        let ask = waiting(&[handle], super::in_ms(1_000));
        let (_, seen) = app.run(|io| wait(io, ask)).unwrap();

        let Seen::Bytes(seen, bytes, false) = seen else {
            panic!("expected the buffered plaintext, got {seen:?}");
        };
        assert_eq!(seen, handle);
        assert!(!bytes.is_empty());
        assert!(bytes.iter().all(|byte| *byte == 7));
        assert!(first + bytes.len() <= PAYLOAD);

        done.send(()).unwrap();
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_socket_unwatched_by_a_wait_loses_nothing_when_watched_again() {
    let mut app = app();
    let (first, first_local) = bind(&mut app);
    let (second, second_local) = bind(&mut app);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = peer.local_addr().unwrap();

    let ask = waiting(&[first], in_ms(30));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Deadline);

    peer.send_to(b"second", second_local).unwrap();
    let ask = waiting(&[second], in_ms(5_000));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Datagram(second, from, b"second".to_vec()));

    peer.send_to(b"first", first_local).unwrap();
    let ask = waiting(&[first, second], in_ms(5_000));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Datagram(first, from, b"first".to_vec()));
}

#[test]
fn a_datagram_sent_while_a_wait_blocks_ends_it_wait_after_wait() {
    let mut app = app();
    let (handle, local) = bind(&mut app);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = peer.local_addr().unwrap();

    let thread = thread::spawn(move || {
        for n in 0..4u8 {
            thread::sleep(Duration::from_millis(40));
            peer.send_to(&[n], local).unwrap();
        }
    });

    for n in 0..4u8 {
        let ask = waiting(&[handle], in_ms(5_000));
        let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
        assert_eq!(seen, Seen::Datagram(handle, from, vec![n]));
    }

    thread.join().unwrap();
}

#[test]
fn a_closed_socket_ends_no_later_wait() {
    let mut app = app();
    let (closed, closed_local) = bind(&mut app);
    let (open, open_local) = bind(&mut app);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let from = peer.local_addr().unwrap();

    let ask = waiting(&[closed, open], in_ms(30));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Deadline);

    app.run(|io| async move { io.close(closed).await }).unwrap();
    peer.send_to(b"gone", closed_local).unwrap();
    peer.send_to(b"here", open_local).unwrap();

    let ask = waiting(&[open], in_ms(5_000));
    let (_, seen) = app.run(|io| wait(io, ask)).unwrap();
    assert_eq!(seen, Seen::Datagram(open, from, b"here".to_vec()));

    let ask = waiting(&[closed], in_ms(5_000));
    let result = app.run(|io| wait(io, ask));
    assert!(matches!(result, Err(NetError::Failed(_))), "{result:?}");
}
