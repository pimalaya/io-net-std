//! # Script
//!
//! The scripted network of the `script` feature: the module of a test
//! catalogue, blocking and asynchronous, and a value an application's own
//! net module holds beside `NetHostStd`. Each connection plays its steps,
//! then the shared ones, then the responder, else ends; a probe sees only
//! what the server did while idle; peers route by host or host and port;
//! and the records tell what each connection was written.

mod env_std;

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};

use io_free::{
    buffer::Handle,
    run::{Run, RunAsync},
};
use io_net::{
    NetAsk, NetError,
    connect::{NetConnectTo, NetEndpoint, NetProfile},
    wait::NetWaitFor,
};
use io_net_std::{
    script::{NetScript, NetScriptConnection, NetScriptEvent, NetScriptStep},
    view::NetView,
};

/// A blocking catalogue holding the script alone.
mod blocking {
    use io_free::app;

    app! {
        net: io_net_std::script;
    }
}

/// An asynchronous catalogue holding the script alone.
mod futures {
    use io_free::app_async;

    app_async! {
        net: io_net_std::script;
    }
}

/// An application's own net module: io-net-std's host, or a script.
mod wrapper {
    use std::{future::Future, sync::Arc};

    use io_env::EnvGet;
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        io::Io,
        pump::Answer,
        vocab::{Vocab, Yields},
    };
    use io_net::{
        Net, NetIo, NetOpenIo, NetSlot, NetYield, datagram::DatagramIo, tls::NetTlsAccept,
    };
    use io_net_std::{NetHostStd, script::NetScript, view::NetView};

    /// What answers the network requests.
    pub enum NetModule {
        Std(Box<NetHostStd>),
        Script(NetScript),
    }

    impl app::Module<'_> for NetModule {
        type Vocab = Net;
        type View = Arc<NetView>;

        fn new(view: Arc<NetView>) -> Self {
            Self::Std(Box::new(NetHostStd::new(view)))
        }
    }

    impl<V> Serve<Net, V> for NetModule
    where
        V: NetIo + NetOpenIo + DatagramIo + Yields<NetTlsAccept> + Yields<EnvGet>,
    {
        fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
            match self {
                Self::Std(host) => Serve::<Net, V>::serve(&mut **host, ask, answer),
                Self::Script(script) => Serve::<Net, V>::serve(script, ask, answer),
            }
        }

        fn front(
            &self,
            io: Io<V>,
            ask: NetYield,
        ) -> Result<impl Future<Output = <V as Vocab>::Output<'static>> + use<V>, NetYield>
        {
            match self {
                Self::Std(host) => Serve::<Net, V>::front(&**host, io, ask),
                Self::Script(_) => Err(ask),
            }
        }
    }

    /// The module `app!` reads.
    pub type Module<'a> = NetModule;

    /// Its slot.
    pub type Slot = NetSlot;
}

/// A catalogue over the application's own net module.
mod wrapped {
    use io_free::app;

    app! {
        net: crate::wrapper;
        env: crate::env_std;
    }
}

/// The configuration of the wrapped catalogue: the view alone.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn tcp(host: &str, port: u16) -> NetEndpoint {
    NetEndpoint::Tcp {
        host: String::from(host),
        port,
    }
}

/// Opens a connection to `host:port` on `net`, a script used as a value.
fn open(net: &mut NetScript, host: &str, port: u16) -> Handle {
    net.connect(tcp(host, port), NetProfile::default()).unwrap()
}

/// Reads `handle` once into a buffer of `len` bytes.
fn read(net: &mut NetScript, handle: Handle, len: usize) -> Result<Vec<u8>, NetError> {
    let mut spare = vec![0; len];
    let n = net.read(handle, &mut spare, None)?;
    spare.truncate(n);
    Ok(spare)
}

/// Reads `handle` once with a zero timeout, as an HTTP layer probes an
/// idle connection.
fn probe(net: &mut NetScript, handle: Handle) -> Result<usize, NetError> {
    net.read(handle, &mut [0; 64], Some(Duration::ZERO))
}

/// The kind of the `io::Error` a failure holds.
fn kind(err: &NetError) -> Option<io::ErrorKind> {
    match err {
        NetError::Failed(err) => err.downcast_ref::<io::Error>().map(io::Error::kind),
        _ => None,
    }
}

#[test]
fn a_catalogue_reads_what_its_connection_was_scripted() {
    let net = NetScript::default();
    net.connection([NetScriptStep::reply("* OK ready\r\n")]);
    let mut app = blocking::App::new(&net);

    let greeting = app.run(|io| async move {
        let stream = io.connect(tcp("imap.test", 143), NetProfile::default());
        let stream = stream.await?;
        io.write(stream, &[b"A1 NOOP\r\n"]).await?;
        io.read(stream, |view| view.data().to_vec()).await
    });

    assert_eq!(greeting.unwrap(), b"* OK ready\r\n");
    assert_eq!(net.connections()[0].written(), b"A1 NOOP\r\n");
    assert_eq!(net.left(), 0);
}

#[test]
fn an_open_is_served_as_a_connect() {
    let net = NetScript::default();
    net.connection([NetScriptStep::reply("hello")]);
    let mut app = blocking::App::new(&net);

    let read = app.run(|io| async move {
        let stream = io.open(tcp("proxy.test", 1080), NetProfile(2)).await?;
        io.read(stream, |view| view.data().to_vec()).await
    });

    assert_eq!(read.unwrap(), b"hello");

    let to = NetConnectTo {
        endpoint: tcp("proxy.test", 1080),
        profile: NetProfile(2),
    };
    assert_eq!(net.connections()[0].to, to);
}

#[test]
fn a_reply_larger_than_the_buffer_comes_in_several_reads() {
    let mut net = NetScript::default();
    net.connection([
        NetScriptStep::reply("hello world"),
        NetScriptStep::reply("!"),
    ]);
    let handle = open(&mut net, "a.test", 80);

    assert_eq!(read(&mut net, handle, 4).unwrap(), b"hell");
    assert_eq!(probe(&mut net, handle).unwrap(), 7);
    assert_eq!(read(&mut net, handle, 64).unwrap(), b"!");
}

#[test]
fn a_probe_finds_a_reply_to_come_as_nothing() {
    let mut net = NetScript::default();
    net.connection([NetScriptStep::reply("answer")]);
    let handle = open(&mut net, "a.test", 80);

    assert!(matches!(probe(&mut net, handle), Err(NetError::TimedOut)));
    assert_eq!(net.left(), 1);
    assert_eq!(read(&mut net, handle, 64).unwrap(), b"answer");
}

#[test]
fn a_probe_sees_a_close_or_a_reset_made_while_idle() {
    let mut net = NetScript::default();
    net.connection([NetScriptStep::Close]);
    net.connection([NetScriptStep::Reset]);
    let closed = open(&mut net, "a.test", 80);
    let reset = open(&mut net, "a.test", 80);

    assert_eq!(probe(&mut net, closed).unwrap(), 0);
    let err = probe(&mut net, reset).unwrap_err();
    assert_eq!(kind(&err), Some(io::ErrorKind::ConnectionReset));
    assert_eq!(net.left(), 0);
}

#[test]
fn a_probe_misses_an_end_or_a_failure_coming_with_the_request() {
    let mut net = NetScript::default();
    net.connection([NetScriptStep::End]);
    net.connection([NetScriptStep::Fail(NetError::Interrupted)]);
    let ended = open(&mut net, "a.test", 80);
    let failed = open(&mut net, "a.test", 80);

    assert!(matches!(probe(&mut net, ended), Err(NetError::TimedOut)));
    assert!(matches!(probe(&mut net, failed), Err(NetError::TimedOut)));
    assert_eq!(read(&mut net, ended, 64).unwrap(), b"");
    assert!(matches!(
        read(&mut net, failed, 64),
        Err(NetError::Interrupted)
    ));
}

#[test]
fn a_dry_connection_ends_its_stream() {
    let mut net = NetScript::default();
    let handle = open(&mut net, "a.test", 80);

    assert_eq!(read(&mut net, handle, 64).unwrap(), b"");
    assert!(matches!(probe(&mut net, handle), Err(NetError::TimedOut)));
}

#[test]
fn the_responder_answers_the_last_request_past_the_steps() {
    let mut net = NetScript::default();
    net.connection([NetScriptStep::reply("first")]);

    let inner = net.clone();
    net.respond(move |request| {
        let left = inner.left();
        let mut reply = request.to_vec();
        reply.extend_from_slice(format!(" {left}").as_bytes());
        NetScriptStep::Reply(reply)
    });

    let handle = open(&mut net, "a.test", 80);
    net.write(handle, b"GET /a").unwrap();
    assert_eq!(read(&mut net, handle, 64).unwrap(), b"first");
    net.write(handle, b"GET /b").unwrap();
    assert_eq!(read(&mut net, handle, 64).unwrap(), b"GET /b 0");
    assert_eq!(read(&mut net, handle, 64).unwrap(), b"GET /b 0");
}

#[test]
fn shared_steps_go_to_whichever_connection_reads_first() {
    let mut net = NetScript::replies(["one", "two"]);
    net.connection([NetScriptStep::reply("own")]);
    let first = open(&mut net, "a.test", 80);
    let second = open(&mut net, "a.test", 80);

    assert_eq!(read(&mut net, second, 64).unwrap(), b"one");
    assert_eq!(read(&mut net, first, 64).unwrap(), b"own");
    assert_eq!(read(&mut net, first, 64).unwrap(), b"two");
    assert_eq!(read(&mut net, second, 64).unwrap(), b"");
}

#[test]
fn a_refused_connection_fails_and_is_recorded() {
    let mut net = NetScript::default();
    net.refuse(NetError::Interrupted);
    net.connection([]).refuse_others();

    let interrupted = net.connect(tcp("a.test", 80), NetProfile::default());
    assert!(matches!(interrupted, Err(NetError::Interrupted)));
    assert_eq!(open(&mut net, "a.test", 80), Handle(0));
    let others = net.connect(tcp("a.test", 80), NetProfile::default());
    let err = others.unwrap_err();
    assert_eq!(kind(&err), Some(io::ErrorKind::ConnectionRefused));

    let handles: Vec<_> = net.connections().iter().map(|c| c.handle).collect();
    assert_eq!(handles, [None, Some(Handle(0)), None]);
}

#[test]
fn a_peer_takes_the_connections_to_its_name() {
    let mut net = NetScript::default();
    let api = net.peer("api.test");
    let batch = net.peer("api.test:8443");
    api.reply("api");
    batch.reply("batch");
    net.reply("any");
    net.peer("down.test").refuse_others();

    let to_api = open(&mut net, "api.test", 443);
    let to_batch = open(&mut net, "api.test", 8443);
    let to_any = open(&mut net, "other.test", 443);
    let down = net.connect(tcp("down.test", 443), NetProfile::default());

    assert_eq!(read(&mut net, to_batch, 64).unwrap(), b"batch");
    assert_eq!(read(&mut net, to_api, 64).unwrap(), b"api");
    assert_eq!(read(&mut net, to_any, 64).unwrap(), b"any");
    assert!(down.is_err());

    assert_eq!(api.connections().len(), 1);
    assert_eq!(api.connections()[0].to.endpoint, tcp("api.test", 443));
    assert_eq!(net.connections().len(), 4);
    assert_eq!(net.peer("api.test").connections().len(), 1);
}

#[test]
fn a_failed_write_writes_nothing_and_a_read_meeting_it_ends() {
    let mut net = NetScript::default();
    let broken = NetError::failed(io::Error::from(io::ErrorKind::BrokenPipe));
    net.connection([NetScriptStep::FailWrite(broken.clone())]);
    net.connection([NetScriptStep::FailWrite(broken)]);
    let written = open(&mut net, "a.test", 80);
    let read_first = open(&mut net, "a.test", 80);

    let err = net.write(written, b"lost").unwrap_err();
    assert_eq!(kind(&err), Some(io::ErrorKind::BrokenPipe));
    net.write(written, b"kept").unwrap();
    assert_eq!(read(&mut net, read_first, 64).unwrap(), b"");

    assert_eq!(net.connections()[0].requests, [b"kept".to_vec()]);
}

#[test]
fn requests_split_at_each_read_answered_in_the_order_they_began() {
    let mut net = NetScript::replies(["r1", "r2", "r3"]);
    let first = open(&mut net, "a.test", 80);
    let second = open(&mut net, "a.test", 80);

    net.write(first, b"GET /1 ").unwrap();
    net.write(first, b"HTTP/1.1").unwrap();
    assert!(matches!(probe(&mut net, second), Err(NetError::TimedOut)));
    net.write(second, b"GET /2").unwrap();
    read(&mut net, first, 64).unwrap();
    net.write(first, b"GET /3").unwrap();

    let requests: Vec<&[u8]> = vec![b"GET /1 HTTP/1.1", b"GET /2", b"GET /3"];
    assert_eq!(net.requests(), requests);

    let connection = NetScriptConnection {
        to: NetConnectTo {
            endpoint: tcp("a.test", 80),
            profile: NetProfile::default(),
        },
        handle: Some(first),
        requests: vec![b"GET /1 HTTP/1.1".to_vec(), b"GET /3".to_vec()],
        closed: false,
    };
    assert_eq!(net.connections()[0], connection);
}

#[test]
fn every_request_is_recorded_in_order() {
    let mut net = NetScript::default();
    let handle = open(&mut net, "a.test", 143);
    let alpn = vec![String::from("imap")];

    net.tls_upgrade(handle, "imap.test", alpn.clone()).unwrap();
    net.tls_accept(handle, Vec::new()).unwrap();
    probe(&mut net, handle).unwrap_err();
    net.write(handle, b"A1").unwrap();
    net.close(handle).unwrap();

    let events = [
        NetScriptEvent::Connect {
            to: NetConnectTo {
                endpoint: tcp("a.test", 143),
                profile: NetProfile::default(),
            },
            handle: Some(handle),
        },
        NetScriptEvent::TlsUpgrade {
            handle,
            host: String::from("imap.test"),
            alpn,
        },
        NetScriptEvent::TlsAccept {
            handle,
            alpn: Vec::new(),
        },
        NetScriptEvent::Read {
            handle,
            timeout: Some(Duration::ZERO),
        },
        NetScriptEvent::Write {
            handle,
            bytes: b"A1".to_vec(),
        },
        NetScriptEvent::Close(handle),
    ];
    assert_eq!(net.events(), events);
    assert!(net.connections()[0].closed);
}

#[test]
fn a_closed_connection_fails_its_next_requests() {
    let mut net = NetScript::default();
    let handle = open(&mut net, "a.test", 80);
    net.close(handle).unwrap();

    let err = net.write(handle, b"late").unwrap_err();
    assert_eq!(kind(&err), Some(io::ErrorKind::NotFound));
    assert!(net.tls_upgrade(handle, "a.test", Vec::new()).is_err());
    assert!(read(&mut net, handle, 64).is_err());
    assert!(net.close(handle).is_err());
}

#[test]
fn steps_left_count_connections_to_come_and_refusals() {
    let mut net = NetScript::default();
    net.shared([NetScriptStep::Close]);
    net.connection([NetScriptStep::reply("a"), NetScriptStep::reply("b")]);
    net.refuse(NetError::TimedOut);
    net.peer("other.test").connection([NetScriptStep::End]);
    assert_eq!(net.left(), 5);
    assert_eq!(net.peer("other.test").left(), 1);

    let handle = open(&mut net, "a.test", 80);
    read(&mut net, handle, 64).unwrap();
    assert_eq!(net.left(), 4);
}

#[test]
fn datagram_sockets_take_handles_beside_connections() {
    let net = NetScript::default();
    let mut app = blocking::App::new(&net);
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();

    let (bound, sent, after_close, wait) = app
        .run(|io| async move {
            io.connect(tcp("a.test", 80), NetProfile::default()).await?;
            let bound = io.bind(local).await?;
            let sent = io.send_to(bound.handle, peer, b"query".to_vec()).await?;
            let wait = io.wait(NetWaitFor::one(bound.handle, None), |_| ()).await;
            io.close(bound.handle).await?;
            let after_close = io.send_to(bound.handle, peer, Vec::new()).await;
            Ok::<_, NetError>((bound, sent, after_close, wait))
        })
        .unwrap();

    assert_eq!(bound.handle, Handle(1));
    assert_eq!(bound.local, "127.0.0.1:49152".parse().unwrap());
    assert!(sent.is_empty());
    assert!(after_close.is_err());
    let err = wait.unwrap_err();
    assert_eq!(kind(&err), Some(io::ErrorKind::Unsupported));

    let datagram = NetScriptEvent::SendTo {
        handle: bound.handle,
        peer,
        datagram: b"query".to_vec(),
    };
    assert!(net.events().contains(&datagram));
}

#[test]
fn a_hang_leaves_an_asynchronous_read_pending() {
    let net = NetScript::default();
    net.connection([NetScriptStep::reply("ready"), NetScriptStep::Hang]);
    let mut app = futures::App::new(&net);

    let run = app.run(|io| async move {
        let stream = io.connect(tcp("a.test", 80), NetProfile::default());
        let stream = stream.await?;
        let first = io.read(stream, |view| view.data().to_vec()).await?;
        io.read(stream, |view| view.data().len()).await?;
        Ok::<_, NetError>(first)
    });

    let mut run = pin!(run);
    let mut cx = Context::from_waker(Waker::noop());

    for _ in 0..3 {
        assert!(run.as_mut().poll(&mut cx).is_pending());
    }

    assert_eq!(net.left(), 1);
    assert_eq!(net.events().len(), 2);
}

#[test]
fn an_asynchronous_catalogue_reads_its_replies() {
    let net = NetScript::replies(["pong"]);
    let mut app = futures::App::new(&net);

    let run = app.run(|io| async move {
        let stream = io.connect(tcp("a.test", 80), NetProfile::default());
        let stream = stream.await?;
        io.read(stream, |view| view.data().to_vec()).await
    });

    let mut run = pin!(run);
    let mut cx = Context::from_waker(Waker::noop());

    match run.as_mut().poll(&mut cx) {
        Poll::Ready(read) => assert_eq!(read.unwrap(), b"pong"),
        Poll::Pending => panic!("a scripted read never waits"),
    }
}

#[test]
#[should_panic(expected = "A blocking read cannot hang")]
fn a_hang_panics_a_blocking_read() {
    let mut net = NetScript::default();
    net.connection([NetScriptStep::Hang]);
    let handle = open(&mut net, "a.test", 80);
    let _ = read(&mut net, handle, 64);
}

#[test]
fn an_application_module_holds_the_script_beside_the_host() {
    let net = NetScript::replies(["pong"]);
    let view = NetView::default();
    let mut app = wrapped::App::new(&Config(Arc::new(view)));
    app.modules.net = wrapper::NetModule::Script(net.clone());

    let read = app.run(|io| async move {
        let stream = io.connect(tcp("a.test", 80), NetProfile::default());
        let stream = stream.await?;
        io.write(stream, &[b"ping"]).await?;
        io.read(stream, |view| view.data().to_vec()).await
    });

    assert_eq!(read.unwrap(), b"pong");
    assert_eq!(net.requests(), [b"ping".to_vec()]);
}

#[test]
fn the_apps_of_several_threads_share_one_network() {
    let net = NetScript::default();
    net.respond(|request| NetScriptStep::reply(request));

    let threads: Vec<_> = (0..2)
        .map(|i| {
            let net = net.clone();

            thread::spawn(move || {
                let mut app = blocking::App::new(&net);

                app.run(|io| async move {
                    let stream = io.connect(tcp("a.test", 80), NetProfile::default());
                    let stream = stream.await?;
                    io.write(stream, &[format!("echo {i}").as_bytes()]).await?;
                    io.read(stream, |view| view.data().to_vec()).await
                })
            })
        })
        .collect();

    let mut echoes: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap().unwrap())
        .collect();
    echoes.sort();

    assert_eq!(echoes, [b"echo 0".to_vec(), b"echo 1".to_vec()]);
    assert_eq!(net.connections().len(), 2);
}
