//! # Catalogue
//!
//! What io-free's catalogue does around the real net module, on loopback
//! streams: a run unwound mid-command marks its stream out of step until a
//! run of its close, the read buffers an application sizes, the buffers a
//! session keeps across the `App` of each call (moved in and lost on a
//! panic, or borrowed and kept marked), and a layer forwarding its
//! requests into the catalogue.

mod env_std;

use std::{
    io::{self, BufRead, BufReader, ErrorKind, Write},
    mem,
    net::TcpListener,
    panic::{self, AssertUnwindSafe},
    pin::pin,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

use io_env::{EnvAsk, EnvGet};
use io_free::{
    app,
    buffer::{Handle, HostBuffers, ReadBuffers},
    io::Io,
    pump::{Pump, PumpState},
    run::Run,
    vocab,
};
use io_net::{
    NetAsk, NetError, NetIo, NetOutOfStep,
    connect::{NetEndpoint, NetOpen, NetProfile},
};
use io_net_std::view::NetView;

app! {
    net: io_net_std;
    env: env_std;
}

/// The application's configuration: the net view alone, shared.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn config() -> Config {
    Config(Arc::new(NetView::default()))
}

/// A loopback peer sending `bytes` in one write as it accepts, then
/// keeping the stream open until the client closes it; the endpoint to
/// reach it, and a receiver told once the bytes are sent.
fn peer(bytes: &'static [u8]) -> (NetEndpoint, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, wait) = mpsc::channel();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(bytes).unwrap();
        let _ = sent.send(());
        let _ = BufReader::new(stream).read_line(&mut String::new());
    });

    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port,
    };

    (endpoint, wait)
}

async fn connect<V: NetIo>(io: Io<V>, endpoint: NetEndpoint) -> Result<Handle, NetError> {
    io.connect(endpoint, NetProfile::default()).await
}

/// Reads one line of `handle`.
async fn line<V: NetIo>(io: Io<V>, handle: Handle) -> Result<String, NetError> {
    io.read_until(handle, |mut view| {
        let end = view.data().iter().position(|byte| *byte == b'\n')?;
        let line = String::from_utf8_lossy(&view.data()[..end]).into_owned();
        view.consume(end + 1);
        Some(line)
    })
    .await
}

/// Reads `handle` and panics on its first bytes, mid-command.
async fn unwound<V: NetIo>(io: Io<V>, handle: Handle) -> Result<(), NetError> {
    io.read_until(handle, |view| -> Option<()> {
        panic!("unwound on {} bytes", view.data().len())
    })
    .await
}

/// Whether `result` is the refusal of a stream out of step.
fn out_of_step<T>(result: &Result<T, NetError>) -> bool {
    match result {
        Err(NetError::Failed(err)) => err.downcast_ref::<NetOutOfStep>().is_some(),
        _ => false,
    }
}

/// Read buffers a session keeps across the `App` of each call.
fn session_buffers() -> ReadBuffers {
    ReadBuffers::new(64, 1024)
}

/// A run unwound mid-read marks the stream: the next run is refused by the
/// pump, unseen by the host, until a run of its close clears the mark; a
/// request on the handle then reaches the host again, which no longer
/// knows it.
#[test]
fn closing_a_stream_clears_its_out_of_step_mark() {
    let (endpoint, _) = peer(b"* HELLO\n");
    let mut app = App::new(&config());
    let handle = app.run(|io| connect(io, endpoint)).unwrap();

    let run = panic::catch_unwind(AssertUnwindSafe(|| app.run(|io| unwound(io, handle))));
    assert!(run.is_err());
    assert!(app.buffers.out_of_step(handle));

    let refused = app.run(|io| line(io, handle));
    assert!(out_of_step(&refused), "{refused:?}");

    app.run(|io| io.close(handle)).unwrap();
    assert!(!app.buffers.out_of_step(handle));

    let unknown = app.run(|io| line(io, handle));
    let Err(NetError::Failed(err)) = unknown else {
        panic!("expected the host's refusal, got {unknown:?}");
    };
    let kind = err.downcast_ref::<io::Error>().map(|err| err.kind());
    assert_eq!(kind, Some(ErrorKind::NotFound));
}

/// Replacing the buffers before the first run sizes every stream's.
#[test]
fn an_application_sizes_the_read_buffers() {
    let (endpoint, _) = peer(b"* HELLO, A LONG GREETING\n");
    let mut app = App::new(&config());
    app.buffers = ReadBuffers::new(4, 8);

    let read = app.run(|io| async move {
        let handle = connect(io, endpoint).await?;
        line(io, handle).await
    });

    assert!(matches!(read, Err(NetError::BufferFull(_))), "{read:?}");
}

/// What `App::with_buffers` guards against: a session moving its buffers
/// into the `App` and back, a placeholder left in their place, loses the
/// out-of-step mark when a panic skips the move back. The next run over
/// the session's buffers is not refused: it reaches the host, which waits
/// on the stream into the placeholder's zero capacity until the read
/// deadline; a placeholder able to read would take what the stream holds
/// as its own reply.
#[test]
fn buffers_moved_into_the_app_lose_their_mark_on_a_panic() {
    let (endpoint, _) = peer(b"* LATE REPLY\n");
    let config = Config(Arc::new(NetView {
        read_timeout: Some(Duration::from_millis(100)),
        ..NetView::default()
    }));
    let mut session = session_buffers();
    let mut app = App::new(&config);
    let handle = app.run(|io| connect(io, endpoint)).unwrap();

    let run = panic::catch_unwind(AssertUnwindSafe(|| {
        app.buffers = mem::replace(&mut session, ReadBuffers::new(0, 0));
        let read = app.run(|io| unwound(io, handle));
        session = mem::replace(&mut app.buffers, ReadBuffers::new(0, 0));
        read
    }));
    assert!(run.is_err());
    assert!(app.buffers.out_of_step(handle));
    assert!(!session.out_of_step(handle));

    app.buffers = mem::replace(&mut session, ReadBuffers::new(0, 0));
    let read = app.run(|io| line(io, handle));
    assert!(!out_of_step(&read), "{read:?}");
    assert!(matches!(read, Err(NetError::TimedOut)), "{read:?}");
}

/// A run over a session's buffers unwound mid-read marks them, the `App`'s
/// own untouched: nothing moves, so nothing is left behind. The next run is
/// refused until a run of the close clears the mark.
#[test]
fn a_run_over_borrowed_buffers_keeps_its_mark_on_a_panic() {
    let (endpoint, _) = peer(b"* HELLO\n");
    let mut session = session_buffers();
    let mut app = App::new(&config());
    let handle = app
        .with_buffers(&mut session)
        .run(|io| connect(io, endpoint))
        .unwrap();

    let run = panic::catch_unwind(AssertUnwindSafe(|| {
        app.with_buffers(&mut session).run(|io| unwound(io, handle))
    }));
    assert!(run.is_err());
    assert!(session.out_of_step(handle));
    assert!(!app.buffers.out_of_step(handle));

    let refused = app.with_buffers(&mut session).run(|io| line(io, handle));
    assert!(out_of_step(&refused), "{refused:?}");

    let closed = app.with_buffers(&mut session).run(|io| io.close(handle));
    assert!(closed.is_ok(), "{closed:?}");
    assert!(!session.out_of_step(handle));
}

/// A fresh `App` per call over one session's buffers, as a binding whose
/// transport lives one call: the bytes read past a reply wait in the
/// session for the next call's `App`, whose host, which knows no stream,
/// is asked nothing.
#[test]
fn unread_bytes_cross_apps_through_borrowed_buffers() {
    let (endpoint, sent) = peer(b"* ONE\n* TWO\n");
    let config = config();
    let mut session = session_buffers();

    let mut first = App::new(&config);
    let handle = first
        .with_buffers(&mut session)
        .run(|io| connect(io, endpoint))
        .unwrap();
    sent.recv().unwrap();
    let one = first.with_buffers(&mut session).run(|io| line(io, handle));

    let mut second = App::new(&config);
    let two = second.with_buffers(&mut session).run(|io| line(io, handle));

    assert_eq!(one.unwrap(), "* ONE");
    assert_eq!(two.unwrap(), "* TWO");
    drop(first);
}

vocab! {
    Inner, InnerYield, InnerOutput {
        Open(NetOpen),
        Env(EnvGet),
    }
}

/// A layer run on the catalogue passes an open and an environment read
/// down as they are, to the net and the env modules.
#[test]
fn a_layer_forwards_its_requests_into_the_catalogue() {
    let (endpoint, _) = peer(b"");
    let mut app = App::new(&config());

    let inner = |io: Io<Inner>| async move {
        let handle = io.open(endpoint, NetProfile::default()).await;
        let name = io.env_get(String::from("CARGO_PKG_NAME")).await;
        (handle, name)
    };

    let (handle, name) = app.run(|io| async move {
        let inner = pin!(inner(Io::new()));
        let mut buffers = ReadBuffers::new(0, 0);
        let mut pump = Pump::<Inner, _, _>::new(inner, &mut buffers);

        loop {
            match pump.resume() {
                PumpState::Yielded { request, answer } => request.forward(io, answer).await,
                PumpState::Complete(output) => break output,
            }
        }
    });

    assert_eq!(handle.unwrap(), Handle(0));
    assert_eq!(name.unwrap().as_deref(), Some("io-net-std"));
    assert!(app.modules.net.close(Handle(0)).is_ok());
}
