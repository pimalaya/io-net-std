//! # Answer
//!
//! One answer per request of io-net's network group, through the net
//! module of a catalogue: a coroutine connects, writes, reads its echo and
//! closes, and a read asking no timeout takes the view's read deadline.

mod env_std;

use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

use io_free::{app, buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError,
    connect::{NetEndpoint, NetProfile},
};
use io_net_std::view::NetView;

app! {
    net: io_net_std;
    env: env_std;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

/// Echoes one line on the loopback, then waits for the client to close.
fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);

        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writer.write_all(line.as_bytes()).unwrap();

        let _ = reader.read_line(&mut line);
    });

    port
}

async fn echo(io: Io<AppVocab>, port: u16) -> Result<(Handle, Vec<u8>), NetError> {
    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port,
    };

    let handle = io.connect(endpoint, NetProfile::default()).await?;
    io.write(handle, &[b"hello\n"]).await?;

    let line = io
        .read_until(handle, |mut view| {
            let data = view.data();
            let end = data.iter().position(|b| *b == b'\n')? + 1;
            let line = data[..end].to_vec();
            view.consume(end);
            Some(line)
        })
        .await?;

    io.close(handle).await?;
    Ok((handle, line))
}

#[test]
fn every_request_of_the_group_is_answered() {
    let port = serve();
    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));

    let (handle, line) = app.run(|io| echo(io, port)).unwrap();

    assert_eq!(line, b"hello\n");
    assert!(app.modules.net.close(handle).is_err());
}

/// The net module shares its view: an `App<'static>` is built from a
/// configuration dropped right after, and connects with its view.
#[test]
fn an_app_outlives_the_configuration_it_was_built_from() {
    let port = serve();

    let mut app: App<'static> = {
        let config = Config(Arc::new(NetView::default()));
        App::new(&config)
    };

    let (_, line) = app.run(|io| echo(io, port)).unwrap();

    assert_eq!(line, b"hello\n");
}

/// Reads one byte of `handle`, asking no timeout.
async fn read_one(io: Io<AppVocab>, port: u16) -> Result<u8, NetError> {
    let endpoint = NetEndpoint::Tcp {
        host: String::from("127.0.0.1"),
        port,
    };

    let handle = io.connect(endpoint, NetProfile::default()).await?;

    io.read_until(handle, |mut view| {
        let byte = *view.data().first()?;
        view.consume(1);
        Some(byte)
    })
    .await
}

#[test]
fn a_read_asking_none_is_answered_under_the_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (done, wait) = mpsc::channel();

    thread::spawn(move || {
        let view = NetView {
            read_timeout: Some(Duration::from_millis(100)),
            ..NetView::default()
        };

        let output = App::new(&Config(Arc::new(view))).run(|io| read_one(io, port));
        let _ = done.send(output);
    });

    let (_peer, _) = listener.accept().unwrap();
    let output = wait.recv_timeout(Duration::from_secs(5));

    let Ok(output) = output else {
        panic!("still reading 5 s past a read deadline of 100 ms");
    };

    assert!(matches!(output, Err(NetError::TimedOut)), "{output:?}");
}
