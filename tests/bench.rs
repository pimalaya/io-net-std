//! # Bench
//!
//! Ignored loopback benches of the datagram path, run by hand:
//! `cargo test --release --test bench -- --ignored --nocapture
//! --test-threads=1`. `BENCH_N` sets the datagram count (default 200000).
//!
//! `flood` queues rounds of 128 datagrams on a socket, then has a coroutine
//! wait for each. `lockstep` has a peer send one datagram, the
//! coroutine wait for it and answer with `NetSendTo`, N times over.

mod env_std;

use std::{
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use io_free::{app, buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError,
    datagram::NetFilter,
    wait::{NetHandles, NetWaitFor, NetWoken},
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

fn count() -> usize {
    std::env::var("BENCH_N")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(200_000)
}

fn ask(handle: Handle) -> NetWaitFor {
    let mut handles = NetHandles::none();
    handles.push(handle);

    NetWaitFor {
        handles,
        deadline: Some(io_time_std::now() + Duration::from_secs(60)),
        filter: NetFilter::ANY,
    }
}

async fn receive(io: Io<AppVocab>, wait: NetWaitFor) -> Result<Option<SocketAddr>, NetError> {
    io.wait(wait, |wake| match wake.woken {
        NetWoken::Datagram { from, .. } => Some(from),
        _ => None,
    })
    .await
}

fn report(name: &str, n: usize, start: Instant) {
    let secs = start.elapsed().as_secs_f64();
    println!(
        "{name}: {n} datagrams in {secs:.3} s, {:.0} per second",
        n as f64 / secs
    );
}

#[test]
#[ignore]
fn flood() {
    let n = count();
    let mut app = App::new(&Config(Arc::new(NetView::default())));
    let bound = app
        .run(|io| async move { io.bind("127.0.0.1:0".parse().unwrap()).await })
        .unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let start = Instant::now();
    let mut got = 0;

    while got < n {
        let round = (n - got).min(128);

        for i in 0..round {
            peer.send_to(&[(i % 251) as u8; 64], bound.local).unwrap();
        }

        for _ in 0..round {
            let wait = ask(bound.handle);
            assert!(app.run(|io| receive(io, wait)).unwrap().is_some());
        }

        got += round;
    }

    report("flood (queued rounds of 128)", got, start);
}

#[test]
#[ignore]
fn lockstep() {
    let n = count();
    let mut app = App::new(&Config(Arc::new(NetView::default())));
    let bound = app
        .run(|io| async move { io.bind("127.0.0.1:0".parse().unwrap()).await })
        .unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let local = bound.local;
    let sender = thread::spawn(move || {
        let mut buf = [0u8; 128];

        for i in 0..n {
            peer.send_to(&[(i % 251) as u8; 64], local).unwrap();
            peer.recv_from(&mut buf).unwrap();
        }
    });

    let start = Instant::now();
    let handle = bound.handle;

    for _ in 0..n {
        let wait = ask(handle);
        let from = app
            .run(|io| async move {
                let from = receive(io, wait).await?.unwrap();
                io.send_to(handle, from, vec![1; 64]).await?;
                Ok::<_, NetError>(from)
            })
            .unwrap();
        let _ = from;
    }

    report("lockstep (wait then send_to)", n, start);
    sender.join().unwrap();
}
