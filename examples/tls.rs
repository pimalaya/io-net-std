//! # Implicit TLS
//!
//! A coroutine opening a TLS stream on an `app!` catalogue: the net module
//! decides the route (through `ALL_PROXY` when set), the host performs it.
//!
//! Run with: `HOST=imap.example.org PORT=993 cargo run --example tls`

use std::{env, error::Error, sync::Arc};

use io_free::{buffer::Handle, io::Io, run::Run};
use io_net::{
    NetAsk, NetError, NetIo,
    connect::{NetEndpoint, NetProfile},
};
use io_net_std::view::NetView;

/// The env module beside the net module, which asks `EnvGet` for the
/// system's proxy: the process's environment (io-env-std's, in an
/// application).
mod env_process {
    use std::env::{self, VarError};

    use io_env::{EnvGet, EnvGetError, EnvSlot};
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };

    pub struct EnvProcess;

    impl app::Module<'_> for EnvProcess {
        type Vocab = EnvGet;
        type View = ();

        fn new((): ()) -> Self {
            Self
        }
    }

    impl<V: Yields<EnvGet>> Serve<EnvGet, V> for EnvProcess {
        fn serve<B: HostBuffers>(&mut self, name: String, answer: Answer<'_, V, B>) {
            let value = match env::var(&name) {
                Ok(value) => Ok(Some(value)),
                Err(VarError::NotPresent) => Ok(None),
                Err(VarError::NotUnicode(_)) => Err(EnvGetError::NotUnicode),
            };

            answer.reply(V::reply(value));
        }
    }

    pub type Module<'a> = EnvProcess;
    pub type Slot = EnvSlot;
}

io_free::app! {
    net: io_net_std;
    env: env_process;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let host = env::var("HOST")?;
    let port: u16 = env::var("PORT").unwrap_or_else(|_| "993".into()).parse()?;

    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));
    let (greeting, bye) = app.run(|io| logout(io, host, port))?;

    print!("{greeting}{bye}");
    Ok(())
}

/// Reads the IMAP greeting, logs out, and reads the server's reply.
async fn logout<V: NetIo>(
    io: Io<V>,
    host: String,
    port: u16,
) -> Result<(String, String), NetError> {
    let endpoint = NetEndpoint::Tls {
        host,
        port,
        alpn: vec!["imap".into()],
    };

    let stream = io.connect(endpoint, NetProfile::default()).await?;
    let greeting = line(io, stream).await?;
    io.write(stream, &[b"a LOGOUT\r\n"]).await?;
    let bye = line(io, stream).await?;
    io.close(stream).await?;

    Ok((greeting, bye))
}

/// Reads one line of `stream`, its CRLF kept.
async fn line<V: NetIo>(io: Io<V>, stream: Handle) -> Result<String, NetError> {
    io.read_until(stream, |mut view| {
        let end = view.data().iter().position(|byte| *byte == b'\n')? + 1;
        let line = String::from_utf8_lossy(&view.data()[..end]).into_owned();
        view.consume(end);
        Some(line)
    })
    .await
}
