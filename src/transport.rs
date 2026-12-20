//! # Transport
//!
//! A stream of [`NetHostStd`](crate::NetHostStd) as its requests
//! see it: a socket, plain or secured, read and written under the wait each
//! request takes.

use std::{
    io::{self, Read, Write},
    time::Duration,
};

use log::debug;

use crate::socket::{NetSocket, NetSocketWait};

/// A socket, plain or secured.
#[derive(Debug)]
pub(crate) enum NetTransport {
    Plain(NetSocket),
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    Rustls(NetSocket, Box<rustls::Connection>),
    #[cfg(feature = "native-tls")]
    NativeTls(native_tls::TlsStream<NetSocket>),
    /// Left by a failed handshake, a write timing out, or a socket that
    /// could not be put back to blocking.
    Broken,
}

impl NetTransport {
    /// Reads into `buf`, waiting `wait` on the socket; what a TLS session
    /// sends meanwhile waits `write_timeout` at most.
    #[cfg_attr(
        not(any(
            feature = "rustls-aws",
            feature = "rustls-ring",
            feature = "native-tls"
        )),
        expect(unused_variables)
    )]
    pub(crate) fn read(
        &mut self,
        buf: &mut [u8],
        wait: NetSocketWait,
        write_timeout: Option<Duration>,
    ) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => wait.retry(|wait| {
                socket.wait_read(wait)?;
                socket.read(buf)
            }),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, session) => {
                match rustls_read(session, socket, buf, wait, write_timeout) {
                    Ok(n) => Ok(n),
                    Err(RustlsReadError::Read(err)) => Err(err),
                    Err(RustlsReadError::Write(err)) => {
                        debug!("drop stream whose write while reading failed: {err}");
                        *self = Self::Broken;
                        Err(err)
                    }
                }
            }
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => {
                session.get_mut().wait_write(wait.of_write(write_timeout))?;

                wait.retry(|wait| {
                    session.get_mut().wait_read(wait)?;
                    session.read(buf)
                })
            }
            Self::Broken => Err(broken()),
        }
    }

    /// Writes `bytes` whole, each socket write waiting `wait` anew.
    pub(crate) fn write(&mut self, bytes: &[u8], wait: NetSocketWait) -> io::Result<()> {
        match self {
            Self::Plain(socket) => {
                let mut bytes = bytes;

                while !bytes.is_empty() {
                    let n = wait.restarted().retry(|wait| {
                        socket.wait_write(wait)?;
                        socket.write(bytes)
                    })?;

                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }

                    bytes = &bytes[n..];
                }

                wait.restarted().retry(|_| socket.flush())
            }
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, session) => {
                let mut bytes = bytes;

                while !bytes.is_empty() {
                    let n = session.writer().write(bytes)?;
                    bytes = &bytes[n..];

                    if n == 0 && !session.wants_write() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }

                    rustls_flush(session, socket, wait)?;
                }

                wait.restarted().retry(|_| socket.flush())
            }
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => {
                session.get_mut().wait_write(wait)?;
                session.write_all(bytes)?;
                session.flush()
            }
            Self::Broken => Err(broken()),
        }
    }

    /// Reads what is already there without blocking, nothing failing as
    /// [`io::ErrorKind::WouldBlock`].
    pub(crate) fn read_now(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.set_nonblocking(true)?;
        let read = self.read(buf, NetSocketWait::Never, None);
        let restored = self.set_nonblocking(false);
        self.restored(read, restored)
    }

    /// Gives `answer` of a non-blocking read as it came, dropping the
    /// stream when its socket could not be put back to blocking.
    pub(crate) fn restored<T>(
        &mut self,
        answer: io::Result<T>,
        restored: io::Result<()>,
    ) -> io::Result<T> {
        let (answer, broken) = net_restored(answer, restored);

        if broken {
            *self = Self::Broken;
        }

        answer
    }

    /// The socket under the stream, none once it is lost.
    pub(crate) fn socket(&self) -> Option<&NetSocket> {
        match self {
            Self::Plain(socket) => Some(socket),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, _) => Some(socket),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => Some(session.get_ref()),
            Self::Broken => None,
        }
    }

    /// Whether plaintext may wait in the session while the socket reads
    /// empty, or the stream is lost: the poller cannot tell it ready.
    pub(crate) fn buffers(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Plain(socket) => socket.set_nonblocking(nonblocking),
            #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
            Self::Rustls(socket, _) => socket.set_nonblocking(nonblocking),
            #[cfg(feature = "native-tls")]
            Self::NativeTls(session) => session.get_ref().set_nonblocking(nonblocking),
            Self::Broken => Err(broken()),
        }
    }
}

/// Why [`rustls_read`] failed: its read, or a write made while reading,
/// after which the stream cannot be trusted.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
enum RustlsReadError {
    Read(io::Error),
    Write(io::Error),
}

/// Reads plaintext out of `session`, feeding it ciphertext from `socket`
/// under `wait`; a clean close reads 0.
///
/// What the session sends meanwhile (an alert refusing a renegotiation) is
/// written under `write_timeout`; without a deadline, a socket not ready
/// keeps it for the next write.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_read(
    session: &mut rustls::Connection,
    socket: &mut NetSocket,
    buf: &mut [u8],
    wait: NetSocketWait,
    write_timeout: Option<Duration>,
) -> Result<usize, RustlsReadError> {
    loop {
        match session.reader().read(buf) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            read => return read.map_err(RustlsReadError::Read),
        }

        let read = wait.retry(|wait| {
            socket.wait_read(wait)?;
            session.read_tls(socket)
        });

        if read.map_err(RustlsReadError::Read)? == 0 {
            let eof = io::ErrorKind::UnexpectedEof.into();
            return Err(RustlsReadError::Read(eof));
        }

        session
            .process_new_packets()
            .map_err(|err| RustlsReadError::Read(io::Error::other(err)))?;

        if session.wants_write() {
            let wait = wait.of_write(write_timeout);

            match rustls_flush(session, socket, wait) {
                Err(err) if !wait.bounded() && err.kind() == io::ErrorKind::WouldBlock => {}
                flushed => flushed.map_err(RustlsReadError::Write)?,
            }
        }
    }
}

/// Writes what `session` holds for the peer, each write waiting `wait`.
#[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
fn rustls_flush(
    session: &mut rustls::Connection,
    socket: &mut NetSocket,
    wait: NetSocketWait,
) -> io::Result<()> {
    while session.wants_write() {
        wait.restarted().retry(|wait| {
            socket.wait_write(wait)?;
            session.write_tls(socket)
        })?;
    }

    Ok(())
}

/// The `answer` of a non-blocking read as it came, and whether its stream
/// is lost: its socket could not be put back to blocking.
fn net_restored<T>(answer: io::Result<T>, restored: io::Result<()>) -> (io::Result<T>, bool) {
    match restored {
        Ok(()) => (answer, false),
        Err(err) => {
            debug!("drop stream whose socket mode was not restored: {err}");
            (answer, true)
        }
    }
}

fn broken() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "Stream lost to a failed handshake, a timed out write or a socket mode change",
    )
}

#[cfg(test)]
mod tests {
    use std::io;

    use crate::{
        socket::NetSocketWait,
        transport::{NetTransport, net_restored},
    };

    /// A stream whose blocking mode cannot be restored after a read keeps
    /// the bytes it read and is lost; one restored is kept.
    #[test]
    fn a_failed_restore_keeps_the_bytes_read() {
        let (read, lost) = net_restored(Ok(5), Err(io::Error::other("lost")));
        assert_eq!(read.unwrap(), 5);
        assert!(lost);

        let (read, lost) = net_restored(Ok(5), Ok(()));
        assert_eq!(read.unwrap(), 5);
        assert!(!lost);
    }

    /// A lost stream fails its next request as not connected.
    #[test]
    fn a_lost_stream_fails_its_next_read() {
        let mut transport = NetTransport::Broken;
        let mut buf = [0; 8];

        let err = transport
            .read(&mut buf, NetSocketWait::Forever, None)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }
}
