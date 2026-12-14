//! # Socket
//!
//! The kernel object under each stream of
//! [`NetHostStd`](crate::NetHostStd), the timeouts it carries,
//! and the retry loop every socket operation goes through.

#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};

use log::debug;
#[cfg(windows)]
use uds_windows::UnixStream;

/// The shortest timeout a socket takes, standing for a shorter one.
const NET_MIN_TIMEOUT: Duration = Duration::from_micros(1);

/// The first pause before asking a socket not ready again, doubled up to
/// [`NET_BACKOFF_MAX`].
const NET_BACKOFF_MIN: Duration = Duration::from_millis(1);

/// The longest pause between two attempts on a socket not ready.
const NET_BACKOFF_MAX: Duration = Duration::from_millis(250);

/// The kernel object a stream sits on, with the timeouts it carries, set
/// again only when a request wants others.
#[derive(Debug)]
pub(crate) struct NetSocket {
    pub(crate) raw: NetRawSocket,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl NetSocket {
    /// Wraps a socket carrying no timeout.
    pub(crate) fn new(raw: NetRawSocket) -> Self {
        Self {
            raw,
            read_timeout: None,
            write_timeout: None,
        }
    }

    /// Wraps a TCP socket opened under the connect timeout `timeout`, which
    /// it carries after.
    pub(crate) fn opened(tcp: TcpStream, timeout: Option<Duration>) -> io::Result<Self> {
        if timeout.is_some() {
            tcp.set_read_timeout(timeout)?;
            tcp.set_write_timeout(timeout)?;
        }

        Ok(Self {
            raw: NetRawSocket::Tcp(tcp),
            read_timeout: timeout,
            write_timeout: timeout,
        })
    }

    /// Wraps a TCP socket the application opened, with the timeouts it
    /// carries.
    pub(crate) fn attached(tcp: TcpStream) -> io::Result<Self> {
        Ok(Self {
            read_timeout: tcp.read_timeout()?,
            write_timeout: tcp.write_timeout()?,
            raw: NetRawSocket::Tcp(tcp),
        })
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match &self.raw {
            NetRawSocket::Tcp(tcp) => tcp.set_nonblocking(nonblocking),
            NetRawSocket::Unix(unix) => unix.set_nonblocking(nonblocking),
        }
    }

    /// Gives the socket the read timeout `wait` asks, when it changes.
    pub(crate) fn wait_read(&mut self, wait: NetSocketWait) -> io::Result<()> {
        if let Some(timeout) = net_timeout_change(self.read_timeout, wait) {
            match &self.raw {
                NetRawSocket::Tcp(tcp) => tcp.set_read_timeout(timeout)?,
                NetRawSocket::Unix(unix) => unix.set_read_timeout(timeout)?,
            }

            self.read_timeout = timeout;
        }

        Ok(())
    }

    /// Gives the socket the write timeout `wait` asks, when it changes.
    pub(crate) fn wait_write(&mut self, wait: NetSocketWait) -> io::Result<()> {
        if let Some(timeout) = net_timeout_change(self.write_timeout, wait) {
            match &self.raw {
                NetRawSocket::Tcp(tcp) => tcp.set_write_timeout(timeout)?,
                NetRawSocket::Unix(unix) => unix.set_write_timeout(timeout)?,
            }

            self.write_timeout = timeout;
        }

        Ok(())
    }

    /// Gives the socket the read and write timeouts `wait` asks.
    #[cfg(any(
        feature = "rustls-aws",
        feature = "rustls-ring",
        feature = "native-tls"
    ))]
    pub(crate) fn wait(&mut self, wait: NetSocketWait) -> io::Result<()> {
        self.wait_read(wait)?;
        self.wait_write(wait)
    }
}

impl Read for NetSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.raw {
            NetRawSocket::Tcp(tcp) => tcp.read(buf),
            NetRawSocket::Unix(unix) => unix.read(buf),
        }
    }
}

impl Write for NetSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.raw {
            NetRawSocket::Tcp(tcp) => tcp.write(buf),
            NetRawSocket::Unix(unix) => unix.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.raw {
            NetRawSocket::Tcp(tcp) => tcp.flush(),
            NetRawSocket::Unix(unix) => unix.flush(),
        }
    }
}

/// The kernel objects a stream sits on.
#[derive(Debug)]
pub(crate) enum NetRawSocket {
    Tcp(TcpStream),
    Unix(UnixStream),
}

/// How long a request waits on its socket.
#[derive(Clone, Copy, Debug)]
pub(crate) enum NetSocketWait {
    /// Not at all: the socket is non-blocking, its timeouts left alone.
    Never,
    /// As long as the peer takes.
    Forever,
    /// A timeout counted from `start`.
    Until { timeout: Duration, start: Instant },
}

impl NetSocketWait {
    /// The wait of a request starting now, for ever without `timeout`.
    pub(crate) fn within(timeout: Option<Duration>) -> Self {
        match timeout {
            Some(timeout) => Self::Until {
                timeout: socket_timeout(timeout),
                start: Instant::now(),
            },
            None => Self::Forever,
        }
    }

    /// The same wait starting now, each socket write taking its own.
    pub(crate) fn restarted(self) -> Self {
        match self {
            Self::Until { timeout, .. } => Self::within(Some(timeout)),
            wait => wait,
        }
    }

    /// The wait of a write made while reading under this wait.
    #[cfg(any(
        feature = "rustls-aws",
        feature = "rustls-ring",
        feature = "native-tls"
    ))]
    pub(crate) fn of_write(self, timeout: Option<Duration>) -> Self {
        match self {
            Self::Never => Self::Never,
            _ => Self::within(timeout),
        }
    }

    /// Whether the wait ends at a deadline.
    #[cfg(any(feature = "rustls-aws", feature = "rustls-ring"))]
    pub(crate) fn bounded(self) -> bool {
        matches!(self, Self::Until { .. })
    }

    /// Runs `op` until it answers, giving it this wait, then the time left.
    ///
    /// An interrupted operation runs again. One not ready runs again after
    /// a pause until the deadline, then fails as [`io::ErrorKind::TimedOut`];
    /// without a deadline its answer stands.
    pub(crate) fn retry<T>(self, mut op: impl FnMut(Self) -> io::Result<T>) -> io::Result<T> {
        let mut wait = self;
        let mut backoff = NET_BACKOFF_MIN;

        loop {
            let not_ready = match op(wait) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => None,
                Err(err) if is_timeout(&err) => Some(err),
                answer => return answer,
            };

            let Self::Until { timeout, start } = self else {
                match not_ready {
                    Some(err) => return Err(err),
                    None => continue,
                }
            };

            let left = timeout.saturating_sub(start.elapsed());

            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }

            if let Some(err) = not_ready {
                debug!("retry socket not ready {left:?} before its deadline: {err}");
                thread::sleep(backoff.min(left));
                backoff = (backoff * 2).min(NET_BACKOFF_MAX);
            }

            let left = timeout.saturating_sub(start.elapsed());
            wait = Self::within(Some(left));
        }
    }
}

/// The timeout to give a socket carrying `current` for `wait`, `None` when
/// it keeps its own: a wait never blocking leaves it alone, one for ever
/// removes it, one until a deadline sets that deadline's.
pub(crate) fn net_timeout_change(
    current: Option<Duration>,
    wait: NetSocketWait,
) -> Option<Option<Duration>> {
    let timeout = match wait {
        NetSocketWait::Never => return None,
        NetSocketWait::Forever => None,
        NetSocketWait::Until { timeout, .. } => Some(timeout),
    };

    (current != timeout).then_some(timeout)
}

/// The timeout a socket takes for `timeout`, at least [`NET_MIN_TIMEOUT`].
pub(crate) fn socket_timeout(timeout: Duration) -> Duration {
    timeout.max(NET_MIN_TIMEOUT)
}

/// Whether `err` is a socket timeout passing: `TimedOut`, or `WouldBlock`
/// on Unix.
pub(crate) fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        time::{Duration, Instant},
    };

    use crate::{
        net_read_wait,
        socket::{NetSocketWait, net_timeout_change},
    };

    /// A socket operation a signal interrupted runs again, whatever the
    /// wait.
    #[test]
    fn an_interrupted_operation_runs_again() {
        let bounded = NetSocketWait::within(Some(Duration::from_secs(5)));

        for wait in [NetSocketWait::Never, NetSocketWait::Forever, bounded] {
            let interrupted = || Err(io::Error::from(io::ErrorKind::Interrupted));
            let mut script = vec![Ok(5), interrupted(), interrupted()];
            let read = wait.retry(|_| script.pop().unwrap());

            assert_eq!(read.unwrap(), 5, "{wait:?}");
            assert!(script.is_empty(), "{wait:?}");
        }
    }

    /// A socket not ready before its deadline is asked again, each time
    /// for the time left.
    #[test]
    fn a_not_ready_before_the_deadline_runs_again_for_the_time_left() {
        let timeout = Duration::from_secs(5);
        let mut script = vec![
            Ok(5),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
        ];
        let mut waits = Vec::new();

        let read = NetSocketWait::within(Some(timeout)).retry(|wait| {
            let NetSocketWait::Until { timeout, .. } = wait else {
                panic!("{wait:?}");
            };

            waits.push(timeout);
            script.pop().unwrap()
        });

        assert_eq!(read.unwrap(), 5);
        assert_eq!(waits[0], timeout);
        assert!(waits[1] < timeout, "{waits:?}");
        assert!(waits[2] < waits[1], "{waits:?}");
    }

    /// A socket not ready until its deadline times out then, not before.
    #[test]
    fn a_not_ready_until_the_deadline_times_out() {
        let timeout = Duration::from_millis(40);
        let start = Instant::now();
        let mut attempts = 0;

        let read: io::Result<usize> = NetSocketWait::within(Some(timeout)).retry(|_| {
            attempts += 1;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        });

        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= timeout, "{:?}", start.elapsed());
        assert!(attempts > 1, "{attempts} attempt");
    }

    /// Without a deadline a socket not ready is answered at once, so a
    /// zero-timeout read never waits.
    #[test]
    fn a_not_ready_without_a_deadline_is_answered_at_once() {
        for wait in [NetSocketWait::Never, NetSocketWait::Forever] {
            let mut attempts = 0;

            let read: io::Result<usize> = wait.retry(|_| {
                attempts += 1;
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            });

            assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert_eq!(attempts, 1, "{wait:?}");
        }
    }

    /// A read asking none after one asking a timeout removes the timeout
    /// from the socket, so late bytes are waited for.
    #[test]
    fn a_read_asking_none_after_one_asking_a_timeout_waits_for_late_bytes() {
        let current = Some(Duration::from_millis(50));
        let change = net_timeout_change(current, net_read_wait(None, None));
        assert_eq!(change, Some(None));
    }

    /// The timeout a socket was opened under, the connect deadline, leaves
    /// it at the first read asking none, plain or secured: neither the
    /// connect nor the write deadline bounds a read.
    #[test]
    fn the_connect_deadline_leaves_no_timeout_on_a_stream() {
        let opened = Some(Duration::from_millis(100));
        let change = net_timeout_change(opened, net_read_wait(None, None));
        assert_eq!(change, Some(None));
    }

    /// A read leaves its timeout on the socket, a zero-timeout read leaves
    /// it there too, a read asking the same sets nothing, and a read asking
    /// none removes it.
    #[test]
    fn a_stream_keeps_the_timeout_of_its_last_read() {
        let timeout = Duration::from_millis(100);
        let asked = net_read_wait(Some(timeout), None);
        assert_eq!(net_timeout_change(None, asked), Some(Some(timeout)));

        let zero = net_read_wait(Some(Duration::ZERO), None);
        assert_eq!(net_timeout_change(Some(timeout), zero), None);
        assert_eq!(net_timeout_change(Some(timeout), asked), None);

        let none = net_read_wait(None, None);
        assert_eq!(net_timeout_change(Some(timeout), none), Some(None));
    }
}
