//! # Wait
//!
//! The answer of [`NetHostStd`] to io-net's `NetWait`: a poller (epoll,
//! kqueue, IOCP or poll, through the `polling` crate) watching the datagram
//! sockets and streams of the wait against its deadline on io-time-std's
//! clock, and a [`NetNotifier`] ending a wait from another thread.

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, BorrowedSocket};
use std::{
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use io_free::{
    buffer::{Handle, HostBuffers},
    pump::Answer,
    vocab::Yields,
};
use io_net::{
    NetAnswer, NetError,
    wait::{NetWaitFor, NetWake, NetWoken},
};
use log::{debug, trace};
use polling::{Event, Events, Poller};

use crate::{NetHostStd, socket::NetRawSocket};

/// The longest a poll blocks: a deadline further away is polled in steps.
const WAIT_MAX_POLL: Duration = Duration::from_secs(3600);

/// The poller of a host and the notification it holds for a wait.
#[derive(Debug)]
pub(crate) struct NetShared {
    poller: Poller,
    notified: AtomicBool,
}

/// Ends the wait of a [`NetHostStd`] from another thread, with
/// [`NetWoken::Notified`].
///
/// Cloneable, `Send` and `Sync`. A notification sent while no wait is
/// pending ends the next one; several sent before it count as one.
#[derive(Clone, Debug)]
pub struct NetNotifier {
    shared: Arc<NetShared>,
}

impl NetNotifier {
    /// Ends the pending wait of the host, or the next one.
    pub fn notify(&self) -> io::Result<()> {
        self.shared.notified.store(true, Ordering::SeqCst);
        self.shared.poller.notify()
    }
}

/// What ended a wait.
enum Ready {
    Datagram(Handle, SocketAddr, usize),
    Bytes(Handle, usize),
    Deadline,
    Notified,
}

impl NetHostStd {
    /// A notifier ending the waits of this host, made with its poller at
    /// the first call or the first wait.
    pub fn notifier(&mut self) -> io::Result<NetNotifier> {
        Ok(NetNotifier {
            shared: self.shared()?,
        })
    }

    fn shared(&mut self) -> io::Result<Arc<NetShared>> {
        if let Some(shared) = &self.shared {
            return Ok(Arc::clone(shared));
        }

        let shared = Arc::new(NetShared {
            poller: Poller::new()?,
            notified: AtomicBool::new(false),
        });

        self.shared = Some(Arc::clone(&shared));
        Ok(shared)
    }

    /// Answers a wait: the first datagram or stream bytes on its handles,
    /// else the notification of a [`NetNotifier`], else its deadline.
    ///
    /// A notification wins over bytes and a deadline, bytes over a
    /// deadline. A datagram the wait's filter refuses is dropped. A stream
    /// holding decrypted plaintext ends the wait at once. Each answer
    /// carries the clock of io-time-std.
    pub fn wait<V, B>(&mut self, wait: &NetWaitFor, mut answer: Answer<'_, V, B>)
    where
        V: Yields<io_net::wait::NetWait>,
        B: HostBuffers,
    {
        match self.ready(wait, &mut answer) {
            Ok(Ready::Datagram(handle, from, n)) => {
                answer.received(handle, from, n, io_time_std::now());
            }
            Ok(Ready::Bytes(handle, n)) => answer.streamed(handle, n, io_time_std::now()),
            Ok(Ready::Deadline) => reply(answer, NetWoken::Deadline),
            Ok(Ready::Notified) => reply(answer, NetWoken::Notified),
            Err(err) => answer.fail::<io_net::wait::NetWait>(err),
        }
    }

    fn ready<V, B>(
        &mut self,
        wait: &NetWaitFor,
        answer: &mut Answer<'_, V, B>,
    ) -> Result<Ready, NetError>
    where
        V: Yields<io_net::wait::NetWait>,
        B: HostBuffers,
    {
        let shared = self.shared().map_err(NetError::failed)?;
        let handles = wait.handles.as_slice();
        let mut events = Events::with_capacity(NonZeroUsize::MIN.saturating_add(handles.len()));

        for handle in handles {
            if !self.datagrams.iter().any(|d| d.handle == *handle) {
                self.index(*handle)?;
            }
        }

        loop {
            if shared.notified.swap(false, Ordering::SeqCst) {
                trace!("wait ended by a notification");
                return Ok(Ready::Notified);
            }

            for handle in handles {
                let held = self
                    .streams
                    .iter()
                    .any(|s| s.handle == *handle && s.transport.buffers());

                if held && let Some(ready) = self.probe(*handle, wait, answer)? {
                    return Ok(ready);
                }
            }

            let now = io_time_std::now();
            let left = wait.deadline.map(|deadline| deadline.saturating_sub(now));
            let timeout = left.map(|left| left.min(WAIT_MAX_POLL));

            self.register(&shared.poller, handles)?;
            events.clear();
            let polled = shared.poller.wait(&mut events, timeout);
            let released = self.release(&shared.poller, handles);

            match polled {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    return Err(NetError::Interrupted);
                }
                Err(err) => return Err(NetError::failed(err)),
                Ok(_) => released.map_err(NetError::failed)?,
            }

            let mut keys: Vec<_> = events.iter().map(|event| event.key).collect();
            keys.sort_unstable();

            for key in keys {
                if let Some(handle) = handles.get(key)
                    && let Some(ready) = self.probe(*handle, wait, answer)?
                {
                    return Ok(ready);
                }
            }

            let late = wait
                .deadline
                .is_some_and(|deadline| io_time_std::now() >= deadline);

            if late {
                trace!("wait ended by its deadline");
                return Ok(Ready::Deadline);
            }
        }
    }

    /// Takes what `handle` holds now, without blocking: one datagram the
    /// filter takes (the ones it refuses dropped), or a stream's bytes.
    fn probe<V, B>(
        &mut self,
        handle: Handle,
        wait: &NetWaitFor,
        answer: &mut Answer<'_, V, B>,
    ) -> Result<Option<Ready>, NetError>
    where
        V: Yields<io_net::wait::NetWait>,
        B: HostBuffers,
    {
        if let Some(i) = self.datagrams.iter().position(|d| d.handle == handle) {
            loop {
                let spare = answer.spare(handle)?;
                let socket = &self.datagrams[i].socket;
                socket.set_nonblocking(true).map_err(NetError::failed)?;
                let received = socket.recv_from(spare);
                let restored = socket.set_nonblocking(false);
                restored.map_err(NetError::failed)?;

                match received {
                    Ok((n, from)) if wait.filter.matches(from, &spare[..n]) => {
                        return Ok(Some(Ready::Datagram(handle, from, n)));
                    }
                    Ok((_, from)) => debug!("drop datagram from {from} the wait refuses"),
                    Err(err) if is_not_ready(&err) => return Ok(None),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(NetError::failed(err)),
                }
            }
        }

        let spare = answer.spare(handle)?;

        match self.read(handle, spare, Some(Duration::ZERO)) {
            Ok(n) => Ok(Some(Ready::Bytes(handle, n))),
            Err(NetError::TimedOut) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn register(&self, poller: &Poller, handles: &[Handle]) -> Result<(), NetError> {
        for (key, handle) in handles.iter().enumerate() {
            let Some(raw) = self.raw(*handle) else {
                continue;
            };

            if let Err(err) = poll_add(poller, raw, key) {
                let _ = self.release(poller, &handles[..key]);
                return Err(NetError::failed(err));
            }
        }

        Ok(())
    }

    fn release(&self, poller: &Poller, handles: &[Handle]) -> io::Result<()> {
        let mut result = Ok(());

        for handle in handles {
            if let Some(raw) = self.raw(*handle)
                && let Err(err) = poll_delete(poller, raw)
            {
                result = Err(err);
            }
        }

        result
    }

    fn raw(&self, handle: Handle) -> Option<RawRef<'_>> {
        if let Some(datagram) = self.datagrams.iter().find(|d| d.handle == handle) {
            return Some(RawRef::Udp(&datagram.socket));
        }

        let stream = self.streams.iter().find(|s| s.handle == handle)?;
        stream
            .transport
            .socket()
            .map(|socket| RawRef::Stream(&socket.raw))
    }
}

fn is_not_ready(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn reply<V, B>(answer: Answer<'_, V, B>, woken: NetWoken<'static>)
where
    V: Yields<io_net::wait::NetWait>,
    B: HostBuffers,
{
    let wake = NetWake {
        now: Some(io_time_std::now()),
        woken,
    };

    answer.reply(<V as Yields<io_net::wait::NetWait>>::reply(Ok(wake)));
}

/// The socket under a handle, as the poller sees it.
#[derive(Clone, Copy)]
enum RawRef<'a> {
    Udp(&'a std::net::UdpSocket),
    Stream(&'a NetRawSocket),
}

fn poll_add(poller: &Poller, raw: RawRef<'_>, key: usize) -> io::Result<()> {
    let event = Event::readable(key);

    match raw {
        // SAFETY: every socket added is deleted by `release` before the
        // wait returns, so none is dropped while registered.
        RawRef::Udp(udp) => unsafe { poller.add(udp, event) },
        RawRef::Stream(NetRawSocket::Tcp(tcp)) => unsafe { poller.add(tcp, event) },
        RawRef::Stream(NetRawSocket::Unix(unix)) => unsafe { poller.add(unix, event) },
    }
}

#[cfg(unix)]
fn poll_delete(poller: &Poller, raw: RawRef<'_>) -> io::Result<()> {
    match raw {
        RawRef::Udp(udp) => poller.delete(udp.as_fd()),
        RawRef::Stream(NetRawSocket::Tcp(tcp)) => poller.delete(tcp.as_fd()),
        RawRef::Stream(NetRawSocket::Unix(unix)) => poller.delete(unix.as_fd()),
    }
}

#[cfg(windows)]
fn poll_delete(poller: &Poller, raw: RawRef<'_>) -> io::Result<()> {
    let socket = match raw {
        RawRef::Udp(udp) => udp.as_raw_socket(),
        RawRef::Stream(NetRawSocket::Tcp(tcp)) => tcp.as_raw_socket(),
        RawRef::Stream(NetRawSocket::Unix(unix)) => unix.as_raw_socket(),
    };

    // SAFETY: the socket is open, held by the host through this call.
    poller.delete(unsafe { BorrowedSocket::borrow_raw(socket) })
}
