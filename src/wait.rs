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

use crate::{NetHostStd, datagram::NetDatagram, socket::NetRawSocket};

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
                let queued = self.datagrams.iter().any(|d| d.handle == *handle)
                    || self
                        .streams
                        .iter()
                        .any(|s| s.handle == *handle && s.transport.buffers());

                if queued && let Some(ready) = self.probe(*handle, wait, answer)? {
                    return Ok(ready);
                }
            }

            let now = io_time_std::now();
            let left = wait.deadline.map(|deadline| deadline.saturating_sub(now));
            let timeout = left.map(|left| left.min(WAIT_MAX_POLL));

            self.watch(&shared, handles)?;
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

            let mut woken = false;

            for event in events.iter() {
                let handle = Handle(event.key as u32);
                woken = true;

                if let Some(datagram) = self.datagrams.iter_mut().find(|d| d.handle == handle) {
                    datagram.armed = false;
                } else if handles.contains(&handle)
                    && let Some(ready) = self.probe(handle, wait, answer)?
                {
                    return Ok(ready);
                }
            }

            let late = wait
                .deadline
                .is_some_and(|deadline| io_time_std::now() >= deadline);

            if late && !woken {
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

                match self.datagrams[i].socket.recv_from(spare) {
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

    /// Keeps the datagram sockets of `handles` in the poller, armed for
    /// readability, and takes out the ones no longer watched.
    fn watch(&mut self, shared: &Arc<NetShared>, handles: &[Handle]) -> Result<(), NetError> {
        for datagram in &mut self.datagrams {
            if !handles.contains(&datagram.handle) {
                datagram.unwatch().map_err(NetError::failed)?;
            } else if !datagram.armed {
                datagram.arm(shared, false).map_err(NetError::failed)?;
            }
        }

        Ok(())
    }

    /// Waits for the datagram socket at `i` to take a send, for `left` at
    /// most.
    pub(crate) fn writable(&mut self, i: usize, left: Option<Duration>) -> Result<(), NetError> {
        let shared = self.shared().map_err(NetError::failed)?;
        let mut events = Events::with_capacity(NonZeroUsize::MIN);

        self.datagrams[i]
            .arm(&shared, true)
            .map_err(NetError::failed)?;

        match shared.poller.wait(&mut events, left) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(NetError::failed(err)),
            Ok(_) => {}
        }

        for event in events.iter() {
            let handle = Handle(event.key as u32);

            if let Some(datagram) = self.datagrams.iter_mut().find(|d| d.handle == handle) {
                datagram.armed = false;
            }
        }

        Ok(())
    }

    fn register(&self, poller: &Poller, handles: &[Handle]) -> Result<(), NetError> {
        for (i, handle) in handles.iter().enumerate() {
            let Some(socket) = self.stream_socket(*handle) else {
                continue;
            };

            if let Err(err) = poll_add(poller, socket, handle.0 as usize) {
                let _ = self.release(poller, &handles[..i]);
                return Err(NetError::failed(err));
            }
        }

        Ok(())
    }

    fn release(&self, poller: &Poller, handles: &[Handle]) -> io::Result<()> {
        let mut result = Ok(());

        for handle in handles {
            if let Some(socket) = self.stream_socket(*handle)
                && let Err(err) = poll_delete(poller, RawRef::Stream(socket))
            {
                result = Err(err);
            }
        }

        result
    }

    fn stream_socket(&self, handle: Handle) -> Option<&NetRawSocket> {
        let stream = self.streams.iter().find(|s| s.handle == handle)?;
        stream.transport.socket().map(|socket| &socket.raw)
    }
}

impl NetDatagram {
    /// Arms the socket for one event, readable or writable, adding it to
    /// the poller of `shared` the first time.
    ///
    /// Events are oneshot: a delivered one leaves the socket unarmed.
    pub(crate) fn arm(&mut self, shared: &Arc<NetShared>, writable: bool) -> io::Result<()> {
        let key = self.handle.0 as usize;
        let interest = if writable {
            Event::writable(key)
        } else {
            Event::readable(key)
        };

        if self.watch.is_some() {
            shared.poller.modify(&self.socket, interest)?;
        } else {
            // SAFETY: the socket stays registered until `unwatch`, which
            // its drop runs, so it is never dropped while registered.
            unsafe { shared.poller.add(&self.socket, interest)? };
            self.watch = Some(Arc::clone(shared));
        }

        self.armed = !writable;
        Ok(())
    }

    /// Takes the socket out of the poller, if it is in.
    pub(crate) fn unwatch(&mut self) -> io::Result<()> {
        self.armed = false;

        match self.watch.take() {
            Some(shared) => poll_delete(&shared.poller, RawRef::Udp(&self.socket)),
            None => Ok(()),
        }
    }
}

impl Drop for NetDatagram {
    fn drop(&mut self) {
        let _ = self.unwatch();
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

fn poll_add(poller: &Poller, socket: &NetRawSocket, key: usize) -> io::Result<()> {
    let event = Event::readable(key);

    match socket {
        // SAFETY: every stream added is deleted by `release` before the
        // wait returns, so none is dropped while registered.
        NetRawSocket::Tcp(tcp) => unsafe { poller.add(tcp, event) },
        NetRawSocket::Unix(unix) => unsafe { poller.add(unix, event) },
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

#[cfg(test)]
mod tests {
    use std::{net::UdpSocket, time::Duration};

    use polling::Events;

    use super::*;

    fn bound(host: &mut NetHostStd) -> (Handle, SocketAddr) {
        let bound = host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        (bound.handle, bound.local)
    }

    fn registered(host: &NetHostStd, handle: Handle) -> (bool, bool) {
        let d = host.datagrams.iter().find(|d| d.handle == handle).unwrap();
        (d.watch.is_some(), d.armed)
    }

    fn ready(shared: &NetShared) -> Vec<usize> {
        let mut events = Events::new();
        let wait = Some(Duration::from_secs(5));
        shared.poller.wait(&mut events, wait).unwrap();
        events.iter().map(|event| event.key).collect()
    }

    #[test]
    fn a_socket_watched_then_unwatched_then_watched_again_is_polled() {
        let mut host = NetHostStd::new(Arc::new(Default::default()));
        let shared = host.shared().unwrap();
        let (a, local_a) = bound(&mut host);
        let (b, _) = bound(&mut host);
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();

        host.watch(&shared, &[a]).unwrap();
        assert_eq!(registered(&host, a), (true, true));
        assert_eq!(registered(&host, b), (false, false));

        host.watch(&shared, &[b]).unwrap();
        assert_eq!(registered(&host, a), (false, false));
        assert_eq!(registered(&host, b), (true, true));

        peer.send_to(b"hi", local_a).unwrap();
        host.watch(&shared, &[a, b]).unwrap();
        assert_eq!(registered(&host, a), (true, true));
        assert_eq!(ready(&shared), [a.0 as usize]);

        let datagram = host.datagrams.iter_mut().find(|d| d.handle == a).unwrap();
        datagram.armed = false;
        host.watch(&shared, &[a]).unwrap();
        assert_eq!(ready(&shared), [a.0 as usize]);
    }

    #[test]
    fn a_closed_socket_leaves_the_poller() {
        let mut host = NetHostStd::new(Arc::new(Default::default()));
        let shared = host.shared().unwrap();
        let (a, _) = bound(&mut host);
        let (b, local_b) = bound(&mut host);

        host.watch(&shared, &[a, b]).unwrap();
        assert_eq!(Arc::strong_count(&shared), 4);

        host.close(a).unwrap();
        assert_eq!(Arc::strong_count(&shared), 3);

        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"hi", local_b).unwrap();
        assert_eq!(ready(&shared), [b.0 as usize]);

        drop(host);
        assert_eq!(Arc::strong_count(&shared), 1);
    }

    #[test]
    fn a_wait_for_writability_leaves_the_socket_to_arm_again() {
        let mut host = NetHostStd::new(Arc::new(Default::default()));
        let shared = host.shared().unwrap();
        let (a, local_a) = bound(&mut host);

        host.writable(0, Some(Duration::from_secs(5))).unwrap();
        assert_eq!(registered(&host, a), (true, false));

        host.watch(&shared, &[a]).unwrap();
        assert_eq!(registered(&host, a), (true, true));

        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"hi", local_a).unwrap();
        assert_eq!(ready(&shared), [a.0 as usize]);
    }
}
