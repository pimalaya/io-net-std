//! # Datagram
//!
//! The datagram answers of [`NetHostStd`] over std's [`UdpSocket`], its
//! sockets numbered and closed alongside its streams. A socket is
//! non-blocking for its whole life, and stays in the poller of its waits
//! while they watch it (see wait).

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Instant,
};

use io_free::buffer::Handle;
use io_net::{NetError, connect::NetProfile, datagram::NetBindData};
use log::{debug, trace};
use socket2::SockRef;

use crate::{NetHostStd, wait::NetShared};

impl NetHostStd {
    /// Binds a UDP socket on `local`, giving its handle and the address
    /// bound (the port the system picked for port 0).
    ///
    /// The socket takes the buffer sizes of [`NetHostStd::datagram_buffers`],
    /// if set.
    pub fn bind(&mut self, local: SocketAddr) -> Result<NetBindData, NetError> {
        debug!("bind datagram socket");
        trace!("local: {local}");

        let socket = UdpSocket::bind(local).map_err(NetError::failed)?;
        socket.set_nonblocking(true).map_err(NetError::failed)?;

        let raw = SockRef::from(&socket);

        if let Some(size) = self.datagram_recv_buffer {
            raw.set_recv_buffer_size(size).map_err(NetError::failed)?;
        }

        if let Some(size) = self.datagram_send_buffer {
            raw.set_send_buffer_size(size).map_err(NetError::failed)?;
        }

        let local = socket.local_addr().map_err(NetError::failed)?;
        let handle = self.handle();

        self.datagrams.push(NetDatagram {
            handle,
            socket,
            watch: None,
            armed: false,
        });

        Ok(NetBindData { handle, local })
    }

    /// Sends `datagram` whole to `peer`, handing the buffer back emptied.
    ///
    /// A full send buffer waits for the socket on the poller, for the
    /// write timeout at most (the one of the default profile), then
    /// answers `NetError::TimedOut`.
    pub fn send_to(
        &mut self,
        handle: Handle,
        peer: SocketAddr,
        datagram: Vec<u8>,
    ) -> Result<Vec<u8>, NetError> {
        let Some(i) = self.datagrams.iter().position(|d| d.handle == handle) else {
            let err = io::Error::new(io::ErrorKind::NotFound, "Unknown datagram socket");
            return Err(NetError::failed(err));
        };

        let mut datagram = datagram;
        let timeout = self.deadlines(NetProfile::default()).write;
        let started = Instant::now();

        let n = loop {
            match self.datagrams[i].socket.send_to(&datagram, peer) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let left = match timeout {
                        Some(timeout) => match timeout.checked_sub(started.elapsed()) {
                            Some(left) if !left.is_zero() => Some(left),
                            _ => return Err(NetError::TimedOut),
                        },
                        None => None,
                    };

                    self.writable(i, left)?;
                }
                Err(err) => return Err(NetError::failed(err)),
            }
        };

        if n != datagram.len() {
            let err = format!("Datagram sent in part: {n} of {} bytes", datagram.len());
            let err = io::Error::new(io::ErrorKind::WriteZero, err);
            return Err(NetError::failed(err));
        }

        datagram.clear();
        Ok(datagram)
    }
}

/// A bound UDP socket behind its handle, non-blocking.
///
/// `watch` holds the poller the socket is registered in, `armed` whether
/// its next readable event is awaited there.
#[derive(Debug)]
pub(crate) struct NetDatagram {
    pub(crate) handle: Handle,
    pub(crate) socket: UdpSocket,
    pub(crate) watch: Option<Arc<NetShared>>,
    pub(crate) armed: bool,
}

#[cfg(test)]
mod tests {
    use crate::view::NetView;

    use super::*;

    fn buffers(sizes: Option<(usize, usize)>) -> (usize, usize) {
        let mut host = NetHostStd::new(Arc::new(NetView::default()));

        if let Some((recv, send)) = sizes {
            host.datagram_buffers(Some(recv), Some(send));
        }

        host.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let raw = SockRef::from(&host.datagrams[0].socket);
        (
            raw.recv_buffer_size().unwrap(),
            raw.send_buffer_size().unwrap(),
        )
    }

    #[test]
    fn a_socket_takes_the_buffer_sizes_of_the_host() {
        let (recv, send) = buffers(None);
        let (own_recv, own_send) = buffers(Some((4096, 8192)));

        assert!((4096..recv).contains(&own_recv), "{own_recv} of {recv}");
        assert!((8192..send).contains(&own_send), "{own_send} of {send}");
    }
}
