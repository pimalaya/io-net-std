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

use crate::{NetHostStd, wait::NetShared};

impl NetHostStd {
    /// Binds a UDP socket on `local`, giving its handle and the address
    /// bound (the port the system picked for port 0).
    pub fn bind(&mut self, local: SocketAddr) -> Result<NetBindData, NetError> {
        debug!("bind datagram socket");
        trace!("local: {local}");

        let socket = UdpSocket::bind(local).map_err(NetError::failed)?;
        socket.set_nonblocking(true).map_err(NetError::failed)?;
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
