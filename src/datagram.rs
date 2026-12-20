//! # Datagram
//!
//! The datagram answers of [`NetHostStd`] over std's [`UdpSocket`], its
//! sockets numbered and closed alongside its streams. A wait is refused
//! (see [`NetHostStd`]'s `Serve`).

use std::{
    io,
    net::{SocketAddr, UdpSocket},
};

use io_free::buffer::Handle;
use io_net::{NetError, datagram::NetBindData};
use log::{debug, trace};

use crate::NetHostStd;

impl NetHostStd {
    /// Binds a UDP socket on `local`, giving its handle and the address
    /// bound (the port the system picked for port 0).
    pub fn bind(&mut self, local: SocketAddr) -> Result<NetBindData, NetError> {
        debug!("bind datagram socket");
        trace!("local: {local}");

        let socket = UdpSocket::bind(local).map_err(NetError::failed)?;
        let local = socket.local_addr().map_err(NetError::failed)?;
        let handle = self.handle();

        self.datagrams.push(NetDatagram { handle, socket });

        Ok(NetBindData { handle, local })
    }

    /// Sends `datagram` whole to `peer`, handing the buffer back emptied.
    pub fn send_to(
        &mut self,
        handle: Handle,
        peer: SocketAddr,
        datagram: Vec<u8>,
    ) -> Result<Vec<u8>, NetError> {
        let Some(bound) = self.datagrams.iter().find(|d| d.handle == handle) else {
            let err = io::Error::new(io::ErrorKind::NotFound, "Unknown datagram socket");
            return Err(NetError::failed(err));
        };

        let mut datagram = datagram;
        let n = bound
            .socket
            .send_to(&datagram, peer)
            .map_err(NetError::failed)?;

        if n != datagram.len() {
            let err = format!("Datagram sent in part: {n} of {} bytes", datagram.len());
            let err = io::Error::new(io::ErrorKind::WriteZero, err);
            return Err(NetError::failed(err));
        }

        datagram.clear();
        Ok(datagram)
    }
}

/// A bound UDP socket behind its handle.
#[derive(Debug)]
pub(crate) struct NetDatagram {
    pub(crate) handle: Handle,
    pub(crate) socket: UdpSocket,
}
