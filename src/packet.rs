//! The packet socket that carries EAPOL frames.

use crate::{eapol, sys, Mac};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

pub struct PacketSocket {
    fd: OwnedFd,
    index: u32,
}

fn address(index: u32, to: Option<&Mac>) -> libc::sockaddr_ll {
    // SAFETY: sockaddr_ll is plain numbers.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as libc::c_ushort;
    address.sll_protocol = eapol::ETHERTYPE.to_be();
    address.sll_ifindex = index as libc::c_int;
    if let Some(to) = to {
        address.sll_halen = 6;
        address.sll_addr[..6].copy_from_slice(to);
    }
    address
}

impl PacketSocket {
    /// One on which nothing comes, for tests.
    #[cfg(test)]
    pub fn silent() -> Self {
        let (near, _) = std::os::unix::net::UnixDatagram::pair().expect("a pair of sockets");
        Self {
            fd: near.into(),
            index: 0,
        }
    }

    pub fn open(index: u32) -> io::Result<Self> {
        let protocol = libc::c_int::from(eapol::ETHERTYPE.to_be());
        let address = address(index, None);
        // SAFETY: plain system calls; the address is a whole sockaddr_ll.
        unsafe {
            let fd = sys::owned(libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                protocol,
            ))?;
            sys::check(libc::bind(
                fd.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            ))?;
            Ok(Self { fd, index })
        }
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// The next frame and who sent it. An interface that went down is no error.
    pub fn receive(&self) -> io::Result<Option<(Mac, Vec<u8>)>> {
        let mut buffer = vec![0; 4096];
        let mut from = address(0, None);
        let mut length = std::mem::size_of_val(&from) as libc::socklen_t;
        // SAFETY: the pointers and lengths are of `buffer` and `from`.
        let count = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                std::ptr::from_mut(&mut from).cast(),
                &mut length,
            )
        };
        let Ok(count) = usize::try_from(count) else {
            let error = io::Error::last_os_error();
            let nothing = matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) || error.raw_os_error() == Some(libc::ENETDOWN);
            return if nothing { Ok(None) } else { Err(error) };
        };
        buffer.truncate(count);
        let sender = from.sll_addr[..6].try_into().expect("6 of 8 bytes");
        Ok(Some((sender, buffer)))
    }

    pub fn send(&self, to: &Mac, frame: &[u8]) -> io::Result<()> {
        let to = address(self.index, Some(to));
        // SAFETY: the pointers and lengths are of `frame` and `to`.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                std::ptr::from_ref(&to).cast(),
                std::mem::size_of_val(&to) as libc::socklen_t,
            )
        };
        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
