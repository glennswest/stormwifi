//! Netlink: messages, attributes, and requests with their answers.

use crate::sys;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

const HEADER: usize = 16;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
pub const DUMP: u16 = 0x300;
const NESTED: u16 = 1 << 15;
/// The kernel cuts a dump into messages of at most 32 KiB.
const BUFFER: usize = 1 << 16;

/// Attributes to send.
#[derive(Debug, Default, Clone)]
pub struct Attributes(Vec<u8>);

impl Attributes {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bytes(mut self, kind: u16, data: &[u8]) -> Self {
        self.0
            .extend_from_slice(&((data.len() + 4) as u16).to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    pub fn u8(self, kind: u16, value: u8) -> Self {
        self.bytes(kind, &[value])
    }

    pub fn u16(self, kind: u16, value: u16) -> Self {
        self.bytes(kind, &value.to_ne_bytes())
    }

    pub fn u32(self, kind: u16, value: u32) -> Self {
        self.bytes(kind, &value.to_ne_bytes())
    }

    pub fn flag(self, kind: u16) -> Self {
        self.bytes(kind, &[])
    }

    pub fn nested(self, kind: u16, inner: Self) -> Self {
        self.bytes(kind | NESTED, &inner.0)
    }

    /// `change` is applied if there is a value.
    pub fn maybe<T>(self, value: Option<T>, change: impl FnOnce(Self, T) -> Self) -> Self {
        match value {
            Some(value) => change(self, value),
            None => self,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// The attributes in a received message.
pub fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes([*bytes.first()?, *bytes.get(1)?]));
        let kind = u16::from_ne_bytes([*bytes.get(2)?, *bytes.get(3)?]) & 0x3fff;
        let data = bytes.get(4..length)?;
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, data))
    })
}

pub fn get(bytes: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(bytes)
        .find(|attribute| attribute.0 == kind)
        .map(|attribute| attribute.1)
}

pub fn get_u32(bytes: &[u8], kind: u16) -> Option<u32> {
    get(bytes, kind).and_then(number)
}

pub fn get_u16(bytes: &[u8], kind: u16) -> Option<u16> {
    get(bytes, kind).and_then(|data| Some(u16::from_ne_bytes(data.get(..2)?.try_into().ok()?)))
}

pub fn number(data: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

/// One received message.
#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: u16,
    sequence: u32,
    pub payload: Vec<u8>,
}

fn messages(mut bytes: &[u8]) -> Vec<Message> {
    let mut list = Vec::new();
    while let Some(header) = bytes.get(..HEADER) {
        let word = |at: usize| u32::from_ne_bytes(header[at..at + 4].try_into().expect("4 bytes"));
        let length = word(0) as usize;
        let Some(payload) = bytes.get(HEADER..length) else {
            break;
        };
        list.push(Message {
            kind: u16::from_ne_bytes([header[4], header[5]]),
            sequence: word(8),
            payload: payload.to_vec(),
        });
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    list
}

pub struct Socket {
    fd: OwnedFd,
    sequence: u32,
}

impl Socket {
    /// For requests: it waits for the kernel's answer.
    pub fn open(protocol: libc::c_int) -> io::Result<Self> {
        Self::with(protocol, 0)
    }

    /// For events: it never waits.
    pub fn events(protocol: libc::c_int) -> io::Result<Self> {
        let socket = Self::with(protocol, libc::SOCK_NONBLOCK)?;
        // A scan in a busy place makes many events at once.
        socket.option(libc::SOL_SOCKET, libc::SO_RCVBUF, 1 << 20)?;
        Ok(socket)
    }

    fn with(protocol: libc::c_int, flags: libc::c_int) -> io::Result<Self> {
        // SAFETY: plain system calls; the address is a whole sockaddr_nl.
        unsafe {
            let fd = sys::owned(libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags,
                protocol,
            ))?;
            let mut address: libc::sockaddr_nl = std::mem::zeroed();
            address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            let length = std::mem::size_of_val(&address) as libc::socklen_t;
            sys::check(libc::bind(
                fd.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                length,
            ))?;
            let timeout = libc::timeval {
                tv_sec: 10,
                tv_usec: 0,
            };
            let length = std::mem::size_of_val(&timeout) as libc::socklen_t;
            sys::check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::from_ref(&timeout).cast(),
                length,
            ))?;
            Ok(Self { fd, sequence: 0 })
        }
    }

    fn option(&self, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> io::Result<()> {
        // SAFETY: the option is a number, and so is what we point to.
        sys::check(unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                level,
                name,
                std::ptr::from_ref(&value).cast(),
                4,
            )
        })
        .map(|_| ())
    }

    /// Have the events of a multicast group.
    pub fn join(&self, group: u32) -> io::Result<()> {
        const SOL_NETLINK: libc::c_int = 270;
        const ADD_MEMBERSHIP: libc::c_int = 1;
        self.option(SOL_NETLINK, ADD_MEMBERSHIP, group as libc::c_int)
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Send a request and wait until the kernel has done it. The answers are the payloads
    /// of its messages.
    pub fn request(&mut self, kind: u16, flags: u16, payload: &[u8]) -> io::Result<Vec<Message>> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut message = Vec::with_capacity(HEADER + payload.len());
        message.extend_from_slice(&((HEADER + payload.len()) as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&(REQUEST | ACK | flags).to_ne_bytes());
        message.extend_from_slice(&self.sequence.to_ne_bytes());
        message.extend_from_slice(&[0; 4]);
        message.extend_from_slice(payload);
        // SAFETY: the pointer and the length are of `message`.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                message.as_ptr().cast(),
                message.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut answers = Vec::new();
        let mut buffer = vec![0; BUFFER];
        loop {
            // SAFETY: the pointer and the length are of `buffer`.
            let count = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            let Ok(count) = usize::try_from(count) else {
                match io::Error::last_os_error() {
                    error if error.kind() == io::ErrorKind::Interrupted => continue,
                    error if error.kind() == io::ErrorKind::WouldBlock => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the kernel did not answer",
                        ))
                    }
                    error => return Err(error),
                }
            };
            for message in messages(&buffer[..count]) {
                if message.sequence != self.sequence {
                    continue;
                }
                match message.kind {
                    ERROR | DONE => {
                        let code = number(&message.payload).unwrap_or(0) as i32;
                        return if code < 0 {
                            Err(io::Error::from_raw_os_error(-code))
                        } else {
                            Ok(answers)
                        };
                    }
                    _ => answers.push(message),
                }
            }
        }
    }

    /// The events that are there now. An error `ENOBUFS` says that some were lost.
    pub fn receive(&self) -> io::Result<Vec<Message>> {
        let mut buffer = vec![0; BUFFER];
        Ok(sys::read(&self.fd, &mut buffer)?
            .map_or_else(Vec::new, |count| messages(&buffer[..count])))
    }
}

/// A family of generic netlink, by its name.
#[derive(Debug, Clone, Default)]
pub struct Family {
    pub number: u16,
    pub groups: Vec<(String, u32)>,
}

fn text(data: &[u8]) -> String {
    String::from_utf8_lossy(data.split(|byte| *byte == 0).next().unwrap_or_default()).into_owned()
}

impl Family {
    pub fn find(socket: &mut Socket, name: &str) -> io::Result<Self> {
        const CONTROLLER: u16 = 16;
        const GET_FAMILY: u8 = 3;
        let request = generic(
            GET_FAMILY,
            &Attributes::new().bytes(2, format!("{name}\0").as_bytes()),
        );
        let answers = socket.request(CONTROLLER, 0, &request)?;
        let answer = answers
            .first()
            .and_then(|message| message.payload.get(4..))
            .ok_or(io::ErrorKind::NotFound)?;
        let groups = attributes(get(answer, 7).unwrap_or_default())
            .filter_map(|(_, group)| Some((text(get(group, 1)?), get_u32(group, 2)?)))
            .collect();
        Ok(Self {
            number: get_u16(answer, 1).ok_or(io::ErrorKind::InvalidData)?,
            groups,
        })
    }

    pub fn group(&self, name: &str) -> Option<u32> {
        self.groups
            .iter()
            .find(|group| group.0 == name)
            .map(|group| group.1)
    }
}

/// The payload of a generic netlink message.
pub fn generic(command: u8, attributes: &Attributes) -> Vec<u8> {
    [&[command, 1, 0, 0], attributes.as_slice()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_padded_and_read_back() {
        let sent = Attributes::new()
            .u8(1, 7)
            .flag(2)
            .nested(3, Attributes::new().u32(1, 9).u16(2, 5))
            .maybe(None::<u8>, |all, _| all.flag(9));
        assert_eq!(sent.as_slice().len(), 8 + 4 + 4 + 8 + 8);
        let bytes = sent.as_slice();
        assert_eq!(get(bytes, 1), Some(&[7][..]));
        assert_eq!(get(bytes, 2), Some(&[][..]));
        assert_eq!(get_u32(get(bytes, 3).unwrap(), 1), Some(9));
        assert_eq!(get_u16(get(bytes, 3).unwrap(), 2), Some(5));
        assert_eq!(get(bytes, 9), None);
    }

    #[test]
    fn broken_attributes_and_messages_end_the_list() {
        assert_eq!(attributes(&[9, 0, 1, 0, 1]).count(), 0);
        assert_eq!(attributes(&[0, 0, 1, 0]).count(), 0);
        assert_eq!(attributes(&[1]).count(), 0);
        assert!(messages(&[1; 15]).is_empty());
        assert!(messages(&[0; 16]).is_empty());
        assert!(messages(&[0xff; 32]).is_empty());
    }

    #[test]
    fn the_kernel_answers_a_request() {
        // The loopback interface is there for everyone.
        let mut socket = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let answers = socket.request(18, DUMP, &[0; 16]).unwrap();
        assert!(answers.iter().any(|message| message.kind == 16));
        assert!(
            Family::find(&mut Socket::open(libc::NETLINK_GENERIC).unwrap(), "no-such").is_err()
        );
    }
}
