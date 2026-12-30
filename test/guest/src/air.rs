//! The air between the simulated radios. While it is there, mac80211_hwsim gives it every
//! frame that a radio sends, and the other radios hear what it passes on. So it can lose
//! frames and see how they were sent.

use crate::{Context, Result};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use stormwifi::netlink::{generic, get, get_u32, number, Attributes, Family, Socket};
use stormwifi::packet::PacketSocket;
use stormwifi::{sys, Mac};

// From the kernel's mac80211_hwsim.h.
const REGISTER: u8 = 1;
const FRAME: u8 = 2;
const TX_INFO: u8 = 3;
const ATTRIBUTE_RECEIVER: u16 = 1;
const ATTRIBUTE_TRANSMITTER: u16 = 2;
const ATTRIBUTE_FRAME: u16 = 3;
const ATTRIBUTE_FLAGS: u16 = 4;
const ATTRIBUTE_RATE: u16 = 5;
const ATTRIBUTE_SIGNAL: u16 = 6;
const ATTRIBUTE_TX_INFO: u16 = 7;
const ATTRIBUTE_COOKIE: u16 = 8;
const ATTRIBUTE_FREQUENCY: u16 = 19;
const ACKNOWLEDGED: u32 = 1 << 2;

/// The kind of netlink message that ends a request.
const ERROR: u16 = 2;
const SIGNAL: i32 = -40;
/// What CCMP adds to a frame: its header and the MIC.
const CCMP: usize = 16;

/// What became of the fourth messages of a handshake.
#[derive(Debug, Default, Clone, Copy)]
pub struct Seen {
    /// Plain ones that were lost before an encrypted one came by.
    pub lost: u32,
    /// Encrypted copies of the first, which were passed on.
    pub encrypted: u32,
    /// Plain ones that were lost after that.
    pub lost_after: u32,
    /// Plain ones that were passed on.
    pub passed: u32,
}

/// The first fourth message, which was lost.
struct First {
    to: Mac,
    key_frame: Vec<u8>,
    /// Of the whole frame in the air.
    length: usize,
}

pub struct Air {
    end: Arc<AtomicBool>,
    thread: JoinHandle<Result<Seen>>,
}

struct Medium {
    socket: Socket,
    family: u16,
    /// The daemon's radio, and all of them.
    station: Mac,
    radios: Vec<Mac>,
    first: Option<First>,
    seen: Seen,
}

/// The name of a radio in the simulation: its address with this bit.
fn radio(mac: &Mac) -> Mac {
    let mut name = *mac;
    name[0] |= 0x40;
    name
}

/// The key frame in a data frame that is not encrypted, if it is a fourth message: for the
/// pairwise key, with a MIC, secure, and neither asking for a reply nor with key data.
fn fourth(frame: &[u8]) -> Option<&[u8]> {
    let header = if frame[0] & 0x80 == 0 { 24 } else { 26 };
    let key_frame = frame
        .get(header..)?
        .strip_prefix(&[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e])?;
    let info = u16::from_be_bytes([*key_frame.get(5)?, *key_frame.get(6)?]);
    let right = info & 0x388 == 0x308 && key_frame.get(97..99)? == [0, 0];
    right.then_some(key_frame)
}

impl Medium {
    fn send(&self, command: u8, flags: u16, attributes: &Attributes) -> io::Result<()> {
        const REQUEST: u16 = 1;
        let payload = generic(command, attributes);
        let mut message = Vec::with_capacity(16 + payload.len());
        message.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        message.extend_from_slice(&self.family.to_ne_bytes());
        message.extend_from_slice(&(REQUEST | flags).to_ne_bytes());
        message.extend_from_slice(&[0; 8]);
        message.extend_from_slice(&payload);
        // SAFETY: the pointer and the length are of `message`.
        let sent =
            unsafe { libc::send(self.socket.raw(), message.as_ptr().cast(), message.len(), 0) };
        sys::check(sent as libc::c_int).map(|_| ())
    }

    fn register(&self) -> Result<()> {
        const ACK: u16 = 4;
        self.send(REGISTER, ACK, &Attributes::new()).at("the air")?;
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            sys::poll(&[(self.socket.raw(), false)], 100).at("the air")?;
            for message in self.socket.receive().at("the air")? {
                if message.kind == ERROR {
                    return match number(&message.payload).unwrap_or(0) as i32 {
                        0 => Ok(()),
                        code => Err(io::Error::from_raw_os_error(-code)).at("the air"),
                    };
                }
            }
        }
        Err("the simulation does not answer".into())
    }

    /// Whether the others hear this frame.
    fn passes(&mut self, frame: &[u8]) -> bool {
        let of_station = frame.len() > 26 && frame[0] & 0x0c == 8 && frame[10..16] == self.station;
        if !of_station {
            return true;
        }
        if frame[1] & 0x40 != 0 {
            let copy = |first: &First| frame.len() == first.length + CCMP;
            if self.first.as_ref().is_some_and(copy) {
                self.seen.encrypted += 1;
            }
            return true;
        }
        let Some(key_frame) = fourth(frame) else {
            return true;
        };
        if self.first.is_none() {
            self.first = Some(First {
                to: frame[4..10].try_into().expect("6 bytes"),
                key_frame: key_frame.to_vec(),
                length: frame.len(),
            });
        }
        let count = if self.seen.encrypted == 0 {
            &mut self.seen.lost
        } else if self.seen.lost_after == 0 {
            &mut self.seen.lost_after
        } else {
            self.seen.passed += 1;
            return true;
        };
        *count += 1;
        false
    }

    fn frame(&mut self, body: &[u8]) -> Option<()> {
        let transmitter = get(body, ATTRIBUTE_TRANSMITTER)?;
        let frame = get(body, ATTRIBUTE_FRAME)?;
        let frequency = get_u32(body, ATTRIBUTE_FREQUENCY)?;
        let flags = get_u32(body, ATTRIBUTE_FLAGS)?;
        let passes = self.passes(frame);
        if passes {
            for name in self.radios.iter().map(radio) {
                if name == transmitter {
                    continue;
                }
                let attributes = Attributes::new()
                    .bytes(ATTRIBUTE_RECEIVER, &name)
                    .bytes(ATTRIBUTE_FRAME, frame)
                    .u32(ATTRIBUTE_RATE, 0)
                    .u32(ATTRIBUTE_SIGNAL, SIGNAL.cast_unsigned())
                    .u32(ATTRIBUTE_FREQUENCY, frequency);
                // A radio that is off or on another channel does not take it.
                let _ = self.send(FRAME, 0, &attributes);
            }
        }
        // A frame for one radio is acknowledged, if it got there.
        let one = frame.get(4)? & 1 == 0;
        let result = if passes && one { ACKNOWLEDGED } else { 0 };
        let attributes = Attributes::new()
            .bytes(ATTRIBUTE_TRANSMITTER, transmitter)
            .u32(ATTRIBUTE_FLAGS, flags | result)
            .u32(ATTRIBUTE_SIGNAL, SIGNAL.cast_unsigned())
            .bytes(ATTRIBUTE_TX_INFO, get(body, ATTRIBUTE_TX_INFO)?)
            .bytes(ATTRIBUTE_COOKIE, get(body, ATTRIBUTE_COOKIE)?);
        let _ = self.send(TX_INFO, 0, &attributes);
        Some(())
    }

    fn run(mut self, voice: &PacketSocket, end: &AtomicBool) -> Result<Seen> {
        while !end.load(Ordering::Relaxed) {
            let ready = sys::poll(&[(self.socket.raw(), false)], 5).at("the air")?[0];
            if ready {
                let messages = match self.socket.receive() {
                    // Some were lost, as in any air.
                    Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => continue,
                    messages => messages.at("the air")?,
                };
                for message in messages {
                    if message.kind == self.family && message.payload.first() == Some(&FRAME) {
                        self.frame(&message.payload[4..]);
                    }
                }
            } else if let (Some(first), 0) = (&self.first, self.seen.encrypted) {
                // The lost message once more, as an ordinary packet: as soon as the daemon
                // has installed the pairwise key, the kernel encrypts it.
                voice
                    .send(&first.to, &first.key_frame)
                    .at("the lost message")?;
            }
        }
        Ok(self.seen)
    }
}

impl Air {
    /// Lose the fourth messages that the station sends, until the access point has got an
    /// encrypted one and has asked once more after that.
    ///
    /// `radios`: the addresses of all, that of the station first.
    pub fn losing_fourths(station: u32, radios: &[Mac]) -> Result<Self> {
        let mut requests = Socket::open(libc::NETLINK_GENERIC).at("netlink")?;
        let medium = Medium {
            socket: Socket::events(libc::NETLINK_GENERIC).at("netlink")?,
            family: Family::find(&mut requests, "MAC80211_HWSIM")
                .at("the simulation")?
                .number,
            station: radios[0],
            radios: radios.to_vec(),
            first: None,
            seen: Seen::default(),
        };
        let voice = PacketSocket::open(station).at("a packet socket")?;
        medium.register()?;
        let end = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&end);
        let thread = std::thread::spawn(move || medium.run(&voice, &ended));
        Ok(Self { end, thread })
    }

    /// The radios hear each other again without it.
    pub fn end(self) -> Result<Seen> {
        self.end.store(true, Ordering::Relaxed);
        self.thread
            .join()
            .map_err(|_| "the air panicked".to_string())?
    }
}
