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
    /// Plain second messages, after a first message as of an access point that starts over.
    pub plain_seconds: u32,
    /// Fourth messages of handshakes for a new key.
    pub rekeys: u32,
}

/// What happens to the fourth messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Those of the first handshake are lost, until the access point has got an encrypted
    /// one and has asked once more after that.
    FirstLost,
    /// The first one for a new key is lost.
    RekeyLost,
    /// It arrives, but its acknowledgement is lost.
    RekeyUnacknowledged,
    /// It is lost, but the station hears that it has arrived. So it takes the new key at
    /// once, as it would without the report.
    RekeyLostUnnoticed,
}

/// Whether the others hear a frame, and whether its sender hears an acknowledgement.
type Way = (bool, bool);
const THROUGH: Way = (true, true);
const LOST: Way = (false, false);

/// The first fourth message, which was lost.
struct First {
    to: Mac,
    key_frame: Vec<u8>,
    /// Of the frame in the air, after its header.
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
    fate: Fate,
    first: Option<First>,
    /// The channel of the last frame.
    frequency: u32,
    started_over: bool,
    seen: Seen,
}

/// The name of a radio in the simulation: its address with this bit.
fn radio(mac: &Mac) -> Mac {
    let mut name = *mac;
    name[0] |= 0x40;
    name
}

/// What a data frame has before a key frame.
const LINK_HEADER: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e];
/// The replay counter of our own first message, which no access point gets to.
const COUNTER: [u8; 8] = [0xff; 8];

/// A data frame after its header.
fn content(frame: &[u8]) -> &[u8] {
    &frame[if frame[0] & 0x80 == 0 { 24 } else { 26 }..]
}

/// Whether it is a fourth message: for the pairwise key, with a MIC, secure, and neither
/// asking for a reply nor with key data.
fn is_fourth(key_frame: &[u8]) -> bool {
    let info = u16::from_be_bytes([key_frame[5], key_frame[6]]);
    info & 0x388 == 0x308 && key_frame[97..99] == [0, 0]
}

/// The first message of a handshake, in a frame of the access point to the station.
fn first_message(station: &Mac, first: &First) -> Vec<u8> {
    // Data from the access point.
    let mut frame = vec![0x08, 0x02, 0, 0];
    for address in [station, &first.to, &first.to] {
        frame.extend_from_slice(address);
    }
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&LINK_HEADER);
    let mut key_frame = [0; 99];
    key_frame[..5].copy_from_slice(&[2, 3, 0, 95, 2]);
    // For the pairwise key, asking for a reply, with the version of the handshake.
    key_frame[6] = 0x88 | (first.key_frame[6] & 7);
    key_frame[8] = 16;
    key_frame[9..17].copy_from_slice(&COUNTER);
    key_frame[17..49].fill(0x77);
    frame.extend_from_slice(&key_frame);
    frame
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

    fn way(&mut self, frame: &[u8]) -> Way {
        let of_station = frame.len() > 26 && frame[0] & 0x0c == 8 && frame[10..16] == self.station;
        if !of_station {
            return THROUGH;
        }
        let content = content(frame);
        if frame[1] & 0x40 != 0 {
            // Nothing else that is sent here has this length.
            let copy = |first: &First| content.len() == first.length + CCMP;
            return if self.first.as_ref().is_some_and(copy) {
                self.encrypted()
            } else {
                THROUGH
            };
        }
        let key_frame = match content.strip_prefix(&LINK_HEADER) {
            Some(key_frame) if key_frame.len() >= 99 => key_frame,
            _ => return THROUGH,
        };
        if key_frame[9..17] == COUNTER {
            self.seen.plain_seconds += 1;
            return LOST;
        }
        if !is_fourth(key_frame) {
            return THROUGH;
        }
        if self.first.is_none() {
            self.first = Some(First {
                to: frame[4..10].try_into().expect("6 bytes"),
                key_frame: key_frame.to_vec(),
                length: content.len(),
            });
        }
        let count = if self.fate != Fate::FirstLost {
            &mut self.seen.passed
        } else if self.seen.encrypted == 0 {
            &mut self.seen.lost
        } else if self.seen.lost_after == 0 {
            &mut self.seen.lost_after
        } else {
            &mut self.seen.passed
        };
        *count += 1;
        if self.seen.passed == 0 {
            LOST
        } else {
            THROUGH
        }
    }

    /// An encrypted fourth message.
    fn encrypted(&mut self) -> Way {
        if self.fate == Fate::FirstLost {
            self.seen.encrypted += 1;
            return THROUGH;
        }
        self.seen.rekeys += 1;
        match self.fate {
            _ if self.seen.rekeys > 1 => THROUGH,
            Fate::RekeyUnacknowledged => (true, false),
            Fate::RekeyLostUnnoticed => (false, true),
            _ => LOST,
        }
    }

    /// Have a radio hear a frame.
    fn deliver(&self, name: &Mac, frame: &[u8]) {
        let attributes = Attributes::new()
            .bytes(ATTRIBUTE_RECEIVER, name)
            .bytes(ATTRIBUTE_FRAME, frame)
            .u32(ATTRIBUTE_RATE, 0)
            .u32(ATTRIBUTE_SIGNAL, SIGNAL.cast_unsigned())
            .u32(ATTRIBUTE_FREQUENCY, self.frequency);
        // A radio that is off or on another channel does not take it.
        let _ = self.send(FRAME, 0, &attributes);
    }

    fn frame(&mut self, body: &[u8]) -> Option<()> {
        let transmitter = get(body, ATTRIBUTE_TRANSMITTER)?;
        let frame = get(body, ATTRIBUTE_FRAME)?;
        self.frequency = get_u32(body, ATTRIBUTE_FREQUENCY)?;
        let flags = get_u32(body, ATTRIBUTE_FLAGS)?;
        let (heard, acknowledged) = self.way(frame);
        if heard {
            for name in self.radios.iter().map(radio) {
                if name != transmitter {
                    self.deliver(&name, frame);
                }
            }
        }
        // Only a frame for one radio is acknowledged.
        let one = frame.get(4)? & 1 == 0;
        let result = if acknowledged && one { ACKNOWLEDGED } else { 0 };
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
            } else if let (Some(first), Fate::FirstLost) = (&self.first, self.fate) {
                if self.seen.encrypted == 0 {
                    // The lost message once more, as an ordinary packet: as soon as the
                    // daemon has installed the pairwise key, the kernel encrypts it.
                    voice
                        .send(&first.to, &first.key_frame)
                        .at("the lost message")?;
                } else if !self.started_over {
                    // Then a first message, as of an access point that starts over.
                    self.deliver(&radio(&self.station), &first_message(&self.station, first));
                    self.started_over = true;
                }
            }
        }
        Ok(self.seen)
    }
}

impl Air {
    /// `station`: the interface whose fourth messages have this fate. `radios`: the
    /// addresses of all, that of the station first.
    pub fn new(station: u32, radios: &[Mac], fate: Fate) -> Result<Self> {
        let mut requests = Socket::open(libc::NETLINK_GENERIC).at("netlink")?;
        let medium = Medium {
            socket: Socket::events(libc::NETLINK_GENERIC).at("netlink")?,
            family: Family::find(&mut requests, "MAC80211_HWSIM")
                .at("the simulation")?
                .number,
            station: radios[0],
            radios: radios.to_vec(),
            fate,
            first: None,
            frequency: 0,
            started_over: false,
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
