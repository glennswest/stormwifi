//! The kernel's interface to Wi-Fi cards, from its UAPI (include/uapi/linux/nl80211.h).

use crate::eapol::ETHERTYPE;
use crate::ie::{self, Abilities, Plan};
use crate::netlink::{
    attributes, generic, get, get_u16, get_u32, number, Attributes, Family, Message, Socket, DUMP,
};
use crate::Mac;
use std::io;

pub mod command {
    pub const GET_WIPHY: u8 = 1;
    pub const GET_INTERFACE: u8 = 5;
    pub const SET_INTERFACE: u8 = 6;
    pub const NEW_INTERFACE: u8 = 7;
    pub const DELETE_INTERFACE: u8 = 8;
    pub const NEW_KEY: u8 = 11;
    pub const GET_STATION: u8 = 17;
    pub const SET_STATION: u8 = 18;
    pub const GET_SCAN: u8 = 32;
    pub const TRIGGER_SCAN: u8 = 33;
    pub const NEW_SCAN_RESULTS: u8 = 34;
    pub const SCAN_ABORTED: u8 = 35;
    pub const AUTHENTICATE: u8 = 37;
    pub const ASSOCIATE: u8 = 38;
    pub const DEAUTHENTICATE: u8 = 39;
    pub const DISASSOCIATE: u8 = 40;
    pub const CONNECT: u8 = 46;
    pub const ROAM: u8 = 47;
    pub const DISCONNECT: u8 = 48;
    pub const REGISTER_FRAME: u8 = 58;
    pub const FRAME: u8 = 59;
    pub const SET_CQM: u8 = 63;
    pub const NOTIFY_CQM: u8 = 64;
    pub const PORT_AUTHORIZED: u8 = 125;
    pub const EXTERNAL_AUTH: u8 = 127;
    pub const CONTROL_PORT_FRAME: u8 = 129;
    pub const CONTROL_PORT_FRAME_TX_STATUS: u8 = 139;
}

mod attribute {
    pub const WIPHY: u16 = 1;
    pub const INTERFACE: u16 = 3;
    pub const INTERFACE_NAME: u16 = 4;
    pub const INTERFACE_TYPE: u16 = 5;
    pub const MAC: u16 = 6;
    pub const STATION_INFO: u16 = 21;
    pub const FREQUENCY: u16 = 38;
    pub const IE: u16 = 42;
    pub const MAX_SCAN_SSIDS: u16 = 43;
    pub const SCAN_SSIDS: u16 = 45;
    pub const BSS: u16 = 47;
    pub const SUPPORTED_COMMANDS: u16 = 50;
    pub const FRAME: u16 = 51;
    pub const SSID: u16 = 52;
    pub const AUTH_TYPE: u16 = 53;
    pub const REASON: u16 = 54;
    pub const CIPHER_SUITES: u16 = 57;
    pub const TIMED_OUT: u16 = 65;
    pub const USE_MFP: u16 = 66;
    pub const STATION_FLAGS: u16 = 67;
    pub const CONTROL_PORT: u16 = 68;
    pub const PRIVACY: u16 = 70;
    pub const STATUS: u16 = 72;
    pub const PAIRWISE_SUITES: u16 = 73;
    pub const GROUP_SUITE: u16 = 74;
    pub const WPA_VERSIONS: u16 = 75;
    pub const AKM_SUITES: u16 = 76;
    pub const RESPONSE_IE: u16 = 78;
    pub const PREVIOUS_BSSID: u16 = 79;
    pub const KEY: u16 = 80;
    pub const PMKID: u16 = 85;
    pub const FRAME_MATCH: u16 = 91;
    pub const ACK: u16 = 92;
    pub const CQM: u16 = 94;
    pub const LOCAL_STATE_CHANGE: u16 = 95;
    pub const FRAME_TYPE: u16 = 101;
    pub const CONTROL_PORT_ETHERTYPE: u16 = 102;
    pub const CONTROL_PORT_NO_ENCRYPT: u16 = 103;
    pub const DONT_WAIT_FOR_ACK: u16 = 142;
    pub const FEATURE_FLAGS: u16 = 143;
    pub const AUTH_DATA: u16 = 156;
    pub const SCAN_FLAGS: u16 = 158;
    pub const SPLIT_WIPHY_DUMP: u16 = 174;
    pub const SOCKET_OWNER: u16 = 204;
    pub const EXTENDED_FEATURES: u16 = 217;
    pub const BSSID: u16 = 245;
    pub const EXTERNAL_AUTH_ACTION: u16 = 260;
    pub const EXTERNAL_AUTH_SUPPORT: u16 = 261;
    pub const SAE_PASSWORD: u16 = 277;
    pub const SAE_PWE: u16 = 298;
}

const STATION_TYPE: u32 = 2;
const FEATURE_SAE: u32 = 1 << 5;
/// Numbers of bits, in the list of the extended features.
const EXTENDED_CONTROL_PORT: usize = 26;
const EXTENDED_SAE_OFFLOAD: usize = 38;
const EXTENDED_OWE_OFFLOAD: usize = 65;
const EXTENDED_CONTROL_PORT_STATUS: usize = 48;
const AUTH_OPEN: u32 = 0;
const AUTH_FT: u32 = 2;
const AUTH_SAE: u32 = 4;
/// The only ways to the password element that are allowed, enum nl80211_sae_pwe_mechanism.
const PWE_HUNTING: u8 = 1;
const PWE_HASHED: u8 = 2;
/// The frame control field of an Authentication frame.
const AUTHENTICATION_FRAME: u16 = 0xb0;
/// Its algorithm number for SAE.
pub const ALGORITHM_SAE: u16 = 3;
/// And for a fast transition.
pub const ALGORITHM_FT: u16 = 2;
/// enum nl80211_external_auth_action.
pub const EXTERNAL_START: u32 = 0;
const SCAN_FLUSH: u32 = 1 << 1;
const FLAG_AUTHORIZED: u32 = 1 << 1;

/// A card.
#[derive(Debug, Clone, Default)]
pub struct Card {
    pub max_ssids: usize,
    pub commands: Vec<u32>,
    pub abilities: Abilities,
    /// Key frames can go through nl80211, which can send them unencrypted.
    pub plain_key_frames: bool,
    /// And the card tells whether they arrived.
    pub reports_key_frames: bool,
    /// The driver does SAE and the handshake after it, from the password.
    pub sae_offload: bool,
    /// The driver makes the key of Enhanced Open itself.
    pub owe_offload: bool,
}

/// Who does SAE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeBy {
    /// We do, and the kernel sends each message (`AUTHENTICATE`).
    Steps,
    /// The driver, which also makes the keys.
    Driver,
    /// The driver joins, and asks us for this part of it (`EXTERNAL_AUTH`).
    External,
}

impl Card {
    /// Whether it can join with Enhanced Open. A driver that joins by itself has to say so:
    /// if it fails, the open half of such a network is not taken instead.
    pub fn owe(&self) -> bool {
        self.takes_steps() || (self.abilities.owe && !self.owe_offload)
    }

    /// Whether authentication and association are separate steps, which we take. If not,
    /// the driver does both.
    pub fn takes_steps(&self) -> bool {
        self.commands.contains(&u32::from(command::AUTHENTICATE))
    }

    /// None: WPA3 is not possible. `driver_joins`: the driver is to take the steps, even
    /// if it would leave them to us.
    pub fn sae_by(&self, driver_joins: bool) -> Option<SaeBy> {
        match (self.takes_steps(), driver_joins) {
            (true, false) => self.abilities.sae.then_some(SaeBy::Steps),
            _ if self.sae_offload => Some(SaeBy::Driver),
            // The kernel then takes the steps itself, and asks nobody.
            (true, true) => None,
            (false, _) => self.abilities.sae.then_some(SaeBy::External),
        }
    }
}

/// An interface in station mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    pub mac: Mac,
    pub wiphy: u32,
}

/// An access point that a scan found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bss {
    pub bssid: Mac,
    pub ssid: Vec<u8>,
    /// The name in the air, where that is another one: the encrypted half of an Enhanced
    /// Open network has the name of the open half here above.
    pub air_name: Option<Vec<u8>>,
    /// MHz.
    pub frequency: u32,
    /// dBm.
    pub signal: i32,
    pub capability: u16,
    /// The elements of its probe response, or of its beacon.
    pub elements: Vec<u8>,
    /// Its beacon does not say its name.
    pub hidden: bool,
    /// How long ago it was heard.
    pub age_ms: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub command: u8,
    pub interface: Option<u32>,
    pub mac: Option<Mac>,
    /// The management frame, with its header of 24 octets.
    pub frame: Vec<u8>,
    pub timed_out: bool,
    pub status: Option<u16>,
    pub reason: Option<u16>,
    pub weak_signal: bool,
    /// The access point acknowledged the frame, which is one of ours.
    pub acknowledged: bool,
    /// What the driver wants of us in `EXTERNAL_AUTH`, and for which access point.
    pub action: Option<u32>,
    pub bssid: Option<Mac>,
    /// The elements of the association response, where there is no frame.
    response: Vec<u8>,
}

impl Bss {
    fn name(&self) -> &[u8] {
        self.air_name.as_ref().unwrap_or(&self.ssid)
    }
}

impl Event {
    fn parse(message: &Message) -> Option<Self> {
        let body = message.payload.get(4..)?;
        let threshold = get(body, attribute::CQM).and_then(|cqm| get_u32(cqm, 3));
        Some(Self {
            command: message.payload[0],
            interface: get_u32(body, attribute::INTERFACE),
            mac: get(body, attribute::MAC).and_then(|mac| mac.try_into().ok()),
            frame: get(body, attribute::FRAME).unwrap_or_default().to_vec(),
            timed_out: get(body, attribute::TIMED_OUT).is_some(),
            status: get_u16(body, attribute::STATUS),
            reason: get_u16(body, attribute::REASON),
            weak_signal: threshold == Some(0),
            acknowledged: get(body, attribute::ACK).is_some(),
            action: get_u32(body, attribute::EXTERNAL_AUTH_ACTION),
            bssid: get(body, attribute::BSSID).and_then(|mac| mac.try_into().ok()),
            response: get(body, attribute::RESPONSE_IE)
                .unwrap_or_default()
                .to_vec(),
        })
    }

    /// A number of the frame's body, from the octet `at` after the header.
    pub fn field(&self, at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(
            self.frame.get(24 + at..26 + at)?.try_into().ok()?,
        ))
    }

    /// The elements of an Authentication frame or an association response: both have three
    /// numbers before them.
    pub fn elements(&self) -> &[u8] {
        if self.frame.is_empty() {
            &self.response
        } else {
            self.frame.get(30..).unwrap_or_default()
        }
    }

    /// The address at one of the three places of the header.
    pub fn address(&self, place: usize) -> Option<Mac> {
        self.frame
            .get(4 + place * 6..10 + place * 6)?
            .try_into()
            .ok()
    }
}

/// What the card says of the link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkQuality {
    pub signal: Option<i32>,
    /// The speed of sending, in units of 100 kbit/s.
    pub rate: Option<u32>,
}

pub struct Wifi {
    socket: Socket,
    events: Socket,
    family: Family,
}

/// What an association needs, in one step or in two.
pub struct Join<'a> {
    pub interface: u32,
    pub bss: &'a Bss,
    pub plan: &'a Plan,
    /// Those of the association request.
    pub elements: &'a [u8],
    /// The access point of the same network that we come from.
    pub previous: Option<Mac>,
}

fn suites(list: &[u32]) -> Vec<u8> {
    list.iter().flat_map(|suite| suite.to_ne_bytes()).collect()
}

fn on(interface: u32) -> Attributes {
    Attributes::new().u32(attribute::INTERFACE, interface)
}

impl Join<'_> {
    fn base(&self) -> Attributes {
        on(self.interface)
            .bytes(attribute::MAC, &self.bss.bssid)
            .bytes(attribute::SSID, self.bss.name())
            .u32(attribute::FREQUENCY, self.bss.frequency)
    }

    /// For `CONNECT`. `password`: for a driver that does SAE.
    fn in_one_step(&self, sae: Option<SaeBy>, password: &str) -> Attributes {
        let all = self.with_security(true);
        let Some(by) = sae else {
            return all.u32(attribute::AUTH_TYPE, AUTH_OPEN);
        };
        // The other way than the access point's would be a downgrade.
        let element = if self.plan.hashed {
            PWE_HASHED
        } else {
            PWE_HUNTING
        };
        let all = all
            .u32(attribute::AUTH_TYPE, AUTH_SAE)
            .u8(attribute::SAE_PWE, element);
        if by == SaeBy::Driver {
            all.bytes(attribute::SAE_PASSWORD, password.as_bytes())
        } else {
            all.flag(attribute::EXTERNAL_AUTH_SUPPORT)
        }
    }

    fn with_security(&self, one_step: bool) -> Attributes {
        let plan = self.plan;
        let mut all = self
            .base()
            .flag(attribute::SOCKET_OWNER)
            .maybe(self.previous, |all, mac| {
                all.bytes(attribute::PREVIOUS_BSSID, &mac)
            });
        if let Some(akm) = plan.akm {
            // The version is that of the kernel's enum nl80211_wpa_versions.
            let version = if ie::is_sae(Some(akm)) {
                1 << 2
            } else {
                1 << 1
            };
            all = all
                .bytes(attribute::IE, self.elements)
                .bytes(attribute::PAIRWISE_SUITES, &suites(&[plan.pairwise]))
                .u32(attribute::GROUP_SUITE, plan.group)
                .bytes(attribute::AKM_SUITES, &suites(&[akm]))
                .u32(attribute::WPA_VERSIONS, version)
                // Only our key frames pass until we open the port.
                .flag(attribute::CONTROL_PORT)
                .u32(attribute::USE_MFP, u32::from(plan.management.is_some()));
            if one_step {
                all = all.flag(attribute::PRIVACY);
            }
        }
        all
    }
}

impl Wifi {
    pub fn open() -> io::Result<Self> {
        let mut socket = Socket::open(libc::NETLINK_GENERIC)?;
        let family = Family::find(&mut socket, "nl80211")?;
        let events = Socket::events(libc::NETLINK_GENERIC)?;
        for name in ["config", "scan", "mlme"] {
            events.join(family.group(name).ok_or(io::ErrorKind::NotFound)?)?;
        }
        Ok(Self {
            socket,
            events,
            family,
        })
    }

    pub fn raw(&self) -> std::os::fd::RawFd {
        self.events.raw()
    }

    pub fn events(&self) -> io::Result<Vec<Event>> {
        Ok(self.parse(&self.events.receive()?))
    }

    fn parse(&self, messages: &[Message]) -> Vec<Event> {
        messages
            .iter()
            .filter(|message| message.kind == self.family.number)
            .filter_map(Event::parse)
            .collect()
    }

    /// The socket of the requests. The kernel sends to it what is only for the one who
    /// asked: `EXTERNAL_AUTH`, and the frames of `register_authentication`.
    pub fn raw_own(&self) -> std::os::fd::RawFd {
        self.socket.raw()
    }

    /// Whether some of those came while we waited for an answer.
    pub fn has_own_events(&self) -> bool {
        self.socket.has_unasked()
    }

    pub fn own_events(&mut self) -> io::Result<Vec<Event>> {
        let messages = self.socket.unasked()?;
        Ok(self.parse(&messages))
    }

    /// Whether the kernel has a radio. Asking does not load its Wi-Fi modules.
    pub fn has_radio() -> io::Result<bool> {
        let mut socket = Socket::open(libc::NETLINK_GENERIC)?;
        if !Family::is_there(&mut socket, "nl80211")? {
            return Ok(false);
        }
        let family = Family::find(&mut socket, "nl80211")?;
        let request = Attributes::new().flag(attribute::SPLIT_WIPHY_DUMP);
        let request = generic(command::GET_WIPHY, &request);
        Ok(!socket.request(family.number, DUMP, &request)?.is_empty())
    }

    #[cfg(test)]
    pub fn over(socket: Socket, events: Socket, number: u16) -> Self {
        let family = Family {
            number,
            groups: Vec::new(),
        };
        Self {
            socket,
            events,
            family,
        }
    }

    /// The bodies of the answers, from after the header of generic netlink.
    pub fn ask(
        &mut self,
        command: u8,
        flags: u16,
        attributes: &Attributes,
    ) -> io::Result<Vec<Vec<u8>>> {
        let answers =
            self.socket
                .request(self.family.number, flags, &generic(command, attributes))?;
        Ok(answers
            .into_iter()
            .filter_map(|message| message.payload.get(4..).map(<[u8]>::to_vec))
            .collect())
    }

    fn tell(&mut self, command: u8, attributes: &Attributes) -> io::Result<()> {
        self.ask(command, 0, attributes).map(|_| ())
    }

    pub fn interfaces(&mut self) -> io::Result<Vec<Interface>> {
        let answers = self.ask(command::GET_INTERFACE, DUMP, &Attributes::new())?;
        Ok(answers
            .iter()
            .filter_map(|answer| interface(answer))
            .collect())
    }

    /// Change the kind of an interface: 2 is a station, 3 an access point.
    pub fn set_type(&mut self, interface: u32, kind: u32) -> io::Result<()> {
        self.tell(
            command::SET_INTERFACE,
            &on(interface).u32(attribute::INTERFACE_TYPE, kind),
        )
    }

    pub fn card(&mut self, wiphy: u32) -> io::Result<Card> {
        // Without the flag the kernel leaves out what it learned later.
        let request = Attributes::new()
            .u32(attribute::WIPHY, wiphy)
            .flag(attribute::SPLIT_WIPHY_DUMP);
        let answers = self.ask(command::GET_WIPHY, DUMP, &request)?;
        let mut card = Card::default();
        for answer in answers
            .iter()
            .filter(|answer| get_u32(answer, attribute::WIPHY) == Some(wiphy))
        {
            add_to_card(&mut card, answer);
        }
        Ok(card)
    }

    /// Start a scan. `ssids` are asked for by name, which hidden networks answer. The empty
    /// one asks for all that say their name.
    pub fn scan(&mut self, interface: u32, ssids: &[Vec<u8>], fresh: bool) -> io::Result<()> {
        let mut names = Attributes::new();
        for (at, ssid) in ssids.iter().enumerate() {
            names = names.bytes(at as u16 + 1, ssid);
        }
        let mut request = on(interface).nested(attribute::SCAN_SSIDS, names);
        if fresh {
            request = request.u32(attribute::SCAN_FLAGS, SCAN_FLUSH);
        }
        self.tell(command::TRIGGER_SCAN, &request)
    }

    pub fn scan_results(&mut self, interface: u32) -> io::Result<Vec<Bss>> {
        let answers = self.ask(command::GET_SCAN, DUMP, &on(interface))?;
        Ok(answers
            .iter()
            .filter_map(|answer| bss(get(answer, attribute::BSS)?))
            .collect())
    }

    /// Open System authentication, or a message of SAE from its transaction number on.
    pub fn authenticate(&mut self, join: &Join, sae: Option<&[u8]>) -> io::Result<()> {
        let kind = if sae.is_some() { AUTH_SAE } else { AUTH_OPEN };
        self.tell(
            command::AUTHENTICATE,
            &join
                .base()
                .u32(attribute::AUTH_TYPE, kind)
                .maybe(sae, |all, data| all.bytes(attribute::AUTH_DATA, data)),
        )
    }

    /// The first message of a fast transition: these elements.
    pub fn authenticate_fast(&mut self, join: &Join, elements: &[u8]) -> io::Result<()> {
        self.tell(
            command::AUTHENTICATE,
            &join
                .base()
                .u32(attribute::AUTH_TYPE, AUTH_FT)
                .bytes(attribute::IE, elements),
        )
    }

    pub fn associate(&mut self, join: &Join) -> io::Result<()> {
        self.tell(command::ASSOCIATE, &join.with_security(false))
    }

    /// Both steps in one, by the driver. `sae`: for a network with WPA3.
    pub fn connect(&mut self, join: &Join, sae: Option<SaeBy>, password: &str) -> io::Result<()> {
        self.tell(command::CONNECT, &join.in_one_step(sae, password))
    }

    /// Have the Authentication frames of SAE, for a driver that asks us for it.
    pub fn register_authentication(&mut self, interface: u32) -> io::Result<()> {
        self.tell(
            command::REGISTER_FRAME,
            &on(interface)
                .u16(attribute::FRAME_TYPE, AUTHENTICATION_FRAME)
                .bytes(attribute::FRAME_MATCH, &ALGORITHM_SAE.to_le_bytes()),
        )
    }

    /// A message of SAE, from its transaction number on, as a whole frame.
    pub fn send_authentication(
        &mut self,
        interface: u32,
        own: &Mac,
        bss: &Bss,
        message: &[u8],
    ) -> io::Result<()> {
        self.tell(
            command::FRAME,
            &on(interface)
                .u32(attribute::FREQUENCY, bss.frequency)
                .bytes(
                    attribute::FRAME,
                    &authentication(&bss.bssid, own, &bss.bssid, message),
                ),
        )
    }

    /// Tell the driver how the authentication went that it asked for. With the status 0 it
    /// goes on to associate.
    pub fn authentication_done(
        &mut self,
        interface: u32,
        bss: &Bss,
        status: u16,
        pmkid: Option<&[u8; 16]>,
    ) -> io::Result<()> {
        self.tell(
            command::EXTERNAL_AUTH,
            &on(interface)
                .u16(attribute::STATUS, status)
                .bytes(attribute::SSID, bss.name())
                .bytes(attribute::BSSID, &bss.bssid)
                .maybe(pmkid, |all, pmkid| all.bytes(attribute::PMKID, pmkid)),
        )
    }

    /// Leave, or give up what was begun. The reason 3: the station is leaving.
    pub fn leave(&mut self, interface: u32, bssid: &Mac, steps: bool) -> io::Result<()> {
        let request = on(interface).u16(attribute::REASON, 3);
        if steps {
            self.tell(
                command::DEAUTHENTICATE,
                &request.bytes(attribute::MAC, bssid),
            )
        } else {
            self.tell(command::DISCONNECT, &request)
        }
    }

    /// Forget an authentication without telling the access point.
    pub fn forget(&mut self, interface: u32, bssid: &Mac) -> io::Result<()> {
        self.tell(
            command::DEAUTHENTICATE,
            &on(interface)
                .u16(attribute::REASON, 3)
                .bytes(attribute::MAC, bssid)
                .flag(attribute::LOCAL_STATE_CHANGE),
        )
    }

    /// `to`: the access point for its pairwise key, none for a group key.
    pub fn install_key(
        &mut self,
        interface: u32,
        to: Option<&Mac>,
        index: u8,
        cipher: u32,
        key: &[u8],
        sequence: Option<&[u8; 6]>,
    ) -> io::Result<()> {
        let inner = Attributes::new()
            .bytes(1, key)
            .u8(2, index)
            .u32(3, cipher)
            .maybe(sequence, |all, sequence| all.bytes(4, sequence))
            .u32(7, u32::from(to.is_some()));
        self.tell(
            command::NEW_KEY,
            &on(interface)
                .maybe(to, |all, mac| all.bytes(attribute::MAC, mac))
                .nested(attribute::KEY, inner),
        )
    }

    /// Send a key frame unencrypted, also when the pairwise key is installed.
    pub fn send_plain(&mut self, interface: u32, to: &Mac, frame: &[u8]) -> io::Result<()> {
        self.tell(
            command::CONTROL_PORT_FRAME,
            &key_frame(interface, to, frame)
                .flag(attribute::CONTROL_PORT_NO_ENCRYPT)
                .flag(attribute::DONT_WAIT_FOR_ACK),
        )
    }

    /// Send a key frame with the key that is installed. An event tells whether it arrived.
    pub fn send_reported(&mut self, interface: u32, to: &Mac, frame: &[u8]) -> io::Result<()> {
        self.tell(
            command::CONTROL_PORT_FRAME,
            &key_frame(interface, to, frame),
        )
    }

    /// Let everything pass, now that the keys are there.
    pub fn open_port(&mut self, interface: u32, bssid: &Mac) -> io::Result<()> {
        // The mask, and the value.
        let flags = suites(&[FLAG_AUTHORIZED, FLAG_AUTHORIZED]);
        self.tell(
            command::SET_STATION,
            &on(interface)
                .bytes(attribute::MAC, bssid)
                .bytes(attribute::STATION_FLAGS, &flags),
        )
    }

    /// An event when the signal goes below this, in dBm.
    pub fn watch_signal(&mut self, interface: u32, below: i32) -> io::Result<()> {
        const HYSTERESIS: u32 = 4;
        self.tell(
            command::SET_CQM,
            &on(interface).nested(
                attribute::CQM,
                Attributes::new()
                    .bytes(1, &below.to_ne_bytes())
                    .u32(2, HYSTERESIS),
            ),
        )
    }

    pub fn quality(&mut self, interface: u32, bssid: &Mac) -> io::Result<LinkQuality> {
        let answers = self.ask(
            command::GET_STATION,
            0,
            &on(interface).bytes(attribute::MAC, bssid),
        )?;
        Ok(answers
            .first()
            .and_then(|answer| get(answer, attribute::STATION_INFO))
            .map(quality)
            .unwrap_or_default())
    }
}

/// An Authentication frame of SAE, IEEE 802.11-2020 9.3.3.11.
pub fn authentication(to: &Mac, from: &Mac, bssid: &Mac, message: &[u8]) -> Vec<u8> {
    let mut frame = AUTHENTICATION_FRAME.to_le_bytes().to_vec();
    // The duration, which the card fills in.
    frame.extend_from_slice(&[0; 2]);
    for address in [to, from, bssid] {
        frame.extend_from_slice(address);
    }
    // The sequence control field, also the card's.
    frame.extend_from_slice(&[0; 2]);
    frame.extend_from_slice(&ALGORITHM_SAE.to_le_bytes());
    frame.extend_from_slice(message);
    frame
}

fn key_frame(interface: u32, to: &Mac, frame: &[u8]) -> Attributes {
    on(interface)
        .bytes(attribute::MAC, to)
        .u16(attribute::CONTROL_PORT_ETHERTYPE, ETHERTYPE)
        .bytes(attribute::FRAME, frame)
}

fn interface(answer: &[u8]) -> Option<Interface> {
    if get_u32(answer, attribute::INTERFACE_TYPE)? != STATION_TYPE {
        return None;
    }
    let name = get(answer, attribute::INTERFACE_NAME)?;
    Some(Interface {
        index: get_u32(answer, attribute::INTERFACE)?,
        name: String::from_utf8_lossy(name.strip_suffix(&[0]).unwrap_or(name)).into_owned(),
        mac: get(answer, attribute::MAC)?.try_into().ok()?,
        wiphy: get_u32(answer, attribute::WIPHY)?,
    })
}

fn add_to_card(card: &mut Card, answer: &[u8]) {
    for (kind, data) in attributes(answer) {
        match kind {
            attribute::MAX_SCAN_SSIDS => card.max_ssids = data.first().copied().unwrap_or(0).into(),
            attribute::CIPHER_SUITES => {
                card.abilities.ciphers = data.chunks_exact(4).filter_map(number).collect()
            }
            attribute::AKM_SUITES => {
                let mut suites = data.chunks_exact(4).filter_map(number);
                card.abilities.owe = suites.any(|akm| akm == ie::AKM_OWE);
            }
            attribute::SUPPORTED_COMMANDS => {
                card.commands = attributes(data)
                    .filter_map(|(_, command)| number(command))
                    .collect()
            }
            attribute::FEATURE_FLAGS => {
                card.abilities.sae = number(data).is_some_and(|flags| flags & FEATURE_SAE != 0)
            }
            attribute::EXTENDED_FEATURES => {
                let has = |bit: usize| {
                    data.get(bit / 8)
                        .is_some_and(|bits| (bits >> (bit % 8)) & 1 == 1)
                };
                card.sae_offload = has(EXTENDED_SAE_OFFLOAD);
                card.owe_offload = has(EXTENDED_OWE_OFFLOAD);
                card.plain_key_frames = has(EXTENDED_CONTROL_PORT);
                card.reports_key_frames = has(EXTENDED_CONTROL_PORT_STATUS);
            }
            _ => {}
        }
    }
}

fn bss(data: &[u8]) -> Option<Bss> {
    let beacon = get(data, 11);
    let elements = get(data, 6).or(beacon)?.to_vec();
    let named = |elements: &[u8]| {
        ie::find(elements, ie::SSID).is_some_and(|ssid| ssid.iter().any(|byte| *byte != 0))
    };
    let signal = match (get(data, 7).and_then(number), get(data, 8)) {
        // Hundredths of a dBm, with a sign.
        (Some(signal), _) => signal as i32 / 100,
        // From 0 to 100.
        (None, Some([signal, ..])) => i32::from(*signal) / 2 - 100,
        _ => -100,
    };
    Some(Bss {
        bssid: get(data, 1)?.try_into().ok()?,
        ssid: ie::find(&elements, ie::SSID)
            .filter(|_| named(&elements))
            .unwrap_or_default()
            .to_vec(),
        air_name: None,
        frequency: get_u32(data, 2)?,
        signal,
        capability: get_u16(data, 5).unwrap_or(0),
        hidden: beacon.is_some_and(|beacon| !named(beacon)),
        elements,
        age_ms: get_u32(data, 10).unwrap_or(0),
    })
}

fn quality(data: &[u8]) -> LinkQuality {
    let signal = get(data, 13)
        .or_else(|| get(data, 7))
        .and_then(<[u8]>::first)
        .map(|signal| i32::from(*signal as i8));
    let rate =
        get(data, 8).and_then(|rate| get_u32(rate, 5).or_else(|| get_u16(rate, 1).map(u32::from)));
    LinkQuality { signal, rate }
}

/// The channel's number and its band for a frequency in MHz.
pub fn channel(frequency: u32) -> (u32, &'static str) {
    match frequency {
        2484 => (14, "2.4 GHz"),
        2407..=2483 => ((frequency - 2407) / 5, "2.4 GHz"),
        5000..=5924 => ((frequency - 5000) / 5, "5 GHz"),
        5935 => (2, "6 GHz"),
        5925..=7125 => ((frequency - 5950) / 5, "6 GHz"),
        _ => (0, "other"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_of_all_bands() {
        for (frequency, expected) in [
            (2412, (1, "2.4 GHz")),
            (2484, (14, "2.4 GHz")),
            (5180, (36, "5 GHz")),
            (5955, (1, "6 GHz")),
            (900, (0, "other")),
        ] {
            assert_eq!(channel(frequency), expected);
        }
    }

    fn found(beacon: &[u8], probe: Option<&[u8]>) -> Bss {
        let data = Attributes::new()
            .bytes(1, &[2, 0, 0, 0, 1, 0])
            .u32(2, 2412)
            .u16(5, 0x11)
            .maybe(probe, |all, probe| all.bytes(6, probe))
            .bytes(7, &(-4250i32).to_ne_bytes())
            .bytes(11, beacon);
        bss(data.as_slice()).unwrap()
    }

    #[test]
    fn an_access_point_from_the_scan() {
        let bss = found(&[0, 2, b'h', b'i'], None);
        assert_eq!(
            (bss.ssid.as_slice(), bss.signal, bss.frequency, bss.hidden),
            (&b"hi"[..], -42, 2412, false)
        );
        for hidden in [&[0, 0][..], &[0, 2, 0, 0]] {
            let bss = found(hidden, None);
            assert_eq!((bss.ssid.len(), bss.hidden), (0, true));
            let bss = found(hidden, Some(&[0, 2, b'h', b'i']));
            assert_eq!((bss.ssid.as_slice(), bss.hidden), (&b"hi"[..], true));
        }
    }

    #[test]
    fn what_a_card_does_with_key_frames() {
        for (features, expected) in [
            (&[0, 0, 0, 4][..], (true, false)),
            (&[0, 0, 0, 4, 0, 0, 1][..], (true, true)),
            (
                &[0xff, 0xff, 0xff, 0xfb, 0xff, 0xff, 0xfe][..],
                (false, false),
            ),
            (&[0xff, 0xff, 0xff][..], (false, false)),
        ] {
            let mut card = Card::default();
            let answer = Attributes::new().bytes(attribute::EXTENDED_FEATURES, features);
            add_to_card(&mut card, answer.as_slice());
            assert_eq!((card.plain_key_frames, card.reports_key_frames), expected);
        }
    }

    #[test]
    fn who_does_sae() {
        let card = |steps: bool, sae: bool, sae_offload: bool| {
            let command = if steps {
                command::AUTHENTICATE
            } else {
                command::CONNECT
            };
            let features = if sae { FEATURE_SAE } else { 0 };
            let extended = [0, 0, 0, 0, u8::from(sae_offload) << 6];
            let mut card = Card::default();
            let answer = Attributes::new()
                .nested(
                    attribute::SUPPORTED_COMMANDS,
                    Attributes::new().u32(1, command.into()),
                )
                .u32(attribute::FEATURE_FLAGS, features)
                .bytes(attribute::EXTENDED_FEATURES, &extended);
            add_to_card(&mut card, answer.as_slice());
            [card.sae_by(false), card.sae_by(true)]
        };
        assert_eq!(card(true, true, false), [Some(SaeBy::Steps), None]);
        assert_eq!(card(true, false, false), [None, None]);
        assert_eq!(card(false, false, false), [None, None]);
        assert_eq!(card(false, true, false), [Some(SaeBy::External); 2]);
        // Then the driver needs nothing more of us.
        assert_eq!(card(false, true, true), [Some(SaeBy::Driver); 2]);
        assert_eq!(card(false, false, true), [Some(SaeBy::Driver); 2]);
    }

    #[test]
    fn the_quality_of_a_link() {
        let data = Attributes::new()
            .u8(7, -40i8 as u8)
            .nested(8, Attributes::new().u16(1, 540).u32(5, 8667));
        assert_eq!(
            quality(data.as_slice()),
            LinkQuality {
                signal: Some(-40),
                rate: Some(8667)
            }
        );
        assert_eq!(quality(&[]), LinkQuality::default());
    }

    #[test]
    fn the_fields_of_a_frame() {
        let mut event = Event {
            frame: (0..32).collect(),
            ..Event::default()
        };
        assert_eq!(event.field(0), Some(0x1918));
        assert_eq!(event.address(1), Some([10, 11, 12, 13, 14, 15]));
        event.frame.truncate(25);
        assert_eq!(event.field(0), None);
    }
}
