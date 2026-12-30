//! The messages on the Unix socket: one JSON object on each line (docs/api.md).

use crate::ie::Security;
use crate::rfkill::Blocked;
use serde::{Deserialize, Serialize};

/// Where the daemon listens.
pub const SOCKET: &str = "/run/stormwifi/stormwifi.sock";

/// The name of a network. It is bytes, which need not be text, so both forms are there.
/// In a request one of them is enough, and `ssid_hex` counts if both are given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Name {
    #[serde(default)]
    pub ssid: String,
    #[serde(default)]
    pub ssid_hex: String,
}

impl Name {
    pub fn of(ssid: &[u8]) -> Self {
        Self {
            ssid: String::from_utf8_lossy(ssid).into_owned(),
            ssid_hex: crate::hex(ssid),
        }
    }

    pub fn text(ssid: &str) -> Self {
        Self {
            ssid: ssid.to_string(),
            ssid_hex: String::new(),
        }
    }

    /// For a person: no control characters of a stranger's network.
    pub fn shown(&self) -> String {
        let strange = |letter: char| letter.is_control() || letter == char::REPLACEMENT_CHARACTER;
        if self.ssid.chars().any(strange) {
            format!("hex:{}", self.ssid_hex)
        } else {
            self.ssid.clone()
        }
    }

    /// The bytes, if they are a name: 1 to 32 of them.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        let bytes = if self.ssid_hex.is_empty() {
            self.ssid.as_bytes().to_vec()
        } else {
            crate::unhex(&self.ssid_hex)?
        };
        (1..=32).contains(&bytes.len()).then_some(bytes)
    }
}

/// A request. `id` comes back in the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub id: u64,
    /// The interface that is meant; without it the first one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Request {
    /// The state of the connection.
    Status,
    /// What the last scan found.
    Networks,
    /// Scan now. The answer comes at once, and the event `networks` when it is done.
    Scan,
    /// Join a network. The answer comes at once, and events `status` tell how it goes.
    Connect(Connect),
    /// Leave the network, and stay off all of them until the next `connect` or start.
    Disconnect,
    /// The networks that are stored.
    Known,
    /// Remove a stored network, and leave it if it is the one in use.
    Forget(Name),
    /// Change what is stored for a network.
    Change(Change),
    /// Switch the Wi-Fi radios on or off.
    Radio { on: bool },
    /// Switch radios of every kind off, or on again: Bluetooth and the like too.
    Airplane { on: bool },
    /// Have the events from now on.
    Subscribe,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connect {
    #[serde(flatten)]
    pub name: Name,
    /// Not needed for an open network or a stored one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// The network does not say its name.
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoconnect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    #[serde(flatten)]
    pub name: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoconnect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
}

/// A line from the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Line {
    Answer { id: u64, answer: Answer },
    Error { id: u64, error: Failure },
    Event(Event),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Answer {
    Done,
    Status(Box<Status>),
    Networks(Networks),
    Known { known: Vec<KnownNetwork> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Status(Box<Status>),
    Networks(Networks),
    Known { known: Vec<KnownNetwork> },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// There is no Wi-Fi interface.
    #[default]
    NoCard,
    /// A switch has the radio off.
    Blocked,
    Disconnected,
    /// Looking for the network that was asked for.
    Searching,
    Authenticating,
    Associating,
    /// The 4-way handshake.
    Handshake,
    /// Joined, and waiting for an address.
    GettingAddress,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request is not one that the daemon knows, or its values are not usable.
    BadRequest,
    NoCard,
    Blocked,
    /// No such network in reach, or among the stored ones.
    NotFound,
    NeedsPassword,
    /// The password cannot be one: WPA2 has 8 to 63 characters, or 64 hexadecimal digits.
    InvalidPassword,
    WrongPassword,
    /// The network is of a kind that is not joined, or not the kind it was before.
    Security,
    /// The card cannot do what the network wants.
    Card,
    /// The access point refused.
    Rejected,
    /// The access point did not answer.
    Timeout,
    /// The access point ended the connection, or is out of reach.
    LinkLost,
    /// Joined, but there is no address.
    NoAddress,
    /// The kernel or the disk refused.
    System,
    /// This user may not ask that.
    NotAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub code: ErrorCode,
    /// A sentence for a person.
    pub message: String,
    /// The network it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Name>,
}

impl Failure {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            network: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub blocked: Blocked,
    /// Airplane mode was asked for, and every radio is still off.
    #[serde(default)]
    pub airplane: bool,
    /// Whether the daemon joins stored networks by itself now. `disconnect` ends that.
    pub autoconnect: bool,
    pub scanning: bool,
    /// All Wi-Fi interfaces.
    pub interfaces: Vec<String>,
    pub interface: Option<String>,
    pub mac: Option<String>,
    /// The network in use, or being joined.
    pub network: Option<Name>,
    pub security: Option<Security>,
    pub bssid: Option<String>,
    pub signal_dbm: Option<i32>,
    /// 0 to 100.
    pub quality: Option<u8>,
    pub frequency_mhz: Option<u32>,
    pub channel: Option<u32>,
    pub band: Option<String>,
    /// The speed of sending.
    pub rate_kbps: Option<u32>,
    /// With the length of the prefix: `192.0.2.7/24`.
    pub address: Option<String>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub ipv6: Vec<String>,
    /// What went wrong last. A connection takes it away.
    pub error: Option<Failure>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Networks {
    /// How long ago the scan was; none if there was no scan yet.
    pub age_ms: Option<u64>,
    /// The strongest first.
    pub networks: Vec<Network>,
    /// Access points that do not say their name.
    pub hidden: usize,
}

/// All access points of one name and one kind of security.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    #[serde(flatten)]
    pub name: Name,
    pub security: Security,
    /// Whether this daemon can join it.
    pub supported: bool,
    /// It is stored.
    pub known: bool,
    pub connected: bool,
    pub access_points: usize,
    /// These are of the strongest one.
    pub bssid: String,
    pub signal_dbm: i32,
    pub quality: u8,
    pub frequency_mhz: u32,
    pub channel: u32,
    pub band: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownNetwork {
    #[serde(flatten)]
    pub name: Name,
    pub security: Security,
    pub hidden: bool,
    pub autoconnect: bool,
    /// The highest is joined first.
    pub priority: i32,
    pub connected: bool,
    /// The number of the user who added it; none if it is the machine's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
}

/// The signal as a person sees it: -50 dBm and better is all, -100 dBm is nothing.
pub fn quality(signal: i32) -> u8 {
    ((signal.clamp(-100, -50) + 100) * 2) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_str, to_string};

    #[test]
    fn requests_as_they_are_written() {
        let call: Call = from_str(r#"{"id":1,"method":"status"}"#).unwrap();
        assert_eq!(
            call,
            Call {
                id: 1,
                interface: None,
                request: Request::Status
            }
        );
        let call: Call = from_str(r#"{"id":2,"interface":"wlan1","method":"connect","ssid":"home","password":"insert_password"}"#).unwrap();
        let connect = Connect {
            name: Name::text("home"),
            password: Some("insert_password".into()),
            ..Connect::default()
        };
        assert_eq!(
            call,
            Call {
                id: 2,
                interface: Some("wlan1".into()),
                request: Request::Connect(connect)
            }
        );
        assert_eq!(
            from_str::<Call>(r#"{"id":3,"method":"radio","on":false}"#)
                .unwrap()
                .request,
            Request::Radio { on: false }
        );
        assert_eq!(
            from_str::<Call>(r#"{"id":4,"method":"forget","ssid_hex":"ff00"}"#)
                .unwrap()
                .request,
            Request::Forget(Name {
                ssid: String::new(),
                ssid_hex: "ff00".into()
            })
        );
        for bad in [
            "",
            "{}",
            r#"{"id":1,"method":"fly"}"#,
            r#"{"id":1,"method":"radio"}"#,
            r#"{"method":"status"}"#,
        ] {
            assert!(from_str::<Call>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_line_reads_back() {
        let failure = Failure::new(ErrorCode::WrongPassword, "no");
        for line in [
            Line::Answer {
                id: 1,
                answer: Answer::Done,
            },
            Line::Answer {
                id: 1,
                answer: Answer::Status(Box::default()),
            },
            Line::Answer {
                id: 1,
                answer: Answer::Known { known: Vec::new() },
            },
            Line::Error {
                id: 2,
                error: failure,
            },
            Line::Event(Event::Networks(Networks::default())),
            Line::Event(Event::Status(Box::new(Status {
                network: Some(Name::of(b"home")),
                security: Some(Security::Wpa2Wpa3),
                ..Status::default()
            }))),
        ] {
            assert_eq!(from_str::<Line>(&to_string(&line).unwrap()).unwrap(), line);
        }
        assert_eq!(
            to_string(&Line::Answer {
                id: 1,
                answer: Answer::Done
            })
            .unwrap(),
            r#"{"id":1,"answer":{"type":"done"}}"#
        );
    }

    #[test]
    fn a_name_is_bytes() {
        assert_eq!(Name::text("é").bytes(), Some(vec![0xc3, 0xa9]));
        assert_eq!(Name::of(&[0xff, 0]).bytes(), Some(vec![0xff, 0]));
        assert_eq!(Name::text("").bytes(), None);
        assert_eq!(Name::of(b"home").shown(), "home");
        assert_eq!(Name::of(b"a\x1b[2J").shown(), "hex:611b5b324a");
        assert_eq!(Name::of(&[0xff]).shown(), "hex:ff");
        assert_eq!(Name::text(&"a".repeat(33)).bytes(), None);
        assert_eq!(
            Name {
                ssid: "a".into(),
                ssid_hex: "xx".into()
            }
            .bytes(),
            None
        );
    }

    #[test]
    fn quality_has_its_ends() {
        assert_eq!([-120, -100, -75, -50, 0].map(quality), [0, 0, 50, 100, 100]);
    }
}
