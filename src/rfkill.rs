//! The radio switches: /dev/rfkill.

use crate::sys;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

const ALL: u8 = 0;
const WLAN: u8 = 1;
const ADD: u8 = 0;
const DELETE: u8 = 1;
const CHANGE: u8 = 2;
const CHANGE_ALL: u8 = 3;
/// The first version of the kernel's event, which every kernel has.
const EVENT: usize = 8;

/// What holds the radio off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Blocked {
    /// A program did, and one can switch it on.
    pub soft: bool,
    /// A switch on the machine did.
    pub hard: bool,
}

impl Blocked {
    pub fn any(self) -> bool {
        self.soft || self.hard
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Switch {
    /// Wi-Fi, Bluetooth and so on, as the kernel numbers them.
    kind: u8,
    /// The number of the radio (nl80211's wiphy) that this is the switch of. None is one of
    /// the machine, or of a radio in another network namespace.
    radio: Option<u32>,
    blocked: Blocked,
}

type Switches = BTreeMap<u32, Switch>;

pub struct Rfkill {
    fd: OwnedFd,
    switches: Switches,
}

/// Whose switch this is. The kernel hangs that of a radio below the radio itself.
fn radio_of(switch: u32) -> Option<u32> {
    let device = format!("/sys/class/rfkill/rfkill{switch}/device");
    let class = fs::read_link(format!("{device}/subsystem")).ok()?;
    if class.file_name()? != "ieee80211" {
        return None;
    }
    let number = fs::read_to_string(format!("{device}/index")).ok()?;
    number.trim().parse().ok()
}

fn apply(switches: &mut Switches, event: &[u8; EVENT], radio_of: impl Fn(u32) -> Option<u32>) {
    let index = u32::from_ne_bytes([event[0], event[1], event[2], event[3]]);
    let [_, _, _, _, kind, operation, soft, hard] = *event;
    match operation {
        ADD | CHANGE => {
            let blocked = Blocked {
                soft: soft != 0,
                hard: hard != 0,
            };
            switches
                .entry(index)
                .and_modify(|switch| switch.blocked = blocked)
                .or_insert_with(|| Switch {
                    kind,
                    radio: radio_of(index),
                    blocked,
                });
        }
        DELETE => {
            switches.remove(&index);
        }
        _ => {}
    }
}

/// All Wi-Fi of the machine: off only if every switch is, whatever holds each.
fn whole(switches: &Switches) -> Blocked {
    let mut all = switches
        .values()
        .filter(|switch| switch.kind == WLAN)
        .map(|switch| switch.blocked);
    if all.clone().any(|blocked| !blocked.any()) {
        return Blocked::default();
    }
    Blocked {
        soft: all.clone().any(|blocked| blocked.soft),
        hard: all.any(|blocked| blocked.hard),
    }
}

/// One radio: its own switch is the one that the kernel obeys. Without one that is known,
/// all of them together have to do.
fn one(switches: &Switches, radio: u32) -> Blocked {
    switches
        .values()
        .find(|switch| switch.kind == WLAN && switch.radio == Some(radio))
        .map_or_else(|| whole(switches), |switch| switch.blocked)
}

impl Rfkill {
    pub fn open() -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/rfkill")?;
        let mut this = Self {
            fd: file.into(),
            switches: BTreeMap::new(),
        };
        // The kernel first tells of each switch that is there.
        this.receive()?;
        Ok(this)
    }

    pub fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn receive(&mut self) -> io::Result<()> {
        // A longer read would take the longer event of newer kernels.
        let mut event = [0; EVENT];
        while let Some(count) = sys::read(&self.fd, &mut event)? {
            if count < EVENT {
                break;
            }
            apply(&mut self.switches, &event, radio_of);
        }
        Ok(())
    }

    /// What holds this radio off, or with none all Wi-Fi of the machine.
    pub fn blocked(&self, radio: Option<u32>) -> Blocked {
        match radio {
            Some(radio) => one(&self.switches, radio),
            None => whole(&self.switches),
        }
    }

    /// Whether every radio of the machine is off, Bluetooth and the like too.
    pub fn all_off(&self) -> bool {
        self.switches.values().all(|switch| switch.blocked.any())
    }

    /// Switch all Wi-Fi off or on, that of cards to come too.
    pub fn block(&mut self, off: bool) -> io::Result<()> {
        self.change_all(WLAN, off)
    }

    /// The same for radios of every kind.
    pub fn block_every_kind(&mut self, off: bool) -> io::Result<()> {
        self.change_all(ALL, off)
    }

    fn change_all(&mut self, kind: u8, off: bool) -> io::Result<()> {
        let mut file = fs::File::from(self.fd.try_clone()?);
        file.write_all(&[0, 0, 0, 0, kind, CHANGE_ALL, u8::from(off), 0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN: Blocked = Blocked {
        soft: false,
        hard: false,
    };
    const SOFT: Blocked = Blocked {
        soft: true,
        hard: false,
    };
    const HARD: Blocked = Blocked {
        soft: false,
        hard: true,
    };

    #[test]
    fn the_switches_follow_the_events() {
        let mut switches = Switches::new();
        let mut event = |index: u8, kind, operation, soft, hard| {
            let mut bytes = [0; EVENT];
            bytes[..4].copy_from_slice(&u32::from(index).to_ne_bytes());
            bytes[4..].copy_from_slice(&[kind, operation, soft, hard]);
            // Whose it is, is asked once, when it comes.
            apply(&mut switches, &bytes, |index| {
                assert_eq!(operation, ADD);
                Some(index + 10)
            });
            switches.clone()
        };
        let three = |blocked| {
            let radio = Some(13);
            let kind = WLAN;
            Switches::from([(
                3,
                Switch {
                    kind,
                    radio,
                    blocked,
                },
            )])
        };
        // Bluetooth is no Wi-Fi.
        assert_eq!(whole(&event(1, 2, ADD, 1, 1)), OPEN);
        assert!(event(1, 2, DELETE, 0, 0).is_empty());
        assert_eq!(event(3, WLAN, ADD, 1, 0), three(SOFT));
        assert_eq!(event(3, WLAN, CHANGE, 0, 1), three(HARD));
        assert!(event(3, WLAN, DELETE, 0, 0).is_empty());
    }

    #[test]
    fn each_radio_has_its_own_switch() {
        let switches = |list: &[(Option<u32>, Blocked)]| -> Switches {
            (0..)
                .zip(list)
                .map(|(index, &(radio, blocked))| {
                    let kind = WLAN;
                    (
                        index,
                        Switch {
                            kind,
                            radio,
                            blocked,
                        },
                    )
                })
                .collect()
        };
        // One off and one on: neither says anything of the other.
        let mixed = switches(&[(Some(0), SOFT), (Some(1), OPEN)]);
        assert_eq!((one(&mixed, 0), one(&mixed, 1)), (SOFT, OPEN));
        assert_eq!(whole(&mixed), OPEN);
        // Both off, each in its way: then all is.
        let both = switches(&[(Some(0), SOFT), (Some(1), HARD)]);
        assert_eq!((one(&both, 0), one(&both, 1)), (SOFT, HARD));
        assert!(whole(&both).soft && whole(&both).hard);
        // A switch of the machine that is on does not hide that the radio is off.
        let machine = switches(&[(None, OPEN), (Some(0), HARD)]);
        assert_eq!(one(&machine, 0), HARD);
        // A radio whose switch is not known goes with all of them.
        assert_eq!(one(&machine, 7), OPEN);
        assert_eq!(one(&switches(&[(None, SOFT)]), 7), SOFT);
        assert_eq!(whole(&Switches::new()), OPEN);
    }
}
