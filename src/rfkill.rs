//! The radio switches: /dev/rfkill.

use crate::sys;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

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

pub struct Rfkill {
    fd: OwnedFd,
    switches: BTreeMap<u32, Blocked>,
}

fn apply(switches: &mut BTreeMap<u32, Blocked>, event: &[u8; EVENT]) {
    let index = u32::from_ne_bytes([event[0], event[1], event[2], event[3]]);
    let [_, _, _, _, kind, operation, soft, hard] = *event;
    if kind != WLAN {
        return;
    }
    match operation {
        ADD | CHANGE => {
            switches.insert(
                index,
                Blocked {
                    soft: soft != 0,
                    hard: hard != 0,
                },
            );
        }
        DELETE => {
            switches.remove(&index);
        }
        _ => {}
    }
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
            apply(&mut self.switches, &event);
        }
        Ok(())
    }

    /// All Wi-Fi of the machine: off only if every switch is.
    pub fn blocked(&self) -> Blocked {
        let all =
            |of: fn(&Blocked) -> bool| !self.switches.is_empty() && self.switches.values().all(of);
        Blocked {
            soft: all(|switch| switch.soft),
            hard: all(|switch| switch.hard),
        }
    }

    /// Switch all Wi-Fi off or on, that of cards to come too.
    pub fn block(&mut self, off: bool) -> io::Result<()> {
        let mut file = std::fs::File::from(self.fd.try_clone()?);
        file.write_all(&[0, 0, 0, 0, WLAN, CHANGE_ALL, u8::from(off), 0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switches_follow_the_events() {
        let mut switches = BTreeMap::new();
        let mut event = |index: u8, kind, operation, soft, hard| {
            let mut bytes = [0; EVENT];
            bytes[..4].copy_from_slice(&u32::from(index).to_ne_bytes());
            bytes[4..].copy_from_slice(&[kind, operation, soft, hard]);
            apply(&mut switches, &bytes);
            switches.clone()
        };
        event(1, 2, ADD, 1, 1);
        assert_eq!(
            event(3, WLAN, ADD, 1, 0),
            BTreeMap::from([(
                3,
                Blocked {
                    soft: true,
                    hard: false
                }
            )])
        );
        assert_eq!(
            event(3, WLAN, CHANGE, 0, 1),
            BTreeMap::from([(
                3,
                Blocked {
                    soft: false,
                    hard: true
                }
            )])
        );
        assert!(event(3, WLAN, DELETE, 0, 0).is_empty());
    }
}
