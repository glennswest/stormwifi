//! Waiting for the first Wi-Fi card. A machine without one has the daemon asleep here, with
//! nothing open but the socket on which the kernel tells of new devices.

use crate::nl80211::Wifi;
use crate::sys;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

/// The events may be lost or absent, so it also looks by itself, in milliseconds.
const LOOK: i32 = 5000;

/// Whether the kernel has a radio. It is asked itself: not every kernel shows them in /sys.
fn is_there() -> bool {
    Wifi::has_radio().unwrap_or_else(|error| {
        eprintln!("stormwifid: looking for a Wi-Fi card: {error}");
        false
    })
}

/// What the kernel says of its devices (`NETLINK_KOBJECT_UEVENT`, group 1).
fn events() -> io::Result<OwnedFd> {
    // SAFETY: plain numbers, and an address that the kernel copies.
    unsafe {
        let fd = sys::owned(libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_KOBJECT_UEVENT,
        ))?;
        let mut address: libc::sockaddr_nl = std::mem::zeroed();
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        address.nl_groups = 1;
        sys::check(libc::bind(
            fd.as_raw_fd(),
            std::ptr::from_ref(&address).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        ))?;
        Ok(fd)
    }
}

/// Return when there is a card.
pub fn wait() -> io::Result<()> {
    // First the events, then the look: a card that comes in between is not missed.
    let events = events()
        .map_err(|error| eprintln!("stormwifid: events of the devices: {error}"))
        .ok();
    if is_there() {
        return Ok(());
    }
    println!("stormwifid: waiting for a Wi-Fi card");
    let mut buffer = [0; 8192];
    loop {
        // poll leaves out a negative one.
        let raw = events.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        if sys::poll(&[(raw, false)], LOOK)?[0] {
            if let Some(events) = &events {
                // An error says that some were lost, and the look makes up for it.
                while let Ok(Some(1..)) = sys::read(events, &mut buffer) {}
            }
        }
        if is_there() {
            return Ok(());
        }
    }
}
