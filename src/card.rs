//! Waiting for the first Wi-Fi card. A machine without one has the daemon asleep here, with
//! nothing open but the socket on which the kernel tells of new devices.

use crate::sys;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

/// The events may be lost or absent, so it also looks by itself, in milliseconds.
const LOOK: i32 = 5000;

/// Whether the kernel has a radio or a Wi-Fi interface.
fn is_there(sys: &Path) -> bool {
    let entries = |class: &str| {
        fs::read_dir(sys.join(class))
            .into_iter()
            .flatten()
            .flatten()
    };
    entries("ieee80211").next().is_some()
        || entries("net").any(|interface| interface.path().join("phy80211").exists())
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
    let sys = Path::new("/sys/class");
    // First the events, then the look: a card that comes in between is not missed.
    let events = events()
        .map_err(|error| eprintln!("stormwifid: events of the devices: {error}"))
        .ok();
    if is_there(sys) {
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
        if is_there(sys) {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_is_a_radio_or_an_interface_with_one() {
        let root = std::env::temp_dir().join(format!("stormwifi-card-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert!(!is_there(&root));
        fs::create_dir_all(root.join("net/eth0")).unwrap();
        fs::create_dir_all(root.join("ieee80211")).unwrap();
        assert!(!is_there(&root));
        fs::create_dir_all(root.join("net/wlan0/phy80211")).unwrap();
        assert!(is_there(&root));
        fs::remove_dir_all(root.join("net/wlan0")).unwrap();
        fs::create_dir_all(root.join("ieee80211/phy0")).unwrap();
        assert!(is_there(&root));
        fs::remove_dir_all(&root).unwrap();
    }
}
