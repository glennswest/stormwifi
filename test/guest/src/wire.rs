//! The wire behind the access points. Each has a bridge, as a real one has, and a cable from
//! it to a namespace that has nothing else. There a relay passes on what access points say to each
//! other about the keys of a fast transition, and nothing else: the networks behind them
//! stay apart, with the same addresses. The cables may not end where the daemon is: the kernel
//! would answer for its address there, and traffic would go around the radio.

use crate::{Context, Result};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::OnceLock;
use stormwifi::netlink::{Attributes, Socket};
use stormwifi::{sys, Mac};

pub const BRIDGE: &str = "br0";
/// The end of the cable at the bridge.
const PLUG: &str = "plug";
/// The Ethernet types of the messages between access points: that of 802.11 (0x890d), and the
/// one for a maker's own (0x88b7), by which hostapd asks for keys.
const KEY_HOLDERS: [u16; 2] = [0x890d, 0x88b7];

const NEW_LINK: u16 = 16;
/// NLM_F_CREATE | NLM_F_EXCL.
const CREATE: u16 = 0x600;
const ADDRESS: u16 = 1;
const NAME: u16 = 3;
const MASTER: u16 = 10;
const INFORMATION: u16 = 18;
const PROCESS: u16 = 19;

/// ifinfomsg.
fn link(index: u32, up: bool) -> Vec<u8> {
    let up = if up { libc::IFF_UP as u32 } else { 0 };
    let mut message = vec![0; 4];
    for number in [index, up, up] {
        message.extend_from_slice(&number.to_ne_bytes());
    }
    message
}

fn name(name: &str) -> Attributes {
    Attributes::new().bytes(NAME, format!("{name}\0").as_bytes())
}

fn ask(flags: u16, start: Vec<u8>, attributes: &Attributes) -> std::io::Result<()> {
    let message = [&start, attributes.as_slice()].concat();
    Socket::open(libc::NETLINK_ROUTE)?
        .request(NEW_LINK, flags, &message)
        .map(|_| ())
}

fn far_end(interface: &str) -> String {
    format!("to-{interface}")
}

/// Do it in the namespace of the cables. A thread of its own goes there, and ends.
fn apart<T: Send>(work: impl FnOnce() -> std::io::Result<T> + Send) -> std::io::Result<T> {
    static NAMESPACE: OnceLock<File> = OnceLock::new();
    let there = || {
        if let Some(namespace) = NAMESPACE.get() {
            // SAFETY: one system call, on a file that stays open.
            sys::check(unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) })?;
        } else {
            // SAFETY: one system call, for this thread only.
            sys::check(unsafe { libc::unshare(libc::CLONE_NEWNET) })?;
            // The open file keeps it. The guest lays its cables one after the other.
            let _ = NAMESPACE.set(File::open("/proc/thread-self/ns/net")?);
        }
        work()
    };
    std::thread::scope(|scope| scope.spawn(there).join().expect("the thread of the cables"))
}

/// Lay the cable to the namespace of the process.
pub fn lay(interface: &str, process: u32) -> Result<()> {
    let plug = name(PLUG).u32(PROCESS, process);
    let peer = [&link(0, false), plug.as_slice()].concat();
    let information = Attributes::new()
        .bytes(1, b"veth\0")
        .nested(2, Attributes::new().bytes(1, &peer));
    let cable = name(&far_end(interface)).nested(INFORMATION, information);
    apart(|| ask(CREATE, link(0, true), &cable)).at("a cable")
}

/// In the namespace of the access point: its bridge, with the address of its radio.
pub fn bridge(radio: &str) -> Result<()> {
    let index = |name: &str| sys::interface_index(name).at(name);
    let mac = radio_address(radio).at(radio)?;
    let bridge = name(BRIDGE)
        .bytes(ADDRESS, &mac)
        .nested(INFORMATION, Attributes::new().bytes(1, b"bridge\0"));
    ask(CREATE, link(0, true), &bridge).at("a bridge")?;
    let master = Attributes::new().u32(MASTER, index(BRIDGE)?);
    ask(0, link(index(PLUG)?, true), &master).at("the plug")
}

/// /sys shows only the namespace in which it was mounted, so the kernel is asked.
fn radio_address(radio: &str) -> std::io::Result<Mac> {
    const GET_LINK: u16 = 18;
    let index = sys::interface_index(radio)?;
    let answers = Socket::open(libc::NETLINK_ROUTE)?.request(GET_LINK, 0, &link(index, false))?;
    answers
        .first()
        .and_then(|answer| stormwifi::netlink::get(answer.payload.get(16..)?, ADDRESS))
        .and_then(|mac| mac.try_into().ok())
        .ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

fn listen(interface: &str, protocol: u16) -> std::io::Result<OwnedFd> {
    let protocol = protocol.to_be();
    // SAFETY: plain system calls; sockaddr_ll is plain numbers, and the whole of it is given.
    unsafe {
        let socket = sys::owned(libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::c_int::from(protocol),
        ))?;
        let mut address: libc::sockaddr_ll = std::mem::zeroed();
        address.sll_family = libc::AF_PACKET as libc::c_ushort;
        address.sll_protocol = protocol;
        address.sll_ifindex = sys::interface_index(interface)? as libc::c_int;
        sys::check(libc::bind(
            socket.as_raw_fd(),
            std::ptr::from_ref(&address).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        ))?;
        Ok(socket)
    }
}

/// Pass on, for as long as the guest runs.
pub fn relay(interfaces: &[&str]) -> Result<()> {
    let ends = apart(|| {
        interfaces
            .iter()
            .flat_map(|interface| KEY_HOLDERS.map(|protocol| (far_end(interface), protocol)))
            .map(|(end, protocol)| listen(&end, protocol))
            .collect::<std::io::Result<Vec<_>>>()
    })
    .at("the relay")?;
    std::thread::spawn(move || {
        let wanted: Vec<_> = ends.iter().map(|end| (end.as_raw_fd(), false)).collect();
        let mut buffer = [0; 2048];
        while let Ok(ready) = sys::poll(&wanted, -1) {
            for (from, end) in ends.iter().enumerate().filter(|(at, _)| ready[*at]) {
                while let Ok(Some(count @ 1..)) = sys::read(end, &mut buffer) {
                    // Each cable has one end for each type, side by side.
                    let types = KEY_HOLDERS.len();
                    let others = ends
                        .iter()
                        .enumerate()
                        .filter(|(to, _)| to / types != from / types && to % types == from % types);
                    for (_, other) in others {
                        // SAFETY: the pointer and the length are of `buffer`. One that is
                        // lost is asked for again.
                        unsafe { libc::send(other.as_raw_fd(), buffer.as_ptr().cast(), count, 0) };
                    }
                }
            }
        }
    });
    Ok(())
}
