//! What is behind an access point: an address, a DHCP server, an echo, and a broadcast
//! each second. It runs in the access point's network namespace.

use crate::wire::BRIDGE;
use crate::{Context, Result};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;
use stormwifi::netlink::{Attributes, Socket};
use stormwifi::sys;

pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
pub const STATION: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 7);
const BROADCAST: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 255);
pub const ECHO_PORT: u16 = 7;
pub const BROADCAST_PORT: u16 = 7777;
const LEASE_SECONDS: u32 = 24;

fn set_address(interface: &str) -> Result<()> {
    let index = sys::interface_index(interface).at(interface)?;
    let mut message = vec![libc::AF_INET as u8, 24, 0, 0];
    message.extend_from_slice(&index.to_ne_bytes());
    let attributes = Attributes::new()
        .bytes(1, &GATEWAY.octets())
        .bytes(2, &GATEWAY.octets())
        .bytes(4, &BROADCAST.octets());
    message.extend_from_slice(attributes.as_slice());
    // RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL.
    Socket::open(libc::NETLINK_ROUTE)
        .and_then(|mut socket| socket.request(20, 0x600, &message))
        .at("the address")
        .map(|_| ())
}

/// Only what comes and goes by this interface.
pub fn bound(interface: &str, port: u16) -> Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).at("a UDP socket")?;
    socket.set_broadcast(true).at("broadcast")?;
    // SAFETY: the pointer and the length are of the name.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            interface.as_ptr().cast(),
            interface.len() as libc::socklen_t,
        )
    };
    sys::check(result).at("SO_BINDTODEVICE")?;
    Ok(socket)
}

/// The answer to a DHCP request, and the name of what it asked for.
fn answer(request: &[u8]) -> Option<(Vec<u8>, &'static str)> {
    if request.len() < 244 || request[0] != 1 || request[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut options = &request[240..];
    let kind = loop {
        match options {
            [0, rest @ ..] => options = rest,
            [53, 1, kind, ..] => break *kind,
            [255, ..] | [] => return None,
            [_, length, rest @ ..] => options = rest.get(usize::from(*length)..)?,
            _ => return None,
        }
    };
    let (reply, name) = match kind {
        1 => (2, "discover"),
        3 if request[12..16] != [0; 4] => (5, "renew"),
        3 => (5, "request"),
        _ => return None,
    };
    let mut out = vec![0; 240];
    out[..4].copy_from_slice(&[2, 1, 6, 0]);
    out[4..12].copy_from_slice(&request[4..12]);
    out[16..20].copy_from_slice(&STATION.octets());
    out[28..44].copy_from_slice(&request[28..44]);
    out[236..240].copy_from_slice(&[99, 130, 83, 99]);
    out.extend_from_slice(&[53, 1, reply]);
    out.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
    for option in [3, 6, 54] {
        out.extend_from_slice(&[option, 4]);
        out.extend_from_slice(&GATEWAY.octets());
    }
    out.extend_from_slice(&[51, 4]);
    out.extend_from_slice(&LEASE_SECONDS.to_be_bytes());
    out.push(255);
    out.resize(300, 0);
    Some((out, name))
}

fn echo(name: &str) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, ECHO_PORT)).at("the echo")?;
    let greeting = format!("{name}\n");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let greeting = greeting.clone();
            std::thread::spawn(move || {
                let mut buffer = [0; 4096];
                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                let _ = stream.write_all(greeting.as_bytes());
                while let Ok(count @ 1..) = stream.read(&mut buffer) {
                    if stream.write_all(&buffer[..count]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(())
}

/// `name`: the radio of the access point, by which the echo and the broadcast go.
/// `log`: the file that gets a line for each DHCP request.
pub fn run(name: &str, log: &str) -> Result<()> {
    set_address(BRIDGE)?;
    echo(name)?;
    let voice = bound(BRIDGE, 0)?;
    let text = name.to_string();
    std::thread::spawn(move || loop {
        // There is nobody to hear it while the access point is off.
        let _ = voice.send_to(text.as_bytes(), (Ipv4Addr::BROADCAST, BROADCAST_PORT));
        std::thread::sleep(Duration::from_secs(1));
    });
    let socket = bound(BRIDGE, 67)?;
    let mut buffer = [0; 1500];
    loop {
        let Ok((count, _)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        let Some((reply, name)) = answer(&buffer[..count]) else {
            continue;
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .at(log)?;
        writeln!(file, "{name}").at(log)?;
        let _ = socket.send_to(&reply, (Ipv4Addr::BROADCAST, 68));
    }
}
