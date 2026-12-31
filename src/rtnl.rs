//! The network layer of an interface: up, and its addresses.

use crate::netlink::{get, Socket, DUMP};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NEW_LINK: u16 = 16;
const NEW_ADDRESS: u16 = 20;
const DELETE_ADDRESS: u16 = 21;
const GET_ADDRESS: u16 = 22;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
/// The length of ifaddrmsg.
const ADDRESS_HEADER: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub address: IpAddr,
    pub prefix: u8,
}

pub struct Route {
    socket: Socket,
}

impl Route {
    #[cfg(test)]
    pub fn over(socket: Socket) -> Self {
        Self { socket }
    }

    pub fn open() -> io::Result<Self> {
        Ok(Self {
            socket: Socket::open(libc::NETLINK_ROUTE)?,
        })
    }

    /// Set the interface up. The error is `ERFKILL` when a switch has it off.
    pub fn up(&mut self, index: u32) -> io::Result<()> {
        let up = libc::IFF_UP as u32;
        let mut message = vec![0; 4];
        message.extend_from_slice(&index.to_ne_bytes());
        message.extend_from_slice(&up.to_ne_bytes());
        message.extend_from_slice(&up.to_ne_bytes());
        self.socket.request(NEW_LINK, 0, &message).map(|_| ())
    }

    /// Every address message of the interface, whole.
    fn messages(&mut self, index: u32, family: libc::c_int) -> io::Result<Vec<Vec<u8>>> {
        let mut request = [0; ADDRESS_HEADER];
        request[0] = family as u8;
        let answers = self.socket.request(GET_ADDRESS, DUMP, &request)?;
        Ok(answers
            .into_iter()
            .filter(|message| {
                message.kind == NEW_ADDRESS
                    && message.payload.get(4..8) == Some(&index.to_ne_bytes()[..])
            })
            .map(|message| message.payload)
            .collect())
    }

    pub fn addresses(&mut self, index: u32) -> io::Result<Vec<Address>> {
        let messages = self.messages(index, libc::AF_UNSPEC)?;
        Ok(messages
            .iter()
            .filter_map(|message| address(message))
            .collect())
    }

    /// Take away the IPv4 addresses, and with them the routes of the interface.
    pub fn flush(&mut self, index: u32) -> io::Result<()> {
        for message in self.messages(index, libc::AF_INET)? {
            match self.socket.request(DELETE_ADDRESS, 0, &message) {
                // A second address goes with the first one of its network.
                Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {}
                result => {
                    result?;
                }
            }
        }
        Ok(())
    }
}

fn address(message: &[u8]) -> Option<Address> {
    let body = message.get(ADDRESS_HEADER..)?;
    let data = get(body, IFA_LOCAL).or_else(|| get(body, IFA_ADDRESS))?;
    let address = match data.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
        16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
        _ => return None,
    };
    Some(Address {
        address,
        prefix: message[1],
    })
}

/// The gateway of the interface's default route, from the text of /proc/net/route.
pub fn gateway(routes: &str, interface: &str) -> Option<Ipv4Addr> {
    routes.lines().skip(1).find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [name, "00000000", gateway, ..] = fields[..] else {
            return None;
        };
        let gateway = u32::from_str_radix(gateway, 16)
            .ok()
            .filter(|gateway| *gateway != 0)?;
        (name == interface).then(|| Ipv4Addr::from(gateway.to_ne_bytes()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::Attributes;

    #[test]
    fn the_gateway_of_the_interface() {
        let routes = "Iface\tDestination\tGateway \tFlags\neth0\t00000000\t0100000A\t0003\nwlan0\t004D0A0A\t00000000\t0001\nwlan0\t00000000\t01020304\t0003\n";
        assert_eq!(
            gateway(routes, "wlan0"),
            Some(Ipv4Addr::from(0x0102_0304u32.to_ne_bytes()))
        );
        assert_eq!(gateway(routes, "wlan1"), None);
    }

    #[test]
    fn an_address_from_its_message() {
        let mut message = vec![2, 24, 0, 0, 5, 0, 0, 0];
        message.extend_from_slice(
            Attributes::new()
                .bytes(IFA_ADDRESS, &[10, 0, 0, 1])
                .bytes(IFA_LOCAL, &[10, 0, 0, 2])
                .as_slice(),
        );
        assert_eq!(
            address(&message),
            Some(Address {
                address: "10.0.0.2".parse().unwrap(),
                prefix: 24
            })
        );
        assert_eq!(address(&[2, 24]), None);
    }

    #[test]
    fn the_loopback_interface_has_its_address() {
        let index = crate::sys::interface_index("lo").unwrap();
        // It may be down where this runs, but asking works.
        Route::open().unwrap().addresses(index).unwrap();
    }
}
