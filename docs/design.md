# How stormwifi is built up

One process with one thread. It waits in `poll` for the kernel's events, key frames,
switches, signals and clients, and for the next deadline of an interface.

| Module | |
|---|---|
| `daemon` | the loop, the clients, and which interface a request or event is for |
| `station` | one interface: scanning, joining, roaming, and what it does by itself |
| `select` | which network to join and which access point to move to |
| `ie` | the elements of beacons: what a network wants, and what is asked of it |
| `sae` | WPA3's authentication |
| `eapol` | the 4-way and the group key handshake |
| `crypto` | the key derivations, on the RustCrypto crates |
| `nl80211`, `netlink`, `rtnl` | the kernel's interfaces for Wi-Fi, addresses and links |
| `packet`, `rfkill`, `sys` | key frames, the radio switches, system calls |
| `lease` | runs the DHCP client and reads the lease it leaves in `/run/dhcp` |
| `store` | the stored networks |
| `api`, `client` | the socket's messages, and a client for them |

`eapol`, `sae`, `ie` and `select` do no input or output: they get bytes and say what to do.

## Joining

1. A scan finds the access points. The strongest one with a fitting kind of security that
   the card can join is taken; one that it cannot join is passed over, but never for an open
   network of the same name.
   A stored network never goes down to a weaker kind.
2. The daemon has the kernel authenticate, for WPA3 with the SAE messages it makes, and
   then associate. If the driver does both by itself, or `--driver-joins` is given, it has
   the kernel do it in one step. WPA3 is not possible then.
3. The 4-way handshake runs over a packet socket, and the keys go into the kernel. A key is
   installed once, also when the access point repeats its message. A message that comes
   again with the same replay counter and a right MIC gets the same reply once more; an
   older or a changed one gets none.
   In the first handshake the access point installs the pairwise key only when it has our
   fourth message. If that is lost, our key is installed and the kernel would encrypt the
   next one, which the access point cannot read. So it goes out through nl80211 as a plain
   frame, until the access point has gone on with a group key or a new pairwise key. A
   driver without `CONTROL_PORT_OVER_NL80211` cannot do that and encrypts it.
4. The DHCP client runs. It runs again for each renewal.
5. The network is stored, if it is new or its password was given.

A wrong password shows in WPA2 as an access point that repeats the first message of the
handshake or ends it, and in WPA3 as a refused confirm. After it, the daemon does not try
the network by itself for a while (60 seconds, then longer, up to 30 minutes).

Any other failure to join holds back that network at that access point only, for 5 seconds,
then longer, up to 5 minutes.

Each interface follows the switch of its own radio, which `/sys/class/rfkill` tells, as the
kernel does. Other switches count only for a radio whose own is not known.

If a connection ends, it scans and joins again. The address stays for 30 seconds, for a
connection to the same network.

## Sources

IEEE 802.11 and the header of the kernel's nl80211 are what the code is written from. No code
of `wpa_supplicant`, `hostapd` or `iwd` was read for it. `hostapd` runs as a binary in the
tests, as the access point.

## What is absent

Filed as `gap` issues: WPA3 on drivers that do the authentication themselves, fast
transition (802.11r), and Enhanced Open. Enterprise networks are to be an issue of their own.
Also open: the WPA3 Transition Disable KDE is ignored (#10), and SAE's `crypto-bigint`
(via `p256` 0.13) has RUSTSEC-2026-0387 (#9).
