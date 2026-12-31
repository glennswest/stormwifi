# How stormwifi is built up

One process with one thread. It waits in `poll` for the kernel's events, key frames,
switches, signals and clients, and for the next deadline of an interface.

| Module | |
|---|---|
| `card` | waits for the first Wi-Fi card |
| `access` | who may ask what |
| `radio` | the radio switch as it was left |
| `daemon` | the loop, the clients, and which interface a request or event is for |
| `station` | one interface: scanning, joining, roaming, and what it does by itself |
| `select` | which network to join and which access point to move to |
| `ie` | the elements of beacons: what a network wants, and what is asked of it |
| `sae` | WPA3's authentication |
| `eapol` | the 4-way and the group key handshake |
| `owe` | the key exchange of Enhanced Open |
| `ft` | fast transition between access points: its keys and messages |
| `crypto` | the key derivations, on the RustCrypto crates |
| `nl80211`, `netlink`, `rtnl` | the kernel's interfaces for Wi-Fi, addresses and links |
| `packet`, `rfkill`, `sys` | key frames, the radio switches, system calls |
| `lease` | runs the DHCP client and reads the lease it leaves in `/run/dhcp` |
| `store` | the stored networks, a file for each ([networks.md](networks.md)) |
| `api`, `client` | the socket's messages, and a client for them |

`eapol`, `ft`, `owe`, `sae`, `ie` and `select` do no input or output: they get bytes and say what to do.

## Joining

1. A scan finds the access points. The strongest one with a fitting kind of security that
   the card can join is taken; one that it cannot join is passed over, but never for an open
   network of the same name.
   A stored network never goes down to a weaker kind.
2. The daemon has the kernel authenticate, for WPA3 with the SAE messages it makes, and
   then associate. If the driver does both by itself, or `--driver-joins` is given, it has
   the kernel do it in one step (`CONNECT`). For WPA3 there are then two ways:
   - A driver with `SAE_OFFLOAD` gets the password, does SAE and the 4-way handshake itself,
     and says when it is done (`PORT_AUTHORIZED`). It may also change the access point by
     itself.
   - Any other driver that has SAE asks for the authentication (`EXTERNAL_AUTH`). The daemon
     exchanges the SAE messages as whole frames, sends one again after a second without an
     answer, and tells the driver the result. The driver associates, and step 3 follows.

   With `--driver-joins` on a card that leaves the steps to us, WPA3 is possible only with
   `SAE_OFFLOAD`: the kernel takes the steps itself then and asks nobody.
3. The 4-way handshake runs over a packet socket, and the keys go into the kernel. A key is
   installed once, also when the access point repeats its message. A message that comes
   again with the same replay counter and a right MIC gets the same reply once more; an
   older or a changed one gets none.
   In the first handshake the access point installs the pairwise key only when it has our
   fourth message. If that is lost, our key is installed and the kernel would encrypt the
   next one, which the access point cannot read. So it goes out through nl80211 as a plain
   frame, until the access point is known to have the key: by a group key handshake, by an
   address from its DHCP server, or by a new handshake that it did encrypted. A driver
   without `CONTROL_PORT_OVER_NL80211` cannot do that and encrypts it.
   Until then a new first message can also be that of an access point that starts over. The
   second message goes out plain, then encrypted if it is asked for again, and so on. The
   fourth message has the form of the second one that was taken.
   For a new pairwise key, both sides use the old one until the fourth message is there. So
   the daemon installs the new keys when the card reports that it was acknowledged. Without
   an acknowledgement it waits 1.2 seconds for the third message to come again, and answers
   that. If it does not come, only the acknowledgement was lost, and the keys go in. With a
   driver without `CONTROL_PORT_OVER_NL80211_TX_STATUS` they go in at once, and a lost
   fourth message ends the connection, which is then joined again.
4. The DHCP client runs. It runs again for each renewal.
5. The network is stored, if it is new or its password was given.

A wrong password shows in WPA2 as an access point that repeats the first message of the
handshake or ends it, and in WPA3 as a refused confirm. After it, the daemon does not try
the network by itself for a while (60 seconds, then longer, up to 30 minutes).

Any other failure to join holds back that network at that access point only, for 5 seconds,
then longer, up to 5 minutes.

Each interface follows the switch of its own radio, which `/sys/class/rfkill` tells, as the
kernel does. Other switches count only for a radio whose own is not known.

The kernel forgets the switches with each boot. The daemon stores what the last `radio` or `airplane`
request said in `/var/lib/stormwifi/radio`, with the number of the boot, and applies it at its first start
after another boot. What another program switches after that stays.

With `--wait-for-card` it sleeps until the kernel has a radio, as nl80211 may not be there before.
It asks nl80211 for its radios, and not `/sys`, where StormKernel shows none. It asks only when
the family is there, so that looking does not load the kernel's Wi-Fi modules.
It hears of devices from the kernel (`NETLINK_KOBJECT_UEVENT`) and looks by itself every 5 seconds.

## Enhanced Open

The association request has our public key and the answer the access point's (RFC 8110, with
group 19). The key from both goes into the usual 4-way handshake. Each join has a new one. It
keeps out who only listens; nothing proves who the access point is.

In transition mode an access point is there twice: open, and encrypted without its name. A
vendor element of each names the other. After a part of a scan that found open halves, the
daemon has the kernel ask for the names of the encrypted ones, once in each scan, for as many
as the card takes at once, the strongest first. It then drops the open half and knows the
encrypted one by the name of the open one. If the encrypted half does not answer, the network
is not joined, as joining the open one is what an attacker would want.

A network that was stored as open is joined by Enhanced Open where that is there, and stays
stored as open, since not all of its access points need to have it. One that was new with
Enhanced Open is never joined without. While connected with it, the daemon does not change to
an open access point.

A driver that joins by itself has to list the AKM; otherwise these networks are open ones for
it, or cannot be joined. One that makes the key itself (`OWE_OFFLOAD`) is not used for it.

## Changing to another access point

Below `--roam-below` the daemon looks for an access point of the same network that is 8 dB
stronger, and changes to it. That is a whole join, with the 4-way handshake.

If both are in one mobility domain (802.11r), it is a fast transition over the air instead:

1. The first join in the domain is one with the AKM FT-PSK or FT-SAE, which is taken before
   its plain form. The access point's answer says who holds the key of the domain (PMK-R0),
   and the daemon keeps that key in memory for as long as the access point says.
2. To change, the daemon authenticates with the new access point by that key (`AUTHTYPE_FT`)
   and associates. The new keys come with the answer, so there is no SAE and no handshake.
3. If the new access point refuses, or its answer is not right, the same access point is
   joined in full. If it does not answer, the kernel forgets it, so the daemon scans first.

The answer has a MIC, and what the beacon said must be what is in it. After a connection was
lost, the next join is a whole one. With a driver that joins by itself, or `--driver-joins`,
every join is a whole one, and the FT kinds are taken only where a network has no other. A
driver that does SAE itself is not asked for FT-SAE. Fast transition through the wire
(over-the-DS) is not used.

## After a connection

If a connection ends, it scans and joins again. The address stays for 30 seconds, for a
connection to the same network.

## Sources

IEEE 802.11 and the header of the kernel's nl80211 are what the code is written from. No code
of `wpa_supplicant`, `hostapd` or `iwd` was read for it. `hostapd` runs as a binary in the
tests, as the access point.

## What is absent

Enterprise networks are to be an issue of their own.
Enhanced Open has no groups but 19, and no cached keys. Also open: the WPA3 Transition Disable KDE is ignored (#10), and SAE's `crypto-bigint`
(via `p256` 0.13) has RUSTSEC-2026-0387 (#9).
