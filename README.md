# stormwifi

The Wi-Fi supplicant and connection service of StormCOS Lite and stormdesk, in Rust. It
finds networks and joins them over the kernel's nl80211, remembers them, joins them again
by itself, and has the system's DHCP client get the address. It uses no `wpa_supplicant`,
no `iwd` and no C code.

- `stormwifid` is the daemon.
- `stormwifi` is its command line.
- The socket behind both is for other programs too: [docs/api.md](docs/api.md).

## What it joins

| Network | |
|---|---|
| Open | yes |
| Enhanced Open (OWE) | yes, with group 19; also a network that is there both open and encrypted (transition mode), always by the encrypted half |
| WPA2-Personal | yes: PSK and PSK-SHA256, with protected management frames if the network has them; a TKIP group key in a mixed network |
| WPA3-Personal | yes: SAE with group 19, hash-to-element and hunting-and-pecking; also WPA2/WPA3 mixed networks, by WPA3 |
| Hidden networks | yes, with `--hidden` |
| Enterprise (802.1X), WEP, WPA with TKIP only | no; the list shows them as ones that cannot be joined |

WPA3 needs a driver that leaves authentication to the daemon, as those on mac80211 do.
Enhanced Open works with these too, and with one that joins by itself if it lists that kind.

## Use

```
stormwifi list [--no-scan]     the networks in reach, after a new scan
stormwifi connect NETWORK      join one; it asks for the password
    --password-stdin  --hidden  --no-autoconnect  --priority N  --no-wait
stormwifi status               the connection, its address and its signal
stormwifi disconnect           leave, and stay off until the next connect
stormwifi known                the stored networks
stormwifi forget NETWORK       remove one
stormwifi set NETWORK          change one: --autoconnect yes|no, --priority N, --password-stdin
stormwifi monitor              show the changes as they come
stormwifi radio on|off         switch Wi-Fi on or off
```

`stormwifi --help` has the rest. `--json` before the command gives the values as JSON; `--socket PATH` and `--interface NAME`
also go before it. A NETWORK is its name, or `hex:` and its bytes in hexadecimal.

## Run

`stormwifid` runs as root (it needs `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `/dev/rfkill`, and reads `/sys/class/rfkill`) and
stays in the foreground. It says what happens on its standard output, never a password.
`stormwifid --help` lists the options; by default

- it listens at `/run/stormwifi/stormwifi.sock`, for root only; `--socket-group` lets a group in, and
  `--administrators` everyone, with rights that differ ([docs/api.md](docs/api.md#who-may-do-what)),
- it keeps the networks in `/var/lib/stormwifi`, a file for each, which only root can read; one can also be written by hand
  or put into an image ([docs/networks.md](docs/networks.md)),
- it runs `dhcp INTERFACE` for the address; `--dhcp` names another program with the same
  arguments, and `--no-dhcp` leaves addresses to something else.

`--wait-for-card` does nothing until there is a Wi-Fi card, `--interface NAME` (repeatable) limits the daemon to some interfaces, `--store DIRECTORY`
moves the stored networks, and `--driver-joins` leaves authentication to the driver (WPA3 only if the driver does all of it).

After a start it joins the stored network in reach with the highest priority, and of
those with the same priority the one used last. Below -70 dBm (`--roam-below`) it looks
for a stronger access point of the same network and moves there.

## How it ships

As the package `stormwifi` for StormCOS Lite, with a Wi-Fi page for the Settings app
([docs/settings.md](docs/settings.md)): the programs, static and without C (linked with
[stormrt](https://github.com/glennswest/stormrt)), and `stormwifid.service`, which is started at
boot. The service sleeps until the machine has a Wi-Fi card, whenever that comes. Everyone can
open its socket, and [docs/api.md](docs/api.md#who-may-do-what) says who may do what.
`OPTIONS="..."` in `/etc/sysconfig/stormwifid` gives the daemon more options.

`deploy/build-rpm.sh OUTDIR` makes the package from the commit that is checked out. It is not
signed; the image build or the channel that takes it does that. It needs `dhcp` of
`stormshell-recoverctl`. Something else that runs `dhcp` on the same interface gets in its way.

Not verified yet on a real card (#24).

## Build and test

`cargo build --release` makes both programs. [docs/testing.md](docs/testing.md) tells of
the tests, and [docs/design.md](docs/design.md) how it is built up.

MIT licence.
