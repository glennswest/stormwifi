# Changelog

## [Unreleased]

## [0.3.0] - 2027-01-01

The tag is at 525af0d.

### 2026-12-31
- **fix:** the Wi-Fi page is for version 0.2 of the page API. The finished Settings app does not load a page for 0.1, so the page of the packages before was missing there (#3).
- **fix:** the Wi-Fi page brings its own icons for the signal. No icon theme had them, so Settings showed none (#3).
- **test:** the guest check `settings-window` uses the page in the window of the Settings app, with the pointer and the keyboard, against the real daemon and access points. `airplane-mode` looks at Bluetooth too, with a simulated controller (#3).
- **build:** the package is in `dev` of forge's channel `appstream`, uploaded with `deploy/publish-rpm.sh` after a build that passed (#27).
- **fix:** the arithmetic of WPA3 and Enhanced Open uses `p256` 0.14 with `crypto-bigint` 0.7.12, which has the fix for RUSTSEC-2026-0387: with 0.5.5, the time that adding two secret numbers took could depend on them. No leak was measured. The other crates of the family moved along: `sha1`, `sha2`, `hmac`, `cmac`, `aes`, `aes-kw`, `pbkdf2` (#9).
- **feat:** Enhanced Open (OWE), with group 19. A network that is there open and encrypted (transition mode) is one in the list, and is joined by its encrypted half only. A stored open network is joined by Enhanced Open where that is there (#7).
- **feat:** fast transition between access points (802.11r) with FT-PSK and FT-SAE, over the air: the new keys come from the first join, without SAE and without a 4-way handshake. If it does not work, the access point is joined in full. A network that has only these kinds is joined now (#6).
- **test:** the guest checks `fast-transition` and `fast-transition-refused`. Its access points have bridges, and a wire on which they ask each other for keys (#6).

## [0.2.0] - 2026-12-31

The tag is at 451f084.

### 2026-12-30
- **feat:** WPA3 on cards whose driver joins by itself (full-MAC): the driver does it from the password (`SAE_OFFLOAD`), or asks the daemon for the authentication (`EXTERNAL_AUTH`). Tested against a kernel that the unit tests play, not on such a card (#5).
- **fix:** `--wait-for-card` asks nl80211 for a radio. It looked in `/sys`, where StormKernel shows none, so the service would have waited forever there (#28).

## [0.1.0] - 2026-12-30

The tag is at 9dca3d1.

### 2026-12-30
- **feat:** the Wi-Fi page of the Settings app, in the package: the switches, networks in reach, connect, hidden networks, the connection's details, known networks (#3).
- **feat:** airplane mode: `airplane on|off` switches radios of every kind, `status` has `airplane`, and it is kept over a boot (#3).
- **build:** `deploy/publish-rpm.sh` uploads the package to forge's `appstream` (#2).
- **feat:** the package `stormwifi` for StormCOS Lite, `deploy/build-rpm.sh`: static programs without C, and `stormwifid.service`, started at boot (#2).
- **feat:** `--wait-for-card`: the daemon sleeps until the machine has a Wi-Fi card (#2).
- **feat:** `--administrators GROUP`: everyone can open the socket, and the daemon looks at who asks. Root and the group may do everything. A person who is signed in at the screen uses Wi-Fi, and changes or forgets only networks that they added. The new error is `not_allowed`, and `known` has `owner` (#2).
- **feat:** `radio on` and `radio off` are stored, and applied again after a boot (#2).
- **fix:** the command line said nothing and ended well when the daemon had closed its connection. Now it is an error (#2).
- **test:** the guest runs the programs of the package, and the unit with rustysd, first without a card (#2).
- **feat:** a network can be given as a file, of which a name and a password are enough: `{"ssid": "home", "password": "insert_password"}` in `/var/lib/stormwifi/home.json` is joined at boot. `docs/networks.md` describes it (#21, #1).
- **fix:** a file with a name of its own stays the one file of its network. Before, a join made a second one, and `forget` failed (#21).
- **fix:** a stored file with an unknown field or an unusable value is told of and not used, and the message never has the password in it. Before, a misspelt `password` was ignored (#21).
- **test:** the guest's disk is made with two such files. They are joined at the first boot, after the access point was gone, and after a restart (#21).

### 2026-12-29
- **fix:** when the last message of a handshake for a new key is lost, the connection goes on: the old key stays in use until the access point has acknowledged the message (#23).
- **fix:** an access point that starts the first handshake over, because our last message was lost, gets answers that it can read without a key (#23).
- **test:** the guest loses the last message for a new key, or its acknowledgement, for WPA2 and WPA3 (#23).
- **fix:** when the last message of the first handshake is lost, the one that goes out again is not encrypted, so that the access point, which has no key yet, can read it, and the join succeeds (#17).
- **test:** the guest can lose chosen frames between the simulated radios, and loses that message for WPA2 and WPA3 (#17).

### 2026-12-28
- **fix:** each Wi-Fi interface follows the switch of its own radio: one that is off is shown as `blocked` and does not scan, also when another radio or switch of the machine is on (#15).
- **test:** the guest looks at joins with the 64-digit PSK and of hidden networks as at all others, also when they are joined by themselves, and shows that a wrong group key is noticed (#11).
- **fix:** when a reply in the 4-way or the group key handshake is lost and the access point repeats its message with the same replay counter, the reply goes out again; the keys stay as they are (#14).
- **fix:** an access point that changed its name is joined with the new one sooner: being refused with the old name no longer holds it back with every name (#16).

### 2026-12-26
- **fix:** an access point that the card cannot join no longer hides another one of the same network, when a person asks for it, when it is joined by itself, and when changing to a stronger one (#13).
- **fix:** hidden networks are asked for by name on cards that take one name in a scan, and when there are more of them than places: the scan then has more parts (#13).
- **docs:** README lists every command and daemon option and says how it ships (not yet packaged, #2); design notes the retry back-off and the open issues #9 and #10.
- **feat:** `stormwifid`: scans and joins over nl80211: open, WPA2-Personal and WPA3-Personal
  (SAE, protected management frames), hidden networks, new keys while connected, and moving to
  a stronger access point (#1).
- **feat:** networks are stored in `/var/lib/stormwifi` and joined again by themselves, by
  priority and last use; the system's DHCP client gets the address (#1).
- **feat:** a Unix socket with JSON lines for state, scan results, joining and events
  (`docs/api.md`), and the command line `stormwifi` on it (#1).
- **test:** a test guest with simulated radios and hostapd, which also restarts (`docs/testing.md`, #1).
- **chore:** repository created (owner, 2026-12-26: "yes, create stormwifi").
