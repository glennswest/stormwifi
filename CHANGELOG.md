# Changelog

## [Unreleased]

### 2026-12-30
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
