# Changelog

## [Unreleased]

### 2026-12-28
- **fix:** when a reply in the 4-way or the group key handshake is lost and the access point repeats its message with the same replay counter, the reply goes out again; the keys stay as they are (#14).
- **fix:** an access point that changed its name is joined with the new one at once; before, being refused with the old name held it back with every name, and the old one was tried again after that (#16).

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
