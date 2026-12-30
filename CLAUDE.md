# stormwifi

Follow the shared session rules installed above this checkout.

The Wi-Fi supplicant and connection service of StormCOS Lite and stormdesk: Rust only,
no C. Clean-room from IEEE 802.11 and the kernel's nl80211 UAPI: never read or copy
wpa_supplicant or iwd code. hostapd is used as a binary, in tests only, as the access point.

## Work plan

| Issue | State |
|---|---|
| #1 the daemon, the supplicant, known networks, the API and the CLI | in progress: the hand-written network file (#21), then one build, the pve boot on skboot1 (free since stormcentral#2541), then the Surface Go |
| #13 review findings in the station: choice of the access point, hidden networks in scans | done when closed: build and test guest |
| #14 review finding in the handshake: a repeated key message gets its reply again | done when closed: build and test guest |
| #16 an access point that changed its name (guest check `many-hidden`) | done when closed: test guest |
| #17 message 4 of the first handshake, sent again, goes out unencrypted (guest check `lost-fourth-message`) | done when closed: build and test guest |
| #23 replies lost in a rekey, or when the first handshake starts over (guest check `lost-rekey-message`) | done when closed: build and test guest |
| #11 the group key checked for the 64-digit PSK and hidden networks | done when closed: test guest |
| #15 review finding in the radio switches: each interface follows its own | done when closed: build and test guest |
| #21 the stored-network file: documented, written by hand, joined at boot (guest checks `network-file`, `network-file-after-restart`) | in progress, with #1 |
| #2 packaging for Lite and stormdesk | after #1; paused by the owner |
| #3 Wi-Fi settings page | after #2; paused by the owner |
| #4 top-bar Wi-Fi icon | after #2; paused by the owner. What the applet slot of stormdesk (EXT-002) lacks is filed there when the build finds it |
| #20 a firewall zone for a stored network | open |
| #22 what the test guest cannot do | in part: it can lose frames (#17, #23) |

Steps of #1:

- [x] nl80211 over generic netlink: interfaces, scan, connect, disconnect, keys, events; rfkill
- [x] WPA2-Personal: 4-way and group handshake, rekey; WPA3-Personal: SAE, PMF; open; hidden SSIDs
- [x] known networks in /var/lib/stormwifi, auto-connect, forget
- [x] DHCP hand-off; address, gateway and DNS in the status
- [x] the Unix socket API and the `stormwifi` CLI
- [x] tests: units, then a QEMU guest with mac80211_hwsim (`deploy/test-guest.sh`, docs/testing.md)
- [ ] a network file written by hand is joined at boot, after a restart and after the access point was gone (#21)
- [ ] the same disk on skboot1, the pve boot machine
- [ ] the Surface Go: needs its Wi-Fi driver and the owner's hands

Gaps left out of #1: #5 (WPA3 on full-MAC drivers), #6 (802.11r), #7 (Enhanced Open). Open beside it: #9 (RUSTSEC-2026-0387, p256 0.14), #10 (Transition Disable KDE), #18 (old names of an access point).
