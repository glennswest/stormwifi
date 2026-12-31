# stormwifi

Follow the shared session rules installed above this checkout.

The Wi-Fi supplicant and connection service of StormCOS Lite and stormdesk: Rust only,
no C. Clean-room from IEEE 802.11 and the kernel's nl80211 UAPI: never read or copy
wpa_supplicant or iwd code. hostapd is used as a binary, in tests only, as the access point.

## Work plan

| Issue | State |
|---|---|
| #1 the daemon, the supplicant, known networks, the API and the CLI | closed by the owner on 2026-12-30, on the proof with simulated radios (QEMU and skboot1) |
| #13 review findings in the station: choice of the access point, hidden networks in scans | done when closed: build and test guest |
| #14 review finding in the handshake: a repeated key message gets its reply again | done when closed: build and test guest |
| #16 an access point that changed its name (guest check `many-hidden`) | done when closed: test guest |
| #17 message 4 of the first handshake, sent again, goes out unencrypted (guest check `lost-fourth-message`) | done when closed: build and test guest |
| #23 replies lost in a rekey, or when the first handshake starts over (guest check `lost-rekey-message`) | done when closed: build and test guest |
| #11 the group key checked for the 64-digit PSK and hidden networks | done when closed: test guest |
| #15 review finding in the radio switches: each interface follows its own | done when closed: build and test guest |
| #21 the stored-network file: documented, written by hand, joined at boot (guest checks `network-file`, `network-file-after-restart`) | done when closed: build, test guest, skboot1 |
| #2 packaging for Lite and stormdesk | in progress, steps below |
| #24 the Surface Go: scan, WPA2, WPA3, DHCP, restart | after #2 and stormkernel-wifi#44; needs hands on the machine |
| #3 Wi-Fi settings page, airplane mode (guest checks `settings-page`, `airplane-mode`) | built, and passed in the test guest (sc-build-28891d9a2f); the window of Settings waits for stormsettings#1 |
| #4 top-bar Wi-Fi icon | waits for stormdesk#149: the applet slot has no host, menu, text field or way to a socket |
| #20 a firewall zone for a stored network | open |
| #22 what the test guest cannot do | in part: it can lose frames (#17, #23) |

Steps of #2:

- [x] `--wait-for-card`: no socket and no work until there is a Wi-Fi card (`src/card.rs`)
- [x] who may do what: root and `wheel` all, a person signed in at the screen only what is theirs (`src/access.rs`, docs/api.md)
- [x] the radio switch as it was left, once after each boot (`src/radio.rs`)
- [x] the package: static programs on stormrt, the unit for rustysd (`deploy/build-rpm.sh`)
- [x] the test guest runs the programs of the package, and the unit with rustysd (guest check `service`)
- [ ] build, test guest, skboot1; then the tag that stormcos-lite pins
- [x] the issue on stormcos-lite (stormcos-lite#103): the package in its desktop image, and its `network-watch` keeps off Wi-Fi interfaces
- [ ] an upload token of our own for forge's `appstream`: asked of the master on 2026-12-30; `deploy/publish-rpm.sh` uses it

Gaps left out of #1: #5 (WPA3 on full-MAC drivers), #6 (802.11r), #7 (Enhanced Open). Open beside it: #9 (RUSTSEC-2026-0387, p256 0.14), #10 (Transition Disable KDE), #18 (old names of an access point).
