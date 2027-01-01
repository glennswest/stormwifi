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
| #2 packaging for Lite and stormdesk (guest checks `service-without-a-card`, `service`) | done when closed: build, test guest, skboot1; tag v0.1.0, which stormcos-lite#103 takes |
| #27 upload to forge's `appstream` | done when closed: `deploy/publish-rpm.sh` ran, and the channel serves the package. Run it after each build that passed |
| #24 the Surface Go: scan, WPA2, WPA3, DHCP, restart | after stormkernel-wifi#44; needs hands on the machine |
| #3 Wi-Fi settings page, airplane mode (guest checks `settings-page`, `settings-window`, `airplane-mode`) | done when closed: page API 0.2, own icons, used in the window of Settings; build, test guest, skboot1 |
| #4 top-bar Wi-Fi icon | waits for stormdesk#149: the applet slot has no host, menu, text field or way to a socket |
| #5 WPA3 on full-MAC drivers (unit tests with a played kernel) | built, and passed in the test guest and on skboot1 (sc-build-013800f4a3); the proof needs a card with such a driver (stormkernel-wifi#65) |
| #28 `--wait-for-card` on StormKernel | done when closed: build and test guest, skboot1; tag v0.2.0 for stormcos-lite#103 |
| #6 fast transition, 802.11r (guest checks `fast-transition`, `fast-transition-refused`) | done when closed: build, test guest, skboot1 |
| #7 Enhanced Open, OWE (guest checks `enhanced-open`, `enhanced-open-transition`) | done when closed: build, test guest, skboot1 |
| #9 RUSTSEC-2026-0387: `p256` 0.14 and `crypto-bigint` 0.7.12 | done when closed: build, test guest, skboot1 |
| #20 a firewall zone for a stored network | open |
| #22 what the test guest cannot do | in part: it can lose frames (#17, #23) |

Open beside them: #10 (Transition Disable KDE), #18 (old names of an access point).
