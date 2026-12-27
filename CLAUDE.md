# stormwifi

Follow the shared session rules installed above this checkout.

The Wi-Fi supplicant and connection service of StormCOS Lite and stormdesk: Rust only,
no C. Clean-room from IEEE 802.11 and the kernel's nl80211 UAPI: never read or copy
wpa_supplicant or iwd code. hostapd is used as a binary, in tests only, as the access point.

## Work plan

| Issue | State |
|---|---|
| #1 the daemon, the supplicant, known networks, the API and the CLI | in progress: source first, then one build and one test round |
| #2 packaging for Lite and stormdesk | after #1 |

Steps of #1:

- [ ] nl80211 over generic netlink: interfaces, scan, connect, disconnect, keys, events; rfkill
- [ ] WPA2-Personal: 4-way and group handshake, rekey; WPA3-Personal: SAE, PMF; open; hidden SSIDs
- [ ] known networks in /var/lib/stormwifi, auto-connect, forget
- [ ] DHCP hand-off; address, gateway and DNS in the status
- [ ] the Unix socket API and the `stormwifi` CLI
- [ ] tests: units, then a QEMU guest with mac80211_hwsim, then the same image on a pve test machine
- [ ] the Surface Go: needs its Wi-Fi driver and the owner's hands
