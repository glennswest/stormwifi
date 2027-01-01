# Tests

`deploy/check.sh` runs the format, the unit tests, Clippy and the sweep for stubs. The
cryptography is tested with the vectors of IEEE 802.11 Annex J and the RFCs, and the
handshakes against the other side written in the tests.

`deploy/test-guest.sh` does the same, makes the package with `deploy/build-rpm.sh`, which runs the
unit tests again on stormrt, and then makes the test guest, a UEFI disk with

- a Linux kernel of Fedora and its `mac80211_hwsim`, four simulated radios,
- `hostapd` on three of them, each in a network namespace of its own with a bridge, a DHCP
  server and an echo server behind it (`test/guest`). On a wire between the bridges they ask
  each other for the keys of a fast transition, and nothing else passes there. The
  wire is in a namespace of its own, so no traffic of the checks can go around the radio,
- `stormwifid`, `stormwifi` and the unit out of the package, on the fourth,
- rustysd, Lite's service manager,
- StormCOS Lite's `dhcp`.

It boots the disk in QEMU. The first program, `test/guest`, prints a JSON line for each
check. It restarts the machine twice:

1. The disk is made with two networks as files in `/var/lib/stormwifi`, one with no more than
   a name and a password (`test/guest/networks`, [networks.md](networks.md)). The first boot
   has only these. It begins without a card: `service-without-a-card` has rustysd start the
   unit and expects no socket. Then the radios come, and `service` expects the first network
   joined; then it asks as four users what each may do ([api.md](api.md#who-may-do-what)), and
   restarts and stops the service. `network-file` expects that they are joined without a request, with an
   address and traffic, and the first one again after its access point was gone.
2. The radios were left off, and `network-file-after-restart` expects that they are off again.
   Switched on, it expects the same as before, and that `forget` removes the files.
   Then come all other checks.
3. The third boot has to join by itself with what the second one stored.

The last line is `STORMWIFI-GUEST: PASS` or `FAIL`.

```sh
SC_BUILD_OUT=tmp/guest-out.tar.zst SC_BUILD_OUT_TO=tmp/guest-out.tar.zst \
    sc-build --wait deploy/test-guest.sh
tar -C tmp -xf tmp/guest-out.tar.zst
stormcentral testhost boot --image tmp/guest-out/stormwifi-guest.raw --timeout 1500 \
    --expect "STORMWIFI-GUEST: PASS" --fail "STORMWIFI-GUEST: FAIL" skboot1
```

The second command boots the same disk on a pve test machine.

Each kind of network is looked at from both sides after the join: the address, the gateway, the name server, the key
management that hostapd saw, bytes there and back (the pairwise key), and a broadcast of the
access point (the group key). That is also so for the 64-digit PSK and for hidden networks,
asked for or joined by themselves. For these two the guest then puts a wrong group key into
the kernel and expects that the broadcast is no longer heard, so the check is known to fail
when the key is wrong.

In `lost-fourth-message` the guest is itself the air between the radios
(`test/guest/src/air.rs`, over the netlink interface of `mac80211_hwsim`): it gets each frame
and passes it on or loses it. It loses the fourth message of the first handshake, then sends
the same message as an ordinary packet, which the kernel encrypts, and passes that on. The
access point must ask again, which shows that it could not read it. It then loses one more
answer of the daemon and lets the next one through, and the join must succeed in the same
association. That is done for WPA2 and for WPA3. In between, the daemon hears a first message
as of an access point that starts over, and must answer it unencrypted. hostapd does not
start over, so the rest of that handshake is in the unit tests only.

`lost-rekey-message` loses the fourth message of a handshake for a new pairwise key, and then
only its acknowledgement, for WPA2 and for WPA3. The connection must go on in the same
association. Last, the guest loses the message but reports it as acknowledged. The daemon
then takes the new key too early, and the access point must end the connection: so the check
is known to see the loss.

`fast-transition` moves the daemon from one access point to the other and back, with FT-PSK
and with FT-SAE in both ways to the password element. hostapd writes a line for each whole
4-way handshake, and there must be none for a transition. Traffic and a new group key must
come through after each. In `fast-transition-refused` the second access point cannot get the
key, and the daemon must join it in full: once because the two do not know each other, so it
refuses, and once because the first does not answer it, so it is silent for too long.

`enhanced-open` joins a network with OWE alone, and expects that it is not joined when it is
open the next time. `enhanced-open-transition` has a network that was stored as open, then two
access points with both halves. The daemon must be at the encrypted half each time: by itself,
as a new network, after a move to the other access point, and after a start. With the open half
alone it must not join.

`airplane-mode` has a Bluetooth controller as well, which the kernel's `hci_vhci` simulates. Its
switch must stay on when Wi-Fi alone goes off, and go off and on with airplane mode.

`settings-window` uses the Wi-Fi page in the window of the Settings app: a wrong and a right
password, the details, a known network, a hidden one, both switches, and forgetting. The app is
built from the commit that `settings/Cargo.toml` names, with `test/window/wifi_window.rs` put into
it, because its window can be tested only from inside. It finds the page as installed, and clicks
and types at the window, which is drawn without a screen: Wayland and the desktop are not in it.
The pictures it takes come out of the build in `guest-out/pictures`. The switches are those of
every radio in the machine, so the guest starts the hidden network's access point again after each.

The radios are simulated: neither says anything about a real card, its driver or its firmware.
