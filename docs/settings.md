# The Wi-Fi page of Settings

A page of the Settings app ([stormsettings](https://github.com/glennswest/stormsettings)), in
`settings/`. The package puts it at `/usr/share/stormsettings/pages/wifi`, where Settings finds
it. `stormsettings wifi` opens it. It is a client of the socket ([api.md](api.md)) with the
rights of the person who uses it, and keeps nothing itself.

| Element | |
|---|---|
| the line at the top | the connection, or what went wrong last, or why something was refused |
| Wi-Fi | switches the Wi-Fi radios. It cannot be used while the machine's own switch has them off |
| Airplane mode | switches radios of every kind off, Bluetooth too, or on again |
| Connection | the network with Disconnect, and address, gateway, DNS, IPv6, speed, signal, channel, security and the card's address |
| Networks | what is in reach, the strongest first. A click joins; a new network with a password asks for it, and so does one whose password was wrong. Kinds that cannot be joined are grey |
| Hidden network | asks for the name and the password |
| Known networks | a click opens: join by itself, a new password, Forget |

- The page is hidden while the socket is not there: no Wi-Fi card has come, or the service does
  not run.
- While it is shown it scans when it opens, and every 30 seconds.
- A password that is typed is held until the dialog closes, and is never sent back to Settings.
- Of several Wi-Fi interfaces it shows the first.

Its tests play the service and use each element (`settings/src/tests.rs`). The test guest runs the
program of the package against the real daemon (guest check `settings-page`). It has not been
seen in the window of Settings yet, as that app is not finished (stormsettings#1).
