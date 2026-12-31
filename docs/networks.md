# A stored network as a file

`stormwifid` keeps each network in a file of its own in `/var/lib/stormwifi` (or the
directory of `--store`). A network can also be given by writing such a file: the daemon
joins it when it starts, without `stormwifi connect` and without a user interface.

```json
{"ssid": "home", "password": "insert_password"}
```

Save that as `/var/lib/stormwifi/home.json`, start the daemon again, and look:

```sh
stormwifi status
```

## Fields

One JSON object. Only the name is always needed.

| Field | Without it | |
|---|---|---|
| `ssid` | | the name of the network, 1 to 32 bytes, with capital and small letters as they are |
| `ssid_hex` | | the same as bytes in hexadecimal, for a name that is not text. One of the two is enough; if both are there they have to be the same name |
| `password` | an open network, or one with Enhanced Open | the password, in quotes also if it is a number. For WPA2 8 to 63 characters, or the key itself as 64 hexadecimal digits |
| `security` | `wpa2-wpa3` with a password, `open` without | `open`, `enhanced-open`, `wpa2`, `wpa3` or `wpa2-wpa3`. `open` joins by Enhanced Open where that is there, and `enhanced-open` joins by nothing else. With `wpa3` the network is never joined by WPA2. `wpa2` and `wpa2-wpa3` join by WPA2 or WPA3, whichever is there |
| `hidden` | `false` | `true` for a network that does not send its name |
| `autoconnect` | `true` | `false`: it is joined only when a person asks |
| `priority` | `0` | a whole number. Of the networks in reach the one with the highest is joined |
| `owner` | the machine's | the number of the user who added it, who may change and forget it ([api.md](api.md#who-may-do-what)) |
| `last_used` | `0` | the daemon writes it. Of those with the same priority, the one used last is joined |

A network with a password is never joined where it is open or has Enhanced Open.

A file with an unknown field or an unusable value is not used and is left as it is. The
daemon says so when it starts, with the name of the file and never with the password.

## The file

- **Name:** any that ends in `.json`. The daemon names its own files by the bytes of the
  SSID in hexadecimal, `686f6d65.json` for `home`.
- **Owner and mode:** root, `0600`, in a directory with `0700`. The daemon sets this
  when it starts, whatever they were.
- **After a join** the daemon writes the file again, under the same name, with all fields:
  the security that it found, and `last_used`. `open` and `wpa3` stay as they are.
- `stormwifi forget` removes it.
- If two files are for the same network, the one that was changed last counts. The other is
  removed with the next change of the network or with `forget`.

The files are read when the daemon starts. Stop it before you change one: it writes what
it knows over a file that was changed in the meantime. While it runs, use
`stormwifi connect` and `stormwifi set`.

## In an image

Put the file into `/var/lib/stormwifi` of the image. If the system keeps `/var/lib` on a
partition of its own, it has to be on that partition. The daemon has to be able to write
there: without that it joins the network, but remembers nothing and cannot forget it.

The test guest is such an image: `test/guest/networks` has its two files, and
[testing.md](testing.md) says what is looked at.
