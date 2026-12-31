# The socket

`stormwifid` listens on the Unix stream socket `/run/stormwifi/stormwifi.sock`. Each line
is one JSON object, in both directions. A line has at most 64 KiB. The types are in
`src/api.rs`, and a Rust program can use `stormwifi::client::Client`.

**If the socket is not there,** the machine has no Wi-Fi card, or the daemon does not run. The
service waits for a card and makes the socket when one comes, so look for it again from time to
time. If the card goes, the socket stays and `state` is `no_card`.

## Who may do what

The service of the package runs with `--administrators wheel`. Everyone can open the socket
then, and the kernel says who is asking:

| Who | May |
|---|---|
| root, the group `wheel` | everything |
| a person who is signed in at the screen | `status`, `networks`, `scan`, `known`, `subscribe`, `disconnect`, `radio`, `airplane`; `connect` to a stored network by its name alone, and to a new one with all fields; `forget` and `change` for networks that they added |
| everyone else | nothing |

- What is not allowed gets the error `not_allowed`, with a sentence for the person. It is
  looked up with each request.
- `owner` in `known` is the number of the user who added the network. Without it the network is
  the machine's: root added it, or it came as a file. A program shows "forget" and "change the
  password" to a person whose number that is, and to administrators.
- To give another password to a network that is not theirs, a person needs an administrator:
  `connect` with `password`, `hidden`, `autoconnect` or `priority` would change what is stored.
- Signed in is who has a directory of their own at `/run/user/NUMBER`. stormdesk's login makes
  it, and removes it after the last session.
- No answer has a password in it, for nobody.

Without `--administrators`, who may open the socket may do everything on it: root, and the
group of `--socket-group`. One user besides root has at most 16 connections.

## Requests

```json
{"id": 1, "method": "connect", "ssid": "home", "password": "insert_password"}
```

`id` is a number of the client's choice, which comes back in the answer. `interface` picks
a Wi-Fi interface; without it the first one is meant.

A network is named by `ssid`, or by `ssid_hex`: a name is 1 to 32 bytes and need not be
text. What the daemon sends has both.

| Method | Fields | Answer | |
|---|---|---|---|
| `status` | | `status` | the connection |
| `networks` | | `networks` | what the last scan found |
| `scan` | | `done` | scans now; the event `networks` comes when it is done |
| `connect` | the name; `password`, `hidden`, `autoconnect`, `priority` | `done` | joins the network; events `status` tell how it goes. A stored network needs only its name. It is stored once it has been joined |
| `disconnect` | | `done` | leaves, and joins nothing by itself until the next `connect`, switch or start |
| `known` | | `known` | the stored networks, without their passwords |
| `forget` | the name | `done` | removes a stored network and leaves it |
| `change` | the name; `password`, `autoconnect`, `priority` | `done` | changes a stored network |
| `radio` | `on` | `done` | switches all Wi-Fi radios, and stores it for the next boot; also if an interface is named. `blocked` if the machine's own switch still holds that interface off, or without a name all of them |
| `airplane` | `on` | `done` | switches radios of every kind off, Bluetooth and the like too, or all on again; stored like `radio` |
| `subscribe` | | `done` | from now on this connection gets the events |

## Answers

```json
{"id": 1, "answer": {"type": "done"}}
{"id": 1, "error": {"code": "not_found", "message": "the network is not stored"}}
```

`status`:

| Field | |
|---|---|
| `state` | `no_card`, `blocked`, `disconnected`, `searching`, `authenticating`, `associating`, `handshake`, `getting_address`, `connected` |
| `blocked` | what holds the radio of `interface` off: `soft`: a program, `hard`: the machine's own switch. Without an interface it is about all Wi-Fi switches together, and is set only if every one is off |
| `airplane` | airplane mode was asked for, and every radio is still off |
| `autoconnect` | false after `disconnect` |
| `scanning` | a scan is going on |
| `interfaces`, `interface`, `mac` | all Wi-Fi interfaces, the one this is about, and its address |
| `network`, `security`, `bssid` | the network in use or being joined |
| `signal_dbm`, `quality` | the signal, and the same as 0 to 100 |
| `frequency_mhz`, `channel`, `band`, `rate_kbps` | |
| `address`, `gateway`, `dns`, `ipv6` | the addresses with the length of their prefix |
| `error` | what went wrong last: `code`, `message`, and `network` if it is about one |

`networks` has `age_ms`, `hidden` (how many access points do not say their name) and
`networks`, the strongest first. Each has its name, `security`, `supported` (it can be
joined), `known`, `connected`, `access_points`, and of the strongest one `bssid`,
`signal_dbm`, `quality`, `frequency_mhz`, `channel` and `band`.

`known` has the list `known`: the name, `security`, `hidden`, `autoconnect`, `priority`,
`connected` and `owner` of each.

`security` is one of `open`, `wpa2`, `wpa3`, `wpa2-wpa3`, `legacy`, `enhanced-open`,
`enterprise`, `other`.

An Enhanced Open network in transition mode is there twice, open and encrypted. The list has
it once, as `enhanced-open`, with the name of the open half. With a card that cannot do
Enhanced Open it is `open`.

## Errors

`code` is for programs and `message` for people.

| Code | |
|---|---|
| `bad_request` | the request is not known or has unusable values |
| `no_card`, `blocked` | there is no such interface; Wi-Fi is switched off |
| `not_found` | not in reach, or not stored |
| `needs_password`, `invalid_password`, `wrong_password` | |
| `security` | the network is of a kind that is not joined, or no longer the kind it was |
| `card` | the card cannot do what the network wants |
| `rejected`, `timeout`, `link_lost` | the access point refused, did not answer, or is gone |
| `no_address` | joined, but DHCP gave no address |
| `system` | the kernel or the disk refused |
| `not_allowed` | this user may not do that |

What goes wrong while joining comes in the `error` of `status`, as the answer to `connect`
is given before.

## Events

After `subscribe`: `status`, `networks` and `known`, each whole, with the fields above.

```json
{"event": "status", "state": "connected", "network": {"ssid": "home", "ssid_hex": "686f6d65"}, "…": "…"}
```

A client that leaves more than 1 MiB unread is disconnected.
