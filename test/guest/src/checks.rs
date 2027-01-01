//! The checks themselves, one after the other on the same radios.

use crate::access_point::AccessPoint;
use crate::air::{Air, Fate};
use crate::serve::{bound, BROADCAST_PORT, ECHO_PORT, GATEWAY, STATION};
use crate::{wire, Context, Result};
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use stormwifi::api::{Answer, ErrorCode, KnownNetwork, Networks, Request, State, Status, SOCKET};
use stormwifi::client::Client;
use stormwifi::ie::{Security, CIPHER_CCMP_128};
use stormwifi::nl80211::Wifi;
use stormwifi::Mac;

const STORE: &str = "/var/lib/stormwifi";
const PASSWORD: &str = "insert_password";
const OTHER: &str = "other_password";
const WPA2: &str = "wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=insert_password";
const WPA3: &str =
    "wpa=2\nwpa_key_mgmt=SAE\nrsn_pairwise=CCMP\nsae_password=insert_password\nieee80211w=2";
const AKM_PSK: &str = "00-0f-ac-2";
/// The same for a fast transition. `domain` gives the lines that go with them.
const FT_PSK: &str =
    "wpa=2\nwpa_key_mgmt=FT-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=insert_password\nieee80211w=1";
const FT_SAE: &str =
    "wpa=2\nwpa_key_mgmt=FT-SAE\nrsn_pairwise=CCMP\nsae_password=insert_password\nieee80211w=2";
const AKM_FT_PSK: &str = "00-0f-ac-4";
const AKM_FT_SAE: &str = "00-0f-ac-9";
/// Enhanced Open.
const OWE: &str = "wpa=2\nwpa_key_mgmt=OWE\nrsn_pairwise=CCMP\nieee80211w=2";
const AKM_OWE: &str = "00-0f-ac-18";
const AKM_PSK_SHA256: &str = "00-0f-ac-6";
const AKM_SAE: &str = "00-0f-ac-8";

type Check = fn(&mut Lab) -> Result<()>;

struct Lab {
    wifi: Wifi,
    /// The interface of the daemon.
    station: u32,
    phy: u32,
    /// The addresses of all radios, the daemon's first.
    radios: Vec<Mac>,
    points: Vec<AccessPoint>,
    daemon: Option<Child>,
    counts: [u32; 3],
    /// The last check did.
    failed: bool,
}

fn daemon(options: &[&str]) -> Result<Child> {
    Command::new("/bin/stormwifid")
        .args(["--interface", "wlan0"])
        .args(options)
        .spawn()
        .at("stormwifid")
}

fn ask(request: Request) -> Result<Answer> {
    let mut client = Client::open(Path::new(SOCKET), None).at(SOCKET)?;
    client
        .ask(request)
        .at("the daemon")?
        .map_err(|failure| failure.message)
}

fn status() -> Result<Status> {
    match ask(Request::Status)? {
        Answer::Status(status) => Ok(*status),
        other => Err(format!("{other:?}")),
    }
}

fn known() -> Result<Vec<KnownNetwork>> {
    match ask(Request::Known)? {
        Answer::Known { known } => Ok(known),
        other => Err(format!("{other:?}")),
    }
}

/// Wait until the status is as it should be.
fn until(what: &str, seconds: u64, right: impl Fn(&Status) -> bool) -> Result<Status> {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        let status = status()?;
        if right(&status) {
            return Ok(status);
        }
        if Instant::now() > end {
            return Err(format!("{what} did not come in {seconds} s: {status:?}"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn is_on(status: &Status, ssid: &str) -> bool {
    status.state == State::Connected
        && status
            .network
            .as_ref()
            .is_some_and(|name| name.ssid == ssid)
}

fn at(status: &Status, point: &AccessPoint) -> bool {
    status.state == State::Connected && status.bssid.as_ref() == Some(&point.bssid)
}

/// The command line: its standard output, or what it said was wrong.
fn cli(words: &[&str], input: &str) -> Result<String> {
    cli_of(0, words, input)
}

/// The same, asked by this user.
fn cli_of(user: u32, words: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new("/bin/stormwifi")
        .uid(user)
        .gid(user)
        .args(words)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .at("stormwifi")?;
    // A command that does not read it is no fault.
    let _ = child
        .stdin
        .take()
        .expect("a pipe")
        .write_all(format!("{input}\n").as_bytes());
    let output = child.wait_with_output().at("stormwifi")?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    if output.status.success() {
        Ok(text(&output.stdout))
    } else {
        Err(text(&output.stderr))
    }
}

fn join(ssid: &str, password: &str) -> Result<String> {
    cli(&["connect", ssid, "--password-stdin"], password)
}

/// Send bytes through the access point and back, and hear its broadcast: the one goes with
/// the pairwise key, the other with the group key.
fn traffic(point: &AccessPoint) -> Result<()> {
    echo(point)?;
    broadcast(point)
}

fn echo(point: &AccessPoint) -> Result<()> {
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from((GATEWAY, ECHO_PORT)),
        Duration::from_secs(20),
    )
    .at("the echo")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .at("a timeout")?;
    let mut greeting = vec![0; point.interface.len() + 1];
    stream.read_exact(&mut greeting).at("the echo")?;
    if greeting != format!("{}\n", point.interface).as_bytes() {
        return Err(format!(
            "the echo is of {}",
            String::from_utf8_lossy(&greeting)
        ));
    }
    for round in 0..64u8 {
        let sent: Vec<u8> = (0..1024u16).map(|at| (at as u8) ^ round).collect();
        let mut heard = vec![0; sent.len()];
        stream.write_all(&sent).at("the echo")?;
        stream.read_exact(&mut heard).at("the echo")?;
        if heard != sent {
            return Err("the echo changed the bytes".into());
        }
    }
    Ok(())
}

/// The access point says its name once a second.
fn broadcast(point: &AccessPoint) -> Result<()> {
    let voice = bound("wlan0", BROADCAST_PORT)?;
    voice
        .set_read_timeout(Some(Duration::from_secs(5)))
        .at("a timeout")?;
    let mut buffer = [0; 64];
    let (count, _) = voice
        .recv_from(&mut buffer)
        .at("no broadcast of the access point")?;
    if &buffer[..count] == point.interface.as_bytes() {
        Ok(())
    } else {
        Err("a broadcast of another access point".into())
    }
}

fn expect_failure(result: Result<String>, words: &str) -> Result<()> {
    match result {
        Err(error) if error.contains(words) => Ok(()),
        other => Err(format!("expected \"{words}\", not {other:?}")),
    }
}

fn ensure(right: bool, what: impl FnOnce() -> String) -> Result<()> {
    if right {
        Ok(())
    } else {
        Err(what())
    }
}

impl Lab {
    fn new() -> Result<Self> {
        let mut wifi = Wifi::open().at("nl80211")?;
        let mut interfaces = wifi.interfaces().at("the interfaces")?;
        interfaces.sort_by(|one, other| one.name.cmp(&other.name));
        ensure(
            interfaces.len() == 4 && interfaces[0].name == "wlan0",
            || format!("not wlan0 to wlan3: {interfaces:?}"),
        )?;
        let points = interfaces[1..]
            .iter()
            .map(|interface| AccessPoint::new(&mut wifi, interface))
            .collect::<Result<Vec<AccessPoint>>>()?;
        let names: Vec<&str> = points
            .iter()
            .map(|point| point.interface.as_str())
            .collect();
        wire::relay(&names)?;
        Ok(Self {
            station: interfaces[0].index,
            phy: interfaces[0].wiphy,
            radios: interfaces.iter().map(|interface| interface.mac).collect(),
            wifi,
            points,
            daemon: None,
            counts: [0; 3],
            failed: false,
        })
    }

    fn start_daemon(&mut self, options: &[&str]) -> Result<()> {
        self.stop_daemon()?;
        self.daemon = Some(daemon(options)?);
        let end = Instant::now() + Duration::from_secs(10);
        while Client::open(Path::new(SOCKET), None).is_err() {
            ensure(Instant::now() < end, || "the daemon does not listen".into())?;
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    fn stop_daemon(&mut self) -> Result<()> {
        let Some(mut daemon) = self.daemon.take() else {
            return Ok(());
        };
        // SAFETY: a signal to a child that has not been waited for.
        unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) };
        let status = daemon.wait().at("stormwifid")?;
        ensure(status.success() && !Path::new(SOCKET).exists(), || {
            format!("the daemon ended with {status}")
        })
    }

    fn check(&mut self, name: &str, check: Check) {
        let start = Instant::now();
        let result = check(self);
        let (at, word) = if result.is_ok() {
            (0, "pass")
        } else {
            (1, "fail")
        };
        self.counts[at] += 1;
        self.failed = result.is_err();
        if result.is_err() {
            for point in &self.points {
                println!("--- hostapd on {}\n{}", point.interface, point.log());
            }
        }
        let detail = result.err().unwrap_or_default();
        println!(
            "{}",
            json!({"test": name, "status": word, "ms": start.elapsed().as_millis() as u64, "detail": detail})
        );
        // The next one begins with nothing.
        for point in &mut self.points {
            point.stop();
            let _ = point.strength(-40);
        }
    }

    fn end(&mut self) -> bool {
        let [pass, fail, skip] = self.counts;
        println!(
            "{}",
            json!({"summary": {"pass": pass, "fail": fail, "skip": skip}})
        );
        fail == 0
    }

    /// Join a network that is alone in the air, and look at it from both sides.
    fn join_one(&mut self, ssid: &str, lines: &str, akm: Option<&str>) -> Result<()> {
        self.points[0].start(ssid, lines)?;
        if akm.is_some() {
            join(ssid, PASSWORD)?
        } else {
            cli(&["connect", ssid], "")?
        };
        self.joined(ssid, akm)
    }

    /// Look at the connection to the first access point from both sides.
    fn joined(&self, ssid: &str, akm: Option<&str>) -> Result<()> {
        let status = status()?;
        ensure(is_on(&status, ssid), || format!("{status:?}"))?;
        ensure(
            status.address == Some(format!("{STATION}/24"))
                && status.gateway == Some(GATEWAY.to_string()),
            || format!("{status:?}"),
        )?;
        ensure(status.dns == [GATEWAY.to_string()], || {
            format!("{:?}", status.dns)
        })?;
        if let Some(akm) = akm {
            self.points[0].expect_station(akm)?;
        }
        traffic(&self.points[0])
    }

    /// With a wrong group key in the kernel the broadcast is not heard, and all else goes
    /// on: so a broadcast that is heard says that the daemon installed the right one. The
    /// connection is of no use after this.
    fn needs_the_group_key(&mut self) -> Result<()> {
        // hostapd has its group key at one of these.
        for index in [1, 2] {
            self.wifi
                .install_key(
                    self.station,
                    None,
                    index,
                    CIPHER_CCMP_128,
                    &[0x5a; 16],
                    Some(&[0; 6]),
                )
                .at("a wrong group key")?;
        }
        expect_failure(
            broadcast(&self.points[0]).map(|()| "a broadcast".into()),
            "no broadcast of the access point",
        )?;
        echo(&self.points[0])
    }
}

fn forget_all() -> Result<()> {
    for network in known()? {
        ask(Request::Forget(network.name))?;
    }
    Ok(())
}

// --- The checks -----------------------------------------------------------------------

fn scan(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("lab-wpa2", WPA2)?;
    lab.points[1].start("lab-wpa3", &format!("{WPA3}\nchannel=6"))?;
    lab.points[2].start("lab-open", "channel=11")?;
    // The daemon's own first scan may have begun before they were there.
    until("the end of the first scan", 20, |status| !status.scanning)?;
    let text = cli(&["--json", "list"], "")?;
    let networks: Networks = serde_json::from_str(&text).at(&text)?;
    let mut found: Vec<_> = networks
        .networks
        .iter()
        .map(|network| {
            (
                network.name.ssid.as_str(),
                network.security,
                network.channel,
                network.signal_dbm,
            )
        })
        .collect();
    found.sort_by_key(|network| network.2);
    let expected = [
        ("lab-wpa2", Security::Wpa2, 1, -40),
        ("lab-wpa3", Security::Wpa3, 6, -40),
        ("lab-open", Security::Open, 11, -40),
    ];
    ensure(found == expected, || format!("{found:?}"))?;
    println!("{}", cli(&["list", "--no-scan"], "")?);
    println!("{}", cli(&["status"], "")?);
    expect_failure(cli(&["connect", "lab-wpa2"], ""), "needs a password")?;
    expect_failure(cli(&["connect", "no-such"], ""), "not in reach")?;
    expect_failure(join("lab-wpa2", "short"), "8 to 63")?;
    expect_failure(cli(&["forget", "lab-open"], ""), "not stored")
}

fn wrong_password(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("lab-wpa2", WPA2)?;
    lab.points[1].start("lab-wpa3", &format!("{WPA3}\nsae_pwe=2"))?;
    for ssid in ["lab-wpa2", "lab-wpa3"] {
        expect_failure(join(ssid, OTHER), "password is wrong")?;
        let status = status()?;
        let error = status.error.as_ref().map(|error| error.code);
        ensure(
            status.state != State::Connected && error == Some(ErrorCode::WrongPassword),
            || format!("{status:?}"),
        )?;
    }
    ensure(known()?.is_empty(), || "a wrong password is stored".into())?;
    // And then the right one, at once.
    for ssid in ["lab-wpa2", "lab-wpa3"] {
        join(ssid, PASSWORD)?;
    }
    forget_all()
}

fn open(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-open", "", None)?;
    forget_all()?;
    let status = status()?;
    ensure(
        status.state == State::Disconnected && status.address.is_none(),
        || format!("{status:?}"),
    )
}

fn connect_open(ssid: &str) -> Result<String> {
    cli(&["connect", ssid], "")
}

fn enhanced_open(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("lab-owe", OWE)?;
    connect_open("lab-owe")?;
    lab.joined("lab-owe", Some(AKM_OWE))?;
    let (status, stored) = (status()?.security, known()?[0].security);
    ensure(
        status == Some(Security::EnhancedOpen) && stored == Security::EnhancedOpen,
        || format!("it is {status:?}, and stored as {stored}"),
    )?;
    println!("{}", cli(&["status"], "")?);
    lab.needs_the_group_key()?;
    // Without encryption it is not the network that was stored.
    lab.points[0].start("lab-owe", "")?;
    expect_failure(connect_open("lab-owe"), "not what was stored")?;
    forget_all()
}

/// The configuration of a network that is there encrypted, without its name, and open.
fn both_halves(point: &AccessPoint, secret: &str, open: &str) -> Result<String> {
    let own = &point.bssid;
    let other = own
        .strip_suffix("00")
        .map(|start| format!("{start}01"))
        .ok_or_else(|| format!("{own} is no address for two"))?;
    Ok(format!(
        "{OWE}\nignore_broadcast_ssid=1\nowe_transition_bssid={other}\nowe_transition_ssid=\"{open}\"\n\
         bss={}_open\nbssid={other}\nbridge=br0\nctrl_interface=/run/hostapd\nssid={open}\n\
         owe_transition_bssid={own}\nowe_transition_ssid=\"{secret}\"",
        point.interface
    ))
}

fn enhanced_open_transition(lab: &mut Lab) -> Result<()> {
    // It was an open network when it was stored.
    lab.points[0].start("lab-cafe", "")?;
    connect_open("lab-cafe")?;
    for (at_number, channel) in [(0, 1), (1, 6)] {
        let secret = format!("owe-{at_number}");
        let halves = both_halves(&lab.points[at_number], &secret, "lab-cafe")?;
        // The channel is one for both, and goes before the second.
        lab.points[at_number].start(&secret, &format!("channel={channel}\n{halves}"))?;
        if at_number == 0 {
            let point = &lab.points[0];
            // The open network was at the same address.
            until("the encrypted half", 60, |status| {
                at(status, point) && status.security == Some(Security::EnhancedOpen)
            })?;
            lab.joined("lab-cafe", Some(AKM_OWE))?;
            ensure(known()?[0].security == Security::Open, || {
                "it is no longer stored as open".into()
            })?;
            // And as a new one, by the name that a person sees.
            forget_all()?;
            let text = cli(&["--json", "list"], "")?;
            let networks: Networks = serde_json::from_str(&text).at(&text)?;
            let [cafe] = &networks.networks[..] else {
                return Err(text);
            };
            let right = cafe.name.ssid == "lab-cafe"
                && cafe.security == Security::EnhancedOpen
                && cafe.supported
                && cafe.access_points == 1
                && networks.hidden == 0;
            ensure(right, || text.clone())?;
            connect_open("lab-cafe")?;
            ensure(at(&status()?, point), || "it is at the open half".into())?;
            lab.joined("lab-cafe", Some(AKM_OWE))?;
            ensure(known()?[0].security == Security::EnhancedOpen, || {
                "it is not stored as encrypted".into()
            })?;
        }
    }
    // To another access point, whose encrypted half has another name.
    lab.points[0].strength(-80)?;
    let point = &lab.points[1];
    until("the stronger access point", 60, |status| at(status, point))?;
    point.expect_station(AKM_OWE)?;
    traffic(point)?;
    // By itself after a start.
    lab.start_daemon(&[])?;
    let point = &lab.points[1];
    until("the stored network", 30, |status| at(status, point))?;
    traffic(point)?;
    // The open half alone is not joined, by a person's request neither.
    lab.points[1].stop();
    lab.points[0].strength(-40)?;
    forget_all()?;
    lab.points[0].start(
        "lab-cafe",
        "owe_transition_bssid=02:00:00:00:77:00\nowe_transition_ssid=\"nobody\"",
    )?;
    expect_failure(connect_open("lab-cafe"), "encrypted half")?;
    ensure(known()?.is_empty(), || "it is stored".into())
}

fn wpa2(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-wpa2", WPA2, Some(AKM_PSK))?;
    let file = "/var/lib/stormwifi/6c61622d77706132.json";
    let mode = fs::metadata(file).at(file)?.permissions().mode() & 0o777;
    ensure(mode == 0o600, || format!("{file} has mode {mode:o}"))?;
    let resolver = fs::read_to_string("/etc/resolv.conf").at("/etc/resolv.conf")?;
    ensure(resolver.contains("nameserver 10.77.0.1"), || resolver)?;
    println!("{}", cli(&["status"], "")?);
    println!("{}", cli(&["known"], "")?);
    cli(&["forget", "lab-wpa2"], "")?;
    ensure(
        !Path::new(file).exists() && status()?.state == State::Disconnected,
        || "it is not forgotten".into(),
    )
}

fn wpa2_hexadecimal(lab: &mut Lab) -> Result<()> {
    // The PSK itself: of `password` and `IEEE`, from Annex J.4.2 of the standard.
    let psk = stormwifi::hex(&stormwifi::crypto::psk("password", b"IEEE"));
    lab.points[0].start(
        "IEEE",
        "wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=password",
    )?;
    join("IEEE", &psk)?;
    lab.joined("IEEE", Some(AKM_PSK))?;
    lab.needs_the_group_key()?;
    forget_all()
}

fn wpa2_sha256(lab: &mut Lab) -> Result<()> {
    let lines = WPA2.replace("WPA-PSK", "WPA-PSK-SHA256") + "\nieee80211w=2";
    lab.join_one("lab-sha256", &lines, Some(AKM_PSK_SHA256))?;
    forget_all()
}

fn wpa_mixed(lab: &mut Lab) -> Result<()> {
    // The group key is one of TKIP there.
    let lines = WPA2.replace("wpa=2", "wpa=3") + "\nwpa_pairwise=TKIP";
    lab.join_one("lab-mixed", &lines, Some(AKM_PSK))?;
    forget_all()
}

fn wpa3_hunting(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-wpa3", &format!("{WPA3}\nsae_pwe=0"), Some(AKM_SAE))?;
    forget_all()
}

fn wpa3_hashing(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-wpa3", &format!("{WPA3}\nsae_pwe=1"), Some(AKM_SAE))?;
    forget_all()
}

fn wpa3_tokens(lab: &mut Lab) -> Result<()> {
    for way in ["0", "1"] {
        lab.join_one(
            "lab-wpa3",
            &format!("{WPA3}\nsae_pwe={way}\nsae_anti_clogging_threshold=0"),
            Some(AKM_SAE),
        )?;
        forget_all()?;
    }
    Ok(())
}

fn wpa3_256_bits(lab: &mut Lab) -> Result<()> {
    let lines = WPA3.replace("CCMP", "GCMP-256") + "\ngroup_mgmt_cipher=BIP-GMAC-256";
    lab.join_one("lab-gcmp", &lines, Some(AKM_SAE))?;
    forget_all()
}

fn transition(lab: &mut Lab) -> Result<()> {
    let lines = WPA2.replace("WPA-PSK", "WPA-PSK SAE") + "\nieee80211w=1\nsae_require_mfp=1";
    lab.join_one("lab-both", &lines, Some(AKM_SAE))?;
    ensure(known()?[0].security == Security::Wpa2Wpa3, || {
        "not stored as both".into()
    })?;
    forget_all()
}

fn hidden(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("lab-hidden", &format!("{WPA2}\nignore_broadcast_ssid=1"))?;
    cli(
        &["connect", "lab-hidden", "--hidden", "--password-stdin"],
        PASSWORD,
    )?;
    lab.joined("lab-hidden", Some(AKM_PSK))?;
    ensure(known()?[0].hidden, || "not stored as hidden".into())?;
    // It is found again by itself, by its name.
    lab.start_daemon(&[])?;
    until("the hidden network", 30, |status| {
        is_on(status, "lab-hidden")
    })?;
    lab.joined("lab-hidden", Some(AKM_PSK))?;
    lab.needs_the_group_key()?;
    forget_all()
}

/// The fourth message of the first handshake does not arrive, and the access point asks for
/// it again. It cannot read an encrypted one, and gets one that it can.
fn lost_fourth(lab: &mut Lab) -> Result<()> {
    let fast = format!("{FT_PSK}\n{}", domain(&lab.points[0], &[], "5a"));
    for (ssid, lines, akm) in [
        ("lab-wpa2", WPA2, AKM_PSK),
        ("lab-wpa3", WPA3, AKM_SAE),
        ("lab-fast", fast.as_str(), AKM_FT_PSK),
    ] {
        lab.points[0].start(ssid, lines)?;
        let air = Air::new(lab.station, &lab.radios, Fate::FirstLost)?;
        let result = join(ssid, PASSWORD);
        let seen = air.end()?;
        println!("{ssid}: {seen:?}");
        result?;
        // The access point asked again after the encrypted one, so it did not take that.
        ensure(
            seen.lost > 0 && seen.encrypted > 0 && seen.lost_after > 0 && seen.passed > 0,
            || format!("{seen:?}"),
        )?;
        // One that starts over instead can read our answer as well.
        ensure(seen.plain_seconds == 1, || format!("{seen:?}"))?;
        // And it was all one connection, not a second try.
        let log = lab.points[0].log();
        let count = |words: &str| log.matches(words).count();
        ensure(
            count("associated (aid") == 1 && count("AP-STA-CONNECTED") == 1,
            || "not joined at the first try".into(),
        )?;
        lab.joined(ssid, Some(akm))?;
        forget_all()?;
    }
    Ok(())
}

/// The fourth message of a handshake for a new key is lost, or its acknowledgement is, and
/// the connection goes on.
fn lost_rekey(lab: &mut Lab) -> Result<()> {
    for (fate, ssid, lines, akm) in [
        (Fate::RekeyLost, "lab-wpa2", WPA2, AKM_PSK),
        (Fate::RekeyLost, "lab-wpa3", WPA3, AKM_SAE),
        (Fate::RekeyUnacknowledged, "lab-wpa2", WPA2, AKM_PSK),
        (Fate::RekeyUnacknowledged, "lab-wpa3", WPA3, AKM_SAE),
        // So it goes when the new key is taken at once: this shows that the loss counts.
        (Fate::RekeyLostUnnoticed, "lab-wpa2", WPA2, AKM_PSK),
    ] {
        lab.points[0].start(ssid, &format!("{lines}\nwpa_ptk_rekey=5"))?;
        let air = Air::new(lab.station, &lab.radios, fate)?;
        let point = &lab.points[0];
        let count = |words: &str| point.log().matches(words).count();
        let result = join(ssid, PASSWORD).and_then(|_| {
            let end = Instant::now() + Duration::from_secs(40);
            let (words, times) = if fate == Fate::RekeyLostUnnoticed {
                ("associated (aid", 2)
            } else {
                // The first key, the one after the loss, and one more.
                ("pairwise key handshake completed", 3)
            };
            while count(words) < times {
                ensure(Instant::now() < end, || format!("{fate:?}: no \"{words}\""))?;
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        });
        let seen = air.end()?;
        println!("{ssid}, {fate:?}: {seen:?}");
        result?;
        ensure(seen.rekeys > 0, || format!("{seen:?}"))?;
        if fate != Fate::RekeyLostUnnoticed {
            ensure(
                count("associated (aid") == 1 && count("AP-STA-DISCONNECTED") == 0,
                || format!("{fate:?}: the connection ended"),
            )?;
            lab.joined(ssid, Some(akm))?;
        }
        forget_all()?;
    }
    Ok(())
}

fn rekey(lab: &mut Lab) -> Result<()> {
    for (ssid, lines, akm) in [("lab-wpa2", WPA2, AKM_PSK), ("lab-wpa3", WPA3, AKM_SAE)] {
        lab.join_one(
            ssid,
            &format!("{lines}\nwpa_ptk_rekey=5\nwpa_group_rekey=3"),
            Some(akm),
        )?;
        let end = Instant::now() + Duration::from_secs(16);
        while Instant::now() < end {
            traffic(&lab.points[0])?;
            std::thread::sleep(Duration::from_millis(500));
        }
        let status = status()?;
        ensure(is_on(&status, ssid) && status.error.is_none(), || {
            format!("{status:?}")
        })?;
        let log = lab.points[0].log();
        ensure(!log.contains("AP-STA-DISCONNECTED"), || {
            "the station was disconnected".into()
        })?;
        ensure(
            log.matches("group key handshake completed").count() >= 3,
            || "no group key handshakes".into(),
        )?;
        ensure(
            log.matches("pairwise key handshake completed").count() >= 3,
            || "no new pairwise keys".into(),
        )?;
        forget_all()?;
    }
    Ok(())
}

fn lease(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-open", "", None)?;
    let log = format!("/run/dhcp-{}", lab.points[0].interface);
    let renewals = || {
        fs::read_to_string(&log)
            .unwrap_or_default()
            .matches("renew")
            .count()
    };
    let before = renewals();
    // The lease is for 24 seconds and is renewed after 12.
    std::thread::sleep(Duration::from_secs(30));
    ensure(renewals() >= before + 2, || {
        format!("{} renewals", renewals() - before)
    })?;
    let status = status()?;
    ensure(status.address == Some(format!("{STATION}/24")), || {
        format!("{status:?}")
    })?;
    forget_all()
}

fn roam(lab: &mut Lab) -> Result<()> {
    for (lines, akm) in [(WPA2, AKM_PSK), (WPA3, AKM_SAE)] {
        lab.points[0].start("lab-roam", lines)?;
        join("lab-roam", PASSWORD)?;
        lab.points[1].start("lab-roam", &format!("{lines}\nchannel=6"))?;
        ensure(at(&status()?, &lab.points[0]), || {
            "not at the first access point".into()
        })?;
        lab.points[0].strength(-80)?;
        let second = &lab.points[1];
        let status = until("the stronger access point", 60, |status| at(status, second))?;
        ensure(status.address == Some(format!("{STATION}/24")), || {
            format!("{status:?}")
        })?;
        second.expect_station(akm)?;
        traffic(second)?;
        // Then that one goes out of reach, and the first is good again.
        lab.points[0].strength(-40)?;
        lab.points[1].vanish()?;
        let first = &lab.points[0];
        until("the access point that is left", 60, |status| {
            at(status, first)
        })?;
        traffic(first)?;
        forget_all()?;
    }
    Ok(())
}

/// The lines of an access point of a mobility domain that knows these others. `octet`: what
/// the key between them is made of, only in this guest.
fn domain(own: &AccessPoint, others: &[&AccessPoint], octet: &str) -> String {
    let key = octet.repeat(32); // notsecret
    let mut lines = format!(
        "mobility_domain=a1b2\nft_over_ds=0\nnas_identifier={}.lab",
        own.interface
    );
    for other in others {
        let (mac, name) = (&other.bssid, &other.interface);
        lines += &format!("\nr0kh={mac} {name}.lab {key}\nr1kh={mac} {mac} {key}");
    }
    lines
}

/// How often the access point did a whole 4-way handshake, which a fast transition is
/// there to avoid.
fn handshakes(point: &AccessPoint) -> usize {
    point
        .log()
        .matches("pairwise key handshake completed")
        .count()
}

fn fast_transition(lab: &mut Lab) -> Result<()> {
    let hashed = format!("{FT_SAE}\nsae_pwe=2");
    for (lines, akm) in [
        (FT_PSK, AKM_FT_PSK),
        (FT_SAE, AKM_FT_SAE),
        (hashed.as_str(), AKM_FT_SAE),
    ] {
        let [first, second] = [(0, 1), (1, 0)]
            .map(|(own, other)| domain(&lab.points[own], &[&lab.points[other]], "5a"));
        let rekey = "wpa_group_rekey=3";
        lab.points[0].start("lab-fast", &format!("{lines}\n{first}\n{rekey}"))?;
        join("lab-fast", PASSWORD)?;
        lab.points[0].expect_station(akm)?;
        traffic(&lab.points[0])?;
        lab.points[1].start(
            "lab-fast",
            &format!("{lines}\n{second}\n{rekey}\nchannel=6"),
        )?;
        lab.points[0].strength(-80)?;
        // There, and back again with the key of the same first access point.
        for (at_number, expected) in [(1, 0), (0, 1)] {
            let point = &lab.points[at_number];
            let status = until("the stronger access point", 60, |status| at(status, point))?;
            ensure(status.address == Some(format!("{STATION}/24")), || {
                format!("{status:?}")
            })?;
            point.expect_station(akm)?;
            traffic(point)?;
            let groups =
                |point: &AccessPoint| point.log().matches("group key handshake completed").count();
            let before = groups(point);
            let end = Instant::now() + Duration::from_secs(8);
            while Instant::now() < end {
                traffic(point)?;
                std::thread::sleep(Duration::from_millis(500));
            }
            ensure(groups(point) > before, || {
                "no new group key after the transition".into()
            })?;
            ensure(handshakes(point) == expected, || {
                format!("{} whole handshakes, not {expected}", handshakes(point))
            })?;
            ensure(at(&self::status()?, point), || "it did not stay".into())?;
            if at_number == 1 {
                lab.points[0].strength(-40)?;
                lab.points[1].strength(-80)?;
            }
        }
        lab.points[1].strength(-40)?;
        lab.points[1].stop();
        forget_all()?;
    }
    Ok(())
}

/// The second access point cannot get the key: it does not know the first, or the first does
/// not answer it, because they have different keys. Then it is silent for too long.
fn fast_transition_refused(lab: &mut Lab) -> Result<()> {
    for (lines, akm, silent) in [
        (FT_PSK, AKM_FT_PSK, false),
        (FT_SAE, AKM_FT_SAE, false),
        (FT_PSK, AKM_FT_PSK, true),
        (FT_SAE, AKM_FT_SAE, true),
    ] {
        let [first, second] = [(0, 1, "5a"), (1, 0, "a5")].map(|(own, other, octet)| {
            let other = &lab.points[other];
            domain(&lab.points[own], &[other][usize::from(!silent)..], octet)
        });
        lab.points[0].start("lab-fast", &format!("{lines}\n{first}"))?;
        join("lab-fast", PASSWORD)?;
        lab.points[1].start("lab-fast", &format!("{lines}\n{second}\nchannel=6"))?;
        lab.points[0].strength(-80)?;
        let point = &lab.points[1];
        let status = until("the stronger access point", 60, |status| at(status, point))?;
        ensure(status.address == Some(format!("{STATION}/24")), || {
            format!("{status:?}")
        })?;
        point.expect_station(akm)?;
        ensure(handshakes(point) == 1, || {
            format!("{} whole handshakes", handshakes(point))
        })?;
        traffic(point)?;
        lab.points[0].strength(-40)?;
        lab.points[1].stop();
        forget_all()?;
    }
    Ok(())
}

fn thrown_out(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-wpa2", WPA2, Some(AKM_PSK))?;
    let mac = status()?.mac.ok_or("no address of the card")?;
    let joins = |lab: &Lab| lab.points[0].log().matches("AP-STA-CONNECTED").count();
    let before = joins(lab);
    lab.points[0].ask(&["deauthenticate", &mac])?;
    let end = Instant::now() + Duration::from_secs(30);
    while joins(lab) == before {
        ensure(Instant::now() < end, || "it does not come back".into())?;
        std::thread::sleep(Duration::from_millis(100));
    }
    until("the connection", 20, |status| is_on(status, "lab-wpa2"))?;
    traffic(&lab.points[0])?;
    forget_all()
}

fn switches(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-wpa2", WPA2, Some(AKM_PSK))?;
    cli(&["radio", "off"], "")?;
    let status = until("the switch", 5, |status| status.state == State::Blocked)?;
    ensure(
        status.blocked.soft && !status.blocked.hard && status.address.is_none(),
        || format!("{status:?}"),
    )?;
    expect_failure(cli(&["connect", "lab-wpa2"], ""), "switched off")?;
    expect_failure(cli(&["list"], ""), "switched off")?;
    cli(&["radio", "on"], "")?;
    // The switch is for all radios of the machine, those of the access points too.
    lab.points[0].start("lab-wpa2", WPA2)?;
    until("the connection", 30, |status| is_on(status, "lab-wpa2"))?;
    // A person who leaves stays off, and comes back without the password.
    cli(&["disconnect"], "")?;
    std::thread::sleep(Duration::from_secs(12));
    let status = self::status()?;
    ensure(
        status.state == State::Disconnected && !status.autoconnect,
        || format!("{status:?}"),
    )?;
    cli(&["connect", "lab-wpa2"], "")?;
    traffic(&lab.points[0])?;
    forget_all()
}

/// A Bluetooth controller that the kernel simulates, for as long as the file is open.
fn bluetooth() -> Result<fs::File> {
    // A packet for the driver itself: a controller of the ordinary kind.
    const CREATE: [u8; 2] = [0xff, 0];
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/vhci")
        .at("/dev/vhci")?;
    file.write_all(&CREATE).at("a Bluetooth controller")?;
    Ok(file)
}

/// Whether the switch of the Bluetooth controller is off, as the kernel has it.
fn bluetooth_is_off() -> Result<bool> {
    for entry in fs::read_dir("/sys/class/rfkill").at("/sys/class/rfkill")? {
        let path = entry.at("/sys/class/rfkill")?.path();
        let read = |name: &str| fs::read_to_string(path.join(name)).at(name);
        if read("type")?.trim() == "bluetooth" {
            return Ok(read("soft")?.trim() == "1");
        }
    }
    Err("there is no Bluetooth switch".into())
}

fn expect_bluetooth(off: bool) -> Result<()> {
    ensure(bluetooth_is_off()? == off, || {
        format!("Bluetooth is {}", if off { "still on" } else { "off" })
    })
}

/// Radios of every kind: Wi-Fi and Bluetooth.
fn airplane(lab: &mut Lab) -> Result<()> {
    let _controller = bluetooth()?;
    expect_bluetooth(false)?;
    // Wi-Fi alone leaves it on.
    cli(&["radio", "off"], "")?;
    expect_bluetooth(false)?;
    cli(&["radio", "on"], "")?;
    lab.join_one("lab-wpa2", WPA2, Some(AKM_PSK))?;
    cli(&["airplane", "on"], "")?;
    let status = until("airplane mode", 5, |status| status.state == State::Blocked)?;
    ensure(status.airplane && status.blocked.soft, || {
        format!("{status:?}")
    })?;
    expect_bluetooth(true)?;
    // The daemon starts again and still knows.
    lab.start_daemon(&[])?;
    let status = self::status()?;
    ensure(status.airplane && status.state == State::Blocked, || {
        format!("{status:?}")
    })?;
    cli(&["airplane", "off"], "")?;
    ensure(!self::status()?.airplane, || "it stays on".into())?;
    expect_bluetooth(false)?;
    lab.points[0].start("lab-wpa2", WPA2)?;
    until("the connection", 30, |status| is_on(status, "lab-wpa2"))?;
    traffic(&lab.points[0])?;
    forget_all()
}

/// The program of the Settings page, as Settings runs it.
struct Page {
    child: Child,
    views: std::sync::mpsc::Receiver<serde_json::Value>,
    view: serde_json::Value,
}

impl Page {
    fn open() -> Result<Self> {
        let mut child = Command::new("/usr/share/stormsettings/pages/wifi/wifi-page")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .at("wifi-page")?;
        let output = child.stdout.take().expect("a pipe");
        let (send, views) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in
                std::io::BufRead::lines(std::io::BufReader::new(output)).map_while(|line| line.ok())
            {
                let message = serde_json::from_str::<serde_json::Value>(&line).unwrap_or_default();
                if send.send(message).is_err() {
                    return;
                }
            }
        });
        let mut page = Self {
            child,
            views,
            view: json!({}),
        };
        page.send(&json!({"start": {"settings": []}}))?;
        page.send(&json!({"event": {"opened": {"argument": null}}}))?;
        Ok(page)
    }

    fn send(&mut self, message: &serde_json::Value) -> Result<()> {
        let input = self.child.stdin.as_mut().expect("a pipe");
        writeln!(input, "{message}").at("wifi-page")
    }

    fn until(&mut self, what: &str, right: impl Fn(&serde_json::Value) -> bool) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(60);
        while !right(&self.view) {
            let left = end.saturating_duration_since(Instant::now());
            let message = self
                .views
                .recv_timeout(left)
                .map_err(|_| format!("the page has no {what}: {}", self.view))?;
            if let Some(view) = message.get("view") {
                self.view = view.clone();
            }
        }
        Ok(())
    }

    fn says(&mut self, words: &str) -> Result<()> {
        self.until(words, |view| view["status"]["text"] == words)
    }

    /// Settings closes the page.
    fn close(mut self) -> Result<()> {
        drop(self.child.stdin.take());
        let status = self.child.wait().at("wifi-page")?;
        ensure(status.success(), || format!("the page ended with {status}"))
    }
}

/// A person joins a network on the page, switches Wi-Fi off, and forgets the network.
fn settings_page(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("lab-wpa2", WPA2)?;
    let mut page = Page::open()?;
    let join = format!("join {} WPA2", stormwifi::hex(b"lab-wpa2"));
    let stored = format!("stored {}", stormwifi::hex(b"lab-wpa2"));
    let has = |id: String| {
        move |view: &serde_json::Value| {
            let sections = view["sections"].as_array().into_iter().flatten();
            let mut rows = sections.flat_map(|one| one["rows"].as_array().into_iter().flatten());
            rows.any(|row| row["id"] == id.as_str())
        }
    };
    page.until("network", has(join.clone()))?;
    page.send(&json!({"event": {"clicked": {"id": join}}}))?;
    page.until("dialog", |view| !view["dialog"].is_null())?;
    page.send(&json!({"event": {"submitted": {"id": "password", "text": PASSWORD}}}))?;
    page.says("Connected to lab-wpa2")?;
    lab.joined("lab-wpa2", Some(AKM_PSK))?;
    page.send(&json!({"event": {"switched": {"id": "wifi", "on": false}}}))?;
    page.says("Wi-Fi is off")?;
    ensure(self::status()?.state == State::Blocked, || {
        "Wi-Fi is not off".into()
    })?;
    page.send(&json!({"event": {"switched": {"id": "wifi", "on": true}}}))?;
    page.until("stored network", has(stored.clone()))?;
    page.send(&json!({"event": {"clicked": {"id": stored}}}))?;
    page.until("dialog", |view| !view["dialog"].is_null())?;
    page.send(&json!({"event": {"clicked": {"id": "forget"}}}))?;
    page.until("end of it", |view| !has(stored.clone())(view))?;
    ensure(known()?.is_empty(), || "it is still stored".into())?;
    page.close()
}

/// The page in the window of the Settings app, used with the pointer and the keyboard
/// (test/window/wifi_window.rs). The window is the app's own, drawn without a screen.
fn settings_window(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("lab-wpa2", WPA2)?;
    let attic = format!("{WPA3}\nignore_broadcast_ssid=1");
    lab.points[1].start("lab-attic", &attic)?;
    // To a file: a pipe that nobody empties would hold it up.
    let path = "/run/settings-window.log";
    let log = fs::File::create(path).at(path)?;
    let mut window = Command::new("/bin/settings-window")
        .args([
            "--exact",
            "app::wifi_window::the_page_is_used",
            "--nocapture",
        ])
        .env("HOME", "/tmp")
        .env("STORMWIFI_PICTURES", "/var/lib/pictures")
        .env("STORMWIFI_PASSWORD", PASSWORD)
        .env("STORMWIFI_WRONG_PASSWORD", OTHER)
        .stdin(Stdio::null())
        .stdout(log.try_clone().at(path)?)
        .stderr(log)
        .spawn()
        .at("settings-window")?;
    // The switches are those of every radio in this machine, and hostapd does not come back
    // by itself: the access point of the network that joins by itself is started again.
    let hidden = &mut lab.points[1];
    let ended = loop {
        if let Some(ended) = window.try_wait().at("settings-window")? {
            break ended;
        }
        let back = hidden.log().contains("INTERFACE-DISABLED")
            && self::status().is_ok_and(|status| status.state != State::Blocked);
        let started = if back {
            hidden.start("lab-attic", &attic)
        } else {
            Ok(())
        };
        if started.is_err() {
            let _ = window.kill();
            let _ = window.wait();
            return started;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let text = fs::read_to_string(path).at(path)?;
    // A name that no test has would pass as well.
    ensure(ended.success() && text.contains("1 passed"), || {
        format!("{ended}: {text}")
    })?;
    for (point, ssid, akm) in [(0, "lab-wpa2", AKM_PSK), (1, "lab-attic", AKM_SAE)] {
        ensure(lab.points[point].log().contains("AP-STA-CONNECTED"), || {
            format!("{ssid} ({akm}) was not joined")
        })?;
    }
    ensure(known()?.is_empty(), || "a network is still stored".into())
}

/// Switch one radio off or on, and leave the others. The kernel numbers the switches of
/// the simulated radios as the radios. /sys has no names for those in other namespaces.
fn switch(phy: u32, off: bool) -> Result<()> {
    const WLAN: u8 = 1;
    const CHANGE: u8 = 2;
    let open = || {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/rfkill")
            .at("/dev/rfkill")
    };
    let mut event = [0; 8];
    event[..4].copy_from_slice(&phy.to_ne_bytes());
    event[4..].copy_from_slice(&[WLAN, CHANGE, u8::from(off), 0]);
    open()?.write_all(&event).at("a switch")?;
    // One that opens it is told of each switch, and then there is no more to read.
    let mut switches = open()?;
    loop {
        let mut told = [0; 8];
        switches.read_exact(&mut told).at("no such switch")?;
        if told[..4] == event[..4] {
            return ensure(told[6] == event[6], || {
                format!("the switch {phy} did not follow")
            });
        }
    }
}

/// The switch of one radio is not that of another.
fn one_switch(lab: &mut Lab) -> Result<()> {
    lab.join_one("lab-wpa2", WPA2, Some(AKM_PSK))?;
    // Ours is off and three are on.
    switch(lab.phy, true)?;
    let status = until("our switch", 5, |status| status.state == State::Blocked)?;
    ensure(
        status.blocked.soft && !status.blocked.hard && status.address.is_none(),
        || format!("{status:?}"),
    )?;
    expect_failure(cli(&["connect", "lab-wpa2"], ""), "switched off")?;
    // So it is for a daemon that starts then, from its first word on.
    lab.start_daemon(&[])?;
    let status = self::status()?;
    ensure(
        status.state == State::Blocked && status.blocked.soft && !status.scanning,
        || format!("{status:?}"),
    )?;
    switch(lab.phy, false)?;
    until("the connection", 30, |status| is_on(status, "lab-wpa2"))?;
    lab.joined("lab-wpa2", Some(AKM_PSK))?;
    // Ours is on and two are off.
    for point in &lab.points[1..] {
        switch(point.phy, true)?;
    }
    std::thread::sleep(Duration::from_secs(1));
    let result = lab.joined("lab-wpa2", Some(AKM_PSK));
    for point in &lab.points[1..] {
        switch(point.phy, false)?;
    }
    result?;
    forget_all()
}

fn driver_joins(lab: &mut Lab) -> Result<()> {
    lab.start_daemon(&["--driver-joins"])?;
    lab.join_one("lab-wpa2", WPA2, Some(AKM_PSK))?;
    forget_all()?;
    lab.points[0].stop();
    expect_failure(join("lab-wpa2", PASSWORD), "not in reach")?;
    lab.join_one("lab-open", "", None)?;
    forget_all()?;
    // A network with nothing else than the kind for a fast transition.
    let fast = format!("{FT_PSK}\n{}", domain(&lab.points[0], &[], "5a"));
    lab.join_one("lab-fast", &fast, Some(AKM_FT_PSK))?;
    forget_all()?;
    lab.points[0].start("lab-owe", OWE)?;
    connect_open("lab-owe")?;
    lab.joined("lab-owe", Some(AKM_OWE))?;
    forget_all()?;
    // The driver cannot join WPA3 for us, so the stronger access point is passed over.
    lab.points[0].start("lab-both", WPA3)?;
    lab.points[1].start("lab-both", &format!("{WPA2}\nchannel=6"))?;
    lab.points[1].strength(-60)?;
    join("lab-both", PASSWORD)?;
    ensure(at(&status()?, &lab.points[1]), || {
        "not at the access point that can be joined".into()
    })?;
    traffic(&lab.points[1])?;
    lab.start_daemon(&["--driver-joins"])?;
    until("the access point that can be joined", 30, |status| {
        at(status, &lab.points[1])
    })?;
    forget_all()?;
    lab.start_daemon(&[])
}

/// More hidden networks than the kernel asks for in one scan, each of which is found.
fn many_hidden(lab: &mut Lab) -> Result<()> {
    let names = ["hidden-1", "hidden-2", "hidden-3", "hidden-4", "hidden-5"];
    let lines = format!("{WPA2}\nignore_broadcast_ssid=1");
    for name in names {
        lab.points[0].start(name, &lines)?;
        cli(&["connect", name, "--hidden", "--password-stdin"], PASSWORD)?;
        cli(&["disconnect"], "")?;
    }
    for name in names {
        lab.points[0].start(name, &lines)?;
        lab.start_daemon(&[])?;
        until(name, 30, |status| is_on(status, name))?;
        lab.joined(name, Some(AKM_PSK))?;
        lab.stop_daemon()?;
    }
    lab.start_daemon(&[])?;
    forget_all()
}

/// Two networks for the next boot, of which the WPA3 one comes first.
fn priority(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("home-wpa2", WPA2)?;
    lab.points[1].start("home-wpa3", WPA3)?;
    join("home-wpa3", PASSWORD)?;
    join("home-wpa2", PASSWORD)?;
    // The last one in use comes first, until a person says something else.
    lab.start_daemon(&[])?;
    until("the last network", 30, |status| is_on(status, "home-wpa2"))?;
    cli(&["set", "home-wpa3", "--priority", "5"], "")?;
    lab.start_daemon(&[])?;
    until("the first network", 30, |status| is_on(status, "home-wpa3"))?;
    cli(&["set", "home-wpa3", "--autoconnect", "no"], "")?;
    lab.start_daemon(&[])?;
    until("the other network", 30, |status| is_on(status, "home-wpa2"))?;
    cli(&["set", "home-wpa3", "--autoconnect", "yes"], "")?;
    lab.stop_daemon()
}

/// The two files that the disk was made with (`test/guest/networks`), as a person writes
/// them. After a join they are still the only ones, and root's alone.
fn expect_files() -> Result<()> {
    let mut names = Vec::new();
    for entry in fs::read_dir(STORE).at(STORE)? {
        let entry = entry.at(STORE)?;
        let found = entry.metadata().at(STORE)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        ensure(found.mode() & 0o777 == 0o600 && found.uid() == 0, || {
            format!("{name}: mode {:o}, user {}", found.mode(), found.uid())
        })?;
        names.push(name);
    }
    names.sort();
    ensure(names == ["cabin.json", "home.json"], || {
        format!("{names:?}")
    })
}

/// Nothing but a file: the network is joined at the start, and again when its access point
/// was gone.
fn network_file(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("home", WPA2)?;
    lab.start_daemon(&[])?;
    expect_files()?;
    until("the network of the file", 30, |status| {
        is_on(status, "home")
    })?;
    lab.joined("home", Some(AKM_PSK))?;
    println!("{}", cli(&["status"], "")?);
    lab.points[0].vanish()?;
    until("the loss", 60, |status| status.state != State::Connected)?;
    lab.points[0].start("home", WPA2)?;
    until("the network again", 60, |status| is_on(status, "home"))?;
    lab.joined("home", Some(AKM_PSK))?;
    lab.points[0].vanish()?;
    lab.points[0].start("cabin", WPA3)?;
    until("the WPA3 network of the file", 60, |status| {
        is_on(status, "cabin")
    })?;
    lab.joined("cabin", Some(AKM_SAE))?;
    expect_files()?;
    // The next boot begins with this.
    cli(&["radio", "off"], "")?;
    lab.stop_daemon()
}

/// The same after a restart of the machine, and then the files go with `forget`.
fn network_file_again(lab: &mut Lab) -> Result<()> {
    // The kernel has all radios on after a boot, and they were left off.
    lab.start_daemon(&[])?;
    until("the switch as it was left", 5, |status| {
        status.state == State::Blocked && status.blocked.soft
    })?;
    cli(&["radio", "on"], "")?;
    lab.points[0].start("home", WPA2)?;
    until("the network of the file", 30, |status| {
        is_on(status, "home")
    })?;
    lab.joined("home", Some(AKM_PSK))?;
    lab.points[0].vanish()?;
    lab.points[0].start("cabin", WPA3)?;
    until("the WPA3 network of the file", 60, |status| {
        is_on(status, "cabin")
    })?;
    lab.joined("cabin", Some(AKM_SAE))?;
    expect_files()?;
    forget_all()?;
    let left: Vec<_> = fs::read_dir(STORE)
        .at(STORE)?
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    ensure(left == ["radio"], || format!("{left:?} are left"))?;
    lab.start_daemon(&[])?;
    ensure(known()?.is_empty(), || "a forgotten network is back".into())
}

fn systemctl(words: &[&str]) -> Result<String> {
    let output = Command::new("/usr/bin/systemctl")
        .args(words)
        .output()
        .at("systemctl")?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() {
        Ok(text)
    } else {
        Err(format!(
            "systemctl {words:?}: {text} {}",
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

/// Wait until the daemon that rustysd started has its socket.
fn socket_there() -> Result<()> {
    let end = Instant::now() + Duration::from_secs(20);
    while Client::open(Path::new(SOCKET), None).is_err() {
        ensure(Instant::now() < end, || {
            "the service has no socket".to_string()
        })?;
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// The unit of the package, started by rustysd on a machine without a card: it waits.
fn service_without_a_card() -> Result<()> {
    // The other three interfaces are for the access points.
    fs::create_dir_all("/etc/sysconfig").at("/etc/sysconfig")?;
    fs::write(
        "/etc/sysconfig/stormwifid",
        "OPTIONS=\"--interface wlan0\"\n",
    )
    .at("/etc/sysconfig/stormwifid")?;
    Command::new("/usr/bin/rustysd")
        .arg("--no-power-key")
        .stdin(Stdio::null())
        .spawn()
        .at("rustysd")?;
    let end = Instant::now() + Duration::from_secs(30);
    while let Err(error) = systemctl(&["is-active", "stormwifid.service"]) {
        ensure(Instant::now() < end, || error)?;
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(7));
    ensure(!Path::new(SOCKET).exists(), || {
        "it does not wait for a card".into()
    })?;
    expect_failure(cli(&["status"], ""), "there is no Wi-Fi card")?;
    systemctl(&["is-active", "stormwifid.service"]).map(|_| ())
}

/// Then the card comes, and the network of the file is joined. After that, who may do what.
fn service(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("home", WPA2)?;
    let result = socket_there()
        .and_then(|()| {
            until("the network of the file", 40, |status| {
                is_on(status, "home")
            })
        })
        .and_then(|_| lab.joined("home", Some(AKM_PSK)))
        .and_then(|()| who_may(lab))
        .and_then(|()| systemctl(&["restart", "stormwifid.service"]))
        .and_then(|_| socket_there())
        .and_then(|()| until("the network again", 40, |status| is_on(status, "home")))
        .and_then(|_| lab.joined("home", Some(AKM_PSK)))
        .and_then(|()| systemctl(&["stop", "stormwifid.service"]))
        .and_then(|_| {
            ensure(!Path::new(SOCKET).exists(), || {
                "the socket is still there".into()
            })
        });
    let log = Command::new("/usr/bin/journalctl")
        .args(["-u", "stormwifid.service", "--no-pager"])
        .output()
        .at("journalctl")?;
    println!("{}", String::from_utf8_lossy(&log.stdout));
    // The other checks start the daemon themselves.
    let _ = systemctl(&["stop", "stormwifid.service"]);
    result
}

fn who_may(lab: &mut Lab) -> Result<()> {
    const ANN: u32 = 1000;
    const BOB: u32 = 1001;
    const CAROL: u32 = 1002;
    const EVE: u32 = 1003;
    let mode = fs::metadata(SOCKET).at(SOCKET)?.mode() & 0o777;
    ensure(mode == 0o666, || format!("the socket has mode {mode:o}"))?;
    expect_failure(cli_of(EVE, &["status"], ""), "signed in at the screen")?;
    expect_failure(cli_of(EVE, &["monitor"], ""), "signed in at the screen")?;
    // An administrator changes what is the machine's.
    cli_of(ANN, &["set", "home", "--priority", "1"], "")?;
    cli_of(ANN, &["set", "home", "--priority", "0"], "")?;
    // A person at the screen uses it, and does not.
    lab.points[1].start("bobs", WPA2)?;
    let found = cli_of(BOB, &["list"], "")?;
    ensure(found.contains("home") && found.contains("bobs"), || found)?;
    let not_theirs = "the person who added this network";
    expect_failure(
        cli_of(BOB, &["set", "home", "--priority", "3"], ""),
        not_theirs,
    )?;
    expect_failure(cli_of(BOB, &["forget", "home"], ""), not_theirs)?;
    let secret = ["connect", "home", "--password-stdin"];
    expect_failure(cli_of(BOB, &secret, OTHER), not_theirs)?;
    cli_of(BOB, &["disconnect"], "")?;
    cli_of(BOB, &["connect", "home"], "")?;
    lab.joined("home", Some(AKM_PSK))?;
    // One of their own.
    cli_of(BOB, &["connect", "bobs", "--password-stdin"], PASSWORD)?;
    let owner = known()?
        .iter()
        .find(|network| network.name.ssid == "bobs")
        .and_then(|network| network.owner);
    ensure(owner == Some(BOB), || format!("the owner is {owner:?}"))?;
    cli_of(BOB, &["set", "bobs", "--priority", "2"], "")?;
    expect_failure(cli_of(CAROL, &["forget", "bobs"], ""), not_theirs)?;
    // After the last session of a person their directory is gone.
    fs::remove_dir("/run/user/1001").at("/run/user/1001")?;
    expect_failure(
        cli_of(BOB, &["forget", "bobs"], ""),
        "signed in at the screen",
    )?;
    fs::create_dir("/run/user/1001").at("/run/user/1001")?;
    std::os::unix::fs::chown("/run/user/1001", Some(BOB), Some(BOB)).at("/run/user/1001")?;
    cli_of(BOB, &["forget", "bobs"], "")?;
    lab.points[1].stop();
    until("the other network", 60, |status| is_on(status, "home")).map(|_| ())
}

/// The first boot of the disk, with no more than the files it was made with.
pub fn first_boot() -> Result<bool> {
    let start = Instant::now();
    let waits = service_without_a_card();
    let ms = start.elapsed().as_millis() as u64;
    let status = if waits.is_ok() { "pass" } else { "fail" };
    let detail = waits.err().unwrap_or_default();
    println!(
        "{}",
        json!({"test": "service-without-a-card", "status": status, "ms": ms, "detail": detail})
    );
    crate::load_radios()?;
    let mut lab = Lab::new()?;
    lab.counts[usize::from(status == "fail")] += 1;
    lab.check("service", service);
    lab.check("network-file", network_file);
    Ok(lab.end())
}

pub fn second_boot() -> Result<bool> {
    let mut lab = Lab::new()?;
    let checks: [(&str, Check); 33] = [
        ("network-file-after-restart", network_file_again),
        ("scan", scan),
        ("open", open),
        ("enhanced-open", enhanced_open),
        ("enhanced-open-transition", enhanced_open_transition),
        ("wpa2", wpa2),
        ("wpa2-hexadecimal", wpa2_hexadecimal),
        ("wpa2-sha256-pmf", wpa2_sha256),
        ("wpa-mixed-tkip-group", wpa_mixed),
        ("wpa3-hunting-and-pecking", wpa3_hunting),
        ("wpa3-hash-to-element", wpa3_hashing),
        ("wpa3-anti-clogging", wpa3_tokens),
        ("wpa3-gcmp-256", wpa3_256_bits),
        ("wpa2-wpa3-transition", transition),
        ("wrong-password", wrong_password),
        ("hidden", hidden),
        ("many-hidden", many_hidden),
        ("lost-fourth-message", lost_fourth),
        ("lost-rekey-message", lost_rekey),
        ("rekey", rekey),
        ("lease-renewal", lease),
        ("roam", roam),
        ("fast-transition", fast_transition),
        ("fast-transition-refused", fast_transition_refused),
        ("deauthenticated", thrown_out),
        ("radio-and-disconnect", switches),
        ("airplane-mode", airplane),
        ("settings-page", settings_page),
        ("settings-window", settings_window),
        ("one-radio-off", one_switch),
        ("driver-joins", driver_joins),
        ("priority", priority),
        ("nothing-left-running", |lab| {
            ensure(lab.daemon.is_none(), || "the daemon still runs".into())
        }),
    ];
    for (name, check) in checks {
        // One that failed may have left networks, a dead daemon or one with other options.
        if lab.failed && name != "nothing-left-running" {
            if let Err(error) = lab.start_daemon(&[]) {
                println!("{error}");
                lab.start_daemon(&[])?;
            }
            forget_all()?;
            switch(lab.phy, false)?;
        }
        lab.check(name, check);
    }
    Ok(lab.end())
}

fn after_the_restart(lab: &mut Lab) -> Result<()> {
    lab.points[0].start("home-wpa2", WPA2)?;
    lab.points[1].start("home-wpa3", WPA3)?;
    lab.start_daemon(&[])?;
    let status = until("the WPA3 network", 30, |status| is_on(status, "home-wpa3"))?;
    ensure(status.address == Some(format!("{STATION}/24")), || {
        format!("{status:?}")
    })?;
    lab.points[1].expect_station(AKM_SAE)?;
    traffic(&lab.points[1])?;
    println!("{}", cli(&["status"], "")?);
    lab.points[1].vanish()?;
    until("the WPA2 network", 60, |status| is_on(status, "home-wpa2"))?;
    lab.points[0].expect_station(AKM_PSK)?;
    traffic(&lab.points[0])?;
    lab.stop_daemon()
}

pub fn third_boot() -> Result<bool> {
    let mut lab = Lab::new()?;
    lab.check("autoconnect-after-restart", after_the_restart);
    Ok(lab.end())
}
