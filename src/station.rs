//! One Wi-Fi interface: its scans, its connection, and what it does by itself.

use crate::api::{self, Connect, ErrorCode, Failure, Name, State, Status};
use crate::eapol::{Action, KeyError, Supplicant};
use crate::ft::{self, DomainKey, Transition, STATUS_HOLDER_UNREACHABLE};
use crate::ie::{self, Plan, PlanError, Security};
use crate::lease::{Client, Leasing, Outcome};
use crate::nl80211::{
    channel, command, Bss, Card, Event, Interface, Join, SaeBy, Wifi, ALGORITHM_FT, ALGORITHM_SAE,
    EXTERNAL_START,
};
use crate::owe;
use crate::packet::PacketSocket;
use crate::rtnl::{self, Route};
use crate::sae::{Sae, SaeError, STATUS_ANTI_CLOGGING, STATUS_CHALLENGE_FAILURE};
use crate::select::{
    automatic, fits, kind, networks, open_half, pair, place, requested, roam, scan_parts,
    Penalties, Place,
};
use crate::store::{Known, Store};
use crate::{crypto, mac_text, Mac};
use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const SCAN_TIME: Duration = Duration::from_secs(20);
const STEP_TIME: Duration = Duration::from_secs(5);
const HANDSHAKE_TIME: Duration = Duration::from_secs(12);
/// How long the access point has to repeat a message of the handshake. hostapd takes a
/// second at most.
const DELIVERY_TIME: Duration = Duration::from_millis(1200);
/// Results of a scan are good for joining this long. The kernel forgets after 30 seconds.
const FRESH: Duration = Duration::from_secs(10);
const FIRST_SCAN: Duration = Duration::from_secs(5);
const LAST_SCAN: Duration = Duration::from_secs(60);
const FIRST_ROAM_SCAN: Duration = Duration::from_secs(10);
const LAST_ROAM_SCAN: Duration = Duration::from_secs(120);
/// How long an address stays without a connection, for one to the same network.
const KEEP_ADDRESS: Duration = Duration::from_secs(30);
/// When a message of SAE that we send as a frame goes out again. The driver does not see to it.
const AGAIN: Duration = Duration::from_secs(1);
const TRIES: u8 = 3;

#[derive(Debug, Clone)]
pub struct Options {
    /// Look for a stronger access point below this signal, in dBm.
    pub roam_below: i32,
    /// Leave authentication and association to the driver, even if it takes the steps.
    pub driver_joins: bool,
    /// None: something else gives the addresses.
    pub dhcp: Option<Client>,
}

/// What all interfaces share.
pub struct System {
    pub wifi: Wifi,
    pub route: Route,
    pub store: Store,
    pub options: Options,
}

/// What the clients have to be told.
#[derive(Debug, Default, Clone, Copy)]
pub struct Changes {
    pub status: bool,
    pub networks: bool,
    pub known: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Open System authentication, or the commit messages of SAE.
    Authenticate,
    Confirm,
    Associate,
    /// Both by the driver.
    Join,
    Handshake,
    Up,
}

/// A network as it is wanted: a stored one, or one that will be if joining works.
#[derive(Clone)]
struct Profile {
    known: Known,
    /// None until the network is seen for the first time.
    security: Option<Security>,
}

impl Profile {
    fn stored(known: &Known) -> Self {
        Self {
            known: known.clone(),
            security: Some(known.security),
        }
    }

    fn fits(&self, air: Security) -> bool {
        match self.security {
            Some(stored) => fits(stored, air),
            // With a password in hand, one without protection is not the network.
            None => {
                self.known.password.is_none()
                    || !matches!(air, Security::Open | Security::EnhancedOpen)
            }
        }
    }
}

/// How the network is joined, or why it is not.
fn agree(
    card: &ie::Abilities,
    profile: &Profile,
    bss: &Bss,
) -> Result<Plan, (ErrorCode, &'static str)> {
    let password = profile.known.password.as_deref();
    let wpa3_only = profile.security == Some(Security::Wpa3);
    let plan =
        ie::plan(bss.capability, &bss.elements, card, password, wpa3_only).map_err(|error| {
            match error {
                PlanError::NoPassword => (ErrorCode::NeedsPassword, "the network needs a password"),
                PlanError::Security => {
                    (ErrorCode::Security, "networks of this kind are not joined")
                }
                PlanError::Twin => (
                    ErrorCode::NotFound,
                    "the encrypted half of this Enhanced Open network is not in reach",
                ),
                PlanError::Card => (
                    ErrorCode::Card,
                    "the card cannot do what this network wants",
                ),
            }
        })?;
    let with_psk = ie::is_psk(plan.akm);
    let usable =
        |password: &str| (8..=63).contains(&password.len()) || crypto::is_raw_psk(password);
    if with_psk && !password.is_some_and(usable) {
        return Err((
            ErrorCode::InvalidPassword,
            "a WPA2 password has 8 to 63 characters",
        ));
    }
    Ok(plan)
}

struct Link {
    profile: Profile,
    bss: Bss,
    plan: Plan,
    phase: Phase,
    previous: Option<Mac>,
    sae: Option<Sae>,
    tokens: u8,
    supplicant: Option<Supplicant>,
    /// Key frames that were here before the kernel told of the association.
    early: Vec<Vec<u8>>,
    deadline: Option<Instant>,
    held: Option<Held>,
    /// The driver does SAE and the handshake, and says when it is done.
    driver_keys: bool,
    /// It said so before it told of the association.
    authorized: bool,
    /// The last message of SAE that we sent as a frame, and when it goes out again.
    sent: Option<(Vec<u8>, Instant)>,
    /// The elements of our association request.
    request: Vec<u8>,
    /// The key exchange of Enhanced Open, until the access point answers.
    exchange: Option<owe::Exchange>,
    /// The PSK or the key of SAE, until the access point says who holds the domain's key.
    master: Option<Zeroizing<Vec<u8>>>,
    /// The key of the mobility domain, and until when it is good.
    domain: Option<(DomainKey, Option<Instant>)>,
    /// The fast transition that is going on.
    transition: Option<Transition>,
}

/// New keys that wait until our fourth message has arrived.
struct Held {
    fourth: Vec<u8>,
    actions: Vec<Action>,
    /// An acknowledgement can be lost too. If the access point does not repeat its message
    /// until then, it has got ours.
    until: Instant,
}

/// What a person asked for, until it is there or has failed.
struct Wanted {
    profile: Profile,
    tries: u8,
}

pub struct Station {
    pub interface: Interface,
    card: Card,
    socket: PacketSocket,
    link: Option<Link>,
    wanted: Option<Wanted>,
    /// A person left the network, so none is joined without being asked.
    paused: bool,
    blocked: bool,
    results: Vec<Bss>,
    results_at: Option<Instant>,
    scanning: Option<Instant>,
    /// The names of the kernel's scans that are still to come for this one.
    parts: VecDeque<Vec<Vec<u8>>>,
    scan_began: Instant,
    /// This scan has asked for the encrypted halves of Enhanced Open networks.
    twins_asked: bool,
    /// Where the hidden networks begin that had no place in the last scan.
    names_from: usize,
    next_scan: Option<Instant>,
    scan_wait: Duration,
    roam_wait: Duration,
    leasing: Option<Leasing>,
    /// The network whose address is still there, and until when.
    kept: Option<(Vec<u8>, Instant)>,
    /// The network of the last connection, whose address may be used again.
    addressed: Option<Vec<u8>>,
    access_points: Penalties<Place>,
    refused: Penalties<Vec<u8>>,
    error: Option<Failure>,
    pub changes: Changes,
}

fn status_text(status: u16) -> String {
    let words = match status {
        1 => "unspecified failure",
        12 => "outside of the standard",
        13 => "authentication algorithm not taken",
        15 => "challenge failure",
        17 => "too many stations",
        STATUS_HOLDER_UNREACHABLE => "it cannot get our key from the first access point",
        30 => "try again later",
        31 => "management frame policy",
        40 | 41 | 42 | 43 | 45 | 46 => "elements or ciphers not taken",
        53 => "invalid PMKID",
        54 => "another mobility domain",
        55 => "a fast transition element that it does not take",
        77 => "group not taken",
        _ => return format!("status {status}"),
    };
    format!("{words}, status {status}")
}

fn reason_text(reason: u16) -> String {
    let words = match reason {
        2 => "the authentication is no longer valid",
        3 | 8 => "the access point is leaving",
        4 => "no activity",
        5 => "too many stations",
        6 | 7 => "the access point does not know us",
        15 => "the 4-way handshake timed out",
        16 => "the group key handshake timed out",
        34 => "too much loss",
        _ => return format!("reason {reason}"),
    };
    format!("{words}, reason {reason}")
}

impl Station {
    pub fn new(
        interface: Interface,
        system: &mut System,
        blocked: bool,
        now: Instant,
    ) -> io::Result<Self> {
        let mut card = system.wifi.card(interface.wiphy)?;
        let socket = PacketSocket::open(interface.index)?;
        if card.sae_by(system.options.driver_joins) == Some(SaeBy::External) {
            if let Err(error) = system.wifi.register_authentication(interface.index) {
                println!(
                    "stormwifid: {}: no WPA3, as the driver gives no authentication frames: {error}",
                    interface.name
                );
                card.abilities.sae = false;
            }
        }
        Ok(Self::with(interface, card, socket, system, blocked, now))
    }

    fn with(
        interface: Interface,
        card: Card,
        socket: PacketSocket,
        system: &mut System,
        blocked: bool,
        now: Instant,
    ) -> Self {
        let leasing = system
            .options
            .dhcp
            .clone()
            .map(|client| Leasing::new(client, &interface.name));
        let mut this = Self {
            interface,
            card,
            socket,
            link: None,
            wanted: None,
            paused: false,
            blocked,
            results: Vec::new(),
            results_at: None,
            scanning: None,
            parts: VecDeque::new(),
            scan_began: now,
            twins_asked: false,
            names_from: 0,
            next_scan: Some(now),
            scan_wait: FIRST_SCAN,
            roam_wait: FIRST_ROAM_SCAN,
            leasing,
            kept: None,
            addressed: None,
            access_points: Penalties::default(),
            refused: Penalties::default(),
            error: None,
            changes: Changes {
                status: true,
                networks: false,
                known: false,
            },
        };
        this.bring_up(system);
        this
    }

    pub fn raw(&self) -> RawFd {
        self.socket.raw()
    }

    fn log(&self, words: &str) {
        println!("stormwifid: {}: {words}", self.interface.name);
    }

    fn bring_up(&mut self, system: &mut System) {
        if self.blocked {
            return;
        }
        match system.route.up(self.interface.index) {
            Err(error) if error.raw_os_error() == Some(libc::ERFKILL) => {
                self.log("the kernel says that Wi-Fi is switched off");
                self.blocked = true;
            }
            Err(error) => self.log(&format!("cannot be set up: {error}")),
            Ok(()) => {}
        }
    }

    fn steps(&self, system: &System) -> bool {
        self.card.takes_steps() && !system.options.driver_joins
    }

    fn sae_by(&self, system: &System) -> Option<SaeBy> {
        self.card.sae_by(system.options.driver_joins)
    }

    fn abilities(&self, system: &System) -> ie::Abilities {
        ie::Abilities {
            sae: self.sae_by(system).is_some(),
            fast: self.steps(system),
            // A driver that has the password makes its keys in its own way.
            ft_sae: self.sae_by(system) != Some(SaeBy::Driver),
            owe: self.card.owe(),
            ..self.card.abilities.clone()
        }
    }

    // --- What clients ask for ---------------------------------------------------------

    pub fn connect(
        &mut self,
        request: &Connect,
        user: u32,
        system: &mut System,
        now: Instant,
    ) -> Result<(), Failure> {
        let ssid = request.name.bytes().ok_or_else(|| {
            Failure::new(
                ErrorCode::BadRequest,
                "the name of a network has 1 to 32 bytes",
            )
        })?;
        if self.blocked {
            return Err(Failure::new(ErrorCode::Blocked, "Wi-Fi is switched off"));
        }
        let mut profile = system.store.get(&ssid).map_or_else(
            || Profile {
                known: Known {
                    name: Name::of(&ssid),
                    security: Security::Open,
                    password: None,
                    hidden: false,
                    autoconnect: true,
                    priority: 0,
                    last_used: 0,
                    owner: (user != 0).then_some(user),
                },
                security: None,
            },
            Profile::stored,
        );
        if let Some(password) = &request.password {
            if password.is_empty() || password.len() > 128 {
                return Err(Failure::new(
                    ErrorCode::InvalidPassword,
                    "the password has no usable length",
                ));
            }
            profile.known.password = Some(password.clone());
            if matches!(
                profile.security,
                Some(Security::Open | Security::EnhancedOpen)
            ) {
                profile.security = None;
            }
        }
        profile.known.hidden |= request.hidden;
        profile.known.autoconnect = request.autoconnect.unwrap_or(profile.known.autoconnect);
        profile.known.priority = request.priority.unwrap_or(profile.known.priority);
        self.leave(system);
        self.paused = false;
        self.error = None;
        self.refused.remove(&ssid);
        self.access_points.clear();
        self.wanted = Some(Wanted { profile, tries: 0 });
        self.changes.status = true;
        if self.results_at.is_some_and(|at| at + FRESH > now)
            && self.scanning.is_none()
            && (self.results.iter()).any(|bss| bss.ssid == ssid && !open_half(bss))
        {
            self.choose(system, now);
        } else if self.scanning.is_some() {
            // The scan that is going on may not ask for this name, so the next part does.
            self.parts = [vec![ssid]].into();
            self.twins_asked = false;
        } else {
            self.scan(true, system, now)?;
        }
        Ok(())
    }

    pub fn disconnect(&mut self, system: &mut System) {
        self.leave(system);
        self.paused = true;
        self.wanted = None;
        self.error = None;
    }

    /// The network is no longer stored.
    pub fn forgotten(&mut self, ssid: &[u8], system: &mut System, now: Instant) {
        self.changes.known = true;
        self.changes.networks = true;
        if self
            .wanted
            .as_ref()
            .is_some_and(|wanted| wanted.profile.known.ssid() == ssid)
        {
            self.wanted = None;
        }
        if self.link.as_ref().is_some_and(|link| link.bss.ssid == ssid) {
            self.leave(system);
            self.next_scan = Some(now);
        }
    }

    /// What is stored for the network changed.
    pub fn changed(&mut self, known: &Known, now: Instant) {
        self.changes.known = true;
        let ssid = known.ssid();
        self.refused.remove(&ssid);
        if let Some(link) = self.link.as_mut().filter(|link| link.bss.ssid == ssid) {
            link.profile = Profile::stored(known);
        } else {
            self.next_scan = Some(now);
            self.scan_wait = FIRST_SCAN;
        }
    }

    /// Start a scan, unless one is going on. Without `fresh` it is for another access
    /// point of the network in use.
    pub fn scan(&mut self, fresh: bool, system: &mut System, now: Instant) -> Result<(), Failure> {
        if self.blocked {
            return Err(Failure::new(ErrorCode::Blocked, "Wi-Fi is switched off"));
        }
        if self.scanning.is_some() {
            return Ok(());
        }
        let names: Vec<Vec<u8>> = if let Some(wanted) = &self.wanted {
            vec![wanted.profile.known.ssid()]
        } else if let Some(link) = self.link.as_ref().filter(|_| !fresh) {
            let hidden = link.profile.known.hidden;
            hidden.then(|| link.bss.ssid.clone()).into_iter().collect()
        } else {
            let hidden = system.store.all().iter().filter(|known| known.hidden);
            hidden.map(Known::ssid).collect()
        };
        let (parts, next) = scan_parts(self.card.max_ssids, &names, self.names_from);
        if self.wanted.is_none() && names.len() > 1 {
            self.names_from = next;
        }
        self.parts = parts.into();
        self.scan_began = now;
        self.twins_asked = false;
        self.next_part(fresh, system, now).map_err(|error| {
            self.next_scan = Some(now + self.scan_wait);
            Failure::new(
                ErrorCode::System,
                format!("the scan did not start: {error}"),
            )
        })
    }

    /// Have the kernel do the next part of the scan.
    fn next_part(&mut self, fresh: bool, system: &mut System, now: Instant) -> io::Result<()> {
        let Some(names) = self.parts.pop_front() else {
            return Ok(());
        };
        let mut result = system.wifi.scan(self.interface.index, &names, fresh);
        if result
            .as_ref()
            .is_err_and(|error| error.raw_os_error() == Some(libc::ENETDOWN))
        {
            self.bring_up(system);
            result = system.wifi.scan(self.interface.index, &names, fresh);
        }
        match result {
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => {
                // Another program's scan is as good, but it does not ask for our names.
                if names.iter().any(|name| !name.is_empty()) {
                    self.parts.push_front(names);
                }
            }
            Err(error) => {
                self.parts.clear();
                return Err(error);
            }
            Ok(()) => {}
        }
        self.scanning = Some(now + SCAN_TIME);
        self.next_scan = None;
        self.changes.status = true;
        Ok(())
    }

    /// The radio was switched.
    pub fn set_blocked(&mut self, blocked: bool, system: &mut System, now: Instant) {
        if self.blocked == blocked {
            return;
        }
        self.changes.status = true;
        self.blocked = blocked;
        if blocked {
            self.log("Wi-Fi is switched off");
            self.leave(system);
            self.wanted = None;
            self.scanning = None;
            self.parts.clear();
            self.next_scan = None;
            self.results.clear();
            self.results_at = None;
            self.changes.networks = true;
        } else {
            self.log("Wi-Fi is switched on");
            self.paused = false;
            self.bring_up(system);
            self.next_scan = Some(now);
            self.scan_wait = FIRST_SCAN;
        }
    }

    // --- What a client sees -----------------------------------------------------------

    pub fn networks(&self, system: &System, now: Instant) -> api::Networks {
        let current = self
            .link
            .as_ref()
            .filter(|link| link.phase == Phase::Up)
            .map(|link| &link.bss.bssid);
        networks(
            &self.results,
            system.store.all(),
            current,
            self.results_at.map(|at| now.saturating_duration_since(at)),
        )
    }

    pub fn connected_to(&self, ssid: &[u8]) -> bool {
        self.link
            .as_ref()
            .is_some_and(|link| link.phase == Phase::Up && link.bss.ssid == ssid)
    }

    fn state(&self) -> State {
        if self.blocked {
            return State::Blocked;
        }
        let Some(link) = &self.link else {
            return if self.wanted.is_some() {
                State::Searching
            } else {
                State::Disconnected
            };
        };
        match link.phase {
            Phase::Authenticate | Phase::Confirm => State::Authenticating,
            Phase::Associate | Phase::Join => State::Associating,
            Phase::Handshake => State::Handshake,
            Phase::Up if self.leasing.as_ref().is_some_and(|leasing| !leasing.bound) => {
                State::GettingAddress
            }
            Phase::Up => State::Connected,
        }
    }

    pub fn status(&self, system: &mut System) -> Status {
        let mut status = Status {
            state: self.state(),
            autoconnect: !self.paused,
            scanning: self.scanning.is_some(),
            interface: Some(self.interface.name.clone()),
            mac: Some(mac_text(&self.interface.mac)),
            network: self
                .wanted
                .as_ref()
                .map(|wanted| wanted.profile.known.name.clone()),
            error: self.error.clone(),
            ..Status::default()
        };
        let Some(link) = &self.link else {
            return status;
        };
        status.network = Some(Name::of(&link.bss.ssid));
        status.security = Some(kind(&link.bss));
        status.bssid = Some(mac_text(&link.bss.bssid));
        status.frequency_mhz = Some(link.bss.frequency);
        let (number, band) = channel(link.bss.frequency);
        status.channel = Some(number);
        status.band = Some(band.to_string());
        let mut signal = link.bss.signal;
        if link.phase == Phase::Up {
            let quality = system
                .wifi
                .quality(self.interface.index, &link.bss.bssid)
                .unwrap_or_default();
            signal = quality.signal.unwrap_or(signal);
            status.rate_kbps = quality.rate.map(|rate| rate * 100);
            self.add_addresses(&mut status, system);
        }
        status.signal_dbm = Some(signal);
        status.quality = Some(api::quality(signal));
        status
    }

    fn add_addresses(&self, status: &mut Status, system: &mut System) {
        for entry in system
            .route
            .addresses(self.interface.index)
            .unwrap_or_default()
        {
            let text = format!("{}/{}", entry.address, entry.prefix);
            match entry.address {
                IpAddr::V4(_) if status.address.is_none() => status.address = Some(text),
                IpAddr::V4(_) => {}
                IpAddr::V6(_) => status.ipv6.push(text),
            }
        }
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        status.gateway = rtnl::gateway(&read("/proc/net/route"), &self.interface.name)
            .map(|gateway| gateway.to_string());
        let lease = self
            .leasing
            .as_ref()
            .and_then(|leasing| leasing.lease.as_ref());
        status.dns = lease.map_or_else(
            || {
                read("/etc/resolv.conf")
                    .lines()
                    .filter_map(|line| line.strip_prefix("nameserver "))
                    .map(|server| server.trim().to_string())
                    .collect()
            },
            |lease| lease.dns.iter().map(ToString::to_string).collect(),
        );
    }

    // --- Joining ----------------------------------------------------------------------

    /// With the results of a scan: join what was asked for, or a stored network.
    fn choose(&mut self, system: &mut System, now: Instant) {
        if self.link.is_some() || self.blocked {
            return;
        }
        if let Some(wanted) = &self.wanted {
            let ssid = wanted.profile.known.ssid();
            let seen = self.results.iter().find(|bss| bss.ssid == ssid).map(kind);
            let best = self.for_request(&wanted.profile, system, now).cloned();
            let profile = wanted.profile.clone();
            match (best, seen) {
                (Some(bss), _) => self.start(profile, bss, None, system, now),
                (None, Some(security)) => {
                    let words = if security.supported() {
                        format!("the network is {security} here, which is not what was stored or asked for")
                    } else {
                        format!("networks with {security} security are not joined")
                    };
                    self.give_up(ErrorCode::Security, words, &ssid);
                }
                (None, None) => self.try_again(
                    ErrorCode::NotFound,
                    "the network is not in reach".into(),
                    &ssid,
                    system,
                    now,
                ),
            }
            return;
        }
        if !self.paused {
            let held = |known: &Known, bss: &Bss| {
                self.refused.holds(&known.ssid(), now) || self.access_points.holds(&place(bss), now)
            };
            let card = self.abilities(system);
            let cannot =
                |known: &Known, bss: &Bss| agree(&card, &Profile::stored(known), bss).is_err();
            let (known, air) = (system.store.all(), &self.results);
            let found = automatic(known, air, |known, bss| {
                held(known, bss) || cannot(known, bss)
            })
            // With nothing else to join, joining one that cannot be tells why.
            .or_else(|| automatic(known, air, held));
            if let Some((known, bss)) = found {
                let (profile, bss) = (Profile::stored(known), bss.clone());
                self.start(profile, bss, None, system, now);
                return;
            }
        }
        self.plan_scan(system, now);
    }

    /// The access point for what a person asked for.
    fn for_request(&self, profile: &Profile, system: &System, now: Instant) -> Option<&Bss> {
        let card = self.abilities(system);
        requested(
            &self.results,
            &profile.known.ssid(),
            |air| profile.fits(air),
            |bss| self.access_points.holds(&place(bss), now),
            |bss| agree(&card, profile, bss).is_ok(),
        )
    }

    /// Without a connection, look for the stored networks now and then.
    fn plan_scan(&mut self, system: &System, now: Instant) {
        self.next_scan = None;
        if !self.paused && !self.blocked && system.store.all().iter().any(|known| known.autoconnect)
        {
            self.next_scan = Some(now + self.scan_wait);
            self.scan_wait = (self.scan_wait * 2).min(LAST_SCAN);
        }
    }

    fn give_up(&mut self, code: ErrorCode, message: String, ssid: &[u8]) {
        self.log(&format!("{}: {message}", String::from_utf8_lossy(ssid)));
        self.wanted = None;
        self.error = Some(Failure {
            code,
            message,
            network: Some(Name::of(ssid)),
        });
        self.changes.status = true;
        // Then a stored network may do.
        self.scan_wait = FIRST_SCAN;
        self.next_scan = Some(Instant::now() + FIRST_SCAN);
    }

    fn try_again(
        &mut self,
        code: ErrorCode,
        message: String,
        ssid: &[u8],
        system: &mut System,
        now: Instant,
    ) {
        match &mut self.wanted {
            Some(wanted) if wanted.tries + 1 < TRIES => {
                wanted.tries += 1;
                self.log(&format!(
                    "{}: {message}; trying again",
                    String::from_utf8_lossy(ssid)
                ));
                if let Err(failure) = self.scan(true, system, now) {
                    self.give_up(failure.code, failure.message, ssid);
                }
            }
            _ => self.give_up(code, message, ssid),
        }
    }

    fn start(
        &mut self,
        mut profile: Profile,
        bss: Bss,
        previous: Option<Mac>,
        system: &mut System,
        now: Instant,
    ) {
        let ssid = bss.ssid.clone();
        let steps = self.steps(system);
        let plan = match agree(&self.abilities(system), &profile, &bss) {
            Ok(plan) => plan,
            Err((ErrorCode::NotFound, words)) => {
                // An answer can be lost, so it is looked for again soon.
                self.access_points.add(
                    place(&bss),
                    Duration::from_secs(5),
                    Duration::from_secs(300),
                    now,
                );
                let code = ErrorCode::NotFound;
                return self.try_again(code, words.into(), &ssid, system, now);
            }
            Err((code, words)) => {
                self.refused.add(
                    ssid.clone(),
                    Duration::from_secs(60),
                    Duration::from_secs(1800),
                    now,
                );
                return self.give_up(code, words.into(), &ssid);
            }
        };
        if matches!(plan.akm, None | Some(ie::AKM_OWE)) {
            profile.known.password = None;
        }
        if self.kept.as_ref().is_some_and(|kept| kept.0 != ssid) {
            self.kept = None;
            self.drop_address(system);
        }
        self.next_scan = None;
        self.changes.status = true;
        // From an access point of the same mobility domain we have its key.
        let domain = self
            .link
            .as_ref()
            .filter(|_| previous.is_some())
            .and_then(|old| old.domain.clone())
            .filter(|(key, until)| {
                key.serves(&plan, &ssid) && until.is_none_or(|until| until > now)
            });
        let transition = domain.as_ref().filter(|_| steps).and_then(|(key, _)| {
            Transition::new(key, &plan, bss.bssid, self.interface.mac, &bss.elements)
        });
        self.log(&format!(
            "joining {} at {} ({}, {} dBm, {} MHz{}{})",
            String::from_utf8_lossy(&ssid),
            mac_text(&bss.bssid),
            kind(&bss),
            bss.signal,
            bss.frequency,
            if plan.hashed { ", hash to element" } else { "" },
            if transition.is_some() {
                ", fast transition"
            } else {
                ""
            }
        ));
        let mut link = Link {
            profile,
            bss,
            request: plan.elements.clone(),
            exchange: None,
            plan,
            phase: if steps {
                Phase::Authenticate
            } else {
                Phase::Join
            },
            previous,
            sae: None,
            tokens: 0,
            supplicant: None,
            early: Vec::new(),
            held: None,
            driver_keys: false,
            authorized: false,
            sent: None,
            master: None,
            domain,
            transition,
            deadline: Some(now + if steps { STEP_TIME } else { STEP_TIME * 2 }),
        };
        if let Err(error) = self.first_step(&mut link, steps, system) {
            let fast = link.transition.is_some();
            self.link = Some(link);
            if fast {
                let words = format!("the kernel did not begin: {error}");
                return self.join_in_full(&words, system, now);
            }
            return self.fail(
                ErrorCode::System,
                format!("the kernel did not begin: {error}"),
                system,
                now,
            );
        }
        self.link = Some(link);
    }

    fn first_step(&self, link: &mut Link, steps: bool, system: &mut System) -> io::Result<()> {
        if let Some(transition) = &link.transition {
            let request = transition.request().ok_or(io::ErrorKind::InvalidInput)?;
            let join = Join {
                interface: self.interface.index,
                bss: &link.bss,
                plan: &link.plan,
                elements: &link.plan.elements,
                previous: link.previous,
            };
            return system.wifi.authenticate_fast(&join, &request);
        }
        let password = link
            .profile
            .known
            .password
            .clone()
            .map(Zeroizing::new)
            .unwrap_or_default();
        let (own, peer) = (self.interface.mac, link.bss.bssid);
        let mut message = None;
        let wpa3 = ie::is_sae(link.plan.akm);
        let sae_by = self.sae_by(system).filter(|_| wpa3);
        if sae_by == Some(SaeBy::Steps) {
            let sae = Sae::new(link.plan.hashed, &password, &link.bss.ssid, &own, &peer)
                .ok_or(io::ErrorKind::InvalidInput)?;
            message = Some(sae.commit(None));
            link.sae = Some(sae);
        } else if wpa3 {
            // Else it asks for the authentication, and we begin then.
            link.driver_keys = sae_by == Some(SaeBy::Driver);
        } else if link.plan.akm == Some(ie::AKM_OWE) {
            let exchange = owe::Exchange::begin();
            link.request.append(&mut exchange.element());
            link.exchange = Some(exchange);
        } else if link.plan.akm.is_some() {
            let psk = crypto::psk(&password, &link.bss.ssid);
            if link.plan.mobility.is_some() {
                link.master = Some(psk);
            } else {
                link.supplicant = Supplicant::new(&link.plan, psk, peer, own, &link.bss.elements);
            }
        }
        let join = Join {
            interface: self.interface.index,
            bss: &link.bss,
            plan: &link.plan,
            elements: &link.request,
            previous: link.previous,
        };
        if steps {
            system.wifi.authenticate(&join, message.as_deref())
        } else {
            system.wifi.connect(&join, sae_by, &password)
        }
    }

    /// The fast transition did not work: join the same access point in full.
    fn join_in_full(&mut self, why: &str, system: &mut System, now: Instant) {
        let Some(link) = self.link.take() else { return };
        self.log(&format!("no fast transition: {why}"));
        self.tell_kernel(&link, system);
        // Without the old link there is no key to try it with again.
        self.start(link.profile, link.bss, link.previous, system, now);
    }

    /// The fast transition had no answer. The kernel has then forgotten the access point, so
    /// only a scan leads to it again. That join is a whole one, and nothing is held against
    /// the access point: it may have waited for our key itself.
    fn look_again(&mut self, system: &mut System, now: Instant) {
        let Some(link) = self.link.take() else { return };
        self.log("no fast transition: the access point does not answer");
        self.tell_kernel(&link, system);
        self.kept = Some((link.bss.ssid.clone(), now + KEEP_ADDRESS));
        self.changes.status = true;
        self.scan_wait = FIRST_SCAN;
        self.next_scan = Some(now);
    }

    /// Joining failed, or the connection is over.
    fn fail(&mut self, code: ErrorCode, message: String, system: &mut System, now: Instant) {
        let Some(link) = self.link.take() else { return };
        let ssid = link.bss.ssid.clone();
        self.tell_kernel(&link, system);
        self.changes.status = true;
        let was_up = link.phase == Phase::Up;
        if was_up || link.previous.is_some() {
            // The address stays for a while: the same network may be back at once.
            self.kept = Some((ssid.clone(), now + KEEP_ADDRESS));
        }
        if was_up && code == ErrorCode::LinkLost {
            // It worked, so the access point has a fair chance with the others.
            self.access_points.add(
                place(&link.bss),
                Duration::from_secs(1),
                Duration::from_secs(60),
                now,
            );
        } else {
            self.access_points.add(
                place(&link.bss),
                Duration::from_secs(5),
                Duration::from_secs(300),
                now,
            );
        }
        if code == ErrorCode::WrongPassword {
            self.refused.add(
                ssid.clone(),
                Duration::from_secs(60),
                Duration::from_secs(1800),
                now,
            );
            return self.give_up(code, message, &ssid);
        }
        if self.wanted.is_some() {
            return self.try_again(code, message, &ssid, system, now);
        }
        self.log(&format!("{}: {message}", String::from_utf8_lossy(&ssid)));
        self.error = Some(Failure {
            code,
            message,
            network: Some(Name::of(&ssid)),
        });
        self.scan_wait = FIRST_SCAN;
        self.next_scan = Some(now);
    }

    fn tell_kernel(&self, link: &Link, system: &mut System) {
        let steps = self.steps(system);
        // It may have ended by itself, and then there is nothing to leave.
        let authenticates = matches!(link.phase, Phase::Authenticate | Phase::Confirm);
        if authenticates && !steps {
            // The driver waits for the end of it.
            let _ = system
                .wifi
                .authentication_done(self.interface.index, &link.bss, 1, None);
        }
        let _ = match link.phase {
            Phase::Authenticate | Phase::Confirm if steps => {
                system.wifi.forget(self.interface.index, &link.bss.bssid)
            }
            _ => system
                .wifi
                .leave(self.interface.index, &link.bss.bssid, steps),
        };
        let old = link
            .previous
            .filter(|_| steps && link.phase == Phase::Authenticate);
        if let Some(previous) = old {
            // It may never have come to leaving the old access point.
            let _ = system.wifi.leave(self.interface.index, &previous, steps);
        }
    }

    /// Leave for good: the address goes too.
    fn leave(&mut self, system: &mut System) {
        if let Some(link) = self.link.take() {
            self.tell_kernel(&link, system);
            self.log(&format!("left {}", String::from_utf8_lossy(&link.bss.ssid)));
        }
        self.kept = None;
        self.drop_address(system);
        self.changes.status = true;
        self.changes.networks = true;
    }

    fn drop_address(&mut self, system: &mut System) {
        self.addressed = None;
        let Some(leasing) = &mut self.leasing else {
            return;
        };
        leasing.stop();
        if let Err(error) = system.route.flush(self.interface.index) {
            self.log(&format!("the address stays: {error}"));
        }
    }

    /// The daemon ends.
    pub fn end(&mut self, system: &mut System) {
        self.leave(system);
    }

    // --- What the kernel tells --------------------------------------------------------

    pub fn event(&mut self, event: &Event, system: &mut System, now: Instant) {
        match event.command {
            command::NEW_SCAN_RESULTS | command::SCAN_ABORTED => return self.scanned(system, now),
            command::CONTROL_PORT_FRAME_TX_STATUS => {
                // The kernel puts a header before the frame.
                let held = self.link.as_ref().and_then(|link| link.held.as_ref());
                if event.acknowledged
                    && held.is_some_and(|held| event.frame.ends_with(&held.fourth))
                {
                    self.install_held(system, now);
                }
                return;
            }
            command::NOTIFY_CQM if event.weak_signal => {
                if self
                    .link
                    .as_ref()
                    .is_some_and(|link| link.phase == Phase::Up)
                {
                    self.roam_wait = FIRST_ROAM_SCAN;
                    self.next_scan = Some(now);
                }
                return;
            }
            _ => {}
        }
        let steps = self.steps(system);
        let Some(link) = &self.link else { return };
        // The third address of a management frame is that of the BSS.
        let ours = event.address(2).or(event.mac) == Some(link.bss.bssid);
        match (event.command, link.phase) {
            (command::AUTHENTICATE, Phase::Authenticate | Phase::Confirm) if steps && ours => {
                self.authenticated(event, system, now)
            }
            (command::ASSOCIATE, Phase::Associate) if steps && ours => {
                if event.timed_out && link.transition.is_some() {
                    self.look_again(system, now);
                } else if event.timed_out {
                    self.fail(
                        ErrorCode::Timeout,
                        "the access point does not answer".into(),
                        system,
                        now,
                    );
                } else {
                    // After the capabilities.
                    let status = event.field(2).unwrap_or(1);
                    self.associated(status, event.elements(), system, now);
                }
            }
            (command::EXTERNAL_AUTH, Phase::Join | Phase::Authenticate | Phase::Confirm)
                if !steps =>
            {
                self.asked_to_authenticate(event, system, now)
            }
            (command::FRAME, Phase::Authenticate | Phase::Confirm)
                if !steps
                    && ours
                    && event.address(1) == Some(link.bss.bssid)
                    && event.field(0) == Some(ALGORITHM_SAE) =>
            {
                self.authenticated(event, system, now)
            }
            (command::PORT_AUTHORIZED, Phase::Join) if link.driver_keys && ours => {
                if let Some(link) = &mut self.link {
                    link.authorized = true;
                }
            }
            (command::PORT_AUTHORIZED, Phase::Handshake) if link.driver_keys && ours => {
                self.joined(system, now)
            }
            // While we authenticate, only the end of it is news.
            (command::CONNECT, Phase::Authenticate | Phase::Confirm)
                if !steps && !event.timed_out && event.status == Some(0) => {}
            (command::CONNECT, Phase::Join | Phase::Authenticate | Phase::Confirm) if !steps => {
                if event.timed_out {
                    self.fail(
                        ErrorCode::Timeout,
                        "the access point does not answer".into(),
                        system,
                        now,
                    );
                } else {
                    let status = event.status.unwrap_or(1);
                    self.associated(status, event.elements(), system, now);
                }
            }
            // Before the association such a frame is about the last connection.
            (command::DEAUTHENTICATE | command::DISASSOCIATE, Phase::Handshake | Phase::Up)
                if steps && ours =>
            {
                let by_us = event.address(1) == Some(self.interface.mac);
                self.lost(event.field(0), by_us, system, now);
            }
            (command::DISCONNECT, Phase::Handshake | Phase::Up) if !steps => {
                self.lost(event.reason, false, system, now)
            }
            (command::ROAM, Phase::Handshake | Phase::Up)
                if link.driver_keys && event.mac.is_some() =>
            {
                self.moved(event.mac.unwrap_or_default(), now)
            }
            // The card changed the access point: the keys are new, so join again.
            (command::ROAM, Phase::Handshake | Phase::Up) if !steps => {
                self.fail(
                    ErrorCode::LinkLost,
                    "the card changed to another access point".into(),
                    system,
                    now,
                );
            }
            _ => {}
        }
    }

    /// The driver changed the access point, and makes the keys for it.
    fn moved(&mut self, bssid: Mac, now: Instant) {
        let Some(link) = &mut self.link else { return };
        let same = |bss: &&Bss| bss.bssid == bssid && bss.ssid == link.bss.ssid;
        match self.results.iter().find(same) {
            Some(bss) => link.bss = bss.clone(),
            None => link.bss.bssid = bssid,
        }
        link.phase = Phase::Handshake;
        link.authorized = false;
        link.deadline = Some(now + HANDSHAKE_TIME);
        self.changes.status = true;
        self.log(&format!("the card changed to {}", mac_text(&bssid)));
    }

    /// The driver joins, and wants SAE of us.
    fn asked_to_authenticate(&mut self, event: &Event, system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        // With the status 1 the driver ends what it began.
        link.phase = Phase::Authenticate;
        if event.action != Some(EXTERNAL_START) {
            let words = "the card gave up the authentication";
            return self.fail(ErrorCode::Timeout, words.into(), system, now);
        }
        if event.bssid != Some(link.bss.bssid) || !ie::is_sae(link.plan.akm) {
            let words = "the card wants to authenticate with another access point";
            return self.fail(ErrorCode::Card, words.into(), system, now);
        }
        let password = link.profile.known.password.clone().map(Zeroizing::new);
        let sae = Sae::new(
            link.plan.hashed,
            &password.unwrap_or_default(),
            &link.bss.ssid,
            &self.interface.mac,
            &link.bss.bssid,
        );
        let Some(sae) = sae else {
            let words = "the password cannot be used with this network";
            return self.fail(ErrorCode::System, words.into(), system, now);
        };
        let message = sae.commit(None);
        link.sae = Some(sae);
        link.tokens = 0;
        self.changes.status = true;
        self.send_sae(message, system, now);
    }

    fn send_sae(&mut self, message: Vec<u8>, system: &mut System, now: Instant) {
        let steps = self.steps(system);
        let Some(link) = &mut self.link else { return };
        link.deadline = Some(now + STEP_TIME);
        let result = if steps {
            let join = Join {
                interface: self.interface.index,
                bss: &link.bss,
                plan: &link.plan,
                elements: &link.plan.elements,
                previous: link.previous,
            };
            system.wifi.authenticate(&join, Some(&message))
        } else {
            let (index, own) = (self.interface.index, self.interface.mac);
            let result = system
                .wifi
                .send_authentication(index, &own, &link.bss, &message);
            link.sent = Some((message, now + AGAIN));
            result
        };
        if let Err(error) = result {
            self.fail(
                ErrorCode::System,
                format!("the kernel did not go on: {error}"),
                system,
                now,
            );
        }
    }

    /// The access point has not answered. The deadline ends this.
    fn send_again(&mut self, system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        let Some((message, at)) = &mut link.sent else {
            return;
        };
        *at = now + AGAIN;
        let (index, own) = (self.interface.index, self.interface.mac);
        let result = system
            .wifi
            .send_authentication(index, &own, &link.bss, message);
        if let Err(error) = result {
            self.log(&format!("a message does not go out again: {error}"));
        }
    }

    /// We have done the driver's authentication, and it goes on.
    fn hand_back(&mut self, system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        link.phase = Phase::Join;
        link.sent = None;
        link.deadline = Some(now + STEP_TIME * 2);
        self.changes.status = true;
        let result = system.wifi.authentication_done(
            self.interface.index,
            &link.bss,
            0,
            link.sae.as_ref().map(Sae::pmkid),
        );
        if let Err(error) = result {
            self.fail(
                ErrorCode::System,
                format!("the kernel did not go on: {error}"),
                system,
                now,
            );
        }
    }

    fn lost(&mut self, reason: Option<u16>, by_us: bool, system: &mut System, now: Instant) {
        let Some(link) = &self.link else { return };
        let with_psk = ie::is_psk(link.plan.akm);
        if link.phase == Phase::Handshake
            && with_psk
            && link
                .supplicant
                .as_ref()
                .is_some_and(Supplicant::password_doubted)
        {
            return self.fail(
                ErrorCode::WrongPassword,
                "the password is wrong".into(),
                system,
                now,
            );
        }
        let words = match (by_us, reason) {
            (true, _) => "the access point is out of reach".to_string(),
            (false, Some(reason)) => format!(
                "the access point ended the connection: {}",
                reason_text(reason)
            ),
            (false, None) => "the connection ended".to_string(),
        };
        self.fail(ErrorCode::LinkLost, words, system, now);
    }

    /// Whether what a person asked for can be joined with the results so far.
    fn request_is_here(&self, system: &System, now: Instant) -> bool {
        let Some(wanted) = &self.wanted else {
            return false;
        };
        let card = self.abilities(system);
        self.for_request(&wanted.profile, system, now)
            .is_some_and(|bss| {
                !self.access_points.holds(&place(bss), now)
                    && agree(&card, &wanted.profile, bss).is_ok()
            })
    }

    fn scanned(&mut self, system: &mut System, now: Instant) {
        let mut twins = Vec::new();
        match system.wifi.scan_results(self.interface.index) {
            Ok(mut results) => {
                let oldest = SCAN_TIME.max(now.saturating_duration_since(self.scan_began));
                results.retain(|bss| u128::from(bss.age_ms) < oldest.as_millis());
                twins = pair(&mut results, self.card.owe());
                self.results = results;
                self.results_at = Some(now);
            }
            Err(error) => self.log(&format!("no results of the scan: {error}")),
        }
        self.scanning = None;
        if self.request_is_here(system, now) {
            self.parts.clear();
        } else if !twins.is_empty() && !std::mem::replace(&mut self.twins_asked, true) {
            twins.truncate(self.card.max_ssids.max(1));
            self.parts.push_back(twins);
        }
        if !self.parts.is_empty() {
            match self.next_part(false, system, now) {
                Ok(()) => return,
                Err(error) => self.log(&format!("the scan did not go on: {error}")),
            }
        }
        self.changes.networks = true;
        self.changes.status = true;
        if self
            .link
            .as_ref()
            .is_some_and(|link| link.phase == Phase::Up)
        {
            self.maybe_roam(system, now);
        } else {
            self.choose(system, now);
        }
    }

    fn maybe_roam(&mut self, system: &mut System, now: Instant) {
        let Some(link) = &self.link else { return };
        let quality = system
            .wifi
            .quality(self.interface.index, &link.bss.bssid)
            .unwrap_or_default();
        let Some(signal) = quality
            .signal
            .filter(|signal| *signal < system.options.roam_below)
        else {
            return;
        };
        let current = link.bss.bssid;
        let stored = match kind(&link.bss) {
            // Not from encryption to none.
            Security::EnhancedOpen => Security::EnhancedOpen,
            air => link.profile.security.unwrap_or(air),
        };
        let card = self.abilities(system);
        let held = |bss: &Bss| {
            self.access_points.holds(&place(bss), now) || agree(&card, &link.profile, bss).is_err()
        };
        if let Some(bss) = roam(
            &self.results,
            &link.bss.ssid,
            stored,
            &current,
            signal,
            held,
        )
        .cloned()
        {
            let profile = link.profile.clone();
            self.log(&format!(
                "{signal} dBm here, changing to a stronger access point"
            ));
            // The kernel leaves the old one when we authenticate with the new one, or in
            // the driver's own way.
            self.start(profile, bss, Some(current), system, now);
        } else {
            self.next_scan = Some(now + self.roam_wait);
            self.roam_wait = (self.roam_wait * 2).min(LAST_ROAM_SCAN);
        }
    }

    fn authenticated(&mut self, event: &Event, system: &mut System, now: Instant) {
        let steps = self.steps(system);
        let Some(link) = &mut self.link else { return };
        if event.timed_out && link.transition.is_some() {
            return self.look_again(system, now);
        }
        if event.timed_out {
            let failure = if link.phase == Phase::Confirm {
                // Some access points say nothing to a wrong confirm message.
                (
                    ErrorCode::WrongPassword,
                    "the password is wrong, or the access point stopped answering",
                )
            } else {
                (ErrorCode::Timeout, "the access point does not answer")
            };
            return self.fail(failure.0, failure.1.into(), system, now);
        }
        let (Some(sequence), Some(status)) = (event.field(2), event.field(4)) else {
            return;
        };
        if let Some(transition) = &mut link.transition {
            if (event.field(0), sequence) != (Some(ALGORITHM_FT), 2) {
                return;
            }
            if status != 0 {
                let words = format!("the access point refused it: {}", status_text(status));
                return self.join_in_full(&words, system, now);
            }
            return match transition.authenticated(event.elements()) {
                Ok(()) => self.associate(system, now),
                Err(why) => self.join_in_full(why, system, now),
            };
        }
        let body = event.elements();
        let Some(sae) = &mut link.sae else {
            if status != 0 {
                let words = format!(
                    "the access point refused the authentication: {}",
                    status_text(status)
                );
                return self.fail(ErrorCode::Rejected, words, system, now);
            }
            return self.associate(system, now);
        };
        let result = match (sequence, link.phase) {
            (1, Phase::Authenticate) if status == STATUS_ANTI_CLOGGING && link.tokens < 3 => {
                sae.token(body).map(|token| {
                    link.tokens += 1;
                    Some(sae.commit(Some(&token)))
                })
            }
            (1, Phase::Authenticate) => sae.receive_commit(status, body).map(|()| {
                link.phase = Phase::Confirm;
                sae.confirm()
            }),
            (2, Phase::Confirm) => sae.receive_confirm(status, body).map(|pmk| {
                if link.plan.mobility.is_some() {
                    link.master = Some(pmk);
                } else {
                    link.supplicant = Supplicant::new(
                        &link.plan,
                        pmk,
                        link.bss.bssid,
                        self.interface.mac,
                        &link.bss.elements,
                    );
                }
                None
            }),
            // Sent twice.
            _ => return,
        };
        match result {
            Ok(Some(message)) => self.send_sae(message, system, now),
            Ok(None) if steps => self.associate(system, now),
            Ok(None) => self.hand_back(system, now),
            Err(SaeError::Confirm | SaeError::Refused(STATUS_CHALLENGE_FAILURE)) => {
                self.fail(
                    ErrorCode::WrongPassword,
                    "the password is wrong".into(),
                    system,
                    now,
                );
            }
            // Status 1 to the confirm message is how others say it.
            Err(SaeError::Refused(1)) if link.phase == Phase::Confirm => {
                self.fail(
                    ErrorCode::WrongPassword,
                    "the password is wrong".into(),
                    system,
                    now,
                );
            }
            Err(SaeError::Refused(status)) => {
                let words = format!(
                    "the access point refused the authentication: {}",
                    status_text(status)
                );
                self.fail(ErrorCode::Rejected, words, system, now);
            }
            Err(SaeError::Malformed) => {
                self.fail(
                    ErrorCode::Rejected,
                    "the access point's authentication is outside of the standard".into(),
                    system,
                    now,
                );
            }
        }
    }

    fn associate(&mut self, system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        link.phase = Phase::Associate;
        link.deadline = Some(now + STEP_TIME);
        self.changes.status = true;
        let agreed = link.transition.as_ref().and_then(Transition::reassociation);
        let join = Join {
            interface: self.interface.index,
            bss: &link.bss,
            plan: &link.plan,
            elements: agreed.unwrap_or(&link.request),
            previous: link.previous,
        };
        if let Err(error) = system.wifi.associate(&join) {
            self.fail(
                ErrorCode::System,
                format!("the kernel did not associate: {error}"),
                system,
                now,
            );
        }
    }

    /// `answer`: the elements of the access point's response.
    fn associated(&mut self, status: u16, answer: &[u8], system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        if let Some(transition) = link.transition.take() {
            if status != 0 {
                let words = format!("the access point refused it: {}", status_text(status));
                return self.join_in_full(&words, system, now);
            }
            return match transition.associated(answer) {
                Ok((supplicant, actions)) => {
                    link.supplicant = Some(supplicant);
                    link.phase = Phase::Handshake;
                    link.deadline = Some(now + HANDSHAKE_TIME);
                    self.changes.status = true;
                    self.act(actions, system, now);
                }
                Err(why) => self.join_in_full(why, system, now),
            };
        }
        if status == STATUS_CHALLENGE_FAILURE && link.driver_keys {
            let words = "the password is wrong";
            return self.fail(ErrorCode::WrongPassword, words.into(), system, now);
        }
        if status != 0 {
            let words = if link.driver_keys {
                // Not every driver says at which step it was.
                "the card could not join, perhaps for a wrong password"
            } else {
                "the access point refused the association"
            };
            let words = format!("{words}: {}", status_text(status));
            return self.fail(ErrorCode::Rejected, words, system, now);
        }
        self.changes.status = true;
        if link.plan.akm.is_none() || (link.driver_keys && link.authorized) {
            return self.joined(system, now);
        }
        if let Some(exchange) = link.exchange.take() {
            link.supplicant = exchange.finish(answer).and_then(|pmk| {
                let (peer, own) = (link.bss.bssid, self.interface.mac);
                Supplicant::new(&link.plan, pmk, peer, own, &link.bss.elements)
            });
            if link.supplicant.is_none() {
                let words = "the access point's answer has no usable key for Enhanced Open";
                return self.fail(ErrorCode::Rejected, words.into(), system, now);
            }
        }
        if let Some(master) = link.master.take() {
            let entered = ft::enter(
                &master,
                &link.plan,
                &link.bss.ssid,
                link.bss.bssid,
                self.interface.mac,
                &link.bss.elements,
                answer,
            );
            let Some((key, supplicant)) = entered else {
                let words =
                    "the access point's answer for its mobility domain is outside of the standard";
                return self.fail(ErrorCode::Rejected, words.into(), system, now);
            };
            link.domain = Some((key, None));
            link.supplicant = Some(supplicant);
        }
        link.phase = Phase::Handshake;
        link.deadline = Some(now + HANDSHAKE_TIME);
        for frame in std::mem::take(&mut link.early) {
            self.key_frame(&frame, system, now);
        }
    }

    /// Frames of the packet socket.
    pub fn receive(&mut self, system: &mut System, now: Instant) {
        loop {
            let (from, frame) = match self.socket.receive() {
                Ok(Some(frame)) => frame,
                Ok(None) => return,
                Err(error) => return self.log(&format!("no key frames: {error}")),
            };
            let Some(link) = self.link.as_mut().filter(|link| link.bss.bssid == from) else {
                continue;
            };
            match link.phase {
                Phase::Handshake | Phase::Up => self.key_frame(&frame, system, now),
                Phase::Associate | Phase::Join if link.early.len() < 4 => link.early.push(frame),
                _ => {}
            }
        }
    }

    fn key_frame(&mut self, frame: &[u8], system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        let Some(supplicant) = &mut link.supplicant else {
            return;
        };
        let actions = match supplicant.receive(frame) {
            Ok(actions) => actions,
            Err(KeyError::Ignored(why)) => {
                return self.log(&format!("a key frame is ignored: {why}"))
            }
            Err(KeyError::Downgrade) => {
                let words =
                    "the access point said other things in its beacon than in the handshake";
                return self.fail(ErrorCode::Security, words.into(), system, now);
            }
        };
        self.act(actions, system, now);
    }

    /// Send the fourth message of a handshake for new keys, and do the `rest` when it has
    /// arrived. If it is lost, the access point repeats its message with the old key.
    fn send_fourth(
        &mut self,
        fourth: Vec<u8>,
        rest: Vec<Action>,
        system: &mut System,
        now: Instant,
    ) -> io::Result<()> {
        let Some(link) = &mut self.link else {
            return Ok(());
        };
        let new = |action: &Action| matches!(action, Action::InstallPairwise(_));
        let waits = link.held.is_some() || rest.iter().any(new);
        if waits && self.card.reports_key_frames {
            system
                .wifi
                .send_reported(self.interface.index, &link.bss.bssid, &fourth)?;
            let mut actions = link.held.take().map_or_else(Vec::new, |held| held.actions);
            actions.extend(rest);
            link.held = Some(Held {
                fourth,
                actions,
                until: now + DELIVERY_TIME,
            });
        } else {
            self.socket.send(&link.bss.bssid, &fourth)?;
            self.act(rest, system, now);
        }
        Ok(())
    }

    fn install_held(&mut self, system: &mut System, now: Instant) {
        if let Some(held) = self.link.as_mut().and_then(|link| link.held.take()) {
            self.act(held.actions, system, now);
        }
    }

    fn act(&mut self, actions: Vec<Action>, system: &mut System, now: Instant) {
        let Some(link) = &self.link else { return };
        let (bssid, plan, index) = (link.bss.bssid, link.plan.clone(), self.interface.index);
        let mut actions = actions.into_iter();
        while let Some(action) = actions.next() {
            let result = match action {
                Action::SendFourth(frame) => {
                    self.send_fourth(frame, actions.by_ref().collect(), system, now)
                }
                Action::SendPlain(frame) if self.card.plain_key_frames => {
                    system.wifi.send_plain(index, &bssid, &frame)
                }
                // A card without that ability encrypts it, as all frames.
                Action::Send(frame) | Action::SendPlain(frame) => self.socket.send(&bssid, &frame),
                Action::InstallPairwise(key) => {
                    system
                        .wifi
                        .install_key(index, Some(&bssid), 0, plan.pairwise, &key, None)
                }
                Action::InstallGroup {
                    management,
                    index: number,
                    key,
                    sequence,
                } => {
                    let cipher = if management {
                        plan.management.unwrap_or_default()
                    } else {
                        plan.group
                    };
                    system
                        .wifi
                        .install_key(index, None, number, cipher, &key, Some(&sequence))
                }
                Action::Complete => {
                    let result = system.wifi.open_port(index, &bssid);
                    if result.is_ok() {
                        self.joined(system, now);
                    }
                    result
                }
            };
            if let Err(error) = result {
                return self.fail(
                    ErrorCode::System,
                    format!("the kernel did not take the handshake: {error}"),
                    system,
                    now,
                );
            }
        }
    }

    fn joined(&mut self, system: &mut System, now: Instant) {
        let Some(link) = &mut self.link else { return };
        link.phase = Phase::Up;
        link.deadline = None;
        link.early.clear();
        let lifetime = link.supplicant.as_ref().and_then(Supplicant::lifetime);
        if let (Some((_, until)), Some(seconds)) = (&mut link.domain, lifetime) {
            *until = now.checked_add(Duration::from_secs(seconds.into()));
        }
        let known = &mut link.profile.known;
        let air = kind(&link.bss);
        known.security = match link.profile.security {
            // Once WPA3 alone, it stays so.
            Some(Security::Wpa3) => Security::Wpa3,
            // Not each of its access points has to have encryption.
            Some(Security::Open) => Security::Open,
            _ => air,
        };
        link.profile.security = Some(known.security);
        known.hidden |= link.bss.hidden;
        let (known, bssid, ssid) = (known.clone(), link.bss.bssid, link.bss.ssid.clone());
        self.log(&format!(
            "joined {} at {}",
            String::from_utf8_lossy(&ssid),
            mac_text(&bssid)
        ));
        self.wanted = None;
        self.kept = None;
        self.error = None;
        self.access_points.remove(&(bssid, ssid.clone()));
        self.refused.remove(&ssid);
        self.scan_wait = FIRST_SCAN;
        self.roam_wait = FIRST_ROAM_SCAN;
        self.changes = Changes {
            status: true,
            networks: true,
            known: true,
        };
        if let Err(error) = system.store.joined(known) {
            self.log(&format!("the network is not stored: {error}"));
        }
        // A card without this has no roaming by signal.
        if let Err(error) = system
            .wifi
            .watch_signal(self.interface.index, system.options.roam_below)
        {
            self.log(&format!("the card does not watch the signal: {error}"));
        }
        let same = self.addressed.as_ref() == Some(&ssid);
        self.addressed = Some(ssid);
        if let Some(leasing) = &mut self.leasing {
            let outcome = leasing.start(same, now);
            self.leased(outcome, system);
        }
    }

    // --- The address ------------------------------------------------------------------

    fn leased(&mut self, outcome: Outcome, system: &mut System) {
        match outcome {
            Outcome::Nothing => return,
            Outcome::Bound => {
                let link = self.link.as_mut();
                if let Some(supplicant) = link.and_then(|link| link.supplicant.as_mut()) {
                    supplicant.settle();
                }
                self.error = self
                    .error
                    .take()
                    .filter(|error| error.code != ErrorCode::NoAddress);
                let address = system
                    .route
                    .addresses(self.interface.index)
                    .unwrap_or_default();
                let address = address
                    .iter()
                    .find(|entry| entry.address.is_ipv4())
                    .map_or_else(|| "none".into(), |entry| entry.address.to_string());
                self.log(&format!("address {address}"));
            }
            Outcome::Failed => {
                let error = self
                    .leasing
                    .as_ref()
                    .and_then(|leasing| leasing.error.clone())
                    .unwrap_or_default();
                self.log(&format!("no address: {error}"));
                self.error = Some(Failure {
                    code: ErrorCode::NoAddress,
                    message: error,
                    network: self.addressed.as_deref().map(Name::of),
                });
            }
            Outcome::Expired => {
                self.log("the lease of the address is over");
                if let Err(error) = system.route.flush(self.interface.index) {
                    self.log(&format!("the address stays: {error}"));
                }
            }
        }
        self.changes.status = true;
    }

    /// A child of the daemon has ended.
    pub fn child_ended(&mut self, system: &mut System, now: Instant) {
        if let Some(leasing) = &mut self.leasing {
            let outcome = leasing.child_ended(now);
            self.leased(outcome, system);
        }
    }

    // --- Time -------------------------------------------------------------------------

    pub fn deadline(&self) -> Option<Instant> {
        let up = self
            .link
            .as_ref()
            .is_some_and(|link| link.phase == Phase::Up);
        let leasing = self
            .leasing
            .as_ref()
            .filter(|_| up)
            .and_then(Leasing::deadline);
        let link = self.link.as_ref().and_then(|link| link.deadline);
        let kept = self.kept.as_ref().map(|kept| kept.1);
        let held = self.held_until();
        let again = self.again_at();
        [
            self.scanning,
            self.next_scan,
            leasing,
            link,
            kept,
            held,
            again,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn held_until(&self) -> Option<Instant> {
        let held = self.link.as_ref()?.held.as_ref()?;
        Some(held.until)
    }

    fn again_at(&self) -> Option<Instant> {
        self.link.as_ref()?.sent.as_ref().map(|sent| sent.1)
    }

    pub fn tick(&mut self, system: &mut System, now: Instant) {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        if due(self.held_until()) {
            self.install_held(system, now);
        }
        if due(self.kept.as_ref().map(|kept| kept.1)) {
            self.kept = None;
            self.drop_address(system);
        }
        if due(self.link.as_ref().and_then(|link| link.deadline)) {
            self.too_late(system, now);
        }
        if due(self.again_at()) {
            self.send_again(system, now);
        }
        if due(self.scanning) {
            self.log("the scan did not end");
            self.parts.clear();
            self.scanned(system, now);
        }
        if due(self.next_scan) {
            self.next_scan = None;
            if let Err(failure) = self.scan(self.link.is_none(), system, now) {
                self.log(&failure.message);
            }
        }
        if self
            .link
            .as_ref()
            .is_some_and(|link| link.phase == Phase::Up)
        {
            if let Some(leasing) = &mut self.leasing {
                let outcome = leasing.tick(now);
                self.leased(outcome, system);
            }
        }
    }

    fn too_late(&mut self, system: &mut System, now: Instant) {
        let Some(link) = &self.link else { return };
        if link.transition.is_some() {
            return self.look_again(system, now);
        }
        let doubted = ie::is_psk(link.plan.akm)
            && link
                .supplicant
                .as_ref()
                .is_some_and(Supplicant::password_doubted);
        let (code, words) = match link.phase {
            Phase::Confirm => (
                ErrorCode::WrongPassword,
                "the password is wrong, or the access point stopped answering",
            ),
            Phase::Handshake if doubted => (ErrorCode::WrongPassword, "the password is wrong"),
            Phase::Handshake => (ErrorCode::Timeout, "the 4-way handshake did not end"),
            _ => (ErrorCode::Timeout, "the access point does not answer"),
        };
        self.fail(code, words.into(), system, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::tests::rsn_of;
    use crate::ie::{AKM_PSK, AKM_SAE, CIPHER_BIP_CMAC_128, CIPHER_CCMP_128, CIPHER_GCMP_256};
    use crate::netlink::tests::Kernel;
    use crate::netlink::{generic, get, get_u16, get_u32, Attributes};
    use crate::nl80211::authentication;
    use crate::store::tests::known;

    fn bss(number: u8, signal: i32, cipher: u32, akm: u32, capabilities: u16) -> Bss {
        Bss {
            bssid: [2, 0, 0, 0, number, 0],
            ssid: b"home".to_vec(),
            air_name: None,
            frequency: 2412,
            signal,
            capability: 0,
            elements: rsn_of(&[cipher], &[akm], capabilities),
            hidden: false,
            age_ms: 0,
        }
    }

    #[test]
    fn a_request_passes_over_what_the_card_cannot_do() {
        const PROTECTED: u16 = 0xc0;
        let card = ie::Abilities {
            ciphers: vec![CIPHER_CCMP_128, CIPHER_BIP_CMAC_128],
            ..ie::Abilities::default()
        };
        let mut wanted = known("home", Security::Wpa2, 0, 0);
        wanted.password = Some("insert_password".into()); // notsecret
        let mut profile = Profile::stored(&wanted);
        profile.security = None;
        let air = [
            // A cipher and WPA3, which the card has not.
            bss(1, -30, CIPHER_GCMP_256, AKM_PSK, 0),
            bss(2, -40, CIPHER_CCMP_128, AKM_SAE, PROTECTED),
            bss(3, -60, CIPHER_CCMP_128, AKM_PSK, 0),
        ];
        let takes = |air: &[Bss], profile: &Profile| {
            let joinable = |bss: &Bss| agree(&card, profile, bss).is_ok();
            requested(air, b"home", |air| profile.fits(air), |_| false, joinable)
                .map(|bss| (bss.bssid[4], agree(&card, profile, bss).err()))
        };
        assert_eq!(takes(&air, &profile), Some((3, None)));
        let (number, error) = takes(&air[..2], &profile).unwrap();
        assert_eq!((number, error.unwrap().0), (1, ErrorCode::Card));
        // A password that no WPA2 network can have.
        profile.known.password = Some("short".into()); // notsecret
        assert_eq!(
            takes(&air[2..], &profile).unwrap().1.unwrap().0,
            ErrorCode::InvalidPassword
        );
        profile.known.password = None;
        assert_eq!(
            takes(&air, &profile).unwrap().1.unwrap().0,
            ErrorCode::NeedsPassword
        );
    }

    // --- A card whose driver joins, played by the test --------------------------------

    const NL80211: u16 = 28;
    const OWN: Mac = [2, 0, 0, 0, 9, 0];

    struct FullMac {
        station: Station,
        system: System,
        kernel: Kernel,
        /// Of no interest, but they have to answer.
        _others: [Kernel; 2],
        access_point: Sae,
        bss: Bss,
        directory: std::path::PathBuf,
        now: Instant,
    }

    impl FullMac {
        fn new(name: &str, offload: bool, password: &str) -> Self {
            Self::with(name, offload, password, AKM_SAE, Security::Wpa3)
        }

        fn with(name: &str, offload: bool, password: &str, akm: u32, security: Security) -> Self {
            let (socket, kernel) = Kernel::new();
            let (events, silent) = Kernel::new();
            let (route, links) = Kernel::new();
            let directory =
                std::env::temp_dir().join(format!("stormwifi-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            let mut system = System {
                wifi: Wifi::over(socket, events, NL80211),
                route: Route::over(route),
                store: Store::open(&directory).unwrap(),
                options: Options {
                    roam_below: -70,
                    driver_joins: false,
                    dhcp: None,
                },
            };
            let card = Card {
                commands: vec![command::CONNECT.into()],
                abilities: ie::Abilities {
                    ciphers: vec![CIPHER_CCMP_128, CIPHER_BIP_CMAC_128],
                    sae: !offload,
                    owe: true,
                    ..ie::Abilities::default()
                },
                sae_offload: offload,
                ..Card::default()
            };
            let interface = Interface {
                index: 7,
                name: "wlan7".into(),
                mac: OWN,
                wiphy: 0,
            };
            let now = Instant::now();
            let packets = PacketSocket::silent();
            let mut station = Station::with(interface, card, packets, &mut system, false, now);
            let bss = bss(1, -40, CIPHER_CCMP_128, akm, 0xc0);
            let access_point = Sae::new(false, password, b"home", &bss.bssid, &OWN).unwrap();
            let profile = Profile::stored(&known("home", security, 0, 0));
            station.start(profile, bss.clone(), None, &mut system, now);
            Self {
                station,
                system,
                kernel,
                _others: [silent, links],
                access_point,
                bss,
                directory,
                now,
            }
        }

        fn asked(&self, command: u8) -> Vec<u8> {
            self.kernel.asked(|payload| payload[0] == command)[4..].to_vec()
        }

        /// The kernel says something to the daemon alone.
        fn say(&mut self, command: u8, attributes: Attributes) {
            let attributes = Attributes::new().u32(3, 7).and(attributes);
            self.kernel.say(NL80211, &generic(command, &attributes));
            for event in self.system.wifi.own_events().unwrap() {
                self.station.event(&event, &mut self.system, self.now);
            }
        }

        fn about(&self) -> Attributes {
            Attributes::new().bytes(6, &self.bss.bssid)
        }

        fn ask_to_authenticate(&mut self) {
            let request = Attributes::new()
                .u32(260, EXTERNAL_START)
                .bytes(52, b"home")
                .bytes(245, &self.bss.bssid);
            self.say(command::EXTERNAL_AUTH, request);
        }

        /// A frame of the access point.
        fn frame(&mut self, message: &[u8]) {
            let bssid = self.bss.bssid;
            let frame = authentication(&OWN, &bssid, &bssid, message);
            self.say(command::FRAME, Attributes::new().bytes(51, &frame));
        }

        /// The message in the frame that we sent, from its transaction number on.
        fn sent(&self) -> Vec<u8> {
            let request = self.asked(command::FRAME);
            assert_eq!(get_u32(&request, 38), Some(2412));
            let frame = get(&request, 51).unwrap();
            let bssid = self.bss.bssid;
            assert_eq!(frame, authentication(&bssid, &OWN, &bssid, &frame[26..]));
            frame[26..].to_vec()
        }

        fn phase(&self) -> Option<Phase> {
            self.station.link.as_ref().map(|link| link.phase)
        }

        fn code(&self) -> Option<ErrorCode> {
            self.station.error.as_ref().map(|error| error.code)
        }
    }

    impl Drop for FullMac {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn wpa3_with_a_driver_that_asks_for_the_authentication() {
        let mut lab = FullMac::new("external", false, "insert_password");
        let connect = lab.asked(command::CONNECT);
        // SAE, by hunting, and we take the part of it; no password goes to the driver.
        assert_eq!(get_u32(&connect, 53), Some(4));
        assert_eq!(get(&connect, 298), Some(&[1][..]));
        assert!(get(&connect, 261).is_some() && get(&connect, 277).is_none());
        assert_eq!(lab.phase(), Some(Phase::Join));

        lab.ask_to_authenticate();
        let commit = lab.sent();
        lab.access_point.receive_commit(0, &commit[4..]).unwrap();
        // It is lost, and goes out again.
        lab.now += AGAIN;
        assert!(lab.station.deadline().is_some_and(|at| at <= lab.now));
        lab.station.tick(&mut lab.system, lab.now);
        assert_eq!(lab.sent(), commit);

        // Both messages of the access point come at once.
        lab.frame(&lab.access_point.commit(None));
        assert_eq!(lab.phase(), Some(Phase::Confirm));
        let confirm = lab.sent();
        let pmk = lab.access_point.receive_confirm(0, &confirm[4..]);
        assert!(pmk.is_ok());
        lab.frame(&lab.access_point.confirm().unwrap());
        let done = lab.asked(command::EXTERNAL_AUTH);
        assert_eq!(get_u16(&done, 72), Some(0));
        assert_eq!(get(&done, 245), Some(&lab.bss.bssid[..]));
        assert_eq!(get(&done, 85), Some(&lab.access_point.pmkid()[..]));
        assert_eq!(lab.phase(), Some(Phase::Join));
        assert_eq!(lab.station.again_at(), None);

        // The driver associates, and the handshake is ours, with the key of SAE.
        lab.say(command::CONNECT, lab.about().u16(72, 0));
        assert_eq!(lab.phase(), Some(Phase::Handshake));
        let link = lab.station.link.as_ref().unwrap();
        assert!(link.supplicant.is_some() && !link.driver_keys);
    }

    #[test]
    fn a_wrong_password_ends_the_driver_s_authentication() {
        let mut lab = FullMac::new("external-wrong", false, "other_password");
        lab.ask_to_authenticate();
        let commit = lab.sent();
        lab.access_point.receive_commit(0, &commit[4..]).unwrap();
        lab.frame(&lab.access_point.commit(None));
        lab.sent();
        lab.frame(&lab.access_point.confirm().unwrap());
        assert_eq!(lab.code(), Some(ErrorCode::WrongPassword));
        let done = lab.asked(command::EXTERNAL_AUTH);
        assert_eq!(get_u16(&done, 72), Some(1));
        lab.asked(command::DISCONNECT);
        assert_eq!(lab.phase(), None);
    }

    #[test]
    fn a_driver_that_gives_up_or_wants_another_access_point() {
        let mut lab = FullMac::new("external-abort", false, "insert_password");
        lab.ask_to_authenticate();
        lab.say(command::EXTERNAL_AUTH, Attributes::new().u32(260, 1));
        assert_eq!((lab.phase(), lab.code()), (None, Some(ErrorCode::Timeout)));
        let mut lab = FullMac::new("external-other", false, "insert_password");
        lab.bss.bssid[5] = 1;
        lab.ask_to_authenticate();
        assert_eq!((lab.phase(), lab.code()), (None, Some(ErrorCode::Card)));
        assert!(lab.kernel.not_asked(|payload| payload[0] == command::FRAME));
    }

    #[test]
    fn enhanced_open_with_a_driver_that_joins() {
        let begin = |name| {
            let (akm, open) = (ie::AKM_OWE, Security::EnhancedOpen);
            let lab = FullMac::with(name, false, "insert_password", akm, open);
            let connect = lab.asked(command::CONNECT);
            assert_eq!(get_u32(&connect, 53), Some(0));
            // Our key, after what the handshake repeats.
            let sent = get(&connect, 42).unwrap();
            let plan = lab.station.link.as_ref().unwrap().plan.elements.clone();
            assert_eq!(sent[..plan.len()], plan);
            assert_eq!(sent[plan.len()..][..5], [255, 35, 32, 19, 0]);
            assert_eq!(sent.len(), plan.len() + 37);
            lab
        };
        let mut lab = begin("owe");
        let answer = owe::Exchange::begin().element();
        lab.say(command::CONNECT, lab.about().u16(72, 0).bytes(78, &answer));
        assert_eq!(lab.phase(), Some(Phase::Handshake));
        assert!(lab.station.link.as_ref().unwrap().supplicant.is_some());

        // The answer has no key.
        let mut lab = begin("owe-no-key");
        lab.say(command::CONNECT, lab.about().u16(72, 0));
        assert_eq!((lab.phase(), lab.code()), (None, Some(ErrorCode::Rejected)));
    }

    #[test]
    fn wpa3_with_a_driver_that_does_it_all() {
        // It may tell of the keys after the association, or before.
        for (name, first) in [("offload", false), ("offload-early", true)] {
            let mut lab = FullMac::new(name, true, "insert_password");
            let connect = lab.asked(command::CONNECT);
            assert_eq!(get_u32(&connect, 53), Some(4));
            assert_eq!(get(&connect, 277), Some(&b"insert_password"[..]));
            assert!(get(&connect, 261).is_none());
            if first {
                lab.say(command::PORT_AUTHORIZED, lab.about());
                assert_eq!(lab.phase(), Some(Phase::Join));
            }
            lab.say(command::CONNECT, lab.about().u16(72, 0));
            if !first {
                assert_eq!(lab.phase(), Some(Phase::Handshake));
                lab.say(command::PORT_AUTHORIZED, lab.about());
            }
            assert_eq!(lab.phase(), Some(Phase::Up));
            assert_eq!(lab.system.store.all().len(), 1);
            // The keys are the driver's.
            let ours = [command::NEW_KEY, command::SET_STATION];
            assert!(lab.kernel.not_asked(|payload| ours.contains(&payload[0])));

            // It moves to another access point of the network by itself.
            lab.bss.bssid[5] = 1;
            lab.say(command::ROAM, lab.about());
            assert_eq!(lab.phase(), Some(Phase::Handshake));
            lab.say(command::PORT_AUTHORIZED, lab.about());
            assert_eq!(lab.phase(), Some(Phase::Up));
            assert!(lab.station.connected_to(b"home"));
        }
    }

    #[test]
    fn a_driver_that_does_it_all_with_a_wrong_password() {
        for (name, status, code) in [
            ("offload-wrong", 15, ErrorCode::WrongPassword),
            ("offload-refused", 1, ErrorCode::Rejected),
        ] {
            let mut lab = FullMac::new(name, true, "insert_password");
            lab.say(command::CONNECT, lab.about().u16(72, status));
            assert_eq!((lab.phase(), lab.code()), (None, Some(code)));
            assert!(lab.system.store.all().is_empty());
        }
    }
}
