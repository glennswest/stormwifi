//! The daemon: the interfaces, the clients on the socket, and the loop around them.

use crate::access::{self, Access, Rules};
use crate::api::{self, Answer, Call, ErrorCode, Event, Failure, Line, Request, State, Status};
use crate::nl80211::{command, Event as KernelEvent, Wifi};
use crate::radio::{self, Choice};
use crate::rfkill::{Blocked, Rfkill};
use crate::rtnl::Route;
use crate::station::{Changes, Options, Station, System};
use crate::store::Store;
use crate::sys;
use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// The longest request, and the most that waits for a client that does not read.
const LONGEST_LINE: usize = 1 << 16;
const MOST_WAITING: usize = 1 << 20;
const MOST_CLIENTS: usize = 64;
/// So that nobody but root can take all the places.
const MOST_OF_ONE_USER: usize = 16;

pub struct Settings {
    pub socket: PathBuf,
    /// The group that may use the socket beside root.
    pub group: Option<u32>,
    /// The group that may do everything. With it the socket is open to everyone, and
    /// `access` says who may ask what.
    pub administrators: Option<String>,
    pub store: PathBuf,
    /// Only these interfaces; all if there is none.
    pub interfaces: Vec<String>,
    pub options: Options,
}

struct Client {
    user: u32,
    stream: UnixStream,
    input: Vec<u8>,
    output: Vec<u8>,
    subscribed: bool,
    gone: bool,
}

impl Client {
    fn send(&mut self, line: &Line) {
        let mut text = serde_json::to_vec(line).expect("a line of plain values");
        text.push(b'\n');
        self.output.extend_from_slice(&text);
        self.flush();
    }

    fn flush(&mut self) {
        while !self.output.is_empty() {
            match self.stream.write(&self.output) {
                Ok(count) => drop(self.output.drain(..count)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.gone = true;
                    return;
                }
            }
        }
        self.gone |= self.output.len() > MOST_WAITING;
    }

    /// The whole lines that have come.
    fn lines(&mut self) -> Vec<Vec<u8>> {
        let mut buffer = [0; 4096];
        loop {
            match self.stream.read(&mut buffer) {
                Ok(0) => {
                    self.gone = true;
                    break;
                }
                Ok(count) => self.input.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.gone |= error.kind() != io::ErrorKind::WouldBlock;
                    break;
                }
            }
            if self.input.len() > LONGEST_LINE {
                break;
            }
        }
        let mut lines = Vec::new();
        while let Some(end) = self.input.iter().position(|byte| *byte == b'\n') {
            lines.push(self.input.drain(..=end).collect());
        }
        self.gone |= self.input.len() > LONGEST_LINE;
        lines
    }
}

pub struct Daemon {
    settings: Settings,
    rules: Rules,
    system: System,
    rfkill: Option<Rfkill>,
    /// The last choice was airplane mode.
    airplane: bool,
    stations: Vec<Station>,
    listener: UnixListener,
    clients: Vec<Client>,
    signals: OwnedFd,
}

fn listen(path: &Path, group: Option<u32>, mode: u32) -> io::Result<UnixListener> {
    if let Some(directory) = path.parent() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(directory)?;
    }
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another daemon listens at {}", path.display()),
        ));
    }
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    std::os::unix::fs::chown(path, None, group)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

impl Daemon {
    pub fn new(settings: Settings) -> io::Result<Self> {
        let context = |what: &str| {
            let what = what.to_string();
            move |error: io::Error| io::Error::new(error.kind(), format!("{what}: {error}"))
        };
        let signals = sys::signals(&[libc::SIGTERM, libc::SIGINT, libc::SIGCHLD])?;
        let store = Store::open(&settings.store).map_err(context("the stored networks"))?;
        let system = System {
            wifi: Wifi::open().map_err(context("nl80211"))?,
            route: Route::open().map_err(context("rtnetlink"))?,
            store,
            options: settings.options.clone(),
        };
        let last = radio::last(&settings.store);
        let airplane = last.is_some_and(|(choice, _)| choice == Choice::Airplane);
        let rfkill = match Rfkill::open() {
            Ok(mut rfkill) => {
                if let Some((choice, true)) = last {
                    println!(
                        "stormwifid: the radios were left at \"{}\", and go there",
                        choice.word()
                    );
                    let done = match choice {
                        Choice::Airplane => rfkill.block_every_kind(true),
                        _ => rfkill.block(choice == Choice::Off),
                    }
                    .and_then(|()| rfkill.receive())
                    .and_then(|()| radio::remember(&settings.store, choice));
                    if let Err(error) = done {
                        eprintln!("stormwifid: the radio switches: {error}");
                    }
                }
                Some(rfkill)
            }
            Err(error) => {
                println!("stormwifid: no radio switches: /dev/rfkill: {error}");
                None
            }
        };
        let mode = match (&settings.administrators, settings.group) {
            (Some(_), _) => 0o666,
            (None, Some(_)) => 0o660,
            (None, None) => 0o600,
        };
        let listener =
            listen(&settings.socket, settings.group, mode).map_err(context("the socket"))?;
        let mut this = Self {
            rules: Rules::new(settings.administrators.clone()),
            settings,
            system,
            rfkill,
            airplane,
            stations: Vec::new(),
            listener,
            clients: Vec::new(),
            signals,
        };
        this.find_interfaces(Instant::now());
        println!(
            "stormwifid: {} ready at {}",
            env!("CARGO_PKG_VERSION"),
            this.settings.socket.display()
        );
        Ok(this)
    }

    /// What holds the interface off, or without one all Wi-Fi of the machine.
    fn blocked(&self, station: Option<usize>) -> Blocked {
        let radio = station.map(|at| self.stations[at].interface.wiphy);
        self.rfkill
            .as_ref()
            .map(|rfkill| rfkill.blocked(radio))
            .unwrap_or_default()
    }

    /// Follow the interfaces that come and go.
    fn find_interfaces(&mut self, now: Instant) {
        let found = match self.system.wifi.interfaces() {
            Ok(found) => found,
            Err(error) => return eprintln!("stormwifid: the interfaces: {error}"),
        };
        let mut gone = false;
        self.stations.retain(|station| {
            let stays = found.contains(&station.interface);
            if !stays {
                println!("stormwifid: {}: gone", station.interface.name);
                gone = true;
            }
            stays
        });
        // The switch of a new card may have come with it.
        self.switched(now);
        for interface in found {
            let wanted = self.settings.interfaces.is_empty()
                || self.settings.interfaces.contains(&interface.name);
            if !wanted
                || self
                    .stations
                    .iter()
                    .any(|station| station.interface == interface)
            {
                continue;
            }
            let name = interface.name.clone();
            let blocked = self
                .rfkill
                .as_ref()
                .is_some_and(|rfkill| rfkill.blocked(Some(interface.wiphy)).any());
            match Station::new(interface, &mut self.system, blocked, now) {
                Ok(station) => {
                    let off = if blocked { ", switched off" } else { "" };
                    println!("stormwifid: {name}: found{off}");
                    self.stations.push(station);
                }
                Err(error) => eprintln!("stormwifid: {name}: {error}"),
            }
        }
        self.stations.sort_by_key(|station| station.interface.index);
        if gone && self.stations.is_empty() {
            let status = self.status(None);
            self.tell(&Event::Status(Box::new(status)));
        }
    }

    pub fn run(mut self) -> io::Result<()> {
        loop {
            let now = Instant::now();
            let timeout = self
                .stations
                .iter()
                .filter_map(Station::deadline)
                .min()
                .map_or(-1, |at| {
                    // Rounded up, or the loop would turn until the time has come.
                    i32::try_from(at.saturating_duration_since(now).as_millis() + 1)
                        .unwrap_or(i32::MAX)
                });
            let mut wanted = vec![
                (self.signals.as_raw_fd(), false),
                (self.system.wifi.raw(), false),
                (self.listener.as_raw_fd(), false),
            ];
            // poll leaves out a negative one.
            wanted.push((self.rfkill.as_ref().map_or(-1, Rfkill::raw), false));
            wanted.extend(self.stations.iter().map(|station| (station.raw(), false)));
            let own = wanted.len();
            wanted.push((self.system.wifi.raw_own(), false));
            let first_client = wanted.len();
            wanted.extend(
                self.clients
                    .iter()
                    .map(|client| (client.stream.as_raw_fd(), !client.output.is_empty())),
            );
            // Some may have come with the answers to our requests, and poll does not see those.
            let waiting = self.system.wifi.has_own_events();
            let ready = sys::poll(&wanted, if waiting { 0 } else { timeout })?;
            let now = Instant::now();

            if ready[0] && self.signals(now)? {
                return self.end();
            }
            if ready[1] {
                self.kernel_events(now);
            }
            if ready[own] || waiting {
                self.own_events(now);
            }
            for (station, ready) in self.stations.iter_mut().zip(&ready[4..own]) {
                if *ready {
                    station.receive(&mut self.system, now);
                }
            }
            if ready[3] {
                self.switched(now);
            }
            for (at, ready) in ready[first_client..].iter().enumerate() {
                if *ready {
                    self.serve(at, now);
                }
            }
            if ready[2] {
                self.accept();
            }
            for station in &mut self.stations {
                station.tick(&mut self.system, now);
            }
            self.tell_changes(now);
            self.clients.retain(|client| !client.gone);
        }
    }

    /// True when it is time to end.
    fn signals(&mut self, now: Instant) -> io::Result<bool> {
        let mut end = false;
        while let Some(signal) = sys::next_signal(&self.signals)? {
            if signal == libc::SIGCHLD {
                for station in &mut self.stations {
                    station.child_ended(&mut self.system, now);
                }
            } else {
                end = true;
            }
        }
        Ok(end)
    }

    fn end(mut self) -> io::Result<()> {
        for station in &mut self.stations {
            station.end(&mut self.system);
        }
        println!("stormwifid: ended");
        fs::remove_file(&self.settings.socket)
    }

    fn kernel_events(&mut self, now: Instant) {
        let events = match self.system.wifi.events() {
            Ok(events) => events,
            Err(error) => {
                // Some were lost. The times that each step has find out what went wrong.
                eprintln!("stormwifid: events of the kernel: {error}");
                return self.find_interfaces(now);
            }
        };
        for event in events {
            if matches!(
                event.command,
                command::NEW_INTERFACE | command::DELETE_INTERFACE | command::SET_INTERFACE
            ) {
                self.find_interfaces(now);
                continue;
            }
            self.tell_station(&event, now);
        }
    }

    fn tell_station(&mut self, event: &KernelEvent, now: Instant) {
        for station in self
            .stations
            .iter_mut()
            .filter(|station| Some(station.interface.index) == event.interface)
        {
            station.event(event, &mut self.system, now);
        }
    }

    /// What the kernel says to us alone.
    fn own_events(&mut self, now: Instant) {
        match self.system.wifi.own_events() {
            Ok(events) => {
                for event in events {
                    self.tell_station(&event, now);
                }
            }
            // The times that each step has find out what went wrong.
            Err(error) => eprintln!("stormwifid: messages of the kernel: {error}"),
        }
    }

    fn switched(&mut self, now: Instant) {
        let Some(rfkill) = &mut self.rfkill else {
            return;
        };
        if let Err(error) = rfkill.receive() {
            eprintln!("stormwifid: /dev/rfkill: {error}");
            self.rfkill = None;
        }
        for station in &mut self.stations {
            let radio = Some(station.interface.wiphy);
            let blocked = self
                .rfkill
                .as_ref()
                .is_some_and(|rfkill| rfkill.blocked(radio).any());
            station.set_blocked(blocked, &mut self.system, now);
        }
    }

    // --- Clients ----------------------------------------------------------------------

    fn accept(&mut self) {
        while let Ok((stream, _)) = self.listener.accept() {
            let Ok(user) = sys::peer_user(stream.as_raw_fd()) else {
                continue;
            };
            let same = self.clients.iter().filter(|client| client.user == user);
            if self.clients.len() >= MOST_CLIENTS
                || (user != 0 && same.count() >= MOST_OF_ONE_USER)
                || stream.set_nonblocking(true).is_err()
            {
                continue;
            }
            self.clients.push(Client {
                user,
                stream,
                input: Vec::new(),
                output: Vec::new(),
                subscribed: false,
                gone: false,
            });
        }
    }

    fn serve(&mut self, at: usize, now: Instant) {
        self.clients[at].flush();
        for line in self.clients[at].lines() {
            let answer = match serde_json::from_slice::<Call>(&line) {
                Ok(call) => {
                    let id = call.id;
                    let (user, subscribes) =
                        (self.clients[at].user, call.request == Request::Subscribe);
                    match self
                        .allowed(user, &call.request)
                        .and_then(|()| self.answer(call, user, now))
                    {
                        Ok(answer) => {
                            self.clients[at].subscribed |= subscribes;
                            Line::Answer { id, answer }
                        }
                        Err(error) => Line::Error { id, error },
                    }
                }
                Err(error) => {
                    // The number may still be readable.
                    let id = serde_json::from_slice::<serde_json::Value>(&line)
                        .ok()
                        .and_then(|value| value["id"].as_u64())
                        .unwrap_or(0);
                    Line::Error {
                        id,
                        error: Failure::new(ErrorCode::BadRequest, error.to_string()),
                    }
                }
            };
            self.clients[at].send(&answer);
        }
    }

    fn station(&mut self, name: Option<&str>) -> Option<usize> {
        match name {
            Some(name) => self
                .stations
                .iter()
                .position(|station| station.interface.name == name),
            None => (!self.stations.is_empty()).then_some(0),
        }
    }

    fn status(&mut self, station: Option<usize>) -> Status {
        let mut status = match station {
            Some(at) => self.stations[at].status(&mut self.system),
            None => Status::default(),
        };
        status.interfaces = self
            .stations
            .iter()
            .map(|station| station.interface.name.clone())
            .collect();
        status.blocked = self.blocked(station);
        status.airplane = self.airplane && self.rfkill.as_ref().is_some_and(Rfkill::all_off);
        if station.is_none() && status.blocked.any() {
            // Some machines take the card away with the switch.
            status.state = State::Blocked;
        }
        status
    }

    fn known(&self) -> Vec<api::KnownNetwork> {
        let connected = |ssid: &[u8]| {
            self.stations
                .iter()
                .any(|station| station.connected_to(ssid))
        };
        let mut known: Vec<_> = self.system.store.all().iter().collect();
        known.sort_by_key(|known| std::cmp::Reverse((known.priority, known.last_used)));
        known
            .into_iter()
            .map(|known| known.public(connected(&known.ssid())))
            .collect()
    }

    /// It is asked each time, as people sign in and out while a client is connected.
    fn allowed(&self, user: u32, request: &Request) -> Result<(), Failure> {
        let name = match request {
            Request::Connect(connect) => Some(&connect.name),
            Request::Change(change) => Some(&change.name),
            Request::Forget(name) => Some(name),
            _ => None,
        };
        let owner = name
            .and_then(api::Name::bytes)
            .and_then(|ssid| self.system.store.get(&ssid))
            .map(|known| known.owner);
        access::allowed(self.rules.of(user), user, request, owner)
            .map_err(|words| Failure::new(ErrorCode::NotAllowed, words))
    }

    fn answer(&mut self, call: Call, user: u32, now: Instant) -> Result<Answer, Failure> {
        let at = self.station(call.interface.as_deref());
        let no_card = || Failure::new(ErrorCode::NoCard, "there is no such Wi-Fi interface");
        if call.interface.is_some() && at.is_none() {
            return Err(no_card());
        }
        let not_stored = || Failure::new(ErrorCode::NotFound, "the network is not stored");
        let system = |error: io::Error| {
            Failure::new(ErrorCode::System, format!("the stored networks: {error}"))
        };
        match call.request {
            Request::Status => return Ok(Answer::Status(Box::new(self.status(at)))),
            Request::Networks => {
                let at = at.ok_or_else(no_card)?;
                return Ok(Answer::Networks(
                    self.stations[at].networks(&self.system, now),
                ));
            }
            Request::Known => {
                return Ok(Answer::Known {
                    known: self.known(),
                })
            }
            Request::Subscribe => {}
            Request::Scan => {
                self.stations[at.ok_or_else(no_card)?].scan(true, &mut self.system, now)?
            }
            Request::Connect(connect) => self.stations[at.ok_or_else(no_card)?].connect(
                &connect,
                user,
                &mut self.system,
                now,
            )?,
            Request::Disconnect => {
                self.stations[at.ok_or_else(no_card)?].disconnect(&mut self.system)
            }
            Request::Forget(name) => {
                let ssid = name.bytes().ok_or_else(not_stored)?;
                if !self.system.store.forget(&ssid).map_err(system)? {
                    return Err(not_stored());
                }
                for station in &mut self.stations {
                    station.forgotten(&ssid, &mut self.system, now);
                }
                self.tell_known();
            }
            Request::Change(change) => {
                let mut known = change
                    .name
                    .bytes()
                    .and_then(|ssid| self.system.store.get(&ssid).cloned())
                    .ok_or_else(not_stored)?;
                known.autoconnect = change.autoconnect.unwrap_or(known.autoconnect);
                known.priority = change.priority.unwrap_or(known.priority);
                if let Some(password) = change.password {
                    if password.is_empty()
                        || password.len() > 128
                        || !known.security.takes_password()
                    {
                        return Err(Failure::new(
                            ErrorCode::InvalidPassword,
                            "this cannot be the network's password",
                        ));
                    }
                    known.password = Some(password);
                }
                self.system.store.put(known.clone()).map_err(system)?;
                for station in &mut self.stations {
                    station.changed(&known, now);
                }
                self.tell_known();
            }
            Request::Radio { on } | Request::Airplane { on } => {
                let every_kind = matches!(call.request, Request::Airplane { .. });
                // Airplane mode switched on is the radios switched off.
                let on = on != every_kind;
                let rfkill = self.rfkill.as_mut().ok_or_else(|| {
                    Failure::new(ErrorCode::System, "this machine has no radio switches")
                })?;
                if every_kind {
                    rfkill.block_every_kind(!on)
                } else {
                    rfkill.block(!on)
                }
                .map_err(|error| {
                    Failure::new(ErrorCode::System, format!("/dev/rfkill: {error}"))
                })?;
                let choice = match (on, every_kind) {
                    (true, _) => Choice::On,
                    (false, true) => Choice::Airplane,
                    (false, false) => Choice::Off,
                };
                self.airplane = choice == Choice::Airplane;
                if let Err(error) = radio::remember(&self.settings.store, choice) {
                    eprintln!("stormwifid: the radio switch is not stored: {error}");
                }
                self.switched(now);
                // The stations may have been off before, and then say nothing by themselves.
                let status = self.status(at);
                self.tell(&Event::Status(Box::new(status)));
                let blocked = self.blocked(at.filter(|_| call.interface.is_some()));
                if on && blocked.hard {
                    return Err(Failure::new(
                        ErrorCode::Blocked,
                        "the switch on the machine has Wi-Fi off",
                    ));
                }
            }
        }
        Ok(Answer::Done)
    }

    fn tell(&mut self, event: &Event) {
        let rules = &self.rules;
        for client in self
            .clients
            .iter_mut()
            .filter(|client| client.subscribed && rules.of(client.user) != Access::Nothing)
        {
            client.send(&Line::Event(event.clone()));
        }
    }

    fn tell_known(&mut self) {
        for station in &mut self.stations {
            station.changes.known = false;
        }
        let known = self.known();
        self.tell(&Event::Known { known });
    }

    fn tell_changes(&mut self, now: Instant) {
        let all: Vec<Changes> = self
            .stations
            .iter_mut()
            .map(|station| std::mem::take(&mut station.changes))
            .collect();
        let heard = self.clients.iter().any(|client| client.subscribed);
        if !heard {
            return;
        }
        for (at, changes) in all.iter().enumerate() {
            if changes.status {
                let status = self.status(Some(at));
                self.tell(&Event::Status(Box::new(status)));
            }
            if changes.networks {
                let networks = self.stations[at].networks(&self.system, now);
                self.tell(&Event::Networks(networks));
            }
        }
        if all.iter().any(|changes| changes.known) {
            self.tell_known();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Client, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        (
            Client {
                user: 0,
                stream: ours,
                input: Vec::new(),
                output: Vec::new(),
                subscribed: false,
                gone: false,
            },
            theirs,
        )
    }

    #[test]
    fn lines_come_whole() {
        let (mut client, mut other) = pair();
        other.write_all(b"one\ntw").unwrap();
        assert_eq!(client.lines(), [b"one\n"]);
        other.write_all(b"o\n\n").unwrap();
        assert_eq!(client.lines(), [&b"two\n"[..], b"\n"]);
        assert!(!client.gone);
        drop(other);
        assert!(client.lines().is_empty() && client.gone);
    }

    #[test]
    fn a_line_without_an_end_and_a_deaf_client_are_let_go() {
        let (mut client, mut other) = pair();
        other.set_nonblocking(true).unwrap();
        for _ in 0..100 {
            let _ = other.write(&[b'a'; 4096]);
            client.lines();
        }
        assert!(client.gone);
        let (mut client, _other) = pair();
        let error = Failure::new(ErrorCode::System, "a".repeat(100_000));
        for _ in 0..30 {
            client.send(&Line::Error {
                id: 1,
                error: error.clone(),
            });
        }
        assert!(client.gone);
    }

    #[test]
    fn the_socket_is_for_those_that_it_should_be_for() {
        let directory = std::env::temp_dir().join(format!("sw-{}", std::process::id()));
        let path = directory.join("s.sock");
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let first = listen(&path, None, 0o600).unwrap();
        assert_eq!(mode(), 0o600);
        assert_eq!(
            listen(&path, None, 0o600).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(first);
        // SAFETY: getgid takes nothing and cannot fail.
        let group = unsafe { libc::getgid() };
        let second = listen(&path, Some(group), 0o660).unwrap();
        assert_eq!(mode(), 0o660);
        drop(second);
        // Whatever the umask is.
        let _third = listen(&path, None, 0o666).unwrap();
        assert_eq!(mode(), 0o666);
        fs::remove_dir_all(&directory).unwrap();
    }
}
