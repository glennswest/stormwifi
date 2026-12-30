//! The command line on the daemon's API.

use std::io::{self, BufRead, IsTerminal, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use stormwifi::api::{
    self, Answer, Change, Connect, ErrorCode, Event, Failure, KnownNetwork, Name, Networks,
    Request, State, Status,
};
use stormwifi::client::Client;

const USAGE: &str = "usage: stormwifi [--interface NAME] [--socket PATH] [--json] COMMAND
  status                       the connection
  list [--no-scan]             the networks in reach, after a new scan
  connect NETWORK [OPTION]...  join a network; asks for a password if one is needed
      --password-stdin         read the password from the standard input
      --hidden                 the network does not say its name
      --no-autoconnect         do not join it by itself later
      --priority NUMBER        the highest is joined first (0)
      --no-wait                do not wait until it is joined
  disconnect                   leave, and stay off until the next connect
  known                        the stored networks
  forget NETWORK               remove a stored network
  set NETWORK [OPTION]...      change a stored network
      --autoconnect yes|no     whether it is joined by itself
      --priority NUMBER        the highest is joined first
      --password-stdin         read a new password from the standard input
  radio on|off                 switch the Wi-Fi radios
  monitor                      show the changes as they come
A NETWORK is its name, or hex: and its bytes in hexadecimal.";

/// The longest that joining takes, with three tries, and an address.
const JOIN_TIME: Duration = Duration::from_secs(90);
/// A scan has up to four parts if there are many hidden networks.
const SCAN_TIME: Duration = Duration::from_secs(60);

enum Problem {
    Usage(String),
    Failure(Failure),
    Io(io::Error),
}

impl From<io::Error> for Problem {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Failure> for Problem {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

fn usage(words: impl Into<String>) -> Problem {
    Problem::Usage(words.into())
}

fn name(text: &str) -> Result<Name, Problem> {
    let name = match text.strip_prefix("hex:") {
        Some(hex) => Name {
            ssid: String::new(),
            ssid_hex: hex.to_string(),
        },
        None => Name::text(text),
    };
    name.bytes()
        .map(|_| name)
        .ok_or_else(|| usage(format!("{text} is no name of a network")))
}

/// A line from the standard input; on a terminal the letters do not show.
fn password(ask: bool) -> io::Result<String> {
    let input = io::stdin();
    let hide = ask && input.is_terminal();
    // SAFETY: termios is plain numbers, which tcgetattr fills.
    let mut mode: libc::termios = unsafe { std::mem::zeroed() };
    let set = |mode: &libc::termios| {
        // SAFETY: a mode from tcgetattr for the same terminal.
        stormwifi::sys::check(unsafe {
            libc::tcsetattr(io::stdin().as_raw_fd(), libc::TCSAFLUSH, mode)
        })
    };
    if hide {
        // SAFETY: the pointer is to a whole termios.
        stormwifi::sys::check(unsafe { libc::tcgetattr(input.as_raw_fd(), &mut mode) })?;
        eprint!("Password: ");
        io::stderr().flush()?;
        let mut quiet = mode;
        quiet.c_lflag &= !libc::ECHO;
        set(&quiet)?;
    }
    let mut line = String::new();
    let result = input.lock().read_line(&mut line);
    if hide {
        set(&mode)?;
        eprintln!();
    }
    result?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

struct Command {
    client: Client,
    json: bool,
}

/// A name for the terminal: no control characters of a stranger's network.
fn shown(name: &Name) -> String {
    if name
        .ssid
        .chars()
        .any(|letter| letter.is_control() || letter == char::REPLACEMENT_CHARACTER)
    {
        format!("hex:{}", name.ssid_hex)
    } else {
        name.ssid.clone()
    }
}

fn state(state: State) -> &'static str {
    match state {
        State::NoCard => "no Wi-Fi interface",
        State::Blocked => "switched off",
        State::Disconnected => "not connected",
        State::Searching => "looking for the network",
        State::Authenticating => "authenticating",
        State::Associating => "associating",
        State::Handshake => "exchanging keys",
        State::GettingAddress => "waiting for an address",
        State::Connected => "connected",
    }
}

fn status_lines(status: &Status) -> String {
    let mut lines = vec![("state", state(status.state).to_string())];
    let mut add = |name, value: Option<String>| lines.extend(value.map(|value| (name, value)));
    if status.blocked.hard {
        add(
            "switch",
            Some("the machine's own switch has Wi-Fi off".into()),
        );
    }
    add("interface", status.interface.clone());
    add("network", status.network.as_ref().map(shown));
    add(
        "security",
        status.security.map(|security| security.to_string()),
    );
    add("access point", status.bssid.clone());
    add(
        "signal",
        status
            .signal_dbm
            .zip(status.quality)
            .map(|(signal, quality)| format!("{quality}% ({signal} dBm)")),
    );
    add(
        "channel",
        status
            .channel
            .zip(status.band.as_ref())
            .map(|(channel, band)| format!("{channel} ({band})")),
    );
    add(
        "speed",
        status
            .rate_kbps
            .map(|rate| format!("{}.{} Mbit/s", rate / 1000, rate % 1000 / 100)),
    );
    add("address", status.address.clone());
    add("gateway", status.gateway.clone());
    add(
        "DNS",
        (!status.dns.is_empty()).then(|| status.dns.join(", ")),
    );
    add(
        "IPv6",
        (!status.ipv6.is_empty()).then(|| status.ipv6.join(", ")),
    );
    add(
        "autoconnect",
        (!status.autoconnect && status.interface.is_some())
            .then(|| "off until the next connect".into()),
    );
    add(
        "last error",
        status.error.as_ref().map(|error| {
            let network = error
                .network
                .as_ref()
                .map(|name| format!("{}: ", shown(name)))
                .unwrap_or_default();
            format!("{network}{}", error.message)
        }),
    );
    lines
        .iter()
        .map(|(name, value)| format!("{name:<13} {value}\n"))
        .collect()
}

fn network_lines(networks: &Networks) -> String {
    let mut text = format!(
        "  {:<32} {:<14} {:>6} {:>7}  {}\n",
        "NETWORK", "SECURITY", "SIGNAL", "CHANNEL", "NOTES"
    );
    for network in &networks.networks {
        let mut notes = Vec::new();
        if network.known {
            notes.push("known".to_string());
        }
        if !network.supported {
            notes.push("cannot be joined".to_string());
        }
        if network.access_points > 1 {
            notes.push(format!("{} access points", network.access_points));
        }
        let mark = if network.connected { '*' } else { ' ' };
        let line = format!(
            "{mark} {:<32} {:<14} {:>5}% {:>7}  {}",
            shown(&network.name),
            network.security,
            network.quality,
            network.channel,
            notes.join(", ")
        );
        text.push_str(line.trim_end());
        text.push('\n');
    }
    if networks.hidden > 0 {
        text.push_str(&format!("  and {} without a name\n", networks.hidden));
    }
    text
}

fn known_lines(known: &[KnownNetwork]) -> String {
    let mut text = format!(
        "  {:<32} {:<14} {:>8}  {}\n",
        "NETWORK", "SECURITY", "PRIORITY", "AUTOCONNECT"
    );
    for network in known {
        let mark = if network.connected { '*' } else { ' ' };
        let automatic = if network.autoconnect { "yes" } else { "no" };
        text.push_str(&format!(
            "{mark} {:<32} {:<14} {:>8}  {automatic}\n",
            shown(&network.name),
            network.security,
            network.priority
        ));
    }
    text
}

impl Command {
    fn ask(&mut self, request: Request) -> Result<Answer, Problem> {
        Ok(self.client.ask(request)??)
    }

    fn show(&self, value: &impl serde::Serialize, lines: String) -> Result<(), Problem> {
        let text = if self.json {
            serde_json::to_string(value).map_err(io::Error::from)? + "\n"
        } else {
            lines
        };
        io::stdout().write_all(text.as_bytes())?;
        Ok(())
    }

    fn status(&mut self) -> Result<Status, Problem> {
        match self.ask(Request::Status)? {
            Answer::Status(status) => Ok(*status),
            other => Err(unexpected(&other)),
        }
    }

    fn list(&mut self, scan: bool) -> Result<(), Problem> {
        if scan {
            self.ask(Request::Subscribe)?;
            self.ask(Request::Scan)?;
            let end = Instant::now() + SCAN_TIME;
            while !matches!(self.event_until(end)?, Event::Networks(_)) {}
        }
        match self.ask(Request::Networks)? {
            Answer::Networks(networks) => self.show(&networks, network_lines(&networks)),
            other => Err(unexpected(&other)),
        }
    }

    fn event_until(&mut self, end: Instant) -> Result<Event, Problem> {
        let left = end
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        self.client.wait_at_most(Some(left))?;
        let event = self.client.event().map_err(|error| match error.kind() {
            io::ErrorKind::WouldBlock => io::Error::new(
                io::ErrorKind::TimedOut,
                "the daemon did not get there in time",
            ),
            _ => error,
        })?;
        self.client.wait_at_most(None)?;
        Ok(event)
    }

    fn connect(&mut self, mut request: Connect, wait: bool) -> Result<(), Problem> {
        self.ask(Request::Subscribe)?;
        loop {
            self.ask(Request::Connect(request.clone()))?;
            if !wait {
                return Ok(());
            }
            match self.joined() {
                Err(Problem::Failure(failure))
                    if failure.code == ErrorCode::NeedsPassword
                        && request.password.is_none()
                        && io::stdin().is_terminal() =>
                {
                    request.password = Some(password(true)?);
                }
                Err(problem) => return Err(problem),
                Ok(status) => return self.show(&status, status_lines(&status)),
            }
        }
    }

    /// Wait for the end of joining.
    fn joined(&mut self) -> Result<Status, Problem> {
        let end = Instant::now() + JOIN_TIME;
        // What came before the request is not about it.
        let mut status = self.status()?;
        self.client.forget_events();
        loop {
            match (status.state, &status.error) {
                (State::Connected, _) => return Ok(status),
                (
                    State::Disconnected | State::Blocked | State::NoCard | State::GettingAddress,
                    Some(error),
                ) => return Err(error.clone().into()),
                (State::Blocked | State::NoCard, None) => {
                    return Err(Failure::new(ErrorCode::NoCard, state(status.state)).into())
                }
                _ => {}
            }
            loop {
                if let Event::Status(new) = self.event_until(end)? {
                    status = *new;
                    break;
                }
            }
        }
    }

    fn monitor(&mut self) -> Result<(), Problem> {
        self.ask(Request::Subscribe)?;
        let status = self.status()?;
        self.show(
            &Event::Status(Box::new(status.clone())),
            status_lines(&status) + "\n",
        )?;
        loop {
            let event = self.client.event()?;
            let lines = match &event {
                Event::Status(status) => status_lines(status),
                Event::Networks(networks) => network_lines(networks),
                Event::Known { known } => known_lines(known),
            };
            self.show(&event, lines + "\n")?;
        }
    }
}

fn unexpected(answer: &Answer) -> Problem {
    Problem::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("an unexpected answer: {answer:?}"),
    ))
}

fn number(text: Option<String>) -> Result<i32, Problem> {
    text.and_then(|text| text.parse().ok())
        .ok_or_else(|| usage("--priority wants a number"))
}

fn run(mut arguments: impl Iterator<Item = String>) -> Result<(), Problem> {
    let mut socket = PathBuf::from(api::SOCKET);
    let mut interface = None;
    let mut json = false;
    let action = loop {
        let Some(argument) = arguments.next() else {
            return Err(usage("what to do?"));
        };
        match argument.as_str() {
            "--socket" => {
                socket = arguments
                    .next()
                    .ok_or_else(|| usage("--socket wants a path"))?
                    .into()
            }
            "--interface" => {
                interface = Some(
                    arguments
                        .next()
                        .ok_or_else(|| usage("--interface wants a name"))?,
                )
            }
            "--json" => json = true,
            "--version" => {
                println!("stormwifi {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => break argument,
        }
    };
    // Everything is read before the daemon is asked, so a mistake changes nothing.
    let mut open = || {
        let client = Client::open(&socket, interface.take()).map_err(|error| {
            let words = match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    "there is no Wi-Fi card, or stormwifid does not run".to_string()
                }
                _ => error.to_string(),
            };
            io::Error::new(error.kind(), format!("{}: {words}", socket.display()))
        })?;
        Ok::<_, Problem>(Command { client, json })
    };
    let needs_name = matches!(action.as_str(), "connect" | "forget" | "set");
    let network = if needs_name {
        name(
            &arguments
                .next()
                .ok_or_else(|| usage(format!("{action} wants the name of a network")))?,
        )?
    } else {
        Name::default()
    };
    let mut end = |arguments: &mut dyn Iterator<Item = String>| match arguments.next() {
        Some(more) => Err(usage(format!("{more}: {action} does not take this"))),
        None => open(),
    };
    match action.as_str() {
        "status" => {
            let mut command = end(&mut arguments)?;
            let status = command.status()?;
            command.show(&status, status_lines(&status))
        }
        "list" => {
            let first = arguments.next();
            let scan = first.as_deref() != Some("--no-scan");
            let mut rest = first.filter(|_| scan).into_iter().chain(arguments);
            end(&mut rest)?.list(scan)
        }
        "known" => {
            let mut command = end(&mut arguments)?;
            match command.ask(Request::Known)? {
                Answer::Known { known } => command.show(&known, known_lines(&known)),
                other => Err(unexpected(&other)),
            }
        }
        "disconnect" => end(&mut arguments)?.ask(Request::Disconnect).map(|_| ()),
        "forget" => end(&mut arguments)?
            .ask(Request::Forget(network))
            .map(|_| ()),
        "monitor" => end(&mut arguments)?.monitor(),
        "radio" => {
            let on = match arguments.next().as_deref() {
                Some("on") => true,
                Some("off") => false,
                _ => return Err(usage("radio wants on or off")),
            };
            end(&mut arguments)?.ask(Request::Radio { on }).map(|_| ())
        }
        "connect" => {
            let mut request = Connect {
                name: network,
                ..Connect::default()
            };
            let mut wait = true;
            while let Some(option) = arguments.next() {
                match option.as_str() {
                    "--password-stdin" => request.password = Some(password(false)?),
                    "--hidden" => request.hidden = true,
                    "--no-autoconnect" => request.autoconnect = Some(false),
                    "--priority" => request.priority = Some(number(arguments.next())?),
                    "--no-wait" => wait = false,
                    _ => return Err(usage(format!("{option}: connect does not take this"))),
                }
            }
            open()?.connect(request, wait)
        }
        "set" => {
            let mut change = Change {
                name: network,
                ..Change::default()
            };
            while let Some(option) = arguments.next() {
                match option.as_str() {
                    "--password-stdin" => change.password = Some(password(false)?),
                    "--priority" => change.priority = Some(number(arguments.next())?),
                    "--autoconnect" => {
                        change.autoconnect = Some(match arguments.next().as_deref() {
                            Some("yes") => true,
                            Some("no") => false,
                            _ => return Err(usage("--autoconnect wants yes or no")),
                        });
                    }
                    _ => return Err(usage(format!("{option}: set does not take this"))),
                }
            }
            open()?.ask(Request::Change(change)).map(|_| ())
        }
        _ => Err(usage(format!("{action} is no command"))),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Problem::Usage(words)) => {
            eprintln!("stormwifi: {words}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Problem::Failure(failure)) => {
            eprintln!("stormwifi: {}", failure.message);
            ExitCode::FAILURE
        }
        // `stormwifi list | head`
        Err(Problem::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(Problem::Io(error)) => {
            eprintln!("stormwifi: {error}");
            ExitCode::FAILURE
        }
    }
}
