//! The page: what it shows of the service, and what a click asks of it.

use crate::service::{Known, Service};
use std::path::PathBuf;
use stormsettings_api::{Button, Context, Control, Dialog, Event, Level, Page, Row, Section, View};
use stormwifi::api::{
    Change, Connect, ErrorCode, KnownNetwork, Name, Network, Request, State, Status,
};
use stormwifi::ie::Security;

/// How often to look for networks while the page is shown.
const SCAN_MS: u32 = 30_000;
/// More would be of no use to anyone.
const MOST_NETWORKS: usize = 200;

/// The dialog that is open.
#[derive(Clone, PartialEq)]
enum Open {
    /// Asks for the password of this network.
    Password(Name),
    /// A network that does not say its name.
    Hidden,
    /// A stored network.
    Stored(Name),
}

pub struct Wifi {
    service: Service,
    open: Option<Open>,
    /// What is typed in the dialog. It goes when the dialog does.
    name: String,
    password: String,
    /// Why the last thing was refused.
    refused: Option<String>,
}

fn security(security: Security) -> &'static str {
    match security {
        Security::Open => "Open",
        Security::Wpa2 => "WPA2",
        Security::Wpa3 => "WPA3",
        Security::Wpa2Wpa3 => "WPA2/WPA3",
        Security::Legacy => "WEP or WPA, which are not secure",
        Security::EnhancedOpen => "Enhanced Open",
        Security::Enterprise => "Enterprise, which cannot be joined",
        Security::Other => "A kind that cannot be joined",
    }
}

fn state(state: State) -> &'static str {
    match state {
        State::NoCard => "There is no Wi-Fi card",
        State::Blocked => "Wi-Fi is off",
        State::Disconnected => "Not connected",
        State::Searching => "Looking for the network",
        State::Authenticating | State::Associating | State::Handshake => "Connecting",
        State::GettingAddress => "Waiting for an address",
        State::Connected => "Connected",
    }
}

/// Icons of the page's own: no icon theme has to have them.
fn icon(quality: u8) -> &'static str {
    match quality {
        75.. => "/usr/share/stormsettings/pages/wifi/signal-excellent.svg",
        50.. => "/usr/share/stormsettings/pages/wifi/signal-good.svg",
        25.. => "/usr/share/stormsettings/pages/wifi/signal-ok.svg",
        _ => "/usr/share/stormsettings/pages/wifi/signal-weak.svg",
    }
}

fn field(id: &str, title: &str, password: bool, focus: bool) -> Row {
    Row::new(id, title).control(Control::Text {
        value: String::new(),
        placeholder: String::new(),
        password,
        focus,
    })
}

/// The row of a network in reach. One name can be there with two kinds of security.
fn row_id(network: &Network) -> String {
    format!("join {} {}", network.name.ssid_hex, network.security)
}

fn stored_id(network: &KnownNetwork) -> String {
    format!("stored {}", network.name.ssid_hex)
}

fn joins(state: State) -> bool {
    matches!(
        state,
        State::Searching
            | State::Authenticating
            | State::Associating
            | State::Handshake
            | State::GettingAddress
    )
}

/// The password of this network was not right the last time.
fn wants_password(status: &Status, name: &Name) -> bool {
    status.error.as_ref().is_some_and(|error| {
        matches!(
            error.code,
            ErrorCode::WrongPassword | ErrorCode::InvalidPassword | ErrorCode::NeedsPassword
        ) && error.network.as_ref().and_then(Name::bytes) == name.bytes()
    })
}

fn status_line(view: View, status: &Status, refused: Option<&str>) -> View {
    let network = status.network.as_ref().map(Name::shown);
    let words = state(status.state);
    if let Some(refused) = refused {
        return view.status(Level::Error, refused);
    }
    match (status.state, &status.error, network) {
        (State::Connected, _, Some(network)) => {
            view.status(Level::Success, format!("Connected to {network}"))
        }
        // Joined without an address is no progress any more.
        (state, error, Some(network))
            if joins(state) && (state != State::GettingAddress || error.is_none()) =>
        {
            view.status(Level::Info, format!("{network}: {}", words.to_lowercase()))
        }
        (State::Blocked | State::NoCard, _, _) | (_, None, _) => view.status(Level::Info, words),
        (_, Some(error), _) => {
            let about = error.network.as_ref().map(Name::shown);
            let about = about.map(|name| format!("{name}: ")).unwrap_or_default();
            view.status(Level::Error, format!("{about}{}", error.message))
        }
    }
}

fn switches(status: &Status) -> Section {
    let hard = status.blocked.hard;
    let mut wifi = Row::new("wifi", "Wi-Fi")
        .switch(!status.blocked.any())
        .enabled(!hard);
    if hard {
        wifi = wifi.subtitle("The switch on the machine has it off");
    }
    Section::new("").row(wifi).row(
        Row::new("airplane", "Airplane mode")
            .subtitle("Wi-Fi, Bluetooth and all other radios off")
            .switch(status.airplane),
    )
}

fn details(status: &Status) -> Option<Section> {
    let network = status.network.as_ref()?;
    let connected = status.state == State::Connected;
    let button = if connected { "Disconnect" } else { "Cancel" };
    let mut section = Section::new("Connection").row(
        Row::new("disconnect", network.shown())
            .icon(icon(status.quality.unwrap_or(0)))
            .subtitle(state(status.state))
            .button(button),
    );
    let speed = status
        .rate_kbps
        .map(|rate| format!("{}.{} Mbit/s", rate / 1000, rate % 1000 / 100));
    let list = |list: &[String]| (!list.is_empty()).then(|| list.join(", "));
    let signal = status.quality.map(|quality| format!("{quality} %"));
    let channel = status
        .channel
        .zip(status.band.as_ref())
        .map(|(channel, band)| format!("{channel} ({band})"));
    for (title, value) in [
        ("Address", status.address.clone()),
        ("Gateway", status.gateway.clone()),
        ("DNS", list(&status.dns)),
        ("IPv6", list(&status.ipv6)),
        ("Speed", speed),
        ("Signal", signal),
        ("Channel", channel),
        (
            "Security",
            status.security.map(|kind| security(kind).into()),
        ),
        ("Address of the card", status.mac.clone()),
    ] {
        if let Some(value) = value {
            section = section.row(Row::new("", title).subtitle(value));
        }
    }
    Some(section)
}

fn in_reach(known: &Known, status: &Status) -> Section {
    let mut section = Section::new("Networks");
    for network in known.networks.networks.iter().take(MOST_NETWORKS) {
        let mut notes = vec![security(network.security).to_string()];
        if network.connected {
            notes.insert(0, "Connected".into());
        } else if network.known {
            notes.insert(0, "Known".into());
        }
        notes.push(format!("{} %", network.quality));
        let mut row = Row::new(row_id(network), network.name.shown())
            .icon(icon(network.quality))
            .subtitle(notes.join(" · "))
            .enabled(network.supported);
        if network.supported && !network.connected {
            row = row.clickable();
        }
        section = section.row(row);
    }
    if known.networks.networks.is_empty() {
        let words = if status.scanning || known.networks.age_ms.is_none() {
            "Looking for networks"
        } else {
            "No network is in reach"
        };
        section = section.row(Row::new("", words));
    }
    section
        .row(Row::new("hidden", "Hidden network").button("Connect…"))
        .row(
            Row::new("scan", "Look again")
                .enabled(!status.scanning)
                .button("Scan"),
        )
}

fn stored(known: &Known) -> Option<Section> {
    if known.stored.is_empty() {
        return None;
    }
    let mut section = Section::new("Known networks");
    for network in &known.stored {
        let by_itself = if network.autoconnect {
            "joined by itself"
        } else {
            "joined only when asked"
        };
        section = section.row(
            Row::new(stored_id(network), network.name.shown())
                .subtitle(format!("{} · {by_itself}", security(network.security)))
                .clickable(),
        );
    }
    Some(section)
}

impl Wifi {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            service: Service::new(socket),
            open: None,
            name: String::new(),
            password: String::new(),
            refused: None,
        }
    }

    fn close(&mut self) {
        self.open = None;
        self.name.clear();
        self.password.clear();
    }

    fn show(&mut self, open: Open) {
        self.close();
        self.refused = None;
        self.open = Some(open);
    }

    fn ask(&mut self, request: Request) {
        self.refused = self.service.ask(request).err();
    }

    fn dialog(&self, open: &Open, known: &Known) -> Option<Dialog> {
        let (title, text, rows, buttons) = match open {
            Open::Password(name) => (
                format!("Connect to {}", name.shown()),
                String::new(),
                vec![field("password", "Password", true, true)],
                vec![
                    Button::new("close", "Cancel"),
                    Button::new("connect", "Connect").primary(),
                ],
            ),
            Open::Hidden => (
                "Connect to a hidden network".to_string(),
                "Leave the password empty for an open network.".to_string(),
                vec![
                    field("name", "Name", false, true),
                    field("password", "Password", true, false),
                ],
                vec![
                    Button::new("close", "Cancel"),
                    Button::new("connect", "Connect").primary(),
                ],
            ),
            Open::Stored(name) => {
                // It may have gone since.
                let network = known.stored.iter().find(|network| network.name == *name)?;
                let mut rows =
                    vec![Row::new("autoconnect", "Join by itself").switch(network.autoconnect)];
                let mut buttons = vec![Button::new("forget", "Forget")];
                if network.security.takes_password() {
                    rows.push(field("password", "New password", true, false));
                    buttons.push(Button::new("save", "Save password"));
                }
                buttons.push(Button::new("close", "Close").primary());
                (name.shown(), String::new(), rows, buttons)
            }
        };
        Some(Dialog {
            title,
            text,
            rows,
            buttons,
        })
    }

    /// The button of the dialog, or Enter in a field of it.
    fn confirm(&mut self) {
        let password = (!self.password.is_empty()).then(|| self.password.clone());
        let request = match self.open.clone() {
            Some(Open::Password(name)) if password.is_some() => Request::Connect(Connect {
                name,
                password,
                ..Connect::default()
            }),
            Some(Open::Hidden) if Name::text(&self.name).bytes().is_some() => {
                Request::Connect(Connect {
                    name: Name::text(&self.name),
                    password,
                    hidden: true,
                    ..Connect::default()
                })
            }
            Some(Open::Stored(name)) if password.is_some() => Request::Change(Change {
                name,
                password,
                ..Change::default()
            }),
            // Something is still missing.
            _ => return,
        };
        self.close();
        self.ask(request);
    }

    fn clicked(&mut self, id: &str) {
        match id {
            "close" => self.close(),
            "connect" | "save" => self.confirm(),
            "forget" => {
                if let Some(Open::Stored(name)) = self.open.clone() {
                    self.close();
                    self.ask(Request::Forget(name));
                }
            }
            "disconnect" => self.ask(Request::Disconnect),
            "scan" => self.ask(Request::Scan),
            "hidden" => self.show(Open::Hidden),
            _ => self.row(id),
        }
    }

    /// A network in reach or a stored one.
    fn row(&mut self, id: &str) {
        let (join, stored) = {
            let known = self.service.known();
            let networks = &known.networks.networks;
            let join = networks.iter().find(|one| row_id(one) == id).map(|one| {
                let wrong = known
                    .status
                    .as_ref()
                    .is_some_and(|status| wants_password(status, &one.name));
                let asks = one.security.takes_password() && (!one.known || wrong);
                (one.name.clone(), asks)
            });
            let stored = known.stored.iter().find(|one| stored_id(one) == id);
            (join, stored.map(|one| one.name.clone()))
        };
        if let Some((name, asks)) = join {
            if asks {
                self.show(Open::Password(name));
            } else {
                self.ask(Request::Connect(Connect {
                    name,
                    ..Connect::default()
                }));
            }
        } else if let Some(name) = stored {
            self.show(Open::Stored(name));
        }
    }

    fn scan(&self) {
        let ready = self.service.known().status.as_ref().is_some_and(|status| {
            !status.scanning && !matches!(status.state, State::Blocked | State::NoCard)
        });
        // Nobody asked for this one, so nobody is told if the card is busy.
        if ready {
            let _ = self.service.ask(Request::Scan);
        }
    }
}

impl Page for Wifi {
    fn start(&mut self, cx: &mut Context) {
        if let Some(wake) = cx.waker() {
            if let Err(error) = self.service.follow(wake) {
                self.refused = Some(error.to_string());
            }
        }
    }

    fn available(&mut self, _: &mut Context) -> bool {
        self.service.is_there()
    }

    fn render(&mut self, _: &mut Context) -> View {
        let known = self.service.known();
        let view = View::new().refresh_ms(SCAN_MS);
        let Some(status) = &known.status else {
            return match self.refused.as_ref().or(known.problem.as_ref()) {
                Some(problem) => view.status(Level::Error, problem),
                None => view.status(Level::Info, "Asking the Wi-Fi service"),
            };
        };
        let mut view = status_line(view, status, self.refused.as_deref());
        view = view.section(switches(status));
        if !matches!(status.state, State::Blocked | State::NoCard) {
            if let Some(section) = details(status) {
                view = view.section(section);
            }
            view = view.section(in_reach(&known, status));
        }
        if let Some(section) = stored(&known) {
            view = view.section(section);
        }
        match self
            .open
            .as_ref()
            .and_then(|open| self.dialog(open, &known))
        {
            Some(dialog) => view.dialog(dialog),
            None => view,
        }
    }

    fn handle(&mut self, event: Event, _: &mut Context) {
        match event {
            Event::Opened { .. } => {
                self.refused = None;
                self.scan();
            }
            Event::Tick => self.scan(),
            Event::Left | Event::DialogClosed => self.close(),
            Event::Clicked { id } => self.clicked(&id),
            Event::Switched { id, on } => match (id.as_str(), self.open.clone()) {
                ("wifi", _) => self.ask(Request::Radio { on }),
                ("airplane", _) => self.ask(Request::Airplane { on }),
                ("autoconnect", Some(Open::Stored(name))) => self.ask(Request::Change(Change {
                    name,
                    autoconnect: Some(on),
                    ..Change::default()
                })),
                _ => {}
            },
            Event::Edited { id, text } => self.typed(&id, text),
            Event::Submitted { id, text } => {
                self.typed(&id, text);
                self.confirm();
            }
            _ => {}
        }
    }
}

impl Wifi {
    fn typed(&mut self, id: &str, text: String) {
        match id {
            "name" => self.name = text,
            "password" => self.password = text,
            _ => {}
        }
    }
}
