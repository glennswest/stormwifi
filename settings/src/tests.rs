//! Each element of the page, against a service that the test plays.

use crate::page::Wifi;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use stormsettings_api::{
    run, Control, Dialog, Event, FromPage, Input, Level, Manifest, Row, ToPage, View,
};
use stormwifi::api::{
    self, Answer, Call, ErrorCode, Failure, KnownNetwork, Line, Name, Network, Networks, Request,
    State, Status,
};
use stormwifi::ie::Security;
use stormwifi::rfkill::Blocked;

const WAIT: Duration = Duration::from_secs(10);

/// What the service says, and what it was asked to do.
struct World {
    status: Status,
    networks: Networks,
    known: Vec<KnownNetwork>,
    refuse: Option<Failure>,
    listeners: Vec<UnixStream>,
}

struct Lab {
    directory: PathBuf,
    world: Arc<Mutex<World>>,
    asked: Receiver<Request>,
    to_page: Sender<Input>,
    from_page: Receiver<FromPage>,
    view: View,
}

fn network(ssid: &str, security: Security, quality: u8) -> Network {
    Network {
        name: Name::of(ssid.as_bytes()),
        security,
        supported: security.supported(),
        known: false,
        connected: false,
        access_points: 1,
        bssid: "02:00:00:00:00:01".into(),
        signal_dbm: -60,
        quality,
        frequency_mhz: 2412,
        channel: 1,
        band: "2.4 GHz".into(),
    }
}

fn stored(ssid: &str) -> KnownNetwork {
    KnownNetwork {
        name: Name::of(ssid.as_bytes()),
        security: Security::Wpa2,
        hidden: false,
        autoconnect: true,
        priority: 0,
        connected: false,
        owner: None,
    }
}

fn world() -> World {
    let mut home = network("home", Security::Wpa2, 80);
    home.known = true;
    World {
        status: Status {
            state: State::Disconnected,
            autoconnect: true,
            interface: Some("wlan0".into()),
            ..Status::default()
        },
        networks: Networks {
            age_ms: Some(10),
            networks: vec![
                home,
                network("cafe", Security::Open, 60),
                network("office", Security::Enterprise, 40),
                network("new", Security::Wpa3, 10),
            ],
            hidden: 0,
        },
        known: vec![stored("home")],
        refuse: None,
        listeners: Vec::new(),
    }
}

fn write(stream: &mut UnixStream, line: &Line) {
    let text = serde_json::to_string(line).unwrap() + "\n";
    // A client that has gone is no fault.
    let _ = stream.write_all(text.as_bytes());
}

fn serve(stream: UnixStream, world: &Mutex<World>, asked: &Sender<Request>) {
    let mut output = stream.try_clone().unwrap();
    for line in BufReader::new(stream).lines() {
        let Ok(line) = line else { return };
        let Call { id, request, .. } = serde_json::from_str(&line).unwrap();
        let mut world = world.lock().unwrap();
        let answer = match &request {
            Request::Status => Answer::Status(Box::new(world.status.clone())),
            Request::Networks => Answer::Networks(world.networks.clone()),
            Request::Known => Answer::Known {
                known: world.known.clone(),
            },
            Request::Subscribe => {
                world.listeners.push(output.try_clone().unwrap());
                Answer::Done
            }
            _ => {
                let refusal = world.refuse.clone();
                // A test that has ended does not want to know.
                let _ = asked.send(request);
                if let Some(error) = refusal {
                    write(&mut output, &Line::Error { id, error });
                    continue;
                }
                Answer::Done
            }
        };
        write(&mut output, &Line::Answer { id, answer });
    }
}

impl Lab {
    fn new(world: World) -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let directory =
            std::env::temp_dir().join(format!("wifi-page-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let socket = directory.join("s.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let world = Arc::new(Mutex::new(world));
        let (tell, asked) = channel();
        let shared = world.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (world, tell) = (shared.clone(), tell.clone());
                std::thread::spawn(move || serve(stream, &world, &tell));
            }
        });
        let (to_page, inputs) = channel();
        let (send, from_page) = channel();
        let wake = to_page.clone();
        std::thread::spawn(move || {
            run(Wifi::new(socket), &inputs, wake, |answer| {
                send.send(answer).is_ok()
            });
        });
        to_page
            .send(Input::Message(ToPage::Start {
                settings: Vec::new(),
            }))
            .unwrap();
        let mut lab = Self {
            directory,
            world,
            asked,
            to_page,
            from_page,
            view: View::new(),
        };
        lab.until("the first view", |view| !view.sections.is_empty());
        lab
    }

    /// Wait for a view that is so, and keep it.
    fn until(&mut self, what: &str, right: impl Fn(&View) -> bool) {
        while !right(&self.view) {
            match self.from_page.recv_timeout(WAIT) {
                Ok(FromPage::View(view)) => {
                    view.check().unwrap();
                    self.view = view;
                }
                Ok(_) => {}
                Err(_) => panic!("{what} did not come: {:#?}", self.view),
            }
        }
    }

    fn send(&self, event: Event) {
        self.to_page
            .send(Input::Message(ToPage::Event(event)))
            .unwrap();
    }

    fn click(&self, id: &str) {
        self.send(Event::Clicked { id: id.into() });
    }

    fn switch(&self, id: &str, on: bool) {
        self.send(Event::Switched { id: id.into(), on });
    }

    fn edit(&self, id: &str, text: &str) {
        self.send(Event::Edited {
            id: id.into(),
            text: text.into(),
        });
    }

    fn row(&self, title: &str) -> &Row {
        self.view
            .rows()
            .find(|row| row.title == title)
            .unwrap_or_else(|| panic!("no row \"{title}\": {:#?}", self.view))
    }

    fn has(&self, title: &str) -> bool {
        self.view.rows().any(|row| row.title == title)
    }

    /// Click the row of a network, by its section as a name can be in two.
    fn click_in(&self, section: &str, title: &str) {
        let section = self.view.sections.iter().find(|one| one.title == section);
        let row = section.unwrap().rows.iter().find(|row| row.title == title);
        let row = row.unwrap();
        assert!(row.clickable, "{row:?}");
        self.click(&row.id);
    }

    fn asked(&self) -> Request {
        self.asked.recv_timeout(WAIT).expect("nothing was asked")
    }

    fn dialog(&mut self) -> Dialog {
        self.until("the dialog", |view| view.dialog.is_some());
        self.view.dialog.clone().unwrap()
    }

    /// The service changes, and says so.
    fn change(&self, change: impl FnOnce(&mut World)) {
        let mut world = self.world.lock().unwrap();
        change(&mut world);
        let events = [
            api::Event::Status(Box::new(world.status.clone())),
            api::Event::Networks(world.networks.clone()),
            api::Event::Known {
                known: world.known.clone(),
            },
        ];
        for listener in &mut world.listeners {
            for event in &events {
                write(listener, &Line::Event(event.clone()));
            }
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.to_page.send(Input::End);
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn is(row: &Row, on: bool) -> bool {
    row.control == Control::Switch { on }
}

#[test]
fn the_manifest_is_one() {
    let manifest = Manifest::parse(include_str!("../manifest.toml")).unwrap();
    assert_eq!(manifest.id, "wifi");
    assert_eq!(manifest.requires.paths, [PathBuf::from(api::SOCKET)]);
    assert_eq!(manifest.version, env!("CARGO_PKG_VERSION"));
}

#[test]
fn the_networks_in_reach() {
    let lab = Lab::new(world());
    let networks = |title: &str| {
        let section = lab.view.sections.iter().find(|one| one.title == "Networks");
        let rows = &section.unwrap().rows;
        rows.iter().find(|row| row.title == title).unwrap().clone()
    };
    let home = networks("home");
    assert_eq!(home.subtitle, "Known · WPA2 · 80 %");
    let icon = |name: &str| format!("/usr/share/stormsettings/pages/wifi/signal-{name}.svg");
    assert_eq!(home.icon, icon("excellent"));
    assert_eq!(networks("cafe").subtitle, "Open · 60 %");
    assert_eq!(networks("cafe").icon, icon("good"));
    assert_eq!(networks("new").icon, icon("weak"));
    let office = networks("office");
    assert_eq!(office.icon, icon("ok"));
    assert!(!office.enabled && !office.clickable);
}

#[test]
fn known_and_open_networks_join_with_one_click() {
    let lab = Lab::new(world());
    for name in ["home", "cafe"] {
        lab.click_in("Networks", name);
        let Request::Connect(connect) = lab.asked() else {
            panic!("not connect");
        };
        assert_eq!(connect.name, Name::of(name.as_bytes()));
        assert_eq!((connect.password, connect.hidden), (None, false));
    }
}

#[test]
fn a_new_network_asks_for_its_password() {
    let mut lab = Lab::new(world());
    lab.click_in("Networks", "new");
    let dialog = lab.dialog();
    assert_eq!(dialog.title, "Connect to new");
    assert!(matches!(
        &dialog.rows[0].control,
        Control::Text { password: true, focus: true, value, .. } if value.is_empty()
    ));
    // Nothing typed, nothing asked; then the button.
    lab.click("connect");
    lab.edit("password", "insert_password");
    lab.click("connect");
    let Request::Connect(connect) = lab.asked() else {
        panic!("not connect");
    };
    assert_eq!(connect.name, Name::of(b"new"));
    assert_eq!(connect.password.as_deref(), Some("insert_password")); // notsecret
    lab.until("no dialog", |view| view.dialog.is_none());
}

#[test]
fn a_closed_dialog_forgets_what_was_typed() {
    let mut lab = Lab::new(world());
    lab.click_in("Networks", "new");
    lab.dialog();
    lab.edit("password", "insert_password");
    lab.send(Event::DialogClosed);
    lab.until("no dialog", |view| view.dialog.is_none());
    lab.click_in("Networks", "new");
    lab.dialog();
    lab.click("connect");
    // It asked for nothing: the next request is another.
    lab.click("scan");
    assert_eq!(lab.asked(), Request::Scan);
}

#[test]
fn a_wrong_password_is_asked_for_again() {
    let mut lab = Lab::new(world());
    lab.change(|world| {
        let mut error = Failure::new(ErrorCode::WrongPassword, "the password is wrong");
        error.network = Some(Name::of(b"home"));
        world.status.error = Some(error);
    });
    lab.until("the error", |view| {
        view.status.as_ref().is_some_and(|status| {
            status.level == Level::Error && status.text == "home: the password is wrong"
        })
    });
    lab.click_in("Networks", "home");
    assert_eq!(lab.dialog().title, "Connect to home");
    lab.send(Event::Submitted {
        id: "password".into(),
        text: "insert_password".into(),
    });
    assert!(matches!(lab.asked(), Request::Connect(connect) if connect.password.is_some()));
}

#[test]
fn a_hidden_network_by_its_name() {
    let mut lab = Lab::new(world());
    lab.click("hidden");
    assert_eq!(lab.dialog().rows.len(), 2);
    lab.click("connect");
    lab.edit("name", "attic");
    lab.edit("password", "insert_password");
    lab.click("connect");
    let Request::Connect(connect) = lab.asked() else {
        panic!("not connect");
    };
    assert_eq!((connect.name, connect.hidden), (Name::text("attic"), true));
    assert!(connect.password.is_some());
}

#[test]
fn the_details_of_the_connection() {
    let mut lab = Lab::new(world());
    assert!(!lab.has("Address"));
    lab.change(|world| {
        let status = &mut world.status;
        status.state = State::Connected;
        status.network = Some(Name::of(b"home"));
        status.security = Some(Security::Wpa2);
        status.address = Some("192.0.2.7/24".into());
        status.gateway = Some("192.0.2.1".into());
        status.dns = vec!["192.0.2.1".into(), "192.0.2.2".into()];
        status.rate_kbps = Some(86_700);
        status.quality = Some(80);
        world.networks.networks[0].connected = true;
    });
    lab.until("the details", |view| {
        let mut rows = view.rows();
        rows.any(|row| row.subtitle.starts_with("Connected ·"))
    });
    assert_eq!(lab.view.status.as_ref().unwrap().text, "Connected to home");
    assert_eq!(lab.row("Address").subtitle, "192.0.2.7/24");
    assert_eq!(lab.row("Gateway").subtitle, "192.0.2.1");
    assert_eq!(lab.row("DNS").subtitle, "192.0.2.1, 192.0.2.2");
    assert_eq!(lab.row("Speed").subtitle, "86.7 Mbit/s");
    lab.click("disconnect");
    assert_eq!(lab.asked(), Request::Disconnect);
}

#[test]
fn a_known_network_is_changed_and_forgotten() {
    let mut lab = Lab::new(world());
    lab.click_in("Known networks", "home");
    let dialog = lab.dialog();
    assert!(is(&dialog.rows[0], true));
    lab.switch("autoconnect", false);
    assert!(matches!(lab.asked(), Request::Change(change)
        if change.autoconnect == Some(false) && change.password.is_none()));
    // The dialog stays, and follows.
    lab.change(|world| world.known[0].autoconnect = false);
    lab.until("the switch", |view| {
        let dialog = view.dialog.as_ref();
        dialog.is_some_and(|dialog| is(&dialog.rows[0], false))
    });
    lab.edit("password", "insert_password");
    lab.click("save");
    assert!(matches!(lab.asked(), Request::Change(change)
        if change.password.is_some() && change.autoconnect.is_none()));
    lab.until("no dialog", |view| view.dialog.is_none());
    lab.click_in("Known networks", "home");
    lab.dialog();
    lab.click("forget");
    assert_eq!(lab.asked(), Request::Forget(Name::of(b"home")));
}

#[test]
fn a_network_that_goes_takes_its_dialog_along() {
    let mut lab = Lab::new(world());
    lab.click_in("Known networks", "home");
    lab.dialog();
    lab.change(|world| world.known.clear());
    lab.until("no dialog", |view| view.dialog.is_none());
    assert!(lab
        .view
        .sections
        .iter()
        .all(|section| section.title != "Known networks"));
}

#[test]
fn a_refusal_is_shown() {
    let mut lab = Lab::new(world());
    let words = "only an administrator may change it";
    lab.world.lock().unwrap().refuse = Some(Failure::new(ErrorCode::NotAllowed, words));
    lab.click_in("Known networks", "home");
    lab.dialog();
    lab.click("forget");
    lab.until("the refusal", |view| {
        let status = view.status.as_ref();
        status.is_some_and(|status| status.level == Level::Error && status.text == words)
    });
}

#[test]
fn the_switches() {
    let mut lab = Lab::new(world());
    assert!(is(lab.row("Wi-Fi"), true) && is(lab.row("Airplane mode"), false));
    lab.switch("wifi", false);
    assert_eq!(lab.asked(), Request::Radio { on: false });
    lab.switch("airplane", true);
    assert_eq!(lab.asked(), Request::Airplane { on: true });
    lab.change(|world| {
        world.status.state = State::Blocked;
        world.status.blocked = Blocked {
            soft: true,
            hard: false,
        };
        world.status.airplane = true;
    });
    lab.until("Wi-Fi off", |view| {
        view.rows()
            .any(|row| row.title == "Wi-Fi" && is(row, false))
    });
    assert!(is(lab.row("Airplane mode"), true));
    // Nothing is in reach then, and what is stored stays.
    assert!(!lab.has("cafe") && lab.has("home"));
    lab.change(|world| world.status.blocked.hard = true);
    lab.until("the machine's switch", |view| {
        view.rows().any(|row| row.title == "Wi-Fi" && !row.enabled)
    });
}

#[test]
fn it_scans_when_it_is_opened_and_as_it_stays() {
    let lab = Lab::new(world());
    lab.send(Event::Opened { argument: None });
    assert_eq!(lab.asked(), Request::Scan);
    lab.send(Event::Tick);
    assert_eq!(lab.asked(), Request::Scan);
}

#[test]
fn it_comes_back_with_the_service() {
    let mut lab = Lab::new(world());
    for listener in lab.world.lock().unwrap().listeners.drain(..) {
        listener.shutdown(std::net::Shutdown::Both).unwrap();
    }
    lab.until("the problem", |view| {
        let status = view.status.as_ref();
        view.sections.is_empty() && status.is_some_and(|status| status.level == Level::Error)
    });
    lab.until("the networks again", |view| !view.sections.is_empty());
}

#[test]
fn a_network_without_an_address_says_so() {
    let mut lab = Lab::new(world());
    lab.change(|world| {
        world.status.state = State::GettingAddress;
        world.status.network = Some(Name::of(b"home"));
    });
    let says = |view: &View, words: &str| {
        let status = view.status.as_ref();
        status.is_some_and(|status| status.text == words)
    };
    lab.until("the wait", |view| {
        says(view, "home: waiting for an address")
    });
    lab.change(|world| {
        world.status.error = Some(Failure::new(ErrorCode::NoAddress, "no address came"));
    });
    lab.until("the error", |view| says(view, "no address came"));
}
