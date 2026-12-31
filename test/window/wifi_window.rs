//! The Wi-Fi page in the window of Settings, used with the pointer and the keyboard. This is
//! stormwifi's: deploy/test-guest.sh puts it into the Settings app, whose window can be tested
//! from inside only. It runs in the test guest, with the page of the package, the real
//! stormwifid and access points (guest check `settings-window`).

use super::*;
use crate::core::{Places, dirs};
use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Key, Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{LogicalPosition, PhysicalSize, PlatformError, Rgb8Pixel};
use std::path::PathBuf;

/// High enough that no row has to be scrolled to.
const USED: (u32, u32) = (900, 2400);
const SEEN: (u32, u32) = (900, 900);
/// For a scan and a join.
const PATIENCE: Duration = Duration::from_secs(90);

struct Drawn(Rc<MinimalSoftwareWindow>, Instant);

impl Platform for Drawn {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.0.clone())
    }

    fn duration_since_start(&self) -> Duration {
        self.1.elapsed()
    }
}

struct Screen {
    app: App,
    surface: Rc<MinimalSoftwareWindow>,
}

impl Screen {
    fn step(&self) {
        self.app.state.tick(&self.app.window);
        slint::platform::update_timers_and_animations();
        std::thread::sleep(Duration::from_millis(20));
    }

    fn until(&self, what: &str, right: impl Fn(&Self) -> bool) {
        let end = Instant::now() + PATIENCE;
        while !right(self) {
            assert!(
                Instant::now() < end,
                "waited in vain: {what}; the page says \"{}\" and has {:?}",
                self.app.window.get_status(),
                self.all(AccessibleRole::Text, "")
                    .iter()
                    .filter_map(ElementHandle::accessible_label)
                    .collect::<Vec<_>>()
            );
            self.step();
        }
        // What came is laid out before it is used.
        self.step();
        println!("{what}");
    }

    fn says(&self, words: &str) {
        self.until(words, |s| s.app.window.get_status() == words);
    }

    /// The elements of this role and label, from the top; those of any label for an empty one.
    fn all(&self, role: AccessibleRole, label: &str) -> Vec<ElementHandle> {
        let mut query = ElementQuery::from_root(&self.app.window)
            .match_descendants()
            .match_accessible_role(role);
        if !label.is_empty() {
            query = query.match_accessible_label(label);
        }
        let mut all = query.find_all();
        all.sort_by(|a, b| a.absolute_position().y.total_cmp(&b.absolute_position().y));
        all
    }

    fn has(&self, role: AccessibleRole, label: &str) -> bool {
        !self.all(role, label).is_empty()
    }

    /// Press the last of them: what is stored is below what is in reach.
    fn click(&self, role: AccessibleRole, label: &str) {
        self.until(label, |s| s.has(role, label));
        let all = self.all(role, label);
        let element = all.last().unwrap();
        let (at, size) = (element.absolute_position(), element.size());
        let position = LogicalPosition::new(at.x + size.width / 2.0, at.y + size.height / 2.0);
        let button = PointerEventButton::Left;
        for event in [
            WindowEvent::PointerMoved { position },
            WindowEvent::PointerPressed { position, button },
            WindowEvent::PointerReleased { position, button },
        ] {
            self.app.window.window().dispatch_event(event);
            self.step();
        }
    }

    fn write(&self, field: &str, text: &str) {
        self.click(AccessibleRole::TextInput, field);
        for text in text.chars().map(SharedString::from) {
            let window = self.app.window.window();
            window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            window.dispatch_event(WindowEvent::KeyReleased { text });
        }
        self.step();
    }

    fn dialog(&self, title: &str) {
        self.until(title, |s| {
            s.app.window.get_dialog_open() && s.app.window.get_dialog_title() == title
        });
    }

    fn no_dialog(&self) {
        self.until("no dialog", |s| !s.app.window.get_dialog_open());
    }

    fn is_on(&self, label: &str) -> bool {
        let all = self.all(AccessibleRole::Switch, label);
        all.last().unwrap().accessible_checked() == Some(true)
    }

    fn subtitle(&self, title: &str) -> Option<String> {
        let row = self.app.state.rows.iter().find(|row| row.title == title);
        row.map(|row| row.subtitle.into())
    }

    fn picture(&self, name: &str) {
        let resize = |(width, height)| {
            self.surface.set_size(PhysicalSize::new(width, height));
            self.step();
        };
        resize(SEEN);
        let mut pixels = vec![Rgb8Pixel::default(); (SEEN.0 * SEEN.1) as usize];
        self.surface.request_redraw();
        self.surface.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, SEEN.0 as usize);
        });
        resize(USED);
        let directory = PathBuf::from(std::env::var_os("STORMWIFI_PICTURES").unwrap());
        std::fs::create_dir_all(&directory).unwrap();
        let file = std::fs::File::create(directory.join(format!("{name}.png"))).unwrap();
        let mut png = png::Encoder::new(file, SEEN.0, SEEN.1);
        png.set_color(png::ColorType::Rgb);
        png.set_depth(png::BitDepth::Eight);
        let bytes: Vec<u8> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
        let mut writer = png.write_header().unwrap();
        writer.write_image_data(&bytes).unwrap();
    }
}

#[test]
fn the_page_is_used() {
    let surface = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Drawn(surface.clone(), Instant::now()))).unwrap();
    // As the app does it: the pages that are installed, and `stormsettings wifi`.
    let mut core = Core::new(dirs(None), Places::system());
    core.open("wifi", None);
    let app = App::new(core).unwrap();
    app.window.show().unwrap();
    surface.set_size(PhysicalSize::new(USED.0, USED.1));
    let s = Screen { app, surface };
    let secret = |name: &str| std::env::var(name).unwrap();
    let (password, wrong) = (secret("STORMWIFI_PASSWORD"), secret("STORMWIFI_WRONG_PASSWORD"));
    let button = AccessibleRole::Button;
    let switch = AccessibleRole::Switch;

    // It is in the sidebar, and its network has a picture of its signal.
    assert_eq!(s.app.window.get_page_title(), "Wi-Fi");
    s.until("the network", |s| s.has(button, "lab-wpa2"));
    assert!(s.has(AccessibleRole::Tab, "Wi-Fi"));
    let rows = &s.app.state.rows;
    let row = rows.iter().find(|row| row.title == "lab-wpa2").unwrap();
    assert!(row.icon_image.size().width > 0, "no icon {}", row.icon);
    s.picture("1-networks");

    // A wrong password, and then the right one.
    s.click(button, "lab-wpa2");
    s.dialog("Connect to lab-wpa2");
    s.write("Password", &wrong);
    s.picture("2-password");
    s.click(button, "Connect");
    s.until("the error", |s| s.app.window.get_status_level() == "error");
    s.picture("3-wrong-password");
    s.click(button, "lab-wpa2");
    s.dialog("Connect to lab-wpa2");
    s.write("Password", &password);
    s.click(button, "Connect");
    s.says("Connected to lab-wpa2");
    s.until("the address", |s| {
        let address = s.subtitle("Address");
        address.is_some_and(|text| text.starts_with("10.77.0."))
    });
    for title in ["Gateway", "DNS", "Speed", "Signal", "Channel", "Security"] {
        assert!(s.subtitle(title).is_some(), "no {title}");
    }
    s.picture("4-connected");

    // The known network: not by itself any more, and a password stored again.
    s.click(button, "lab-wpa2");
    s.dialog("lab-wpa2");
    assert!(s.is_on("Join by itself"));
    s.picture("5-known");
    s.click(switch, "Join by itself");
    s.until("not by itself", |s| !s.is_on("Join by itself"));
    s.write("New password", &password);
    s.click(button, "Save password");
    s.no_dialog();

    // A hidden network by its name, and Enter in place of the button.
    s.click(button, "Connect…");
    s.dialog("Connect to a hidden network");
    s.write("Name", "lab-attic");
    s.write("Password", &password);
    let enter = SharedString::from(Key::Return);
    let window = s.app.window.window();
    window.dispatch_event(WindowEvent::KeyPressed { text: enter.clone() });
    window.dispatch_event(WindowEvent::KeyReleased { text: enter });
    s.says("Connected to lab-attic");

    // Both switches, each off and on, and the network that joins by itself comes back.
    s.click(switch, "Wi-Fi");
    s.says("Wi-Fi is off");
    assert!(!s.is_on("Wi-Fi") && !s.has(button, "Scan"));
    s.click(switch, "Wi-Fi");
    s.says("Connected to lab-attic");
    s.click(switch, "Airplane mode");
    s.says("Wi-Fi is off");
    s.until("airplane mode", |s| s.is_on("Airplane mode"));
    s.app.window.set_dark(true);
    s.picture("6-airplane-dark");
    s.app.window.set_dark(false);
    s.click(switch, "Airplane mode");
    s.says("Connected to lab-attic");

    s.click(button, "Scan");
    s.click(button, "Disconnect");
    s.says("Not connected");
    for name in ["lab-attic", "lab-wpa2"] {
        s.click(button, name);
        s.dialog(name);
        s.click(button, "Forget");
        s.no_dialog();
    }
    s.until("nothing stored", |s| {
        !s.app.state.rows.iter().any(|row| row.title == "Known networks")
    });
    s.app.close();
}
