//! A simulated radio in a network namespace of its own, with hostapd on it.

use crate::wire::{self, BRIDGE};
use crate::{Context, Result};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use stormwifi::netlink::Attributes;
use stormwifi::nl80211::{Interface, Wifi};
use stormwifi::sys;

const SET_WIPHY_NETNS: u8 = 49;
const ATTRIBUTE_WIPHY: u16 = 1;
const ATTRIBUTE_PID: u16 = 82;

pub struct AccessPoint {
    pub interface: String,
    pub bssid: String,
    pub phy: u32,
    holder: u32,
    hostapd: Option<Child>,
}

/// Both ends of a pseudoterminal: hostapd writes line by line to a terminal only.
fn terminal() -> Result<(File, File)> {
    let (mut near, mut far) = (0, 0);
    // SAFETY: the two places are for the descriptors, and the other three may be left out.
    let result = unsafe {
        libc::openpty(
            &mut near,
            &mut far,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    sys::check(result).at("a terminal")?;
    // SAFETY: both are new and nobody else's.
    unsafe {
        // hostapd must not keep the near end of its own terminal.
        libc::fcntl(near, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(far, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((File::from_raw_fd(near), File::from_raw_fd(far)))
    }
}

/// Have the command run in the network namespace of the process.
fn inside(command: &mut Command, process: u32) -> Result<&mut Command> {
    let namespace = File::open(format!("/proc/{process}/ns/net")).at("a network namespace")?;
    // SAFETY: setns is one system call, on a file that the closure keeps open.
    Ok(unsafe {
        command.pre_exec(move || {
            sys::check(libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET)).map(|_| ())
        })
    })
}

impl AccessPoint {
    pub fn new(wifi: &mut Wifi, interface: &Interface) -> Result<Self> {
        let mut holder = Command::new("/proc/self/exe");
        holder.arg("hold");
        // SAFETY: unshare is one system call.
        let holder = unsafe {
            holder.pre_exec(|| sys::check(libc::unshare(libc::CLONE_NEWNET)).map(|_| ()))
        }
        .spawn()
        .at("a network namespace")?
        .id();
        // spawn returns after the exec, so the namespace is there.
        let request = Attributes::new()
            .u32(ATTRIBUTE_WIPHY, interface.wiphy)
            .u32(ATTRIBUTE_PID, holder);
        wifi.ask(SET_WIPHY_NETNS, 0, &request).at("move a radio")?;
        let name = interface.name.clone();
        wire::lay(&name, holder)?;
        let mut bridge = Command::new("/proc/self/exe");
        bridge.args(["bridge", &name]);
        let made = inside(&mut bridge, holder)?.status().at("a bridge")?;
        if !made.success() {
            return Err(format!("no bridge for {name}"));
        }
        let mut server = Command::new("/proc/self/exe");
        server.args(["serve", &name, &format!("/run/dhcp-{name}")]);
        inside(&mut server, holder)?.spawn().at("the servers")?;
        let this = Self {
            bssid: stormwifi::mac_text(&interface.mac),
            interface: name,
            phy: interface.wiphy,
            holder,
            hostapd: None,
        };
        this.strength(-40)?;
        Ok(this)
    }

    /// How strong the others hear this one, in dBm.
    pub fn strength(&self, signal: i64) -> Result<()> {
        // The simulation adds the power of sending, 20 dBm, and takes the number without
        // a sign.
        let path = format!("/sys/kernel/debug/ieee80211/phy{}/hwsim/rx_rssi", self.phy);
        fs::write(&path, (signal - 20).cast_unsigned().to_string()).at(&path)
    }

    pub fn log(&self) -> String {
        fs::read_to_string(format!("/run/{}.log", self.interface)).unwrap_or_default()
    }

    /// Start hostapd with these lines beside the usual ones.
    pub fn start(&mut self, ssid: &str, lines: &str) -> Result<()> {
        self.stop();
        let name = &self.interface;
        let path = format!("/run/{name}.conf");
        let channel = if lines.contains("channel=") {
            ""
        } else {
            "channel=1\n"
        };
        let text = format!("interface={name}\nbridge={BRIDGE}\ndriver=nl80211\nctrl_interface=/run/hostapd\nssid={ssid}\nhw_mode=g\nieee80211n=1\nwmm_enabled=1\n{channel}{lines}\n");
        fs::write(&path, text).at(&path)?;
        let mut log = File::create(format!("/run/{name}.log")).at("a log")?;
        let (mut near, far) = terminal()?;
        let mut command = Command::new("/bin/hostapd");
        command
            .arg(&path)
            .stdin(Stdio::null())
            .stderr(far.try_clone().at("a terminal")?)
            .stdout(far);
        self.hostapd = Some(inside(&mut command, self.holder)?.spawn().at("hostapd")?);
        // The command has the far end, whose last close ends the copy.
        drop(command);
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(count @ 1..) = near.read(&mut buffer) {
                let _ = log.write_all(&buffer[..count]);
            }
        });
        let end = Instant::now() + Duration::from_secs(15);
        while Instant::now() < end {
            if self.log().contains("AP-ENABLED") {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let log = self.log();
        self.stop();
        Err(format!("hostapd does not start:\n{log}"))
    }

    /// Stop it without a word to its stations, as when they go out of its reach.
    pub fn vanish(&mut self) -> Result<()> {
        // Nobody hears it any more: it is in a group without the others.
        let path = format!("/sys/kernel/debug/ieee80211/phy{}/hwsim/group", self.phy);
        fs::write(&path, "2").at(&path)?;
        self.stop();
        fs::write(&path, "1").at(&path)
    }

    pub fn stop(&mut self) {
        if let Some(mut hostapd) = self.hostapd.take() {
            // SAFETY: a signal to a child that has not been waited for.
            unsafe { libc::kill(hostapd.id() as libc::pid_t, libc::SIGTERM) };
            let _ = hostapd.wait();
        }
    }

    pub fn ask(&self, words: &[&str]) -> Result<String> {
        let output = Command::new("/bin/hostapd_cli")
            .args(["-p", "/run/hostapd", "-i", &self.interface])
            .args(words)
            .output()
            .at("hostapd_cli")?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Whether hostapd says that the station uses this key management, such as
    /// `00-0f-ac-8`, and that its port is open.
    pub fn expect_station(&self, akm: &str) -> Result<()> {
        let stations = self.ask(&["all_sta"])?;
        let right = stations.contains(&format!("AKMSuiteSelector={akm}"))
            && stations.contains("[AUTHORIZED]");
        if right {
            Ok(())
        } else {
            Err(format!("hostapd has no station with {akm}:\n{stations}"))
        }
    }
}
