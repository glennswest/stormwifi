//! The daemon's command line.

use std::process::ExitCode;
use stormwifi::daemon::{Daemon, Settings};
use stormwifi::lease::Client;
use stormwifi::station::Options;
use stormwifi::{api, card, store};

const USAGE: &str = "usage: stormwifid [OPTION]...
  --interface NAME     use only this interface; may be given more than once
  --socket PATH        listen here (/run/stormwifi/stormwifi.sock)
  --socket-group GROUP the group, by name or number, that may use the socket beside root
  --administrators GROUP
                       open the socket to everyone: root and this group may do all,
                       who is signed in at the screen only what docs/api.md says
  --wait-for-card      do nothing until the machine has a Wi-Fi card
  --store DIRECTORY    keep the networks here (/var/lib/stormwifi)
  --dhcp PROGRAM       the DHCP client (dhcp)
  --no-dhcp            something else gives the addresses
  --roam-below DBM     look for a stronger access point below this signal (-70)
  --driver-joins       leave authentication and association to the driver
                       (WPA3 only if the driver does all of it)
  --version            the version
  --help               this text";

fn group(name: &str) -> Result<u32, String> {
    if let Ok(number) = name.parse() {
        return Ok(number);
    }
    let groups =
        std::fs::read_to_string("/etc/group").map_err(|error| format!("/etc/group: {error}"))?;
    groups
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields[0] == name)
        .and_then(|fields| fields.get(2)?.parse().ok())
        .ok_or_else(|| format!("no group {name}"))
}

/// The settings, and whether to wait for a card.
fn settings(
    mut arguments: impl Iterator<Item = String>,
) -> Result<Option<(Settings, bool)>, String> {
    let mut wait = false;
    let mut settings = Settings {
        socket: api::SOCKET.into(),
        group: None,
        administrators: None,
        store: store::DIRECTORY.into(),
        interfaces: Vec::new(),
        options: Options {
            roam_below: -70,
            driver_joins: false,
            dhcp: Some(Client::default()),
        },
    };
    while let Some(option) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .ok_or_else(|| format!("{option} wants a value"))
        };
        match option.as_str() {
            "--interface" => settings.interfaces.push(value()?),
            "--socket" => settings.socket = value()?.into(),
            "--socket-group" => settings.group = Some(group(&value()?)?),
            "--administrators" => settings.administrators = Some(value()?),
            "--wait-for-card" => wait = true,
            "--store" => settings.store = value()?.into(),
            "--dhcp" => {
                settings.options.dhcp = Some(Client {
                    program: value()?.into(),
                    ..Client::default()
                })
            }
            "--no-dhcp" => settings.options.dhcp = None,
            "--roam-below" => {
                let text = value()?;
                settings.options.roam_below = text
                    .parse()
                    .ok()
                    .filter(|signal| (-100..0).contains(signal))
                    .ok_or_else(|| format!("{text} is no signal in dBm"))?;
            }
            "--driver-joins" => settings.options.driver_joins = true,
            "--version" => {
                println!("stormwifid {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            _ => return Err(format!("unknown option {option}\n{USAGE}")),
        }
    }
    if settings.group.is_some() && settings.administrators.is_some() {
        return Err("--socket-group and --administrators exclude each other".into());
    }
    Ok(Some((settings, wait)))
}

fn main() -> ExitCode {
    let (settings, wait) = match settings(std::env::args().skip(1)) {
        Ok(Some(settings)) => settings,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("stormwifid: {error}");
            return ExitCode::from(2);
        }
    };
    let ready = if wait { card::wait() } else { Ok(()) };
    match ready
        .and_then(|()| Daemon::new(settings))
        .and_then(Daemon::run)
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("stormwifid: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(text: &str) -> Result<Option<Settings>, String> {
        let settings = settings(text.split_whitespace().map(str::to_string))?;
        Ok(settings.map(|(settings, _)| settings))
    }

    #[test]
    fn options() {
        let plain = of("").unwrap().unwrap();
        assert!(
            plain.options.dhcp.is_some() && plain.group.is_none() && plain.interfaces.is_empty()
        );
        let all = of("--interface a --interface b --socket-group 7 --no-dhcp --roam-below -60 --driver-joins --store /s --socket /k").unwrap().unwrap();
        assert_eq!(
            (
                all.interfaces.len(),
                all.group,
                all.options.roam_below,
                all.options.driver_joins
            ),
            (2, Some(7), -60, true)
        );
        assert!(all.options.dhcp.is_none());
        assert_eq!(
            of("--dhcp /bin/d")
                .unwrap()
                .unwrap()
                .options
                .dhcp
                .unwrap()
                .program,
            std::path::Path::new("/bin/d")
        );
        for bad in [
            "--interface",
            "--what",
            "--roam-below 5",
            "--socket-group no-such-group",
        ] {
            assert!(of(bad).is_err(), "{bad}");
        }
        assert!(of("--version").unwrap().is_none());
        assert_eq!(group("root"), Ok(0));
    }

    #[test]
    fn options_of_the_service() {
        let text = "--wait-for-card --administrators wheel";
        let (settings, wait) = settings(text.split_whitespace().map(str::to_string))
            .unwrap()
            .unwrap();
        assert!(wait && settings.administrators.as_deref() == Some("wheel"));
        assert!(of("--administrators wheel --socket-group 7").is_err());
    }
}
