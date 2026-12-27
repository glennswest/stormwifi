//! The address: by the system's DHCP client, `dhcp [renew] [-t SECONDS] INTERFACE`, which
//! sets the address and the route, writes /etc/resolv.conf, and leaves a lease file.

use crate::sys;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The lease as the file has it: address, mask, router, DNS servers, server, seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub dns: Vec<Ipv4Addr>,
    pub seconds: u32,
}

pub fn parse(text: &str) -> Option<Lease> {
    let fields: Vec<_> = text.split_whitespace().collect();
    let [_, _, _, dns, _, seconds] = fields[..] else {
        return None;
    };
    let dns = if dns == "-" {
        Vec::new()
    } else {
        dns.split(',')
            .map(|server| server.parse().ok())
            .collect::<Option<_>>()?
    };
    Some(Lease {
        dns,
        seconds: seconds.parse().ok()?,
    })
}

#[derive(Debug, Clone)]
pub struct Client {
    pub program: PathBuf,
    /// Where it writes `INTERFACE.lease`.
    pub leases: PathBuf,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            program: "dhcp".into(),
            leases: "/run/dhcp".into(),
        }
    }
}

struct Running {
    child: Child,
    renewal: bool,
}

/// The address of one interface.
pub struct Leasing {
    client: Client,
    interface: String,
    running: Option<Running>,
    pub lease: Option<Lease>,
    /// The client gave an address, with a lease file or without.
    pub bound: bool,
    pub error: Option<String>,
    renew_at: Option<Instant>,
    expires_at: Option<Instant>,
}

/// What came of it.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Nothing,
    Bound,
    Failed,
    /// The lease is over: the address has to go.
    Expired,
}

const RETRY: Duration = Duration::from_secs(10);

impl Leasing {
    pub fn new(client: Client, interface: &str) -> Self {
        Self {
            client,
            interface: interface.into(),
            running: None,
            lease: None,
            bound: false,
            error: None,
            renew_at: None,
            expires_at: None,
        }
    }

    fn file(&self) -> PathBuf {
        Path::new(&self.client.leases).join(format!("{}.lease", self.interface))
    }

    /// Ask for an address, or (`renewal`) to keep the one that is there.
    pub fn start(&mut self, renewal: bool, now: Instant) -> Outcome {
        self.kill();
        self.error = None;
        self.renew_at = None;
        let renewal = renewal && self.bound && self.lease.is_some();
        let mut command = Command::new(&self.client.program);
        if renewal {
            command.arg("renew");
        }
        command
            .args(["-t", "15", &self.interface])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match sys::plain_signals(&mut command).spawn() {
            Ok(child) => {
                self.running = Some(Running { child, renewal });
                Outcome::Nothing
            }
            Err(error) => self.failed(format!("{}: {error}", self.client.program.display()), now),
        }
    }

    fn kill(&mut self) {
        if let Some(mut running) = self.running.take() {
            let _ = running.child.kill();
            let _ = running.child.wait();
        }
    }

    /// End it all. Taking the address away is the caller's.
    pub fn stop(&mut self) {
        self.kill();
        self.lease = None;
        self.bound = false;
        self.error = None;
        self.renew_at = None;
        self.expires_at = None;
        match std::fs::remove_file(self.file()) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                eprintln!("stormwifid: {}: {error}", self.file().display())
            }
            _ => {}
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        [self.renew_at, self.expires_at].into_iter().flatten().min()
    }

    fn failed(&mut self, error: String, now: Instant) -> Outcome {
        self.error = Some(error);
        self.renew_at = Some(now + RETRY);
        Outcome::Failed
    }

    /// A child has ended: is it ours, and what did it do?
    pub fn child_ended(&mut self, now: Instant) -> Outcome {
        let Some(running) = &mut self.running else {
            return Outcome::Nothing;
        };
        let status = match running.child.try_wait() {
            Ok(None) => return Outcome::Nothing,
            Ok(Some(status)) => status,
            Err(error) => {
                self.running = None;
                return self.failed(error.to_string(), now);
            }
        };
        let mut words = String::new();
        if let Some(mut pipe) = running.child.stderr.take() {
            let _ = pipe.read_to_string(&mut words);
        }
        let renewal = running.renewal;
        self.running = None;
        if !status.success() {
            let line = words
                .lines()
                .last()
                .map_or_else(|| format!("dhcp: {status}"), str::to_string);
            if renewal && !self.file().exists() {
                // The server took the address back.
                self.stop();
                self.failed(line, now);
                return Outcome::Expired;
            }
            return self.failed(line, now);
        }
        self.bound = true;
        self.lease = std::fs::read_to_string(self.file())
            .ok()
            .and_then(|text| parse(&text));
        // Without a lease file the client looks after the lease itself.
        if let Some(lease) = &self.lease {
            let time = Duration::from_secs(lease.seconds.into());
            self.renew_at = Some(now + (time / 2).max(RETRY));
            self.expires_at = Some(now + time);
        }
        Outcome::Bound
    }

    pub fn tick(&mut self, now: Instant) -> Outcome {
        if self.expires_at.is_some_and(|at| at <= now) {
            self.stop();
            self.renew_at = Some(now);
            return Outcome::Expired;
        }
        if self.renew_at.is_some_and(|at| at <= now) {
            return self.start(true, now);
        }
        Outcome::Nothing
    }
}

impl Drop for Leasing {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_lease_file() {
        let lease = Lease {
            dns: vec!["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()],
            seconds: 600,
        };
        assert_eq!(
            parse("10.0.0.7 255.255.255.0 10.0.0.1 10.0.0.1,10.0.0.2 10.0.0.1 600\n"),
            Some(lease)
        );
        assert_eq!(
            parse("10.0.0.7 255.255.255.0 - - 10.0.0.1 600"),
            Some(Lease {
                dns: Vec::new(),
                seconds: 600
            })
        );
        assert_eq!(parse("10.0.0.7"), None);
    }

    fn wait(leasing: &mut Leasing, now: Instant) -> Outcome {
        for _ in 0..500 {
            match leasing.child_ended(now) {
                Outcome::Nothing => std::thread::sleep(Duration::from_millis(10)),
                outcome => return outcome,
            }
        }
        panic!("the child does not end");
    }

    #[test]
    fn a_lease_is_renewed_and_ends() {
        let directory =
            std::env::temp_dir().join(format!("stormwifi-lease-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let program = directory.join("dhcp");
        let place = directory.display();
        // It gives a lease, refuses to renew it, and says what it was asked.
        fs::write(
            &program,
            format!("#!/bin/sh\necho \"$*\" >> {place}/asked\nif [ $1 = renew ]; then echo no answer >&2; exit 1; fi\necho 10.0.0.7 255.255.255.0 - 10.0.0.1 10.0.0.1 600 > {place}/wlan9.lease\n"),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let mut leasing = Leasing::new(
            Client {
                program: program.clone(),
                leases: directory.clone(),
            },
            "wlan9",
        );
        let start = Instant::now();
        // Another test may hold the new file open for writing while it forks.
        while leasing.start(true, start) == Outcome::Failed {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(wait(&mut leasing, start), Outcome::Bound);
        assert_eq!(leasing.lease.as_ref().unwrap().seconds, 600);
        assert_eq!(
            leasing.tick(start + Duration::from_secs(299)),
            Outcome::Nothing
        );
        assert!(leasing.running.is_none());
        let half = start + Duration::from_secs(300);
        assert_eq!(leasing.tick(half), Outcome::Nothing);
        assert_eq!(wait(&mut leasing, half), Outcome::Failed);
        assert_eq!(leasing.error.as_deref(), Some("no answer"));
        assert!(leasing.bound);
        assert_eq!(leasing.deadline(), Some(half + RETRY));
        assert_eq!(
            leasing.tick(start + Duration::from_secs(600)),
            Outcome::Expired
        );
        assert!(!leasing.bound && !directory.join("wlan9.lease").exists());
        assert_eq!(
            fs::read_to_string(directory.join("asked")).unwrap(),
            "-t 15 wlan9\nrenew -t 15 wlan9\n"
        );
        fs::remove_dir_all(&directory).unwrap();
        leasing.client.program = "/no/such/dhcp".into();
        assert_eq!(leasing.start(false, start), Outcome::Failed);
    }
}
