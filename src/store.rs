//! The networks that were joined: a file for each in a directory that only root reads.

use crate::api::{KnownNetwork, Name};
use crate::ie::Security;
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DIRECTORY: &str = "/var/lib/stormwifi";

fn yes() -> bool {
    true
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    #[serde(flatten)]
    pub name: Name,
    pub security: Security,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "yes")]
    pub autoconnect: bool,
    #[serde(default)]
    pub priority: i32,
    /// Grows with each join. It is the time where the clock is right.
    #[serde(default)]
    pub last_used: u64,
}

impl std::fmt::Debug for Known {
    /// Without the password.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Known")
            .field("name", &self.name)
            .field("security", &self.security)
            .finish_non_exhaustive()
    }
}

impl Known {
    pub fn ssid(&self) -> Vec<u8> {
        self.name.bytes().unwrap_or_default()
    }

    pub fn public(&self, connected: bool) -> KnownNetwork {
        KnownNetwork {
            name: self.name.clone(),
            security: self.security,
            hidden: self.hidden,
            autoconnect: self.autoconnect,
            priority: self.priority,
            connected,
        }
    }
}

pub struct Store {
    directory: PathBuf,
    known: Vec<Known>,
}

impl Store {
    /// Read what is there. A file that cannot be read is told of and left alone.
    pub fn open(directory: &Path) -> io::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
        let mut known = Vec::new();
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            match read(&path) {
                Ok(network) => known.push(network),
                Err(error) => eprintln!("stormwifid: {}: {error}", path.display()),
            }
        }
        Ok(Self {
            directory: directory.to_path_buf(),
            known,
        })
    }

    pub fn all(&self) -> &[Known] {
        &self.known
    }

    pub fn get(&self, ssid: &[u8]) -> Option<&Known> {
        self.known.iter().find(|known| known.ssid() == ssid)
    }

    fn path(&self, ssid: &[u8]) -> PathBuf {
        self.directory.join(format!("{}.json", crate::hex(ssid)))
    }

    /// Store the network, in place of what was there under its name.
    pub fn put(&mut self, network: Known) -> io::Result<()> {
        let ssid = network.name.bytes().ok_or(io::ErrorKind::InvalidInput)?;
        let path = self.path(&ssid);
        let temporary = path.with_extension("new");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        // One from a power cut may be there with other permissions.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer_pretty(&mut file, &network)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        File::open(&self.directory)?.sync_all()?;
        self.known.retain(|known| known.ssid() != ssid);
        self.known.push(network);
        Ok(())
    }

    /// The same, as the network joined last.
    pub fn joined(&mut self, mut network: Known) -> io::Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        let last = self
            .known
            .iter()
            .map(|known| known.last_used)
            .max()
            .unwrap_or(0);
        network.last_used = now.max(last + 1);
        self.put(network)
    }

    /// Whether it was there.
    pub fn forget(&mut self, ssid: &[u8]) -> io::Result<bool> {
        if self.get(ssid).is_none() {
            return Ok(false);
        }
        fs::remove_file(self.path(ssid))?;
        File::open(&self.directory)?.sync_all()?;
        self.known.retain(|known| known.ssid() != ssid);
        Ok(true)
    }
}

fn read(path: &Path) -> io::Result<Known> {
    let network: Known = serde_json::from_slice(&fs::read(path)?)?;
    if network.name.bytes().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no name of a network",
        ));
    }
    Ok(network)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn known(ssid: &str, security: Security, priority: i32, last_used: u64) -> Known {
        let password = security
            .takes_password()
            .then(|| "insert_password".to_string());
        Known {
            name: Name::of(ssid.as_bytes()),
            security,
            password,
            hidden: false,
            autoconnect: true,
            priority,
            last_used,
        }
    }

    #[test]
    fn networks_are_kept_for_root_alone() {
        let directory =
            std::env::temp_dir().join(format!("stormwifi-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let mut store = Store::open(&directory).unwrap();
        store.joined(known("home", Security::Wpa2, 0, 0)).unwrap();
        store
            .joined(known("caf\u{e9}/../x", Security::Open, 5, 0))
            .unwrap();
        fs::write(directory.join("broken.json"), "{").unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (mode(&directory), mode(&store.path(b"home"))),
            (0o700, 0o600)
        );

        let mut again = Store::open(&directory).unwrap();
        assert_eq!(again.all().len(), 2);
        let home = again.get(b"home").unwrap().clone();
        assert_eq!(home.password.as_deref(), Some("insert_password"));
        assert!(!format!("{home:?}").contains("insert_password"));
        assert!(again.get("caf\u{e9}/../x".as_bytes()).unwrap().last_used > home.last_used);
        assert!(again.forget(b"home").unwrap());
        assert!(!again.forget(b"home").unwrap());
        assert_eq!(Store::open(&directory).unwrap().all().len(), 1);
        fs::remove_dir_all(&directory).unwrap();
    }
}
