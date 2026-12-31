//! The networks that were joined: a file for each in a directory that only root reads.

use crate::api::{KnownNetwork, Name};
use crate::ie::Security;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DIRECTORY: &str = "/var/lib/stormwifi";

fn yes() -> bool {
    true
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Known {
    #[serde(flatten)]
    pub name: Name,
    pub security: Security,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub hidden: bool,
    pub autoconnect: bool,
    pub priority: i32,
    /// Grows with each join. It is the time where the clock is right.
    pub last_used: u64,
    /// The user who added it, if it was not root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
}

/// A file as a person may write it (docs/networks.md). A field that is not known is an
/// error, so that a misspelt one does not go unnoticed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    #[serde(default)]
    ssid: String,
    #[serde(default)]
    ssid_hex: String,
    security: Option<Security>,
    #[serde(default, deserialize_with = "password")]
    password: Option<String>,
    #[serde(default)]
    hidden: bool,
    #[serde(default = "yes")]
    autoconnect: bool,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    last_used: u64,
    owner: Option<u32>,
}

/// The parser's own error would have the value in it, and errors go to the log.
fn password<'de, D: Deserializer<'de>>(from: D) -> Result<Option<String>, D::Error> {
    match serde_json::Value::deserialize(from)? {
        serde_json::Value::String(text) => Ok(Some(text)),
        serde_json::Value::Null => Ok(None),
        _ => Err(D::Error::custom("the password has to be in quotes")),
    }
}

impl Written {
    fn check(self) -> Result<Known, &'static str> {
        let name = Name {
            ssid: self.ssid,
            ssid_hex: self.ssid_hex,
        };
        let ssid = name
            .bytes()
            .ok_or("ssid or ssid_hex has to be a name of 1 to 32 bytes")?;
        let whole = Name::of(&ssid);
        if !name.ssid.is_empty() && name.ssid != whole.ssid {
            return Err("ssid and ssid_hex are different names; one is enough");
        }
        if self
            .password
            .as_ref()
            .is_some_and(|password| !(1..=128).contains(&password.len()))
        {
            return Err("the password has no usable length");
        }
        // With a password alone it may be WPA2 or WPA3. Which one is stored with the join.
        let security = match (self.security, &self.password) {
            (None, None) => Security::Open,
            (None, Some(_)) => Security::Wpa2Wpa3,
            (Some(security), _) if !security.supported() => {
                return Err("networks of this security are not joined");
            }
            (Some(Security::Open | Security::EnhancedOpen), Some(_)) => {
                return Err("an open network has no password")
            }
            (Some(security), None) if security.takes_password() => {
                return Err("the network needs a password");
            }
            (Some(security), _) => security,
        };
        Ok(Known {
            name: whole,
            security,
            password: self.password,
            hidden: self.hidden,
            autoconnect: self.autoconnect,
            priority: self.priority,
            last_used: self.last_used,
            owner: self.owner,
        })
    }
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
            owner: self.owner,
        }
    }
}

pub struct Store {
    directory: PathBuf,
    known: Vec<Known>,
    /// The files of each network, by its name. The first is the one that counts.
    files: HashMap<Vec<u8>, Vec<PathBuf>>,
}

/// Leave it to the user of this process alone, whoever put it there.
fn keep_private(path: &Path, mode: u32) -> io::Result<()> {
    // SAFETY: it takes nothing and cannot fail.
    let user = unsafe { libc::geteuid() };
    let found = fs::metadata(path)?;
    if found.uid() != user {
        chown(path, Some(user), None)?;
    }
    if found.mode() & 0o7777 != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

impl Store {
    /// Read what is there. A file that cannot be read is told of and left alone. If a
    /// network has more than one, the file that was changed last counts.
    pub fn open(directory: &Path) -> io::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        keep_private(directory, 0o700)?;
        let mut found = Vec::new();
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            if let Err(error) = keep_private(&path, 0o600) {
                eprintln!("stormwifid: {}: {error}", path.display());
            }
            let changed = fs::metadata(&path).and_then(|metadata| metadata.modified());
            match changed.and_then(|changed| Ok((changed, read(&path)?))) {
                Ok((changed, network)) => found.push((changed, path, network)),
                Err(error) => eprintln!("stormwifid: {}: {error}", path.display()),
            }
        }
        found.sort_by(|one, other| (other.0, &other.1).cmp(&(one.0, &one.1)));
        let mut store = Self {
            directory: directory.to_path_buf(),
            known: Vec::new(),
            files: HashMap::new(),
        };
        for (_, path, network) in found {
            let files = store.files.entry(network.ssid()).or_default();
            if let Some(first) = files.first() {
                eprintln!(
                    "stormwifid: {}: not used, {} is newer and for the same network",
                    path.display(),
                    first.display()
                );
            } else {
                store.known.push(network);
            }
            files.push(path);
        }
        Ok(store)
    }

    pub fn all(&self) -> &[Known] {
        &self.known
    }

    pub fn get(&self, ssid: &[u8]) -> Option<&Known> {
        self.known.iter().find(|known| known.ssid() == ssid)
    }

    /// The file of the network: the one it came from, or else one with a name of our own.
    fn path(&self, ssid: &[u8]) -> PathBuf {
        self.files
            .get(ssid)
            .and_then(|files| files.first())
            .cloned()
            .unwrap_or_else(|| self.directory.join(format!("{}.json", crate::hex(ssid))))
    }

    /// Store the network, in place of what was there for it.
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
        for old in self.files.get(&ssid).into_iter().flatten() {
            if *old != path {
                remove(old)?;
            }
        }
        File::open(&self.directory)?.sync_all()?;
        self.files.insert(ssid.clone(), vec![path]);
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
        for path in self.files.get(ssid).into_iter().flatten() {
            remove(path)?;
        }
        File::open(&self.directory)?.sync_all()?;
        self.files.remove(ssid);
        self.known.retain(|known| known.ssid() != ssid);
        Ok(true)
    }
}

/// One that a person has already removed is no fault.
fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn read(path: &Path) -> io::Result<Known> {
    let written: Written = serde_json::from_slice(&fs::read(path)?)?;
    written
        .check()
        .map_err(|words| io::Error::new(io::ErrorKind::InvalidData, words))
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
            owner: None,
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

    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("stormwifi-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        path
    }

    fn files(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn written(text: &str) -> Result<Known, String> {
        serde_json::from_str::<Written>(text)
            .map_err(|error| error.to_string())?
            .check()
            .map_err(str::to_string)
    }

    #[test]
    fn a_name_and_a_password_are_enough() {
        let home = written(r#"{"ssid": "home", "password": "insert_password"}"#).unwrap();
        assert_eq!(home.name, Name::of(b"home"));
        assert_eq!(home.security, Security::Wpa2Wpa3);
        assert_eq!(home.password.as_deref(), Some("insert_password"));
        assert!(home.autoconnect && !home.hidden);
        assert_eq!((home.priority, home.last_used), (0, 0));

        let cafe = written(r#"{"ssid_hex": "636166e9"}"#).unwrap();
        assert_eq!(cafe.ssid(), b"caf\xe9");
        assert_eq!(cafe.security, Security::Open);
        let all = r#"{"ssid": "a", "ssid_hex": "61", "security": "wpa3", "password": "x",
            "hidden": true, "autoconnect": false, "priority": -2, "last_used": 7, "owner": 1000}"#;
        let all = written(all).unwrap();
        assert_eq!(all.security, Security::Wpa3);
        assert!(all.hidden && !all.autoconnect);
        assert_eq!(
            (all.priority, all.last_used, all.owner),
            (-2, 7, Some(1000))
        );
    }

    #[test]
    fn a_wrong_file_is_told_of_without_its_password() {
        for (text, words) in [
            (
                r#"{"ssid": "a", "pasword": "insert_password"}"#,
                "unknown field `pasword`",
            ),
            (r#"{"ssid": "a", "password": 12345678}"#, "in quotes"),
            (r#"{"ssid": "a", "password": ""}"#, "usable length"),
            (r#"{"password": "insert_password"}"#, "1 to 32 bytes"),
            (r#"{"ssid": "a", "ssid_hex": "62"}"#, "different names"),
            (r#"{"ssid": "a", "security": "wpa2"}"#, "needs a password"),
            (
                r#"{"ssid": "a", "security": "open", "password": "insert_password"}"#,
                "open network",
            ),
            (r#"{"ssid": "a", "security": "enterprise"}"#, "not joined"),
        ] {
            let error = written(text).unwrap_err();
            assert!(error.contains(words), "{text}: {error}");
            assert!(
                !error.contains("insert_password") && !error.contains("12345678"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_file_with_a_name_of_its_own_stays_the_only_one() {
        let directory = directory("own-name");
        let file = directory.join("home.json");
        fs::write(&file, r#"{"ssid": "home", "password": "insert_password"}"#).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let mut store = Store::open(&directory).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let mut home = store.get(b"home").unwrap().clone();
        home.security = Security::Wpa2;
        store.joined(home).unwrap();
        assert_eq!(files(&directory), ["home.json"]);

        let mut again = Store::open(&directory).unwrap();
        assert_eq!(again.all().len(), 1);
        let home = again.get(b"home").unwrap();
        assert!(home.security == Security::Wpa2 && home.last_used > 0);
        assert!(again.forget(b"home").unwrap());
        assert!(files(&directory).is_empty());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_newest_of_two_files_counts() {
        let directory = directory("two-files");
        let write = |name: &str, password: &str, at: u64| {
            let path = directory.join(name);
            fs::write(
                &path,
                format!(r#"{{"ssid": "home", "password": "{password}"}}"#),
            )
            .unwrap();
            let time = UNIX_EPOCH + std::time::Duration::from_secs(at);
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(time)
                .unwrap();
        };
        write("686f6d65.json", "old_password", 1000);
        write("home.json", "insert_password", 2000);
        let mut store = Store::open(&directory).unwrap();
        assert_eq!(store.all().len(), 1);
        let home = store.get(b"home").unwrap().clone();
        assert_eq!(home.password.as_deref(), Some("insert_password"));
        store.put(home).unwrap();
        assert_eq!(files(&directory), ["home.json"]);

        // Forgotten, neither comes back.
        write("686f6d65.json", "old_password", 1000);
        let mut store = Store::open(&directory).unwrap();
        assert!(store.forget(b"home").unwrap());
        assert!(files(&directory).is_empty());
        fs::remove_dir_all(&directory).unwrap();
    }
}
