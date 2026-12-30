//! Who may ask what. The kernel says which user is at the other end of the socket.
//!
//! Root and the administrators may do everything. A person who is signed in at the screen
//! uses Wi-Fi, but changes and removes only networks that they added themselves. Nobody
//! else gets an answer.

use crate::api::Request;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    All,
    SignedIn,
    Nothing,
}

pub struct Rules {
    /// The group beside root that may do everything. Without one the permissions of the
    /// socket say who gets that far, and all of those may.
    administrators: Option<String>,
    root: PathBuf,
}

/// Whether the group has the user, by its own line or as the user's first group.
fn is_member(root: &Path, group: &str, user: u32) -> bool {
    let read = |name: &str| fs::read_to_string(root.join(name)).unwrap_or_default();
    let (groups, users) = (read("etc/group"), read("etc/passwd"));
    let fields = |line: &str| line.split(':').map(str::to_string).collect::<Vec<_>>();
    let Some(group) = groups
        .lines()
        .map(fields)
        .find(|fields| fields[0] == group && fields.len() > 3)
    else {
        return false;
    };
    let number = user.to_string();
    users
        .lines()
        .map(fields)
        .filter(|fields| fields.len() > 3 && fields[2] == number)
        .any(|fields| fields[3] == group[2] || group[3].split(',').any(|name| name == fields[0]))
}

/// The login makes this directory for a session and gives it to the user, and removes it
/// after the last one.
fn is_signed_in(root: &Path, user: u32) -> bool {
    fs::symlink_metadata(root.join(format!("run/user/{user}")))
        .is_ok_and(|found| found.is_dir() && found.uid() == user)
}

impl Rules {
    pub fn new(administrators: Option<String>) -> Self {
        Self {
            administrators,
            root: "/".into(),
        }
    }

    pub fn of(&self, user: u32) -> Access {
        match &self.administrators {
            Some(group) if user != 0 && !is_member(&self.root, group, user) => {
                if is_signed_in(&self.root, user) {
                    Access::SignedIn
                } else {
                    Access::Nothing
                }
            }
            _ => Access::All,
        }
    }
}

/// Whether the user may ask this. `owner` is who added the network that it is about: the
/// outer one is none if the network is not stored, and the inner one if it is the machine's.
pub fn allowed(
    access: Access,
    user: u32,
    request: &Request,
    owner: Option<Option<u32>>,
) -> Result<(), &'static str> {
    let changes = match request {
        Request::Forget(_) | Request::Change(_) => true,
        // It would be stored with these.
        Request::Connect(connect) => {
            connect.password.is_some()
                || connect.hidden
                || connect.autoconnect.is_some()
                || connect.priority.is_some()
        }
        _ => false,
    };
    match access {
        Access::All => Ok(()),
        Access::Nothing => {
            Err("only an administrator, or a person who is signed in at the screen, may use Wi-Fi")
        }
        Access::SignedIn if changes && owner.is_some_and(|owner| owner != Some(user)) => {
            Err("only an administrator, or the person who added this network, may change it")
        }
        Access::SignedIn => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Change, Connect, Name};

    #[test]
    fn who_somebody_is() {
        let root = std::env::temp_dir().join(format!("stormwifi-access-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc")).unwrap();
        // The directory of a session has to be the user's, and here we are this one.
        fs::create_dir_all(root.join("run/user")).unwrap();
        let us = fs::metadata(&root).unwrap().uid();
        fs::create_dir(root.join(format!("run/user/{us}"))).unwrap();
        let somebody = us + 7;
        fs::create_dir(root.join(format!("run/user/{somebody}"))).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0::/:/bin/sh\nann:x:90001:90001::/:/bin/sh\nbob:x:90002:10::/:/bin/sh\nbroken\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/group"),
            "broken\nwheel:x:10:joe,ann\nann:x:90001:\n",
        )
        .unwrap();
        let rules = |group: Option<&str>| Rules {
            administrators: group.map(str::to_string),
            root: root.clone(),
        };
        let wheel = rules(Some("wheel"));
        assert_eq!(wheel.of(0), Access::All);
        assert_eq!(wheel.of(90001), Access::All);
        assert_eq!(wheel.of(90002), Access::All);
        assert_eq!(wheel.of(90003), Access::Nothing);
        assert!(is_signed_in(&root, us) && !is_signed_in(&root, somebody));
        if us != 0 {
            assert_eq!(wheel.of(us), Access::SignedIn);
        }
        assert_eq!(rules(Some("nobody")).of(90001), Access::Nothing);
        assert_eq!(rules(None).of(90003), Access::All);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_a_person_at_the_screen_may_do() {
        let may =
            |request: &Request, owner| allowed(Access::SignedIn, 1000, request, owner).is_ok();
        let name = Name::text("home");
        let plain = Request::Connect(Connect {
            name: name.clone(),
            ..Connect::default()
        });
        let secret = Request::Connect(Connect {
            name: name.clone(),
            password: Some("insert_password".into()), // notsecret
            ..Connect::default()
        });
        let change = Request::Change(Change {
            name: name.clone(),
            ..Change::default()
        });
        let (new, own) = (None, Some(Some(1000)));
        let (anothers, the_machines) = (Some(Some(1001)), Some(None));
        for request in [
            Request::Status,
            Request::Scan,
            Request::Radio { on: false },
            Request::Airplane { on: true },
        ] {
            assert!(may(&request, None));
        }
        for request in [secret, change, Request::Forget(name)] {
            assert!(may(&request, new) && may(&request, own));
            assert!(!may(&request, anothers) && !may(&request, the_machines));
            assert!(allowed(Access::All, 1000, &request, anothers).is_ok());
        }
        assert!(may(&plain, anothers) && may(&plain, the_machines));
        assert!(allowed(Access::Nothing, 1000, &Request::Status, None).is_err());
    }
}
