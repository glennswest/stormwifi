//! What the page knows of stormwifid, and how it asks for something.

use std::convert::Infallible;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use stormsettings_api::Waker;
use stormwifi::api::{Answer, Event, KnownNetwork, Networks, Request, Status};
use stormwifi::client::Client;

/// The daemon answers at once; this is for one that hangs.
const ANSWER: Duration = Duration::from_secs(5);
const AGAIN: Duration = Duration::from_secs(2);

/// The last that the daemon said.
#[derive(Default)]
pub struct Known {
    /// None while there is no connection.
    pub status: Option<Status>,
    pub networks: Networks,
    pub stored: Vec<KnownNetwork>,
    /// Why there is no connection.
    pub problem: Option<String>,
}

#[derive(Clone)]
pub struct Service {
    socket: PathBuf,
    known: Arc<Mutex<Known>>,
}

fn unexpected() -> String {
    "the Wi-Fi service gave an answer that this page does not know".to_string()
}

/// Ask, and give the daemon's sentence if it refuses.
fn ask(client: &mut Client, request: Request) -> Result<Answer, String> {
    client
        .ask(request)
        .map_err(|error| match error.kind() {
            io::ErrorKind::WouldBlock => "the Wi-Fi service does not answer".to_string(),
            _ => format!("the Wi-Fi service: {error}"),
        })?
        .map_err(|failure| failure.message)
}

fn open(socket: &Path) -> Result<Client, String> {
    let client = Client::open(socket, None)
        .map_err(|error| format!("the Wi-Fi service does not run: {error}"))?;
    client
        .wait_at_most(Some(ANSWER))
        .map_err(|error| error.to_string())?;
    Ok(client)
}

impl Service {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            known: Arc::default(),
        }
    }

    pub fn is_there(&self) -> bool {
        self.socket.exists()
    }

    pub fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn ask(&self, request: Request) -> Result<(), String> {
        ask(&mut open(&self.socket)?, request).map(|_| ())
    }

    /// Follow the daemon from a thread of its own, over its restarts too. The thread ends
    /// with the program.
    pub fn follow(&self, wake: Waker) -> io::Result<()> {
        let this = self.clone();
        std::thread::Builder::new()
            .name("events".into())
            .spawn(move || loop {
                let Err(error) = this.listen(&wake);
                *this.known() = Known {
                    problem: Some(error),
                    ..Known::default()
                };
                wake();
                std::thread::sleep(AGAIN);
            })?;
        Ok(())
    }

    /// Ends only with what went wrong.
    fn listen(&self, wake: &Waker) -> Result<Infallible, String> {
        let mut client = open(&self.socket)?;
        // First the events, so that nothing is missed between them and the answers.
        ask(&mut client, Request::Subscribe)?;
        let Answer::Status(status) = ask(&mut client, Request::Status)? else {
            return Err(unexpected());
        };
        let Answer::Known { known } = ask(&mut client, Request::Known)? else {
            return Err(unexpected());
        };
        // Without a card there are none, which `status` says.
        let networks = match ask(&mut client, Request::Networks) {
            Ok(Answer::Networks(networks)) => networks,
            _ => Networks::default(),
        };
        *self.known() = Known {
            status: Some(*status),
            networks,
            stored: known,
            problem: None,
        };
        wake();
        client
            .wait_at_most(None)
            .map_err(|error| error.to_string())?;
        loop {
            let event = client
                .event()
                .map_err(|error| format!("the Wi-Fi service: {error}"))?;
            {
                let mut known = self.known();
                match event {
                    Event::Status(status) => known.status = Some(*status),
                    Event::Networks(networks) => known.networks = networks,
                    Event::Known { known: stored } => known.stored = stored,
                }
            }
            wake();
        }
    }
}
