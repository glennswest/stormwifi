//! A client of the daemon, for the command line and for other programs.

use crate::api::{Answer, Call, Event, Failure, Line, Request};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub struct Client {
    stream: BufReader<UnixStream>,
    interface: Option<String>,
    last: u64,
    events: VecDeque<Event>,
}

impl Client {
    pub fn open(socket: &Path, interface: Option<String>) -> io::Result<Self> {
        Ok(Self {
            stream: BufReader::new(UnixStream::connect(socket)?),
            interface,
            last: 0,
            events: VecDeque::new(),
        })
    }

    /// The longest wait for a line. Without one it is for ever.
    pub fn wait_at_most(&self, time: Option<Duration>) -> io::Result<()> {
        self.stream.get_ref().set_read_timeout(time)
    }

    fn line(&mut self) -> io::Result<Line> {
        let mut text = String::new();
        if self.stream.read_line(&mut text)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the daemon ended",
            ));
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub fn ask(&mut self, request: Request) -> io::Result<Result<Answer, Failure>> {
        self.last += 1;
        let call = Call {
            id: self.last,
            interface: self.interface.clone(),
            request,
        };
        let mut text = serde_json::to_vec(&call)?;
        text.push(b'\n');
        self.stream
            .get_mut()
            .write_all(&text)
            .map_err(|error| match error.kind() {
                // Not the reader of our output, which the command line takes for no fault.
                io::ErrorKind::BrokenPipe => {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "the daemon ended")
                }
                _ => error,
            })?;
        loop {
            match self.line()? {
                Line::Answer { id, answer } if id == self.last => return Ok(Ok(answer)),
                Line::Error { id, error } if id == self.last || id == 0 => return Ok(Err(error)),
                Line::Event(event) => self.events.push_back(event),
                _ => {}
            }
        }
    }

    /// Let go of the events that came with the answers so far.
    pub fn forget_events(&mut self) {
        self.events.clear();
    }

    /// The next event, after `subscribe`.
    pub fn event(&mut self) -> io::Result<Event> {
        if let Some(event) = self.events.pop_front() {
            return Ok(event);
        }
        loop {
            if let Line::Event(event) = self.line()? {
                return Ok(event);
            }
        }
    }
}
