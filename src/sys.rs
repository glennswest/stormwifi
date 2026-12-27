//! The few system calls that the standard library does not have.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

/// The result of a system call, or its error.
pub fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Take over the new descriptor that a system call returned.
pub fn owned(result: libc::c_int) -> io::Result<OwnedFd> {
    let fd = check(result)?;
    // SAFETY: the call has just made this descriptor, and nobody else has it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Random bytes from the kernel. Without them there is no safe way on.
pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    let mut filled = 0;
    while filled < N {
        // SAFETY: the pointer and the length are of the rest of `bytes`.
        let count = unsafe { libc::getrandom(bytes[filled..].as_mut_ptr().cast(), N - filled, 0) };
        match usize::try_from(count) {
            Ok(count) => filled += count,
            Err(_) => {
                let error = io::Error::last_os_error();
                assert!(
                    error.kind() == io::ErrorKind::Interrupted,
                    "getrandom: {error}"
                );
            }
        }
    }
    bytes
}

/// Read one datagram or event; `None` if there is nothing now.
pub fn read(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    // SAFETY: the pointer and the length are of `buffer`.
    let count = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
    match usize::try_from(count) {
        Ok(count) => Ok(Some(count)),
        Err(_) => match io::Error::last_os_error() {
            error
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            error => Err(error),
        },
    }
}

/// Which of the descriptors can be read (or, where asked, written), after at most `timeout`
/// milliseconds; -1 waits for ever.
pub fn poll(wanted: &[(RawFd, bool)], timeout: i32) -> io::Result<Vec<bool>> {
    let mut list: Vec<libc::pollfd> = wanted
        .iter()
        .map(|(fd, write)| libc::pollfd {
            fd: *fd,
            events: if *write {
                libc::POLLIN | libc::POLLOUT
            } else {
                libc::POLLIN
            },
            revents: 0,
        })
        .collect();
    // SAFETY: the pointer and the count are of `list`.
    match check(unsafe { libc::poll(list.as_mut_ptr(), list.len() as libc::nfds_t, timeout) }) {
        Ok(_) => Ok(list.iter().map(|entry| entry.revents != 0).collect()),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(vec![false; wanted.len()]),
        Err(error) => Err(error),
    }
}

fn signal_set(signals: &[libc::c_int]) -> libc::sigset_t {
    // SAFETY: sigemptyset fills the set, and the signals are the constants of libc.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in signals {
            libc::sigaddset(&mut set, *signal);
        }
        set
    }
}

/// These signals come as readable data of the descriptor from now on.
pub fn signals(signals: &[libc::c_int]) -> io::Result<OwnedFd> {
    let set = signal_set(signals);
    // SAFETY: `set` is a valid set.
    unsafe {
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &set,
            std::ptr::null_mut(),
        ))?;
        owned(libc::signalfd(
            -1,
            &set,
            libc::SFD_NONBLOCK | libc::SFD_CLOEXEC,
        ))
    }
}

/// The number of the next signal of [`signals`].
pub fn next_signal(fd: &OwnedFd) -> io::Result<Option<libc::c_int>> {
    let mut event = [0; std::mem::size_of::<libc::signalfd_siginfo>()];
    // The signal's number is the first field.
    Ok(read(fd, &mut event)?.map(|_| i32::from_ne_bytes([event[0], event[1], event[2], event[3]])))
}

/// Let a child have the signals that [`signals`] took from us.
pub fn plain_signals(command: &mut Command) -> &mut Command {
    let set = signal_set(&[]);
    // SAFETY: sigprocmask may be called between fork and exec.
    unsafe {
        command.pre_exec(move || {
            check(libc::sigprocmask(
                libc::SIG_SETMASK,
                &set,
                std::ptr::null_mut(),
            ))?;
            Ok(())
        })
    }
}

/// The user of the process at the other end of a Unix socket.
pub fn peer_user(fd: RawFd) -> io::Result<libc::uid_t> {
    // SAFETY: ucred is plain numbers, and the length is its own.
    unsafe {
        let mut peer: libc::ucred = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        check(libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut peer).cast(),
            &mut length,
        ))?;
        Ok(peer.uid)
    }
}

/// The number of an interface.
pub fn interface_index(name: &str) -> io::Result<u32> {
    let name = std::ffi::CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the name ends with a zero.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_differ() {
        assert_ne!(random::<32>(), random::<32>());
    }

    #[test]
    fn a_child_has_its_signals() {
        let fd = signals(&[libc::SIGUSR2]).unwrap();
        assert_eq!(next_signal(&fd).unwrap(), None);
        let mut command = Command::new("sh");
        command.args(["-c", "kill -USR2 $$; exit 7"]);
        assert_eq!(plain_signals(&mut command).status().unwrap().code(), None);
    }
}
