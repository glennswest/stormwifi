//! The first program of the test guest. It loads mac80211_hwsim, puts three of its radios
//! into network namespaces of their own with hostapd on each, runs stormwifid on the
//! fourth, and says on the console what works. It restarts the machine twice.

mod access_point;
mod air;
mod checks;
mod serve;
mod wire;

use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, String>;

/// An error with what was tried.
trait Context<T> {
    fn at(self, what: &str) -> Result<T>;
}

impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn at(self, what: &str) -> Result<T> {
        self.map_err(|error| format!("{what}: {error}"))
    }
}

fn last_error<T>(result: libc::c_int, what: &str, value: T) -> Result<T> {
    if result < 0 {
        Err(format!("{what}: {}", std::io::Error::last_os_error()))
    } else {
        Ok(value)
    }
}

fn mount(source: &str, target: &str, kind: &str) -> Result<()> {
    fs::create_dir_all(target).at(target)?;
    let text = |text: &str| CString::new(text).expect("no zero in it");
    let (source, path, kind) = (text(source), text(target), text(kind));
    // SAFETY: the three names end with a zero, and there are no options.
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            path.as_ptr(),
            kind.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    last_error(result, &format!("mount {target}"), ())
}

fn load(module: &str, options: &str) -> Result<()> {
    let file = File::open(format!("/modules/{module}.ko")).at(module)?;
    let options = CString::new(options).expect("no zero in it");
    // SAFETY: an open file, and options that end with a zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            options.as_ptr(),
            0,
        )
    };
    last_error(result as libc::c_int, &format!("load {module}"), ())
}

/// The partition for what has to stay, which the image has second.
fn state_partition() -> Result<String> {
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        let list = fs::read_to_string("/proc/partitions").at("/proc/partitions")?;
        let name = list
            .split_whitespace()
            .find(|name| matches!(*name, "sda2" | "vda2" | "nvme0n1p2"));
        if let Some(name) = name {
            return Ok(format!("/dev/{name}"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("no disk with a second partition".into())
}

/// People of the machine: ann is an administrator, bob and carol are signed in at the
/// screen, and eve is not.
fn people() -> Result<()> {
    fs::write(
        "/etc/passwd",
        "root:x:0:0::/:/bin/sh\nann:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\ncarol:x:1002:1002::/:/bin/sh\neve:x:1003:1003::/:/bin/sh\n",
    )
    .at("/etc/passwd")?;
    fs::write("/etc/group", "root:x:0:\nwheel:x:10:ann\n").at("/etc/group")?;
    for user in [1001, 1002] {
        let path = format!("/run/user/{user}");
        fs::create_dir_all(&path).at(&path)?;
        std::os::unix::fs::chown(&path, Some(user), Some(user)).at(&path)?;
    }
    Ok(())
}

/// The card comes with this.
fn load_radios() -> Result<()> {
    load("mac80211_hwsim", "radios=4")
}

fn prepare() -> Result<u32> {
    mount("proc", "/proc", "proc")?;
    mount("sysfs", "/sys", "sysfs")?;
    mount("devtmpfs", "/dev", "devtmpfs")?;
    mount("devpts", "/dev/pts", "devpts")?;
    mount("debugfs", "/sys/kernel/debug", "debugfs")?;
    mount("tmpfs", "/run", "tmpfs")?;
    mount("tmpfs", "/tmp", "tmpfs")?;
    fs::create_dir_all("/etc").at("/etc")?;
    mount(&state_partition()?, "/var/lib", "ext4")?;
    people()?;
    for module in [
        "rfkill",
        "libarc4",
        "cfg80211",
        "mac80211",
        "llc",
        "stp",
        "bridge",
        "veth",
        "bluetooth",
        "hci_vhci",
    ] {
        load(module, "")?;
    }
    let count = fs::read_to_string("/var/lib/boots")
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
        + 1;
    fs::write("/var/lib/boots", format!("{count}\n")).at("/var/lib/boots")?;
    Ok(count)
}

fn stop(command: libc::c_int) -> ! {
    // SAFETY: both take no memory of ours. The disk is written before the end.
    unsafe {
        libc::sync();
        libc::reboot(command);
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        Some("hold") => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
        Some("serve") => {
            if let Err(error) = serve::run(&arguments[2], &arguments[3]) {
                println!("serve: {error}");
                std::process::exit(1);
            }
            return;
        }
        Some("bridge") => {
            if let Err(error) = wire::bridge(&arguments[2]) {
                println!("bridge: {error}");
                std::process::exit(1);
            }
            return;
        }
        _ => {}
    }
    if std::process::id() != 1 {
        eprintln!("this is the first program of the test guest and runs nowhere else");
        std::process::exit(2);
    }
    // The kernel gives none, and Fedora's C library then looks in /usr/bin only.
    std::env::set_var("PATH", "/usr/bin");
    let result = prepare().and_then(|boot| {
        println!("GUEST: boot {boot}");
        let passed = match boot {
            1 => checks::first_boot(),
            2 => load_radios().and_then(|()| checks::second_boot()),
            _ => load_radios().and_then(|()| checks::third_boot()),
        }?;
        Ok((boot, passed))
    });
    match result {
        Ok((1 | 2, true)) => {
            println!("GUEST: restart");
            stop(libc::RB_AUTOBOOT);
        }
        Ok((_, true)) => println!("STORMWIFI-GUEST: PASS"),
        Ok((_, false)) => println!("STORMWIFI-GUEST: FAIL"),
        Err(error) => println!("GUEST: {error}\nSTORMWIFI-GUEST: FAIL"),
    }
    stop(libc::RB_POWER_OFF);
}
