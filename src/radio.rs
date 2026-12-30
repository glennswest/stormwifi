//! The radio switch as a person left it. The kernel forgets it with each boot, so the last
//! `radio` request is in a file beside the networks. It is applied once after a boot: what
//! another program switches later stays as it is, also when the daemon starts again.

use std::fs;
use std::io;
use std::path::Path;

const FILE: &str = "radio";
const BOOT: &str = "/proc/sys/kernel/random/boot_id";

fn boot() -> String {
    fs::read_to_string(BOOT)
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// Whether to switch the radios on or off, if the file is from another boot.
fn wanted(text: &str, boot: &str) -> Option<bool> {
    let mut words = text.split_whitespace();
    let on = match words.next()? {
        "on" => true,
        "off" => false,
        _ => return None,
    };
    // Without a number of this boot nobody knows, and the choice of the person counts.
    (boot.is_empty() || words.next() != Some(boot)).then_some(on)
}

pub fn remember(directory: &Path, on: bool) -> io::Result<()> {
    let word = if on { "on" } else { "off" };
    let temporary = directory.join("radio.new");
    fs::write(&temporary, format!("{word} {}\n", boot()))?;
    fs::File::open(&temporary)?.sync_all()?;
    fs::rename(temporary, directory.join(FILE))
}

/// What to do with the switches at the start of the daemon.
pub fn at_start(directory: &Path) -> Option<bool> {
    wanted(&fs::read_to_string(directory.join(FILE)).ok()?, &boot())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_counts_once_after_each_boot() {
        assert_eq!(wanted("off one\n", "two"), Some(false));
        assert_eq!(wanted("on one\n", "two"), Some(true));
        assert_eq!(wanted("off one\n", "one"), None);
        assert_eq!(wanted("off \n", "one"), Some(false));
        assert_eq!(wanted("off \n", ""), Some(false));
        assert_eq!(wanted("", "one"), None);
        assert_eq!(wanted("maybe one", "two"), None);
    }

    #[test]
    fn the_same_boot_does_not_ask_twice() {
        let directory =
            std::env::temp_dir().join(format!("stormwifi-radio-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        assert_eq!(at_start(&directory), None);
        remember(&directory, false).unwrap();
        assert_eq!(at_start(&directory), None);
        fs::write(directory.join(FILE), "off another-boot\n").unwrap();
        assert_eq!(at_start(&directory), Some(false));
        fs::remove_dir_all(&directory).unwrap();
    }
}
