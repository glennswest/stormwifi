//! The radio switch as a person left it. The kernel forgets it with each boot, so the last
//! `radio` or `airplane` request is in a file beside the networks. It is applied once after a boot: what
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Wi-Fi is on.
    On,
    /// Wi-Fi is off.
    Off,
    /// Radios of every kind are off.
    Airplane,
}

impl Choice {
    const ALL: [Self; 3] = [Self::On, Self::Off, Self::Airplane];

    pub fn word(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Airplane => "airplane",
        }
    }
}

/// What the file says, and whether it is from another boot.
fn parse(text: &str, boot: &str) -> Option<(Choice, bool)> {
    let mut words = text.split_whitespace();
    let word = words.next()?;
    let choice = Choice::ALL.into_iter().find(|one| one.word() == word)?;
    // Without a number of this boot nobody knows, and the choice of the person counts.
    Some((choice, boot.is_empty() || words.next() != Some(boot)))
}

pub fn remember(directory: &Path, choice: Choice) -> io::Result<()> {
    let temporary = directory.join("radio.new");
    fs::write(&temporary, format!("{} {}\n", choice.word(), boot()))?;
    fs::File::open(&temporary)?.sync_all()?;
    fs::rename(temporary, directory.join(FILE))
}

/// The last choice, and whether the switches still have to follow it after a boot.
pub fn last(directory: &Path) -> Option<(Choice, bool)> {
    parse(&fs::read_to_string(directory.join(FILE)).ok()?, &boot())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_counts_once_after_each_boot() {
        assert_eq!(parse("off one\n", "two"), Some((Choice::Off, true)));
        assert_eq!(parse("on one\n", "two"), Some((Choice::On, true)));
        assert_eq!(
            parse("airplane one\n", "two"),
            Some((Choice::Airplane, true))
        );
        assert_eq!(parse("off one\n", "one"), Some((Choice::Off, false)));
        assert_eq!(parse("off \n", "one"), Some((Choice::Off, true)));
        assert_eq!(parse("off \n", ""), Some((Choice::Off, true)));
        assert_eq!(parse("", "one"), None);
        assert_eq!(parse("maybe one", "two"), None);
    }

    #[test]
    fn the_same_boot_does_not_ask_twice() {
        let directory =
            std::env::temp_dir().join(format!("stormwifi-radio-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        assert_eq!(last(&directory), None);
        remember(&directory, Choice::Off).unwrap();
        assert_eq!(last(&directory), Some((Choice::Off, false)));
        fs::write(directory.join(FILE), "airplane another-boot\n").unwrap();
        assert_eq!(last(&directory), Some((Choice::Airplane, true)));
        fs::remove_dir_all(&directory).unwrap();
    }
}
