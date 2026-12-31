//! The Wi-Fi supplicant and connection service of StormCOS Lite and stormdesk.
//!
//! Written from IEEE 802.11-2020 and the kernel's nl80211 UAPI alone.

pub mod access;
pub mod api;
pub mod card;
pub mod client;
pub mod crypto;
pub mod daemon;
pub mod eapol;
pub mod ft;
pub mod ie;
pub mod lease;
pub mod netlink;
pub mod nl80211;
pub mod owe;
pub mod packet;
pub mod radio;
pub mod rfkill;
pub mod rtnl;
pub mod sae;
pub mod select;
pub mod station;
pub mod store;
pub mod sys;

/// An IEEE 802 MAC address.
pub type Mac = [u8; 6];

/// `02:00:00:00:01:00`
pub fn mac_text(mac: &Mac) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of a hexadecimal text, or `None` if it is not one.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{hex, mac_text, unhex};

    #[test]
    fn hexadecimal_goes_both_ways() {
        assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
        assert_eq!(unhex("00aB10"), Some(vec![0, 0xab, 0x10]));
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("é"), None);
        assert_eq!(mac_text(&[2, 0, 0, 0, 1, 255]), "02:00:00:00:01:ff");
    }
}
