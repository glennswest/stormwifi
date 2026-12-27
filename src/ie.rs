//! Information elements, IEEE 802.11-2020 9.4.2: what a network is, and what we answer.

use serde::{Deserialize, Serialize};

pub const SSID: u8 = 0;
pub const DS_PARAMETER: u8 = 3;
pub const RSN: u8 = 48;
pub const VENDOR: u8 = 221;
pub const RSNX: u8 = 244;

/// Suite selectors: the OUI 00-0F-AC and the type.
const OUI: u32 = 0x000f_ac00;
pub const CIPHER_TKIP: u32 = OUI | 2;
pub const CIPHER_CCMP_128: u32 = OUI | 4;
pub const CIPHER_BIP_CMAC_128: u32 = OUI | 6;
pub const CIPHER_GCMP_128: u32 = OUI | 8;
pub const CIPHER_GCMP_256: u32 = OUI | 9;
pub const CIPHER_CCMP_256: u32 = OUI | 10;
pub const CIPHER_BIP_GMAC_128: u32 = OUI | 11;
pub const CIPHER_BIP_GMAC_256: u32 = OUI | 12;
pub const CIPHER_BIP_CMAC_256: u32 = OUI | 13;
pub const AKM_8021X: u32 = OUI | 1;
pub const AKM_PSK: u32 = OUI | 2;
pub const AKM_PSK_SHA256: u32 = OUI | 6;
pub const AKM_SAE: u32 = OUI | 8;
pub const AKM_OWE: u32 = OUI | 18;

/// RSN capabilities.
pub const MFP_REQUIRED: u16 = 1 << 6;
pub const MFP_CAPABLE: u16 = 1 << 7;
/// Extended RSN capabilities, octet 0: SAE hash-to-element.
const RSNX_H2E: u8 = 1 << 5;
/// A "basic rate" by which an access point takes only stations that hash to the element.
const SELECTOR_H2E_ONLY: u8 = 0x80 | 123;
/// The privacy bit of the capability field.
const PRIVACY: u16 = 1 << 4;

/// Each element: its number, its body, and all of it with the header.
pub fn elements(mut bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8], &[u8])> {
    std::iter::from_fn(move || {
        let end = 2 + usize::from(*bytes.get(1)?);
        let whole = bytes.get(..end)?;
        bytes = &bytes[end..];
        Some((whole[0], &whole[2..], whole))
    })
}

/// The body of the first element of this number.
pub fn find(bytes: &[u8], number: u8) -> Option<&[u8]> {
    elements(bytes)
        .find(|element| element.0 == number)
        .map(|element| element.1)
}

/// The first element of this number, with its header.
pub fn find_whole(bytes: &[u8], number: u8) -> Option<&[u8]> {
    elements(bytes)
        .find(|element| element.0 == number)
        .map(|element| element.2)
}

/// The robust security network element, 9.4.2.24.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rsn {
    pub group: u32,
    pub pairwise: Vec<u32>,
    pub akms: Vec<u32>,
    pub capabilities: u16,
    pub group_management: u32,
}

impl Rsn {
    /// Every field after the version may be left out, and then has its default.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut rest = body;
        let mut take = |count: usize| -> Option<Option<&[u8]>> {
            if rest.is_empty() {
                return Some(None);
            }
            let (head, tail) = (rest.get(..count)?, &rest[count..]);
            rest = tail;
            Some(Some(head))
        };
        let number = |bytes: &[u8]| u16::from_le_bytes([bytes[0], bytes[1]]);
        let suite = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if number(take(2)??) != 1 {
            return None;
        }
        let group = take(4)?.map_or(CIPHER_CCMP_128, suite);
        let mut suites = |default: u32| -> Option<Vec<u32>> {
            let Some(count) = take(2)?.map(number) else {
                return Some(vec![default]);
            };
            if count == 0 {
                return Some(vec![default]);
            }
            Some(
                take(usize::from(count) * 4)??
                    .chunks_exact(4)
                    .map(suite)
                    .collect(),
            )
        };
        let pairwise = suites(CIPHER_CCMP_128)?;
        let akms = suites(AKM_8021X)?;
        let capabilities = take(2)?.map_or(0, number);
        if let Some(count) = take(2)?.map(number) {
            take(usize::from(count) * 16)?;
        }
        let group_management = take(4)?.map_or(CIPHER_BIP_CMAC_128, suite);
        Some(Self {
            group,
            pairwise,
            akms,
            capabilities,
            group_management,
        })
    }
}

/// What a person sees of a network's protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Security {
    Open,
    /// WPA2-Personal.
    Wpa2,
    /// WPA3-Personal.
    Wpa3,
    /// Takes both.
    Wpa2Wpa3,
    /// WEP or the first WPA, which are broken.
    Legacy,
    /// Encryption without a password (OWE).
    EnhancedOpen,
    /// 802.1X.
    Enterprise,
    /// Something else.
    Other,
}

impl Security {
    /// Whether the network asks for a password that this program can use.
    pub fn takes_password(self) -> bool {
        matches!(self, Self::Wpa2 | Self::Wpa3 | Self::Wpa2Wpa3)
    }

    /// Whether this program can join.
    pub fn supported(self) -> bool {
        self == Self::Open || self.takes_password()
    }
}

impl std::fmt::Display for Security {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.pad(match self {
            Self::Open => "open",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Wpa2Wpa3 => "WPA2/WPA3",
            Self::Legacy => "WEP/WPA",
            Self::EnhancedOpen => "enhanced open",
            Self::Enterprise => "enterprise",
            Self::Other => "other",
        })
    }
}

/// The security of a network from its capability field and its elements.
pub fn security(capability: u16, elements_of: &[u8]) -> Security {
    let Some(body) = find(elements_of, RSN) else {
        // WPA is a vendor element of Microsoft of type 1.
        let wpa = elements(elements_of).any(|(number, body, _)| {
            number == VENDOR && body.starts_with(&[0x00, 0x50, 0xf2, 0x01])
        });
        return if wpa || capability & PRIVACY != 0 {
            Security::Legacy
        } else {
            Security::Open
        };
    };
    let Some(rsn) = Rsn::parse(body) else {
        return Security::Other;
    };
    let has = |akm: u32| rsn.akms.contains(&akm);
    match (has(AKM_PSK) || has(AKM_PSK_SHA256), has(AKM_SAE)) {
        (true, true) => Security::Wpa2Wpa3,
        (true, false) => Security::Wpa2,
        (false, true) => Security::Wpa3,
        _ if has(AKM_OWE) => Security::EnhancedOpen,
        // 802.1X, the same with SHA-256, Suite B, Suite B with 192 bits, and SHA-384.
        _ if [1, 5, 11, 12, 23].iter().any(|kind| has(OUI | kind)) => Security::Enterprise,
        _ => Security::Other,
    }
}

/// What a card can do, as far as it matters here.
#[derive(Debug, Clone, Default)]
pub struct Abilities {
    pub ciphers: Vec<u32>,
    pub sae: bool,
}

/// How we will talk to one access point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// `None` for an open network.
    pub akm: Option<u32>,
    pub pairwise: u32,
    pub group: u32,
    /// The cipher of protected management frames, if both sides have it.
    pub management: Option<u32>,
    /// SAE by hashing to the element.
    pub hashed: bool,
    /// The elements of our association request, which the 4-way handshake repeats.
    pub elements: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// The network needs a password.
    NoPassword,
    /// The network is of a kind that this program does not join.
    Security,
    /// The card lacks a cipher or a method that the network insists on.
    Card,
}

/// Choose the best that both sides have. `sae_only`: the network was WPA3 before, so
/// WPA2 now would be a downgrade.
pub fn plan(
    capability: u16,
    elements_of: &[u8],
    card: &Abilities,
    password: Option<&str>,
    sae_only: bool,
) -> Result<Plan, PlanError> {
    let kind = security(capability, elements_of);
    if kind == Security::Open {
        return Ok(Plan {
            akm: None,
            pairwise: 0,
            group: 0,
            management: None,
            hashed: false,
            elements: Vec::new(),
        });
    }
    if !kind.takes_password() {
        return Err(PlanError::Security);
    }
    let password = password.ok_or(PlanError::NoPassword)?;
    let rsn = find(elements_of, RSN)
        .and_then(Rsn::parse)
        .ok_or(PlanError::Security)?;
    let can = |cipher: &u32| card.ciphers.contains(cipher);
    let pairwise = [
        CIPHER_GCMP_256,
        CIPHER_CCMP_256,
        CIPHER_GCMP_128,
        CIPHER_CCMP_128,
    ]
    .into_iter()
    .find(|cipher| can(cipher) && rsn.pairwise.contains(cipher))
    .ok_or(PlanError::Card)?;
    if crate::eapol::group_key_length(rsn.group).is_none() || !can(&rsn.group) {
        return Err(PlanError::Card);
    }
    let protected = rsn.capabilities & MFP_CAPABLE != 0
        && can(&rsn.group_management)
        && crate::eapol::management_key_length(rsn.group_management).is_some();
    let management = protected.then_some(rsn.group_management);
    let h2e = find(elements_of, RSNX).and_then(<[u8]>::first).is_some_and(|octet| octet & RSNX_H2E != 0)
        // Supported rates, and the extended ones.
        || [1, 50].iter().any(|number| find(elements_of, *number).is_some_and(|rates| rates.contains(&SELECTOR_H2E_ONLY)));
    let sae = rsn.akms.contains(&AKM_SAE)
        && card.sae
        && protected
        && !crate::crypto::is_raw_psk(password);
    let akm = if sae {
        AKM_SAE
    } else if sae_only {
        return Err(PlanError::Card);
    } else if rsn.akms.contains(&AKM_PSK_SHA256) {
        AKM_PSK_SHA256
    } else if rsn.akms.contains(&AKM_PSK) {
        AKM_PSK
    } else {
        return Err(PlanError::Card);
    };
    if management.is_none() && rsn.capabilities & MFP_REQUIRED != 0 {
        return Err(PlanError::Card);
    }
    let hashed = sae && h2e;
    let mut capabilities = 0;
    if management.is_some() {
        capabilities |= MFP_CAPABLE;
    }
    if sae {
        capabilities |= MFP_REQUIRED;
    }
    let mut body = vec![1, 0];
    body.extend_from_slice(&rsn.group.to_be_bytes());
    for suite in [pairwise, akm] {
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&u16::to_le_bytes(capabilities));
    if let Some(cipher) = management {
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    let mut elements = vec![RSN, body.len() as u8];
    elements.append(&mut body);
    if hashed {
        elements.extend_from_slice(&[RSNX, 1, RSNX_H2E]);
    }
    Ok(Plan {
        akm: Some(akm),
        pairwise,
        group: rsn.group,
        management,
        hashed,
        elements,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// An RSN element as an access point sends it.
    pub fn rsn_of(pairwise: &[u32], akms: &[u32], capabilities: u16) -> Vec<u8> {
        let mut body = vec![1, 0];
        body.extend_from_slice(&CIPHER_CCMP_128.to_be_bytes());
        for list in [pairwise, akms] {
            body.extend_from_slice(&(list.len() as u16).to_le_bytes());
            for suite in list {
                body.extend_from_slice(&suite.to_be_bytes());
            }
        }
        body.extend_from_slice(&capabilities.to_le_bytes());
        let mut element = vec![RSN, body.len() as u8];
        element.append(&mut body);
        element
    }

    fn card() -> Abilities {
        Abilities {
            ciphers: vec![CIPHER_TKIP, CIPHER_CCMP_128, CIPHER_BIP_CMAC_128],
            sae: true,
        }
    }

    #[test]
    fn elements_end_where_the_frame_is_cut() {
        let bytes = [0, 2, b'h', b'i', 48, 9, 1];
        assert_eq!(
            elements(&bytes).collect::<Vec<_>>(),
            [(0, &b"hi"[..], &bytes[..4])]
        );
        assert_eq!(find(&bytes, RSN), None);
        assert_eq!(find_whole(&bytes, SSID), Some(&bytes[..4]));
    }

    #[test]
    fn a_short_rsn_element_has_the_defaults() {
        let rsn = Rsn::parse(&[1, 0]).unwrap();
        assert_eq!(
            (rsn.group, rsn.pairwise, rsn.akms),
            (CIPHER_CCMP_128, vec![CIPHER_CCMP_128], vec![AKM_8021X])
        );
        assert_eq!(Rsn::parse(&[2, 0]), None);
        assert_eq!(Rsn::parse(&[]), None);
        assert_eq!(Rsn::parse(&[1, 0, 0, 0x0f]), None);
        // It says nine suites and has one.
        assert_eq!(
            Rsn::parse(&[1, 0, 0, 0x0f, 0xac, 4, 9, 0, 0, 0x0f, 0xac, 4]),
            None
        );
    }

    #[test]
    fn the_security_of_each_kind() {
        let of = |akms: &[u32]| security(PRIVACY, &rsn_of(&[CIPHER_CCMP_128], akms, 0));
        assert_eq!(security(0, &[]), Security::Open);
        assert_eq!(security(PRIVACY, &[]), Security::Legacy);
        assert_eq!(
            security(PRIVACY, &[VENDOR, 6, 0, 0x50, 0xf2, 1, 1, 0]),
            Security::Legacy
        );
        assert_eq!(of(&[AKM_PSK]), Security::Wpa2);
        assert_eq!(of(&[AKM_SAE]), Security::Wpa3);
        assert_eq!(of(&[AKM_PSK, AKM_SAE]), Security::Wpa2Wpa3);
        assert_eq!(of(&[AKM_8021X]), Security::Enterprise);
        assert_eq!(of(&[AKM_OWE]), Security::EnhancedOpen);
        assert_eq!(of(&[OUI | 99]), Security::Other);
    }

    #[test]
    fn the_plan_takes_the_best_of_both_sides() {
        let both = rsn_of(&[CIPHER_CCMP_128], &[AKM_PSK, AKM_SAE], MFP_CAPABLE);
        let password = Some("insert_password");
        let best = plan(PRIVACY, &both, &card(), password, false).unwrap();
        assert_eq!(
            (best.akm, best.management, best.hashed),
            (Some(AKM_SAE), Some(CIPHER_BIP_CMAC_128), false)
        );
        let ours = Rsn::parse(find(&best.elements, RSN).unwrap()).unwrap();
        assert_eq!(
            (ours.akms, ours.capabilities),
            (vec![AKM_SAE], MFP_CAPABLE | MFP_REQUIRED)
        );
        assert_eq!(ours.group_management, CIPHER_BIP_CMAC_128);
        let old = Abilities {
            sae: false,
            ..card()
        };
        assert_eq!(
            plan(PRIVACY, &both, &old, password, false).unwrap().akm,
            Some(AKM_PSK)
        );
        assert_eq!(
            plan(PRIVACY, &both, &old, password, true),
            Err(PlanError::Card)
        );
        // A PSK in hexadecimal is no password for SAE.
        assert_eq!(
            plan(PRIVACY, &both, &card(), Some(&"ab".repeat(32)), false)
                .unwrap()
                .akm,
            Some(AKM_PSK)
        );
        assert_eq!(
            plan(PRIVACY, &both, &card(), None, false),
            Err(PlanError::NoPassword)
        );
        assert_eq!(plan(0, &[], &card(), None, false).unwrap().akm, None);
        assert_eq!(
            plan(PRIVACY, &[], &card(), password, false),
            Err(PlanError::Security)
        );
    }

    #[test]
    fn hashing_to_the_element_when_the_access_point_says_so() {
        let mut elements = rsn_of(&[CIPHER_CCMP_128], &[AKM_SAE], MFP_CAPABLE | MFP_REQUIRED);
        assert!(
            !plan(PRIVACY, &elements, &card(), Some("insert_password"), true)
                .unwrap()
                .hashed
        );
        elements.extend_from_slice(&[RSNX, 1, RSNX_H2E]);
        let plan = plan(PRIVACY, &elements, &card(), Some("insert_password"), true).unwrap();
        assert!(plan.hashed);
        assert_eq!(find(&plan.elements, RSNX), Some(&[RSNX_H2E][..]));
    }

    #[test]
    fn a_cipher_that_the_card_lacks() {
        let elements = rsn_of(&[CIPHER_GCMP_256], &[AKM_PSK], 0);
        assert_eq!(
            plan(PRIVACY, &elements, &card(), Some("insert_password"), false),
            Err(PlanError::Card)
        );
        // Protected management frames are a must there.
        let elements = rsn_of(&[CIPHER_CCMP_128], &[AKM_PSK], MFP_CAPABLE | MFP_REQUIRED);
        let without = Abilities {
            ciphers: vec![CIPHER_CCMP_128],
            sae: true,
        };
        assert_eq!(
            plan(PRIVACY, &elements, &without, Some("insert_password"), false),
            Err(PlanError::Card)
        );
    }
}
