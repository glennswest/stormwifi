//! Information elements, IEEE 802.11-2020 9.4.2: what a network is, and what we answer.

use serde::{Deserialize, Serialize};

pub const SSID: u8 = 0;
pub const DS_PARAMETER: u8 = 3;
pub const RSN: u8 = 48;
pub const MOBILITY_DOMAIN: u8 = 54;
pub const FAST_TRANSITION: u8 = 55;
pub const TIMEOUT_INTERVAL: u8 = 56;
pub const VENDOR: u8 = 221;
pub const RSNX: u8 = 244;
/// The next octet is the number.
pub const EXTENDED: u8 = 255;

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
pub const AKM_FT_PSK: u32 = OUI | 4;
pub const AKM_PSK_SHA256: u32 = OUI | 6;
pub const AKM_SAE: u32 = OUI | 8;
pub const AKM_FT_SAE: u32 = OUI | 9;
pub const AKM_OWE: u32 = OUI | 18;

/// Whether the password goes through SAE.
pub fn is_sae(akm: Option<u32>) -> bool {
    matches!(akm, Some(AKM_SAE | AKM_FT_SAE))
}

/// Whether the 4-way handshake proves that both sides have the password.
pub fn is_psk(akm: Option<u32>) -> bool {
    matches!(akm, Some(AKM_PSK | AKM_PSK_SHA256 | AKM_FT_PSK))
}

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
    /// The names of keys that both sides have already.
    pub pmkids: Vec<[u8; 16]>,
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
        let mut pmkids = Vec::new();
        if let Some(count) = take(2)?.map(number) {
            let list = take(usize::from(count) * 16)?.unwrap_or_default();
            pmkids.extend(
                list.chunks_exact(16)
                    .map(|name| <[u8; 16]>::try_from(name).expect("16 bytes")),
            );
        }
        let group_management = take(4)?.map_or(CIPHER_BIP_CMAC_128, suite);
        Some(Self {
            group,
            pairwise,
            akms,
            capabilities,
            pmkids,
            group_management,
        })
    }
}

/// The RSN element (with its header) with this one name of a key, and all else as it is.
pub fn with_pmkid(element: &[u8], name: &[u8; 16]) -> Option<Vec<u8>> {
    let body = element.get(2..)?;
    Rsn::parse(body)?;
    let count = |at: usize| {
        Some(usize::from(u16::from_le_bytes([
            *body.get(at)?,
            *body.get(at + 1)?,
        ])))
    };
    // After the version and the group cipher come two lists, and the capabilities.
    let pairwise = 6;
    let akms = pairwise + 2 + 4 * count(pairwise)?;
    let capabilities = akms + 2 + 4 * count(akms)?;
    let names = capabilities + 2;
    let mut out = element[..2].to_vec();
    out.extend_from_slice(&body[..capabilities]);
    out.extend_from_slice(body.get(capabilities..names).unwrap_or(&[0; 2]));
    out.extend_from_slice(&[1, 0]);
    out.extend_from_slice(name);
    if let Some(old) = count(names) {
        out.extend_from_slice(body.get(names + 2 + 16 * old..)?);
    }
    out[1] = u8::try_from(out.len() - 2).ok()?;
    Some(out)
}

/// In the OWE transition mode of the Wi-Fi Alliance a network is there twice, open and
/// encrypted, and only the open one says its name. A vendor element of each has the address
/// and the name of the other.
const TWIN: [u8; 4] = [0x50, 0x6f, 0x9a, 0x1c];

pub fn twin(elements_of: &[u8]) -> Option<([u8; 6], &[u8])> {
    let body = elements(elements_of)
        .filter(|(number, ..)| *number == VENDOR)
        .find_map(|(_, body, _)| body.strip_prefix(&TWIN))?;
    let (bssid, rest) = body.split_at_checked(6)?;
    let (length, rest) = rest.split_first()?;
    // The band and the channel may follow.
    let name = rest.get(..usize::from(*length))?;
    (1..=32)
        .contains(&name.len())
        .then_some((bssid.try_into().ok()?, name))
}

/// The elements without that one.
pub fn without_twin(elements_of: &[u8]) -> Vec<u8> {
    elements(elements_of)
        .filter(|(number, body, _)| *number != VENDOR || !body.starts_with(&TWIN))
        .flat_map(|(_, _, whole)| whole)
        .copied()
        .collect()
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
        matches!(self, Self::Open | Self::EnhancedOpen) || self.takes_password()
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
        } else if twin(elements_of).is_some() {
            // It is there only for stations that cannot do better.
            Security::EnhancedOpen
        } else {
            Security::Open
        };
    };
    let Some(rsn) = Rsn::parse(body) else {
        return Security::Other;
    };
    let has = |akm: u32| rsn.akms.contains(&akm);
    let psk = has(AKM_PSK) || has(AKM_PSK_SHA256) || has(AKM_FT_PSK);
    match (psk, has(AKM_SAE) || has(AKM_FT_SAE)) {
        (true, true) => Security::Wpa2Wpa3,
        (true, false) => Security::Wpa2,
        (false, true) => Security::Wpa3,
        _ if has(AKM_OWE) => Security::EnhancedOpen,
        // 802.1X, the same with SHA-256, Suite B, Suite B with 192 bits, and SHA-384. The
        // others are their forms for a fast transition.
        _ if [1, 5, 11, 12, 23, 3, 13, 22]
            .iter()
            .any(|kind| has(OUI | kind)) =>
        {
            Security::Enterprise
        }
        _ => Security::Other,
    }
}

/// What a card can do, as far as it matters here.
#[derive(Debug, Clone, Default)]
pub struct Abilities {
    pub ciphers: Vec<u32>,
    pub sae: bool,
    /// We take the steps of joining, so we can make a fast transition. Without it the kinds
    /// of protection for that are taken only where there is no other.
    pub fast: bool,
    /// SAE in the form for a fast transition.
    pub ft_sae: bool,
    /// Enhanced Open.
    pub owe: bool,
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
    /// The mobility domain and its policy, if the AKM is one for a fast transition.
    pub mobility: Option<[u8; 3]>,
    /// The elements of our association request, which the 4-way handshake repeats.
    pub elements: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// The network needs a password.
    NoPassword,
    /// The network is of a kind that this program does not join.
    Security,
    /// Only the open half of an Enhanced Open network was heard.
    Twin,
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
            mobility: None,
            elements: Vec::new(),
        });
    }
    if !kind.supported() {
        return Err(PlanError::Security);
    }
    let owe = kind == Security::EnhancedOpen;
    let password = match password {
        _ if owe => "",
        Some(password) => password,
        None => return Err(PlanError::NoPassword),
    };
    let rsn = match find(elements_of, RSN) {
        None if owe => return Err(PlanError::Twin),
        body => body.and_then(Rsn::parse).ok_or(PlanError::Security)?,
    };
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
    let takes_sae = card.sae && protected && !crate::crypto::is_raw_psk(password);
    let mobility: Option<[u8; 3]> =
        find(elements_of, MOBILITY_DOMAIN).and_then(|body| body.try_into().ok());
    let order: &[u32] = match (owe, card.fast) {
        (true, _) => &[AKM_OWE],
        (_, true) => &[AKM_FT_SAE, AKM_SAE, AKM_FT_PSK, AKM_PSK_SHA256, AKM_PSK],
        (_, false) => &[AKM_SAE, AKM_FT_SAE, AKM_PSK_SHA256, AKM_PSK, AKM_FT_PSK],
    };
    let usable = |akm: u32| match akm {
        AKM_OWE => card.owe && protected,
        AKM_SAE => takes_sae,
        AKM_FT_SAE => takes_sae && card.ft_sae && mobility.is_some(),
        AKM_FT_PSK => !sae_only && mobility.is_some(),
        _ => !sae_only,
    };
    let akm = order
        .iter()
        .copied()
        .find(|akm| rsn.akms.contains(akm) && usable(*akm))
        .ok_or(PlanError::Card)?;
    let sae = is_sae(Some(akm));
    let mobility = mobility.filter(|_| matches!(akm, AKM_FT_SAE | AKM_FT_PSK));
    if management.is_none() && rsn.capabilities & MFP_REQUIRED != 0 {
        return Err(PlanError::Card);
    }
    let hashed = sae && h2e;
    let mut capabilities = 0;
    if management.is_some() {
        capabilities |= MFP_CAPABLE;
    }
    if sae || owe {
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
    if let Some(mobility) = mobility {
        elements.extend_from_slice(&[MOBILITY_DOMAIN, 3]);
        elements.extend_from_slice(&mobility);
    }
    if hashed {
        elements.extend_from_slice(&[RSNX, 1, RSNX_H2E]);
    }
    Ok(Plan {
        akm: Some(akm),
        pairwise,
        group: rsn.group,
        management,
        hashed,
        mobility,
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
            ..Abilities::default()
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
        assert_eq!(of(&[AKM_FT_PSK]), Security::Wpa2);
        assert_eq!(of(&[AKM_FT_SAE, AKM_PSK]), Security::Wpa2Wpa3);
        assert_eq!(of(&[AKM_8021X]), Security::Enterprise);
        assert_eq!(of(&[OUI | 3]), Security::Enterprise);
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

    /// The element of one half of a network, about the other.
    pub fn twin_of(bssid: [u8; 6], name: &[u8]) -> Vec<u8> {
        let mut body = [&TWIN[..], &bssid].concat();
        body.push(name.len() as u8);
        body.extend_from_slice(name);
        [&[VENDOR, body.len() as u8], &body[..]].concat()
    }

    #[test]
    fn enhanced_open() {
        let card = Abilities {
            owe: true,
            ..card()
        };
        let air = rsn_of(&[CIPHER_CCMP_128], &[AKM_OWE], MFP_CAPABLE | MFP_REQUIRED);
        // It does not matter whether there is a password.
        for password in [None, Some("insert_password")] {
            let plan = plan(PRIVACY, &air, &card, password, false).unwrap();
            assert_eq!(plan.akm, Some(AKM_OWE));
            assert_eq!(plan.management, Some(CIPHER_BIP_CMAC_128));
            let ours = Rsn::parse(find(&plan.elements, RSN).unwrap()).unwrap();
            assert_eq!(ours.akms, [AKM_OWE]);
            assert_eq!(ours.capabilities, MFP_CAPABLE | MFP_REQUIRED);
        }
        let refused = |air: &[u8], card: &Abilities| plan(PRIVACY, air, card, None, false);
        assert_eq!(refused(&air, &self::card()), Err(PlanError::Card));
        // It always has protected management frames.
        let bare = rsn_of(&[CIPHER_CCMP_128], &[AKM_OWE], 0);
        assert_eq!(refused(&bare, &card), Err(PlanError::Card));
    }

    #[test]
    fn the_open_half_of_an_encrypted_network() {
        let there = [2, 0, 0, 0, 1, 1];
        let element = twin_of(there, b"owe-cafe");
        let air = [&[SSID, 4][..], b"cafe", &element, &[1, 1, 0x82]].concat();
        assert_eq!(twin(&air), Some((there, &b"owe-cafe"[..])));
        assert_eq!(security(0, &air), Security::EnhancedOpen);
        let card = Abilities {
            owe: true,
            ..card()
        };
        assert_eq!(plan(0, &air, &card, None, false), Err(PlanError::Twin));
        let plain = without_twin(&air);
        assert_eq!(plain, [&[SSID, 4][..], b"cafe", &[1, 1, 0x82]].concat());
        assert_eq!(security(0, &plain), Security::Open);
        // Not a name, and cut.
        assert_eq!(twin(&twin_of(there, b"")), None);
        assert_eq!(twin(&twin_of(there, &[b'a'; 33])), None);
        let mut cut = element[..element.len() - 1].to_vec();
        cut[1] -= 1;
        assert_eq!(twin(&cut), None);
    }

    #[test]
    fn the_kinds_for_a_fast_transition() {
        let all = [AKM_PSK, AKM_FT_PSK, AKM_SAE, AKM_FT_SAE];
        let taken = |akms: &[u32], domain: bool, card: &Abilities| {
            let mut elements = rsn_of(&[CIPHER_CCMP_128], akms, MFP_CAPABLE);
            if domain {
                elements.extend_from_slice(&[MOBILITY_DOMAIN, 3, 0xa1, 0xb2, 1]);
            }
            let plan = plan(PRIVACY, &elements, card, Some("insert_password"), false);
            plan.map(|plan| {
                let said = find(&plan.elements, MOBILITY_DOMAIN);
                assert_eq!(said, plan.mobility.as_ref().map(|domain| &domain[..]));
                (plan.akm.unwrap(), plan.mobility)
            })
        };
        let domain = Some([0xa1, 0xb2, 1]);
        let fast = Abilities {
            fast: true,
            ft_sae: true,
            ..card()
        };
        assert_eq!(taken(&all, true, &fast), Ok((AKM_FT_SAE, domain)));
        assert_eq!(taken(&all[..2], true, &fast), Ok((AKM_FT_PSK, domain)));
        // Without a domain there is no transition.
        assert_eq!(taken(&all, false, &fast), Ok((AKM_SAE, None)));
        assert_eq!(taken(&all[1..2], false, &fast), Err(PlanError::Card));
        // A driver that joins by itself: only where there is no other.
        let slow = Abilities {
            fast: false,
            ..fast.clone()
        };
        assert_eq!(taken(&all, true, &slow), Ok((AKM_SAE, None)));
        assert_eq!(taken(&all[1..2], true, &slow), Ok((AKM_FT_PSK, domain)));
        assert_eq!(taken(&all[3..], true, &slow), Ok((AKM_FT_SAE, domain)));
        assert_eq!(taken(&all[3..], true, &card()), Err(PlanError::Card));
    }

    #[test]
    fn a_name_of_a_key_goes_where_the_standard_has_it() {
        let name = [9; 16];
        let short = rsn_of(&[CIPHER_CCMP_128], &[AKM_FT_PSK], MFP_CAPABLE);
        let named = with_pmkid(&short, &name).unwrap();
        assert_eq!(named[2..short.len()], short[2..]);
        assert_eq!(named[short.len()..], [&[1, 0], &name[..]].concat());
        assert_eq!(Rsn::parse(&named[2..]).unwrap().pmkids, [name]);
        // Another name gives way, and what follows stays.
        let mut long = named;
        long.extend_from_slice(&CIPHER_BIP_CMAC_256.to_be_bytes());
        long[1] += 4;
        let named = with_pmkid(&long, &[7; 16]).unwrap();
        assert_eq!(named.len(), long.len());
        let rsn = Rsn::parse(&named[2..]).unwrap();
        assert_eq!(
            (rsn.pmkids, rsn.group_management),
            (vec![[7; 16]], CIPHER_BIP_CMAC_256)
        );
        // One without capabilities gets those that it means.
        let mut bare = short[..short.len() - 2].to_vec();
        bare[1] -= 2;
        let named = with_pmkid(&bare, &name).unwrap();
        assert_eq!(Rsn::parse(&named[2..]).unwrap().capabilities, 0);
        assert_eq!(with_pmkid(&short[..9], &name), None);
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
            ..card()
        };
        assert_eq!(
            plan(PRIVACY, &elements, &without, Some("insert_password"), false),
            Err(PlanError::Card)
        );
    }
}
