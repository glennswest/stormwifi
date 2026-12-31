//! Fast transition between access points over the air, IEEE 802.11-2020 clause 13 (once
//! 802.11r): the keys below a password's, and the messages that go in the Authentication
//! and Reassociation frames.

use crate::crypto::{aes_cmac, kdf_sha256, same, sha256};
use crate::eapol::{pairwise_key_length, Action, Supplicant};
use crate::ie::{self, find, find_whole, with_pmkid, Plan};
use crate::{sys, Mac};
use zeroize::Zeroizing;

/// The Fast BSS Transition element up to its subelements: the MIC control of 2 octets, the
/// MIC, and both nonces.
const FIXED: usize = 82;
const MIC: std::ops::Range<usize> = 2..18;
/// Subelements.
const R1_HOLDER: u8 = 1;
const R0_HOLDER: u8 = 3;
/// In the MIC control: the sender has an RSNXE in the frame.
const HAS_RSNX: u8 = 1;
/// What the MIC of each frame begins with, after the addresses.
const REQUEST: u8 = 5;
const RESPONSE: u8 = 6;
/// The status of an access point that cannot get our key from the first one.
pub const STATUS_HOLDER_UNREACHABLE: u16 = 28;

/// The Fast BSS Transition element, 9.4.2.47.
pub struct Element<'a> {
    control: [u8; 2],
    mic: &'a [u8],
    anonce: [u8; 32],
    snonce: [u8; 32],
    rest: &'a [u8],
}

impl<'a> Element<'a> {
    pub fn find(elements: &'a [u8]) -> Option<Self> {
        let body = find(elements, ie::FAST_TRANSITION)?;
        Some(Self {
            control: body.get(..2)?.try_into().ok()?,
            mic: body.get(MIC)?,
            anonce: body.get(18..50)?.try_into().ok()?,
            snonce: body.get(50..FIXED)?.try_into().ok()?,
            rest: &body[FIXED..],
        })
    }

    pub fn part(&self, number: u8) -> Option<&'a [u8]> {
        find(self.rest, number)
    }

    /// The names of the two that hold the keys above the pairwise one.
    pub fn holders(&self) -> Option<(&'a [u8], Mac)> {
        let first = self
            .part(R0_HOLDER)
            .filter(|name| (1..=48).contains(&name.len()))?;
        Some((first, self.part(R1_HOLDER)?.try_into().ok()?))
    }
}

fn element(
    control: [u8; 2],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    r1: Option<&Mac>,
    r0: &[u8],
) -> Vec<u8> {
    let mut out = vec![ie::FAST_TRANSITION, 0];
    out.extend_from_slice(&control);
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(anonce);
    out.extend_from_slice(snonce);
    if let Some(r1) = r1 {
        out.extend_from_slice(&[R1_HOLDER, 6]);
        out.extend_from_slice(r1);
    }
    out.extend_from_slice(&[R0_HOLDER, r0.len() as u8]);
    out.extend_from_slice(r0);
    out[1] = (out.len() - 2) as u8;
    out
}

fn mobility_element(mobility: [u8; 3]) -> Vec<u8> {
    [&[ie::MOBILITY_DOMAIN, 3], &mobility[..]].concat()
}

fn name(parts: &[&[u8]]) -> [u8; 16] {
    sha256(parts)[..16].try_into().expect("16 of 32 bytes")
}

/// The key of the whole mobility domain (PMK-R0), which stays with us and with the access
/// point where we joined first.
#[derive(Clone)]
pub struct DomainKey {
    key: Zeroizing<Vec<u8>>,
    name: [u8; 16],
    holder: Vec<u8>,
    akm: u32,
    ssid: Vec<u8>,
    domain: [u8; 2],
}

/// The key for one access point (PMK-R1).
pub struct PointKey {
    pub key: Zeroizing<Vec<u8>>,
    pub name: [u8; 16],
}

impl DomainKey {
    /// `master`: the PSK, or the PMK of SAE. `holder`: what the access point calls itself.
    pub fn new(master: &[u8], plan: &Plan, ssid: &[u8], holder: &[u8], own: &Mac) -> Option<Self> {
        let [low, high, _] = plan.mobility?;
        let domain = [low, high];
        let context = [
            &[ssid.len() as u8],
            ssid,
            &domain,
            &[holder.len() as u8],
            holder,
            own,
        ]
        .concat();
        let data = kdf_sha256(master, "FT-R0", &context, 48);
        Some(Self {
            key: Zeroizing::new(data[..32].to_vec()),
            name: name(&[b"FT-R0N", &data[32..]]),
            holder: holder.to_vec(),
            akm: plan.akm?,
            ssid: ssid.to_vec(),
            domain,
        })
    }

    pub fn point_key(&self, holder: &Mac, own: &Mac) -> PointKey {
        PointKey {
            key: kdf_sha256(&self.key, "FT-R1", &[&holder[..], own].concat(), 32),
            name: name(&[b"FT-R1N", &self.name, holder, own]),
        }
    }

    /// Whether an access point can be joined with it.
    pub fn serves(&self, plan: &Plan, ssid: &[u8]) -> bool {
        let domain = plan.mobility.map(|[low, high, _]| [low, high]);
        plan.akm == Some(self.akm) && self.ssid == ssid && domain == Some(self.domain)
    }
}

/// The pairwise key with its two keys for the handshake before it.
pub fn pairwise(
    point_key: &[u8],
    snonce: &[u8; 32],
    anonce: &[u8; 32],
    bssid: &Mac,
    own: &Mac,
    length: usize,
) -> Zeroizing<Vec<u8>> {
    let context = [&snonce[..], anonce, bssid, own].concat();
    kdf_sha256(point_key, "FT-PTK", &context, 32 + length)
}

/// The first join in a domain, when the access point has answered our association request:
/// its key for the whole domain, and the supplicant for the handshake that follows.
pub fn enter(
    master: &[u8],
    plan: &Plan,
    ssid: &[u8],
    bssid: Mac,
    own: Mac,
    beacon: &[u8],
    answer: &[u8],
) -> Option<(DomainKey, Supplicant)> {
    let mobility = mobility_element(plan.mobility?);
    if find_whole(answer, ie::MOBILITY_DOMAIN)? != mobility {
        return None;
    }
    let (first, second) = Element::find(answer)?.holders()?;
    let key = DomainKey::new(master, plan, ssid, first, &own)?;
    let point = key.point_key(&second, &own);
    let supplicant = Supplicant::in_domain(plan, &point, bssid, own, beacon, answer)?;
    Some((key, supplicant))
}

/// What both sides said in the Authentication frames.
struct Agreed {
    anonce: [u8; 32],
    second: Mac,
    point: PointKey,
    keys: Zeroizing<Vec<u8>>,
    /// The elements of our reassociation request.
    request: Vec<u8>,
}

/// One transition. Every failure is a reason to join in full instead.
pub struct Transition {
    key: DomainKey,
    plan: Plan,
    bssid: Mac,
    own: Mac,
    /// The elements of the new access point's beacon or probe response.
    beacon: Vec<u8>,
    mobility: Vec<u8>,
    nonce: [u8; 32],
    agreed: Option<Agreed>,
}

const OUTSIDE: &str = "the answer is outside of the standard";
const OTHER: &str = "the answer is for something else than was asked";

impl Transition {
    pub fn new(key: &DomainKey, plan: &Plan, bssid: Mac, own: Mac, beacon: &[u8]) -> Option<Self> {
        Some(Self {
            key: key.clone(),
            plan: plan.clone(),
            bssid,
            own,
            beacon: beacon.to_vec(),
            mobility: mobility_element(plan.mobility?),
            nonce: sys::random(),
            agreed: None,
        })
    }

    fn own_rsn(&self, name: &[u8; 16]) -> Option<Vec<u8>> {
        with_pmkid(find_whole(&self.plan.elements, ie::RSN)?, name)
    }

    fn own_rsnx(&self) -> Option<&[u8]> {
        find_whole(&self.plan.elements, ie::RSNX)
    }

    /// The elements of our Authentication frame.
    pub fn request(&self) -> Option<Vec<u8>> {
        let ours = element([0; 2], &[0; 32], &self.nonce, None, &self.key.holder);
        Some([self.own_rsn(&self.key.name)?, self.mobility.clone(), ours].concat())
    }

    /// The elements of the access point's Authentication frame. Nothing in it is proven: the
    /// next frame has the MIC.
    pub fn authenticated(&mut self, answer: &[u8]) -> Result<(), &'static str> {
        let theirs = Element::find(answer).ok_or(OUTSIDE)?;
        let (first, second) = theirs.holders().ok_or(OUTSIDE)?;
        let named = find(answer, ie::RSN)
            .and_then(ie::Rsn::parse)
            .is_some_and(|rsn| rsn.pmkids == [self.key.name]);
        if !named
            || first != self.key.holder
            || theirs.snonce != self.nonce
            || find_whole(answer, ie::MOBILITY_DOMAIN) != Some(&self.mobility[..])
        {
            return Err(OTHER);
        }
        let point = self.key.point_key(&second, &self.own);
        let length = pairwise_key_length(self.plan.pairwise).ok_or(OUTSIDE)?;
        let keys = pairwise(
            &point.key,
            &self.nonce,
            &theirs.anonce,
            &self.bssid,
            &self.own,
            length,
        );
        let rsn = self.own_rsn(&point.name).ok_or(OUTSIDE)?;
        let rsnx = self.own_rsnx().map(<[u8]>::to_vec);
        // The RSNE, the mobility domain, this one, and the RSNXE.
        let control = rsnx.as_ref().map_or([0, 3], |_| [HAS_RSNX, 4]);
        let mut ours = element(
            control,
            &theirs.anonce,
            &self.nonce,
            Some(&second),
            &self.key.holder,
        );
        let mic = self.mic(&keys, REQUEST, &rsn, &ours, rsnx.as_deref());
        ours[2 + MIC.start..2 + MIC.end].copy_from_slice(&mic);
        let request = [rsn, self.mobility.clone(), ours, rsnx.unwrap_or_default()].concat();
        self.agreed = Some(Agreed {
            anonce: theirs.anonce,
            second,
            point,
            keys,
            request,
        });
        Ok(())
    }

    /// The elements of our reassociation request, when the access point has authenticated.
    pub fn reassociation(&self) -> Option<&[u8]> {
        self.agreed.as_ref().map(|agreed| &agreed.request[..])
    }

    /// 13.8.4. `element` has zeros where the MIC goes.
    fn mic(
        &self,
        keys: &[u8],
        number: u8,
        rsn: &[u8],
        element: &[u8],
        rsnx: Option<&[u8]>,
    ) -> [u8; 16] {
        let kck: &[u8; 16] = keys[..16].try_into().expect("16 bytes");
        let data = [
            &self.own[..],
            &self.bssid,
            &[number],
            rsn,
            &self.mobility,
            element,
            rsnx.unwrap_or_default(),
        ]
        .concat();
        aes_cmac(kck, &data)
    }

    /// The elements of the access point's reassociation response: the supplicant for later
    /// handshakes, and the keys to install.
    pub fn associated(self, answer: &[u8]) -> Result<(Supplicant, Vec<Action>), &'static str> {
        let agreed = self.agreed.as_ref().ok_or(OUTSIDE)?;
        let theirs = Element::find(answer).ok_or(OUTSIDE)?;
        let rsn = find_whole(answer, ie::RSN).ok_or(OUTSIDE)?;
        let rsnx = find_whole(answer, ie::RSNX);
        let whole = find_whole(answer, ie::FAST_TRANSITION).ok_or(OUTSIDE)?;
        let mut unsigned = whole.to_vec();
        unsigned[2 + MIC.start..2 + MIC.end].fill(0);
        let mic = self.mic(&agreed.keys, RESPONSE, rsn, &unsigned, rsnx);
        // We asked for no resources, so there are no elements of that kind to count.
        let count = 3 + u8::from(rsnx.is_some());
        if theirs.control[1] != count || !same(&mic, theirs.mic) {
            return Err("the answer has a wrong MIC");
        }
        if theirs.anonce != agreed.anonce
            || theirs.snonce != self.nonce
            || theirs.holders() != Some((&self.key.holder[..], agreed.second))
            || find_whole(answer, ie::MOBILITY_DOMAIN) != Some(&self.mobility[..])
        {
            return Err(OTHER);
        }
        // Now it is proven what the access point is, and its beacon has to have said so.
        let said = find_whole(&self.beacon, ie::RSN)
            .and_then(|beacon| with_pmkid(beacon, &agreed.point.name));
        let said_more = find_whole(&self.beacon, ie::RSNX);
        let left_out = rsnx.is_none() && theirs.control[0] & HAS_RSNX == 0;
        if said.as_deref() != Some(rsn) || !(rsnx == said_more || left_out) {
            return Err("the beacon said other things than the answer");
        }
        let mut supplicant = Supplicant::in_domain(
            &self.plan,
            &agreed.point,
            self.bssid,
            self.own,
            &self.beacon,
            answer,
        )
        .ok_or(OUTSIDE)?;
        let actions = supplicant
            .take_over(&agreed.keys, &theirs)
            .ok_or("the group key is outside of the standard")?;
        Ok((supplicant, actions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::wrap;
    use crate::hex;
    use crate::ie::tests::rsn_of;
    use crate::ie::{
        Abilities, AKM_FT_PSK, AKM_FT_SAE, CIPHER_BIP_CMAC_128, CIPHER_CCMP_128, MFP_CAPABLE,
    };

    const OWN: Mac = [2, 0, 0, 0, 9, 0];
    const FIRST: Mac = [2, 0, 0, 0, 1, 0];
    const SECOND: Mac = [2, 0, 0, 0, 2, 0];
    const MASTER: [u8; 32] = [0x11; 32];
    const MOBILITY: [u8; 5] = [ie::MOBILITY_DOMAIN, 3, 0xa1, 0xb2, 0];

    fn beacon(akm: u32) -> Vec<u8> {
        let mut all = rsn_of(&[CIPHER_CCMP_128], &[akm], MFP_CAPABLE);
        all.extend_from_slice(&MOBILITY);
        if akm == AKM_FT_SAE {
            all.extend_from_slice(&[ie::RSNX, 1, 0x20]);
        }
        all
    }

    fn plan(akm: u32) -> Plan {
        let card = Abilities {
            ciphers: vec![CIPHER_CCMP_128, CIPHER_BIP_CMAC_128],
            sae: true,
            fast: true,
            ft_sae: true,
            owe: false,
        };
        let plan = ie::plan(0x10, &beacon(akm), &card, Some("insert_password"), false).unwrap();
        assert_eq!(plan.akm, Some(akm));
        plan
    }

    fn key(akm: u32) -> DomainKey {
        DomainKey::new(&MASTER, &plan(akm), b"home", b"ap1", &OWN).unwrap()
    }

    #[test]
    fn the_keys_of_the_standard() {
        // The values come from a separate program written from 12.7.1.6.
        let key = key(AKM_FT_PSK);
        assert_eq!(hex(&key.name), "5194e3a6d30a736f49da08aaa1fab0f3");
        let point = key.point_key(&FIRST, &OWN);
        assert_eq!(
            hex(&point.key),
            "bc3b2ed6370f2d4f30190e30d6040b9b55d1fafc404baa3599517def35714876"
        );
        assert_eq!(hex(&point.name), "ace365ac8ce89fb9d57dc1524d9c0390");
        let keys = pairwise(&point.key, &[1; 32], &[2; 32], &FIRST, &OWN, 16);
        assert_eq!(hex(&keys), "b1dc020671bcf96238fb474f6f831986c3dee6b72be28160fa21e5763906122b24c7c2929cf591c6bd38bf15d6859939");
    }

    #[test]
    fn a_key_is_for_one_domain() {
        let key = key(AKM_FT_PSK);
        let mut plan = plan(AKM_FT_PSK);
        assert!(key.serves(&plan, b"home"));
        assert!(!key.serves(&plan, b"other"));
        plan.mobility = Some([0xa1, 0xb3, 0]);
        assert!(!key.serves(&plan, b"home"));
        assert!(!key.serves(&self::plan(AKM_FT_SAE), b"home"));
    }

    /// The second access point. It has the point key from the first one.
    struct Point {
        akm: u32,
        beacon: Vec<u8>,
        group: [u8; 16],
        keys: Zeroizing<Vec<u8>>,
        snonce: [u8; 32],
    }

    impl Point {
        fn new(akm: u32) -> Self {
            Self {
                akm,
                beacon: beacon(akm),
                group: [0x22; 16],
                keys: Zeroizing::default(),
                snonce: [0; 32],
            }
        }

        fn rsn(&self, name: &[u8; 16]) -> Vec<u8> {
            with_pmkid(find_whole(&self.beacon, ie::RSN).unwrap(), name).unwrap()
        }

        fn authenticate(&mut self, request: &[u8]) -> Vec<u8> {
            let key = key(self.akm);
            let asked = ie::Rsn::parse(find(request, ie::RSN).unwrap()).unwrap();
            assert_eq!(asked.pmkids, [key.name]);
            assert_eq!(find_whole(request, ie::MOBILITY_DOMAIN).unwrap(), MOBILITY);
            let theirs = Element::find(request).unwrap();
            assert_eq!(theirs.part(R0_HOLDER), Some(&b"ap1"[..]));
            self.snonce = theirs.snonce;
            let point = key.point_key(&SECOND, &OWN);
            self.keys = pairwise(&point.key, &self.snonce, &[7; 32], &SECOND, &OWN, 16);
            let ours = element([0; 2], &[7; 32], &self.snonce, Some(&SECOND), b"ap1");
            [self.rsn(&key.name), MOBILITY.to_vec(), ours].concat()
        }

        fn mic(&self, number: u8, parts: &[&[u8]]) -> [u8; 16] {
            let kck = self.keys[..16].try_into().unwrap();
            let start = [&OWN[..], &SECOND, &[number]].concat();
            aes_cmac(kck, &[start, parts.concat()].concat())
        }

        fn associate(&self, request: &[u8]) -> Vec<u8> {
            let name = key(self.akm).point_key(&SECOND, &OWN).name;
            let part = |number| find_whole(request, number).unwrap_or_default();
            let asked = ie::Rsn::parse(find(request, ie::RSN).unwrap()).unwrap();
            assert_eq!(asked.pmkids, [name]);
            let mut unsigned = part(ie::FAST_TRANSITION).to_vec();
            unsigned[4..20].fill(0);
            let mic = self.mic(5, &[part(ie::RSN), &MOBILITY, &unsigned, part(ie::RSNX)]);
            let theirs = Element::find(request).unwrap();
            assert_eq!(theirs.mic, mic);
            assert_eq!((theirs.anonce, theirs.snonce), ([7; 32], self.snonce));
            assert_eq!(theirs.holders(), Some((&b"ap1"[..], SECOND)));

            let rsnx = find_whole(&self.beacon, ie::RSNX).unwrap_or_default();
            let used = u8::from(!rsnx.is_empty());
            assert_eq!(theirs.control, [used, 3 + used]);
            let mut ours = element(
                [used, 3 + used],
                &[7; 32],
                &self.snonce,
                Some(&SECOND),
                b"ap1",
            );
            let kek = self.keys[16..32].try_into().unwrap();
            ours.extend_from_slice(&[2, 35, 1, 0, 16, 9, 8, 7, 6, 5, 4, 0, 0]);
            ours.extend_from_slice(&wrap(kek, &self.group).unwrap());
            ours.extend_from_slice(&[4, 33, 4, 0, 6, 5, 4, 3, 2, 1, 16]);
            ours.extend_from_slice(&wrap(kek, &[0x33; 16]).unwrap());
            ours[1] = (ours.len() - 2) as u8;
            let rsn = self.rsn(&name);
            let mic = self.mic(6, &[&rsn, &MOBILITY, &ours, rsnx]);
            ours[4..20].copy_from_slice(&mic);
            [&rsn[..], &MOBILITY, &ours, rsnx].concat()
        }
    }

    fn transition(akm: u32) -> Transition {
        Transition::new(&key(akm), &plan(akm), SECOND, OWN, &beacon(akm)).unwrap()
    }

    #[test]
    fn a_transition_gives_the_keys_of_the_new_access_point() {
        for akm in [AKM_FT_PSK, AKM_FT_SAE] {
            let (mut ours, mut point) = (transition(akm), Point::new(akm));
            assert!(ours.reassociation().is_none());
            let answer = point.authenticate(&ours.request().unwrap());
            ours.authenticated(&answer).unwrap();
            let answer = point.associate(ours.reassociation().unwrap());
            let (supplicant, actions) = ours.associated(&answer).unwrap();
            assert!(supplicant.complete() && !supplicant.password_doubted());
            let group = |management, index, key: [u8; 16], sequence| Action::InstallGroup {
                management,
                index,
                key: Zeroizing::new(key.to_vec()),
                sequence,
            };
            assert_eq!(
                actions,
                [
                    Action::InstallPairwise(Zeroizing::new(point.keys[32..].to_vec())),
                    group(false, 1, [0x22; 16], [9, 8, 7, 6, 5, 4]),
                    group(true, 4, [0x33; 16], [6, 5, 4, 3, 2, 1]),
                    Action::Complete,
                ]
            );
        }
    }

    #[test]
    fn an_answer_to_someone_else_or_cut_is_not_taken() {
        let (ours, mut point) = (transition(AKM_FT_PSK), Point::new(AKM_FT_PSK));
        let answer = point.authenticate(&ours.request().unwrap());
        // Another nonce of ours.
        assert_eq!(transition(AKM_FT_PSK).authenticated(&answer), Err(OTHER));
        for length in 0..answer.len() {
            let mut ours = transition(AKM_FT_PSK);
            assert!(ours.authenticated(&answer[..length]).is_err());
            assert!(ours.reassociation().is_none());
        }
    }

    #[test]
    fn a_changed_association_is_not_taken() {
        let begun = || {
            let (mut ours, mut point) = (transition(AKM_FT_SAE), Point::new(AKM_FT_SAE));
            let answer = point.authenticate(&ours.request().unwrap());
            ours.authenticated(&answer).unwrap();
            let answer = point.associate(ours.reassociation().unwrap());
            (ours, point, answer)
        };
        let length = begun().2.len();
        for at in 0..length {
            let (ours, _, mut answer) = begun();
            answer[at] ^= 1;
            assert!(ours.associated(&answer).is_err(), "octet {at}");
        }
        // The access point is another one than the beacon said, and has the key.
        let (mut ours, _, answer) = begun();
        ours.beacon = beacon(AKM_FT_PSK);
        assert!(ours.associated(&answer).is_err());
        let (mut ours, _, answer) = begun();
        ours.beacon.truncate(ours.beacon.len() - 3);
        assert!(ours.associated(&answer).is_err());
    }
}
