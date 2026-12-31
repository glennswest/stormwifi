//! EAPOL-Key frames and the supplicant's side of the 4-way and the group key
//! handshake, IEEE 802.11-2020 12.7.

use crate::crypto::{aes_cmac, hmac_sha1, hmac_sha256, kdf_sha256, prf_sha1, same, unwrap};
use crate::ft::{self, PointKey};
use crate::ie::{self, elements, find_whole, with_pmkid};
use crate::{sys, Mac};
use zeroize::Zeroizing;

/// The Ethernet type of 802.1X.
pub const ETHERTYPE: u16 = 0x888e;

const KEY_FRAME: u8 = 3;
const DESCRIPTOR_RSN: u8 = 2;
/// The frame up to the key data: a header of 4 and a descriptor of 95.
const FIXED: usize = 99;
const MIC_AT: usize = 81;

const PAIRWISE: u16 = 1 << 3;
const INSTALL: u16 = 1 << 6;
const ACK: u16 = 1 << 7;
const MIC: u16 = 1 << 8;
const SECURE: u16 = 1 << 9;
const ERROR: u16 = 1 << 10;
const REQUEST: u16 = 1 << 11;
const ENCRYPTED: u16 = 1 << 12;

/// The bytes of a pairwise key.
pub fn pairwise_key_length(cipher: u32) -> Option<usize> {
    match cipher {
        ie::CIPHER_CCMP_128 | ie::CIPHER_GCMP_128 => Some(16),
        ie::CIPHER_CCMP_256 | ie::CIPHER_GCMP_256 => Some(32),
        _ => None,
    }
}

/// The bytes of a group key. TKIP is still the group cipher where WPA and WPA2 mix.
pub fn group_key_length(cipher: u32) -> Option<usize> {
    if cipher == ie::CIPHER_TKIP {
        Some(32)
    } else {
        pairwise_key_length(cipher)
    }
}

/// The bytes of a key for protected group management frames.
pub fn management_key_length(cipher: u32) -> Option<usize> {
    match cipher {
        ie::CIPHER_BIP_CMAC_128 | ie::CIPHER_BIP_GMAC_128 => Some(16),
        ie::CIPHER_BIP_CMAC_256 | ie::CIPHER_BIP_GMAC_256 => Some(32),
        _ => None,
    }
}

/// An EAPOL-Key frame, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFrame<'a> {
    pub info: u16,
    pub replay: u64,
    pub nonce: [u8; 32],
    pub rsc: [u8; 8],
    pub data: &'a [u8],
    /// The frame without what may follow it.
    whole: &'a [u8],
}

impl<'a> KeyFrame<'a> {
    pub fn parse(frame: &'a [u8]) -> Option<Self> {
        if frame.len() < FIXED || frame[1] != KEY_FRAME || frame[4] != DESCRIPTOR_RSN {
            return None;
        }
        let number = |at: usize| u16::from_be_bytes([frame[at], frame[at + 1]]);
        let whole = frame.get(..4 + usize::from(number(2)))?;
        let data = whole.get(FIXED..FIXED + usize::from(number(97)))?;
        Some(Self {
            info: number(5),
            replay: u64::from_be_bytes(frame[9..17].try_into().ok()?),
            nonce: frame[17..49].try_into().ok()?,
            rsc: frame[65..73].try_into().ok()?,
            data,
            whole,
        })
    }

    fn has(&self, bits: u16) -> bool {
        self.info & bits == bits
    }

    fn mic_is_right(&self, akm: u32, kck: &[u8; 16]) -> bool {
        let mut frame = self.whole.to_vec();
        frame[MIC_AT..MIC_AT + 16].fill(0);
        same(
            &integrity(akm, kck, &frame),
            &self.whole[MIC_AT..MIC_AT + 16],
        )
    }
}

/// The version of the key descriptor that goes with the AKM, 12.7.2.
fn descriptor_version(akm: u32) -> u16 {
    match akm {
        ie::AKM_PSK => 2,
        ie::AKM_PSK_SHA256 | ie::AKM_FT_PSK => 3,
        _ => 0,
    }
}

fn integrity(akm: u32, kck: &[u8; 16], frame: &[u8]) -> [u8; 16] {
    let cut = |code: &[u8]| code[..16].try_into().expect("16 bytes of more");
    match akm {
        ie::AKM_PSK => cut(&hmac_sha1(kck, &[frame])),
        // RFC 8110, 4.4.
        ie::AKM_OWE => cut(&hmac_sha256(kck, &[frame])),
        _ => aes_cmac(kck, frame),
    }
}

/// A key frame with its MIC.
#[allow(clippy::too_many_arguments)]
fn build(
    akm: u32,
    kck: Option<&[u8; 16]>,
    info: u16,
    key_length: u16,
    replay: u64,
    nonce: &[u8; 32],
    rsc: &[u8; 8],
    data: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0; FIXED];
    // 802.1X-2001, which every access point takes.
    frame[0] = 1;
    frame[1] = KEY_FRAME;
    frame[2..4].copy_from_slice(&((FIXED - 4 + data.len()) as u16).to_be_bytes());
    frame[4] = DESCRIPTOR_RSN;
    frame[5..7].copy_from_slice(&(info | descriptor_version(akm)).to_be_bytes());
    frame[7..9].copy_from_slice(&key_length.to_be_bytes());
    frame[9..17].copy_from_slice(&replay.to_be_bytes());
    frame[17..49].copy_from_slice(nonce);
    frame[65..73].copy_from_slice(rsc);
    frame[97..99].copy_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    if let Some(kck) = kck {
        let mic = integrity(akm, kck, &frame);
        frame[MIC_AT..MIC_AT + 16].copy_from_slice(&mic);
    }
    frame
}

/// The pairwise transient key.
#[derive(Clone, PartialEq, Eq)]
struct Ptk {
    kck: Zeroizing<[u8; 16]>,
    kek: Zeroizing<[u8; 16]>,
    tk: Zeroizing<Vec<u8>>,
}

fn derive(
    akm: u32,
    pmk: &[u8],
    authenticator: &Mac,
    supplicant: &Mac,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    length: usize,
) -> Ptk {
    let mut context = Vec::with_capacity(76);
    context.extend_from_slice(authenticator.min(supplicant));
    context.extend_from_slice(authenticator.max(supplicant));
    context.extend_from_slice(anonce.min(snonce));
    context.extend_from_slice(anonce.max(snonce));
    let label = "Pairwise key expansion";
    let key = if akm == ie::AKM_PSK {
        prf_sha1(pmk, label, &context, 32 + length)
    } else {
        kdf_sha256(pmk, label, &context, 32 + length)
    };
    Ptk::of(&key)
}

impl Ptk {
    fn of(key: &[u8]) -> Self {
        Self {
            kck: Zeroizing::new(key[..16].try_into().expect("16 bytes")),
            kek: Zeroizing::new(key[16..32].try_into().expect("16 bytes")),
            tk: Zeroizing::new(key[32..].to_vec()),
        }
    }
}

/// The lifetime in the key data, 9.4.2.48: the interval of this type, in seconds.
fn key_lifetime(data: &[u8]) -> Option<u32> {
    const KEY_LIFETIME: u8 = 2;
    elements(data).find_map(|(number, body, _)| match (number, body) {
        (ie::TIMEOUT_INTERVAL, [KEY_LIFETIME, value @ ..]) => {
            let seconds = u32::from_le_bytes(value.try_into().ok()?);
            (seconds != 0).then_some(seconds)
        }
        _ => None,
    })
}

/// What the handshake wants done, in this order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send this frame to the access point.
    Send(Vec<u8>),
    /// Send it unencrypted, although our pairwise key is installed: the access point is
    /// not known to have it, and installs its own only when it has the fourth message.
    SendPlain(Vec<u8>),
    /// Send the fourth message where both sides have a pairwise key. The keys that come
    /// after it are for when it has arrived: until then the access point uses the old one.
    SendFourth(Vec<u8>),
    InstallPairwise(Zeroizing<Vec<u8>>),
    /// A key for group frames, or (`management`) for protected group management frames.
    InstallGroup {
        management: bool,
        index: u8,
        key: Zeroizing<Vec<u8>>,
        /// The packet number that the access point sent last, lowest octet first.
        sequence: [u8; 6],
    },
    /// The first handshake is over: the port may open.
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// Not for us or not as the standard has it; the handshake goes on without it.
    Ignored(&'static str),
    /// The access point announced something else in its beacon: end the connection.
    Downgrade,
}

const OLD: KeyError = KeyError::Ignored("an old replay counter");

/// The group keys in use: for data and for management frames.
#[derive(Clone, PartialEq, Eq)]
struct GroupKey {
    management: bool,
    index: u8,
    key: Zeroizing<Vec<u8>>,
}

/// The last message with a MIC that was taken, and what we said to it.
struct Reply {
    replay: u64,
    info: u16,
    nonce: [u8; 32],
    data: Vec<u8>,
    frame: Vec<u8>,
}

impl Reply {
    fn new(to: &KeyFrame, frame: Vec<u8>) -> Self {
        Self {
            replay: to.replay,
            info: to.info,
            nonce: to.nonce,
            data: to.data.to_vec(),
            frame,
        }
    }

    /// Whether this is the same message once more. The packet number of the group key
    /// may have moved on since.
    fn is_to(&self, frame: &KeyFrame) -> bool {
        (self.replay, self.info, &self.nonce, &self.data[..])
            == (frame.replay, frame.info, &frame.nonce, frame.data)
    }
}

/// What a mobility domain adds to the handshake.
struct Domain {
    /// The access point's element, as in its beacon.
    mobility: Vec<u8>,
    /// The names of the two that hold the keys.
    first: Vec<u8>,
    second: Mac,
}

pub struct Supplicant {
    akm: u32,
    group: u32,
    pairwise_length: usize,
    management: Option<u32>,
    pmk: Zeroizing<Vec<u8>>,
    authenticator: Mac,
    supplicant: Mac,
    /// Our elements, as in the association request.
    own_elements: Vec<u8>,
    /// The access point's RSN and RSNX elements, as in its beacon or probe response.
    their_rsn: Vec<u8>,
    their_rsnx: Option<Vec<u8>>,
    /// Our nonce of the handshake that is going on. One nonce for all of it, so a forged
    /// first message cannot spoil it.
    nonce: Option<[u8; 32]>,
    /// Both nonces of the last complete handshake, for when its third message comes again.
    last: Option<([u8; 32], [u8; 32])>,
    ptk: Option<Ptk>,
    keys: Vec<GroupKey>,
    replay: Option<u64>,
    /// For when our reply is lost and the access point repeats its message.
    reply: Option<Reply>,
    answered: bool,
    /// The access point is known to have the pairwise key.
    settled: bool,
    /// Our last second message went out unencrypted although we have a key.
    plain_second: bool,
    domain: Option<Domain>,
    /// How long the key of the mobility domain is good, in seconds.
    lifetime: Option<u32>,
}

impl Supplicant {
    /// `beacon`: the elements of the access point's beacon or probe response.
    pub fn new(
        plan: &ie::Plan,
        pmk: Zeroizing<Vec<u8>>,
        authenticator: Mac,
        supplicant: Mac,
        beacon: &[u8],
    ) -> Option<Self> {
        Some(Self {
            akm: plan.akm?,
            group: plan.group,
            pairwise_length: pairwise_key_length(plan.pairwise)?,
            management: plan.management,
            pmk,
            authenticator,
            supplicant,
            own_elements: plan.elements.clone(),
            their_rsn: find_whole(beacon, ie::RSN)?.to_vec(),
            their_rsnx: find_whole(beacon, ie::RSNX).map(<[u8]>::to_vec),
            nonce: None,
            last: None,
            ptk: None,
            keys: Vec::new(),
            replay: None,
            reply: None,
            answered: false,
            settled: false,
            plain_second: false,
            domain: None,
            lifetime: None,
        })
    }

    /// For an access point of a mobility domain. `answer`: the elements of its association
    /// response.
    pub fn in_domain(
        plan: &ie::Plan,
        point: &PointKey,
        authenticator: Mac,
        supplicant: Mac,
        beacon: &[u8],
        answer: &[u8],
    ) -> Option<Self> {
        let mut this = Self::new(plan, point.key.clone(), authenticator, supplicant, beacon)?;
        this.their_rsn = with_pmkid(&this.their_rsn, &point.name)?;
        let own = |number: u8| find_whole(&plan.elements, number);
        let mobility = own(ie::MOBILITY_DOMAIN)?.to_vec();
        this.own_elements = [
            &with_pmkid(own(ie::RSN)?, &point.name)?[..],
            &mobility,
            // As the access point has it.
            find_whole(answer, ie::FAST_TRANSITION)?,
            own(ie::RSNX).unwrap_or_default(),
        ]
        .concat();
        let (first, second) = ft::Element::find(answer)?.holders()?;
        this.domain = Some(Domain {
            mobility,
            first: first.to_vec(),
            second,
        });
        Some(this)
    }

    /// Begin with the keys of a fast transition, which had no handshake: the pairwise ones,
    /// and the group keys in the access point's element.
    pub fn take_over(&mut self, pairwise: &[u8], element: &ft::Element) -> Option<Vec<Action>> {
        const GROUP: u8 = 2;
        const MANAGEMENT: u8 = 4;
        let ptk = Ptk::of(pairwise);
        let open = |length: u8, wrapped: &[u8]| {
            let mut key = unwrap(&ptk.kek, wrapped)?;
            (key.len() >= length.into()).then(|| key.truncate(length.into()))?;
            Some(key)
        };
        let mut keys = Vec::new();
        let [index, _, length, rest @ ..] = element.part(GROUP)? else {
            return None;
        };
        let (rsc, wrapped) = rest.split_at_checked(8)?;
        keys.push((
            self.data_key(*index, &open(*length, wrapped)?)?,
            rsc[..6].try_into().ok()?,
        ));
        if self.management.is_some() {
            let part = element.part(MANAGEMENT)?;
            let [low, high, rest @ ..] = part else {
                return None;
            };
            let (sequence, rest) = rest.split_at_checked(6)?;
            let (length, wrapped) = rest.split_first()?;
            let index = u16::from_le_bytes([*low, *high]);
            keys.push((
                self.management_key(index, &open(*length, wrapped)?)?,
                sequence.try_into().ok()?,
            ));
        }
        let mut actions = vec![Action::InstallPairwise(ptk.tk.clone())];
        self.ptk = Some(ptk);
        // Its answer had a MIC of this key.
        self.settled = true;
        self.install(keys, &mut actions);
        actions.push(Action::Complete);
        Some(actions)
    }

    /// How long the key of the mobility domain is good, if the access point said so.
    pub fn lifetime(&self) -> Option<u32> {
        self.lifetime
    }

    /// Whether the access point has had our second message and gave no third one: then
    /// it could not check our MIC, so the password is not its own.
    pub fn password_doubted(&self) -> bool {
        self.answered && self.ptk.is_none()
    }

    /// Something came through that the access point had encrypted: it has our key.
    pub fn settle(&mut self) {
        self.settled = self.ptk.is_some();
    }

    pub fn complete(&self) -> bool {
        self.ptk.is_some()
    }

    pub fn receive(&mut self, frame: &[u8]) -> Result<Vec<Action>, KeyError> {
        let frame = KeyFrame::parse(frame).ok_or(KeyError::Ignored("not an RSN key frame"))?;
        if frame.info & 7 != descriptor_version(self.akm) {
            return Err(KeyError::Ignored("another descriptor version"));
        }
        if !frame.has(ACK) || frame.info & (REQUEST | ERROR) != 0 {
            return Err(KeyError::Ignored("not from an authenticator"));
        }
        match self.replay {
            Some(last) if frame.replay == last => return self.again(&frame),
            Some(last) if frame.replay < last => return Err(OLD),
            _ => {}
        }
        match (frame.has(PAIRWISE), frame.has(MIC)) {
            (true, false) => Ok(self.first(&frame)),
            (true, true) => self.third(&frame),
            (false, true) => self.group(&frame),
            (false, false) => Err(KeyError::Ignored("a group message without a MIC")),
        }
    }

    /// A message with the replay counter of the last one: if it is that one, our reply was
    /// lost and goes out again. The keys are in use already and stay as they are.
    fn again(&self, frame: &KeyFrame) -> Result<Vec<Action>, KeyError> {
        let reply = self.reply.as_ref().filter(|reply| reply.is_to(frame));
        let (Some(reply), Some(ptk)) = (reply, &self.ptk) else {
            return Err(OLD);
        };
        if !frame.mic_is_right(self.akm, &ptk.kck) {
            return Err(KeyError::Ignored("a wrong MIC"));
        }
        let answer = reply.frame.clone();
        let action = if frame.has(PAIRWISE) {
            self.next_fourth(answer)
        } else {
            Action::Send(answer)
        };
        Ok(vec![action])
    }

    /// The fourth message, when a pairwise key is installed already.
    fn next_fourth(&self, answer: Vec<u8>) -> Action {
        if self.settled {
            Action::SendFourth(answer)
        } else {
            Action::SendPlain(answer)
        }
    }

    fn ptk(&self, anonce: &[u8; 32], snonce: &[u8; 32]) -> Ptk {
        if self.domain.is_some() {
            return Ptk::of(&ft::pairwise(
                &self.pmk,
                snonce,
                anonce,
                &self.authenticator,
                &self.supplicant,
                self.pairwise_length,
            ));
        }
        derive(
            self.akm,
            &self.pmk,
            &self.authenticator,
            &self.supplicant,
            anonce,
            snonce,
            self.pairwise_length,
        )
    }

    fn first(&mut self, frame: &KeyFrame) -> Vec<Action> {
        let nonce = *self.nonce.get_or_insert_with(sys::random::<32>);
        let ptk = self.ptk(&frame.nonce, &nonce);
        self.answered = true;
        // The replay counter is taken over only from frames with a MIC.
        let secure = frame.info & SECURE;
        let answer = build(
            self.akm,
            Some(&ptk.kck),
            PAIRWISE | MIC | secure,
            0,
            frame.replay,
            &nonce,
            &[0; 8],
            &self.own_elements,
        );
        // Either the access point never got our fourth message and starts over, or it has
        // the key and wants a new one. If it does not take the one form, it gets the other.
        self.plain_second = self.ptk.is_some() && !self.settled && !self.plain_second;
        vec![if self.plain_second {
            Action::SendPlain(answer)
        } else {
            Action::Send(answer)
        }]
    }

    fn third(&mut self, frame: &KeyFrame) -> Result<Vec<Action>, KeyError> {
        if !frame.has(INSTALL | SECURE | ENCRYPTED) {
            return Err(KeyError::Ignored("a third message without its bits"));
        }
        let mut candidates = Vec::new();
        candidates.extend(self.nonce.map(|snonce| (frame.nonce, snonce)));
        candidates.extend(self.last.filter(|last| last.0 == frame.nonce));
        let (nonces, ptk) = candidates
            .into_iter()
            .map(|nonces| (nonces, self.ptk(&nonces.0, &nonces.1)))
            .find(|(_, ptk)| frame.mic_is_right(self.akm, &ptk.kck))
            .ok_or(KeyError::Ignored("a wrong MIC"))?;
        self.replay = Some(frame.replay);
        let data = unwrap(&ptk.kek, frame.data)
            .ok_or(KeyError::Ignored("key data that does not unwrap"))?;
        let rsnx = find_whole(&data, ie::RSNX);
        if find_whole(&data, ie::RSN) != Some(&self.their_rsn[..])
            || rsnx != self.their_rsnx.as_deref()
        {
            return Err(KeyError::Downgrade);
        }
        if let Some(domain) = &self.domain {
            let holders = ft::Element::find(&data);
            let holders = holders.as_ref().and_then(ft::Element::holders);
            if find_whole(&data, ie::MOBILITY_DOMAIN) != Some(&domain.mobility[..])
                || holders != Some((&domain.first[..], domain.second))
            {
                return Err(KeyError::Downgrade);
            }
            self.lifetime = key_lifetime(&data);
        }
        let keys = self.group_keys(&data, &frame.rsc)?;
        if !keys.iter().any(|(key, _)| !key.management) {
            return Err(KeyError::Ignored("no group key"));
        }
        let first_time = self.ptk.is_none();
        let answer = build(
            self.akm,
            Some(&ptk.kck),
            PAIRWISE | MIC | SECURE,
            0,
            frame.replay,
            &[0; 32],
            &[0; 8],
            &[],
        );
        self.reply = Some(Reply::new(frame, answer.clone()));
        let mut actions = Vec::new();
        // A key is installed once. Again would set its packet number back.
        if self.ptk.as_ref() == Some(&ptk) {
            actions.push(self.next_fourth(answer));
        } else {
            if first_time {
                actions.push(Action::Send(answer));
            } else {
                // It took a second message that was encrypted, so it has the old key.
                self.settled |= !self.plain_second;
                actions.push(self.next_fourth(answer));
            }
            self.plain_second = false;
            actions.push(Action::InstallPairwise(ptk.tk.clone()));
            self.ptk = Some(ptk);
        }
        self.install(keys, &mut actions);
        self.last = Some(nonces);
        self.nonce = None;
        if first_time {
            actions.push(Action::Complete);
        }
        Ok(actions)
    }

    fn group(&mut self, frame: &KeyFrame) -> Result<Vec<Action>, KeyError> {
        let ptk = self
            .ptk
            .clone()
            .ok_or(KeyError::Ignored("a group message before the pairwise key"))?;
        if !frame.has(SECURE | ENCRYPTED) {
            return Err(KeyError::Ignored("a group message without its bits"));
        }
        if !frame.mic_is_right(self.akm, &ptk.kck) {
            return Err(KeyError::Ignored("a wrong MIC"));
        }
        self.replay = Some(frame.replay);
        self.settled = true;
        let data = unwrap(&ptk.kek, frame.data)
            .ok_or(KeyError::Ignored("key data that does not unwrap"))?;
        let keys = self.group_keys(&data, &frame.rsc)?;
        let answer = build(
            self.akm,
            Some(&ptk.kck),
            MIC | SECURE,
            0,
            frame.replay,
            &[0; 32],
            &[0; 8],
            &[],
        );
        self.reply = Some(Reply::new(frame, answer.clone()));
        let mut actions = vec![Action::Send(answer)];
        self.install(keys, &mut actions);
        Ok(actions)
    }

    fn install(&mut self, keys: Vec<(GroupKey, [u8; 6])>, actions: &mut Vec<Action>) {
        for (key, sequence) in keys {
            if self.keys.contains(&key) {
                continue;
            }
            actions.push(Action::InstallGroup {
                management: key.management,
                index: key.index,
                key: key.key.clone(),
                sequence,
            });
            self.keys
                .retain(|old| (old.management, old.index) != (key.management, key.index));
            self.keys.push(key);
        }
    }

    fn data_key(&self, index: u8, key: &[u8]) -> Option<GroupKey> {
        if group_key_length(self.group) != Some(key.len()) {
            return None;
        }
        let mut key = Zeroizing::new(key.to_vec());
        if self.group == ie::CIPHER_TKIP {
            // The key has the access point's transmit MIC key first. The kernel takes ours
            // for transmitting first, and we only receive.
            let (transmit, receive) = key[16..].split_at_mut(8);
            transmit.swap_with_slice(receive);
        }
        Some(GroupKey {
            management: false,
            index: index & 3,
            key,
        })
    }

    fn management_key(&self, index: u16, key: &[u8]) -> Option<GroupKey> {
        let length = self.management.and_then(management_key_length)?;
        (key.len() == length && (4..=5).contains(&index)).then(|| GroupKey {
            management: true,
            index: index as u8,
            key: Zeroizing::new(key.to_vec()),
        })
    }

    /// The group keys in the key data, 12.7.2.
    fn group_keys(&self, data: &[u8], rsc: &[u8; 8]) -> Result<Vec<(GroupKey, [u8; 6])>, KeyError> {
        const WRONG: KeyError = KeyError::Ignored("a group key of the wrong size");
        let mut keys = Vec::new();
        for (number, body, _) in elements(data) {
            if number != ie::VENDOR {
                continue;
            }
            match body {
                [0x00, 0x0f, 0xac, 1, index, _, key @ ..] => {
                    let key = self.data_key(*index, key).ok_or(WRONG)?;
                    keys.push((key, rsc[..6].try_into().expect("6 of 8 bytes")));
                }
                [0x00, 0x0f, 0xac, 9, low, high, rest @ ..] if self.management.is_some() => {
                    let (sequence, key) = rest.split_at_checked(6).ok_or(WRONG)?;
                    let index = u16::from_le_bytes([*low, *high]);
                    let key = self.management_key(index, key).ok_or(WRONG)?;
                    keys.push((key, sequence.try_into().expect("6 bytes")));
                }
                _ => {}
            }
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{psk, wrap};
    use crate::ie::tests::rsn_of;
    use crate::ie::{Abilities, MFP_CAPABLE, MFP_REQUIRED};

    const AP: Mac = [2, 0, 0, 0, 1, 0];
    const STATION: Mac = [2, 0, 0, 0, 0, 0];

    /// The other side of the handshake.
    struct Authenticator {
        akm: u32,
        pmk: Zeroizing<Vec<u8>>,
        beacon: Vec<u8>,
        anonce: [u8; 32],
        replay: u64,
        ptk: Option<Ptk>,
        gtk: (u8, [u8; 16]),
        igtk: Option<(u8, [u8; 16])>,
    }

    impl Authenticator {
        fn first(&mut self) -> Vec<u8> {
            self.replay += 1;
            build(
                self.akm,
                None,
                PAIRWISE | ACK,
                16,
                self.replay,
                &self.anonce,
                &[0; 8],
                &[],
            )
        }

        /// Take the second message; false if its MIC is wrong.
        fn second(&mut self, frame: &[u8], elements: &[u8]) -> bool {
            let frame = KeyFrame::parse(frame).unwrap();
            assert_eq!(frame.replay, self.replay);
            let ptk = derive(
                self.akm,
                &self.pmk,
                &AP,
                &STATION,
                &self.anonce,
                &frame.nonce,
                16,
            );
            if !frame.mic_is_right(self.akm, &ptk.kck) {
                return false;
            }
            assert_eq!(frame.data, elements);
            self.ptk = Some(ptk);
            true
        }

        fn key_data(&self) -> Vec<u8> {
            let mut data = vec![ie::VENDOR, 22, 0x00, 0x0f, 0xac, 1, self.gtk.0, 0];
            data.extend_from_slice(&self.gtk.1);
            if let Some((index, key)) = self.igtk {
                data.extend_from_slice(&[
                    ie::VENDOR,
                    28,
                    0x00,
                    0x0f,
                    0xac,
                    9,
                    index,
                    0,
                    6,
                    5,
                    4,
                    3,
                    2,
                    1,
                ]);
                data.extend_from_slice(&key);
            }
            data
        }

        fn encrypted(&mut self, info: u16, mut data: Vec<u8>) -> Vec<u8> {
            self.replay += 1;
            if !data.len().is_multiple_of(8) || data.len() < 16 {
                data.push(ie::VENDOR);
                data.resize(data.len().next_multiple_of(8).max(16), 0);
            }
            let ptk = self.ptk.as_ref().unwrap();
            let data = wrap(&ptk.kek, &data).unwrap();
            build(
                self.akm,
                Some(&ptk.kck),
                info | ACK | MIC | SECURE | ENCRYPTED,
                16,
                self.replay,
                &self.anonce,
                &[9, 8, 7, 6, 5, 4, 0, 0],
                &data,
            )
        }

        fn third(&mut self) -> Vec<u8> {
            let mut data = self.beacon.clone();
            data.extend_from_slice(&self.key_data());
            self.encrypted(PAIRWISE | INSTALL, data)
        }

        fn group(&mut self) -> Vec<u8> {
            let data = self.key_data();
            self.encrypted(0, data)
        }

        fn accepts(&self, frame: &[u8]) -> bool {
            let frame = KeyFrame::parse(frame).unwrap();
            frame.replay == self.replay
                && frame.mic_is_right(self.akm, &self.ptk.as_ref().unwrap().kck)
        }
    }

    fn sides(akm: u32, password: &str) -> (Authenticator, Supplicant) {
        let capabilities = if akm == ie::AKM_PSK {
            0
        } else {
            MFP_CAPABLE | MFP_REQUIRED
        };
        let mut beacon = rsn_of(&[ie::CIPHER_CCMP_128], &[akm], capabilities);
        if akm == ie::AKM_SAE {
            beacon.extend_from_slice(&[ie::RSNX, 1, 0x20]);
        }
        let card = Abilities {
            ciphers: vec![ie::CIPHER_CCMP_128, ie::CIPHER_BIP_CMAC_128],
            sae: true,
            owe: true,
            ..Abilities::default()
        };
        let plan = ie::plan(0x10, &beacon, &card, Some(password), false).unwrap();
        let igtk = plan.management.map(|_| (4, [0x33; 16]));
        let authenticator = Authenticator {
            akm,
            pmk: psk("insert_password", b"stormwifi"),
            beacon: beacon.clone(),
            anonce: [7; 32],
            replay: 0,
            ptk: None,
            gtk: (1, [0x22; 16]),
            igtk,
        };
        let supplicant =
            Supplicant::new(&plan, psk(password, b"stormwifi"), AP, STATION, &beacon).unwrap();
        (authenticator, supplicant)
    }

    fn sent(actions: &[Action]) -> &[u8] {
        match &actions[0] {
            Action::Send(frame) | Action::SendPlain(frame) | Action::SendFourth(frame) => frame,
            other => panic!("{other:?} before the answer"),
        }
    }

    fn join(authenticator: &mut Authenticator, supplicant: &mut Supplicant) -> Vec<Action> {
        let elements = supplicant.own_elements.clone();
        let actions = supplicant.receive(&authenticator.first()).unwrap();
        assert!(authenticator.second(sent(&actions), &elements));
        let actions = supplicant.receive(&authenticator.third()).unwrap();
        assert!(authenticator.accepts(sent(&actions)));
        actions
    }

    #[test]
    fn the_whole_handshake_for_each_akm() {
        for akm in [ie::AKM_PSK, ie::AKM_PSK_SHA256, ie::AKM_SAE, ie::AKM_OWE] {
            let (mut authenticator, mut supplicant) = sides(akm, "insert_password");
            assert!(!supplicant.complete() && !supplicant.password_doubted());
            let actions = join(&mut authenticator, &mut supplicant);
            let tk = authenticator.ptk.as_ref().unwrap().tk.clone();
            let mut expected = vec![
                Action::InstallPairwise(tk),
                Action::InstallGroup {
                    management: false,
                    index: 1,
                    key: Zeroizing::new(vec![0x22; 16]),
                    sequence: [9, 8, 7, 6, 5, 4],
                },
            ];
            if akm != ie::AKM_PSK {
                expected.push(Action::InstallGroup {
                    management: true,
                    index: 4,
                    key: Zeroizing::new(vec![0x33; 16]),
                    sequence: [6, 5, 4, 3, 2, 1],
                });
            }
            expected.push(Action::Complete);
            assert_eq!(actions[1..], expected);
            assert!(supplicant.complete() && !supplicant.password_doubted());
        }
    }

    #[test]
    fn a_wrong_password_leaves_the_second_message_unanswered() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "other_password");
        let actions = supplicant.receive(&authenticator.first()).unwrap();
        assert!(!authenticator.second(sent(&actions), &[]));
        assert!(supplicant.password_doubted());
    }

    #[test]
    fn a_repeated_third_message_installs_nothing_again() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_SAE, "insert_password");
        join(&mut authenticator, &mut supplicant);
        let actions = supplicant.receive(&authenticator.third()).unwrap();
        assert!(matches!(actions[..], [Action::SendPlain(_)]));
        assert!(authenticator.accepts(sent(&actions)));
        // One from before is an old one.
        authenticator.replay -= 2;
        assert_eq!(supplicant.receive(&authenticator.third()), Err(OLD));
    }

    /// The frame with another packet number of the group key, and the MIC for it.
    fn with_rsc(authenticator: &Authenticator, frame: &[u8], rsc: u8) -> Vec<u8> {
        let mut frame = frame.to_vec();
        frame[65] = rsc;
        frame[MIC_AT..MIC_AT + 16].fill(0);
        let kck = &authenticator.ptk.as_ref().unwrap().kck;
        let mic = integrity(authenticator.akm, kck, &frame);
        frame[MIC_AT..MIC_AT + 16].copy_from_slice(&mic);
        frame
    }

    #[test]
    fn a_lost_reply_goes_out_again_and_the_keys_stay() {
        for akm in [ie::AKM_PSK, ie::AKM_PSK_SHA256, ie::AKM_SAE, ie::AKM_OWE] {
            let (mut authenticator, mut supplicant) = sides(akm, "insert_password");
            let elements = supplicant.own_elements.clone();
            let actions = supplicant.receive(&authenticator.first()).unwrap();
            assert!(authenticator.second(sent(&actions), &elements));
            let third = authenticator.third();
            authenticator.gtk = (2, [0x44; 16]);
            let group = authenticator.group();
            let mut older = None;
            for (message, plain) in [(third, true), (group, false)] {
                let actions = supplicant.receive(&message).unwrap();
                assert!(actions.len() > 1 && matches!(actions[0], Action::Send(_)));
                let answer = sent(&actions).to_vec();
                let reply = if plain {
                    [Action::SendPlain(answer)]
                } else {
                    [Action::Send(answer)]
                };
                let keys = supplicant.keys.clone();
                let ptk = supplicant.ptk.clone();
                // The same frame, twice, and one whose packet number has moved on.
                let moved = with_rsc(&authenticator, &message, 77);
                for again in [&message, &message, &moved] {
                    assert_eq!(supplicant.receive(again).unwrap(), reply);
                }
                // Changed anywhere, it gets no reply.
                for at in [5, 20, 65, MIC_AT, FIXED, message.len() - 1] {
                    let mut changed = message.clone();
                    changed[at] ^= 0x80;
                    assert!(supplicant.receive(&changed).is_err(), "octet {at}");
                }
                // Nor does the message before it.
                if let Some(older) = older.replace(message) {
                    assert_eq!(supplicant.receive(&older), Err(OLD));
                }
                assert!(supplicant.keys == keys && supplicant.ptk == ptk);
            }
        }
    }

    #[test]
    fn the_fourth_message_is_plain_only_until_the_access_point_has_the_key() {
        // It went on with a group key handshake.
        let (mut authenticator, mut supplicant) = sides(ie::AKM_SAE, "insert_password");
        join(&mut authenticator, &mut supplicant);
        supplicant.receive(&authenticator.group()).unwrap();
        let actions = supplicant.receive(&authenticator.third()).unwrap();
        assert!(matches!(actions[..], [Action::SendFourth(_)]));
        // It sent something else, and then wants a new pairwise key. The third message
        // comes again with the same counter and with the next.
        let (mut authenticator, mut supplicant) = sides(ie::AKM_SAE, "insert_password");
        supplicant.settle();
        join(&mut authenticator, &mut supplicant);
        assert!(!supplicant.settled);
        supplicant.settle();
        authenticator.anonce = [8; 32];
        let elements = supplicant.own_elements.clone();
        let actions = supplicant.receive(&authenticator.first()).unwrap();
        assert!(matches!(actions[..], [Action::Send(_)]));
        assert!(authenticator.second(sent(&actions), &elements));
        let third = authenticator.third();
        let actions = supplicant.receive(&third).unwrap();
        assert!(matches!(
            actions[..],
            [Action::SendFourth(_), Action::InstallPairwise(_)]
        ));
        for message in [third, authenticator.third()] {
            let actions = supplicant.receive(&message).unwrap();
            assert!(matches!(actions[..], [Action::SendFourth(_)]));
        }
    }

    #[test]
    fn a_handshake_that_starts_over_is_answered_in_both_forms() {
        // The access point takes the plain second message, or only the encrypted one.
        for plain in [true, false] {
            let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
            join(&mut authenticator, &mut supplicant);
            let elements = supplicant.own_elements.clone();
            authenticator.anonce = [8; 32];
            let mut actions = supplicant.receive(&authenticator.first()).unwrap();
            assert!(matches!(actions[..], [Action::SendPlain(_)]));
            if !plain {
                actions = supplicant.receive(&authenticator.first()).unwrap();
                assert!(matches!(actions[..], [Action::Send(_)]));
            }
            assert!(authenticator.second(sent(&actions), &elements));
            for keys in [1, 0] {
                let actions = supplicant.receive(&authenticator.third()).unwrap();
                assert!(authenticator.accepts(sent(&actions)));
                assert_eq!(matches!(actions[0], Action::SendPlain(_)), plain);
                assert_eq!(matches!(actions[0], Action::SendFourth(_)), !plain);
                assert_eq!(actions.len(), 1 + keys);
            }
        }
    }

    #[test]
    fn another_message_with_the_last_counter_gets_no_reply() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
        join(&mut authenticator, &mut supplicant);
        // A right MIC, but a key that we do not have: a reply would say that we do.
        authenticator.gtk = (2, [0x44; 16]);
        authenticator.replay -= 1;
        assert_eq!(supplicant.receive(&authenticator.group()), Err(OLD));
        assert_eq!(supplicant.receive(&authenticator.group()).unwrap().len(), 2);
    }

    #[test]
    fn a_forged_first_message_does_not_spoil_the_handshake() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
        let elements = supplicant.own_elements.clone();
        let actions = supplicant.receive(&authenticator.first()).unwrap();
        assert!(authenticator.second(sent(&actions), &elements));
        supplicant
            .receive(&build(
                ie::AKM_PSK,
                None,
                PAIRWISE | ACK,
                16,
                u64::MAX,
                &[1; 32],
                &[0; 8],
                &[],
            ))
            .unwrap();
        assert!(supplicant
            .receive(&authenticator.third())
            .unwrap()
            .contains(&Action::Complete));
    }

    #[test]
    fn new_pairwise_and_group_keys() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
        join(&mut authenticator, &mut supplicant);
        authenticator.gtk = (2, [0x44; 16]);
        let actions = supplicant.receive(&authenticator.group()).unwrap();
        assert!(authenticator.accepts(sent(&actions)));
        assert_eq!(
            actions[1..],
            [Action::InstallGroup {
                management: false,
                index: 2,
                key: Zeroizing::new(vec![0x44; 16]),
                sequence: [9, 8, 7, 6, 5, 4]
            }]
        );
        assert_eq!(supplicant.receive(&authenticator.group()).unwrap().len(), 1);
        let old = authenticator.ptk.clone();
        authenticator.anonce = [8; 32];
        let actions = join(&mut authenticator, &mut supplicant);
        assert!(authenticator.ptk != old);
        assert_eq!(
            actions[1..],
            [Action::InstallPairwise(
                authenticator.ptk.as_ref().unwrap().tk.clone()
            )]
        );
    }

    #[test]
    fn a_beacon_that_said_something_else_ends_it() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
        let elements = supplicant.own_elements.clone();
        let actions = supplicant.receive(&authenticator.first()).unwrap();
        assert!(authenticator.second(sent(&actions), &elements));
        authenticator.beacon = rsn_of(&[ie::CIPHER_CCMP_128], &[ie::AKM_PSK, ie::AKM_SAE], 0);
        assert_eq!(
            supplicant.receive(&authenticator.third()),
            Err(KeyError::Downgrade)
        );
        assert!(!supplicant.complete());
    }

    #[test]
    fn frames_that_are_cut_or_changed_are_ignored() {
        let (mut authenticator, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
        let elements = supplicant.own_elements.clone();
        let first = authenticator.first();
        for length in 0..first.len() {
            assert!(supplicant.receive(&first[..length]).is_err());
        }
        let actions = supplicant.receive(&first).unwrap();
        assert!(authenticator.second(sent(&actions), &elements));
        let third = authenticator.third();
        for at in [9, 20, 70, MIC_AT, FIXED, third.len() - 1] {
            let mut changed = third.clone();
            changed[at] ^= 0x80;
            assert!(supplicant.receive(&changed).is_err(), "octet {at}");
        }
        // A key frame may have padding of Ethernet after it.
        let mut padded = third;
        padded.extend_from_slice(&[0; 7]);
        assert!(supplicant
            .receive(&padded)
            .unwrap()
            .contains(&Action::Complete));
        assert_eq!(supplicant.receive(&authenticator.group()).unwrap().len(), 1);
    }

    #[test]
    fn the_mic_keys_of_tkip_change_places() {
        let (_, mut supplicant) = sides(ie::AKM_PSK, "insert_password");
        supplicant.group = ie::CIPHER_TKIP;
        let mut data = vec![ie::VENDOR, 38, 0x00, 0x0f, 0xac, 1, 1, 0];
        data.extend_from_slice(&[[1; 16].as_slice(), &[2; 8], &[3; 8]].concat());
        let keys = supplicant.group_keys(&data, &[0; 8]).unwrap();
        assert_eq!(
            keys[0].0.key.to_vec(),
            [[1; 16].as_slice(), &[3; 8], &[2; 8]].concat()
        );
    }

    #[test]
    fn the_handshake_in_a_mobility_domain() {
        const MASTER: [u8; 32] = [0x11; 32];
        for akm in [ie::AKM_FT_PSK, ie::AKM_FT_SAE] {
            let mobility = [ie::MOBILITY_DOMAIN, 3, 0xa1, 0xb2, 0];
            let mut beacon = rsn_of(&[ie::CIPHER_CCMP_128], &[akm], MFP_CAPABLE);
            beacon.extend_from_slice(&mobility);
            let card = Abilities {
                ciphers: vec![ie::CIPHER_CCMP_128, ie::CIPHER_BIP_CMAC_128],
                sae: true,
                fast: true,
                ft_sae: true,
                owe: false,
            };
            let plan = ie::plan(0x10, &beacon, &card, Some("insert_password"), false).unwrap();
            // The association response: no nonces and no MIC, and the names.
            let mut element = vec![ie::FAST_TRANSITION, 82 + 8 + 5];
            element.extend_from_slice(&[0; 82]);
            element.extend_from_slice(&[1, 6]);
            element.extend_from_slice(&AP);
            element.extend_from_slice(&[3, 3, b'a', b'p', b'1']);
            let answer = [&mobility[..], &element].concat();
            let enter =
                |answer: &[u8]| ft::enter(&MASTER, &plan, b"home", AP, STATION, &beacon, answer);
            assert!(enter(&mobility).is_none() && enter(&element).is_none());
            let (key, mut supplicant) = enter(&answer).unwrap();
            let point = key.point_key(&AP, &STATION);

            let anonce = [7; 32];
            let first = build(akm, None, PAIRWISE | ACK, 16, 1, &anonce, &[0; 8], &[]);
            let actions = supplicant.receive(&first).unwrap();
            let second = KeyFrame::parse(sent(&actions)).unwrap();
            let bytes = ft::pairwise(&point.key, &second.nonce, &anonce, &AP, &STATION, 16);
            let ptk = Ptk::of(&bytes);
            assert!(second.mic_is_right(akm, &ptk.kck));
            let own = with_pmkid(find_whole(&plan.elements, ie::RSN).unwrap(), &point.name);
            assert_eq!(second.data, [&own.unwrap()[..], &answer].concat());

            let rsn = with_pmkid(find_whole(&beacon, ie::RSN).unwrap(), &point.name).unwrap();
            let mut named = element.clone();
            *named.last_mut().unwrap() = b'2';
            let mut third = |element: &[u8], replay| {
                let mut data = [&rsn[..], &mobility, element].concat();
                data.extend_from_slice(&[ie::TIMEOUT_INTERVAL, 5, 1, 0xe8, 3, 0, 0]);
                data.extend_from_slice(&[ie::TIMEOUT_INTERVAL, 5, 2, 0x10, 0x27, 0, 0]);
                data.extend_from_slice(&[ie::VENDOR, 22, 0x00, 0x0f, 0xac, 1, 1, 0]);
                data.extend_from_slice(&[0x22; 16]);
                data.push(ie::VENDOR);
                data.resize(data.len().next_multiple_of(8), 0);
                supplicant.receive(&build(
                    akm,
                    Some(&ptk.kck),
                    PAIRWISE | INSTALL | ACK | MIC | SECURE | ENCRYPTED,
                    16,
                    replay,
                    &anonce,
                    &[0; 8],
                    &wrap(&ptk.kek, &data).unwrap(),
                ))
            };
            // Another holder of the key than in the association response.
            assert_eq!(third(&named, 2), Err(KeyError::Downgrade));
            let actions = third(&element, 3).unwrap();
            assert!(actions.contains(&Action::InstallPairwise(ptk.tk.clone())));
            assert_eq!(actions.last(), Some(&Action::Complete));
            assert_eq!(supplicant.lifetime(), Some(10_000));
        }
    }
}
