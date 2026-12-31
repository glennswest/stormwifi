//! Simultaneous authentication of equals, IEEE 802.11-2020 12.4, with group 19 (P-256),
//! the one group that every station has to support.

use crate::crypto::{hkdf_expand, hmac_sha256, kdf_sha256, same};
use crate::ie::EXTENDED;
use crate::{sys, Mac};
use p256::elliptic_curve::array::Array;
use p256::elliptic_curve::bigint::{ArrayEncoding, U256};
use p256::elliptic_curve::consts::U48;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use p256::elliptic_curve::PrimeField;
use p256::hash2curve::MapToCurve;
use p256::{AffinePoint, FieldBytes, NistP256, ProjectivePoint, Scalar};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

/// So many bytes that what is left after the reduction is as good as evenly spread.
type Wide = Array<u8, U48>;

const GROUP: u16 = 19;
/// The prime of the curve.
const PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
/// The order of the curve, less one.
const ORDER_LESS_ONE: U256 =
    U256::from_be_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
/// Hunting goes on for this many rounds, found or not, so the time tells nothing.
const ROUNDS: u8 = 40;

/// Status codes of an Authentication frame, 9.4.1.9.
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_CHALLENGE_FAILURE: u16 = 15;
pub const STATUS_ANTI_CLOGGING: u16 = 76;
pub const STATUS_UNSUPPORTED_GROUP: u16 = 77;
pub const STATUS_HASH_TO_ELEMENT: u16 = 126;

/// Element 255 with this extension carries the token when the password element is hashed.
const TOKEN_CONTAINER: u8 = 93;

#[derive(Debug, PartialEq, Eq)]
pub enum SaeError {
    /// The other side's frame is not what the protocol says.
    Malformed,
    /// The other side answered with this status.
    Refused(u16),
    /// The other side does not have the same password.
    Confirm,
}

/// One side of one exchange.
pub struct Sae {
    hashed: bool,
    element: ProjectivePoint,
    random: Scalar,
    own_scalar: Scalar,
    own_element: [u8; 64],
    peer: Option<(Scalar, [u8; 64])>,
    kck: Zeroizing<Vec<u8>>,
    pmk: Zeroizing<Vec<u8>>,
    pmkid: [u8; 16],
}

fn ordered(one: &Mac, other: &Mac) -> [u8; 12] {
    let (high, low) = if one > other {
        (one, other)
    } else {
        (other, one)
    };
    let mut out = [0; 12];
    out[..6].copy_from_slice(high);
    out[6..].copy_from_slice(low);
    out
}

/// The password element by hunting and pecking, 12.4.4.2.2.
fn hunt(password: &[u8], one: &Mac, other: &Mac) -> Option<ProjectivePoint> {
    let addresses = ordered(one, other);
    let mut found = Choice::from(0);
    let mut element = AffinePoint::GENERATOR;
    for counter in 1..=ROUNDS {
        let seed = Zeroizing::new(hmac_sha256(&addresses, &[password, &[counter]]));
        let value = kdf_sha256(&seed[..], "SAE Hunting and Pecking", &PRIME, 32);
        // No point for a value that is not below the prime, or is not on the curve.
        let value = <&FieldBytes>::try_from(&value[..]).expect("32 bytes");
        let point = AffinePoint::decompress(value, Choice::from(seed[31] & 1));
        let usable = point.is_some();
        let point = point.unwrap_or(AffinePoint::GENERATOR);
        element = AffinePoint::conditional_select(&element, &point, usable & !found);
        found |= usable;
    }
    // One in 2^40 passwords for these addresses gets here.
    bool::from(found).then(|| element.into())
}

/// The password element of an SSID, PT, before the addresses, 12.4.4.2.3.
fn password_token(ssid: &[u8], password: &[u8]) -> ProjectivePoint {
    let seed = Zeroizing::new(hmac_sha256(ssid, &[password]));
    let part = |label: &str| {
        let value = hkdf_expand(&seed[..], label.as_bytes(), 48);
        let value = <&Wide>::try_from(&value[..]).expect("48 bytes");
        NistP256::map_to_curve(Reduce::reduce(value))
    };
    part("SAE Hash to Element u1 P1") + part("SAE Hash to Element u2 P2")
}

/// The password element by hashing, 12.4.4.2.3.
fn hash_to_element(ssid: &[u8], password: &[u8], one: &Mac, other: &Mac) -> ProjectivePoint {
    let value = U256::from_be_slice(&hmac_sha256(&[0; 32], &[&ordered(one, other)]));
    // The order is above 2^255, so taking it off once is the whole reduction. The addresses
    // are no secret, so the time may depend on them.
    let value = if value < ORDER_LESS_ONE {
        value
    } else {
        value.wrapping_sub(&ORDER_LESS_ONE)
    };
    let value = value.wrapping_add(&U256::ONE).to_be_byte_array();
    password_token(ssid, password) * scalar(&value.into()).expect("below the order")
}

fn scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    Option::from(Scalar::from_repr((*bytes).into()))
}

pub(crate) fn random_scalar() -> Scalar {
    loop {
        let value = Scalar::reduce(&Wide::from(sys::random::<48>()));
        if value != Scalar::ZERO && value != Scalar::ONE {
            return value;
        }
    }
}

pub(crate) fn coordinates(point: &ProjectivePoint) -> [u8; 64] {
    let point = point.to_affine();
    let mut out = [0; 64];
    out[..32].copy_from_slice(&point.x());
    out[32..].copy_from_slice(&point.y());
    out
}

fn point(bytes: &[u8; 64]) -> Option<ProjectivePoint> {
    let half = |part: &[u8]| FieldBytes::try_from(part).expect("32 bytes");
    // This checks that both are below the prime, and that the point is on the curve.
    let point: Option<AffinePoint> =
        AffinePoint::from_coordinates(&half(&bytes[..32]), &half(&bytes[32..])).into();
    point.map(ProjectivePoint::from)
}

impl Sae {
    /// `hashed`: the access point's RSNXE says that it hashes to the element.
    pub fn new(hashed: bool, password: &str, ssid: &[u8], own: &Mac, peer: &Mac) -> Option<Self> {
        Self::with(
            hashed,
            password,
            ssid,
            own,
            peer,
            random_scalar(),
            random_scalar(),
        )
    }

    fn with(
        hashed: bool,
        password: &str,
        ssid: &[u8],
        own: &Mac,
        peer: &Mac,
        random: Scalar,
        mask: Scalar,
    ) -> Option<Self> {
        let element = if hashed {
            hash_to_element(ssid, password.as_bytes(), own, peer)
        } else {
            hunt(password.as_bytes(), own, peer)?
        };
        Some(Self {
            hashed,
            random,
            own_scalar: random + mask,
            own_element: coordinates(&-(element * mask)),
            element,
            peer: None,
            kck: Zeroizing::default(),
            pmk: Zeroizing::default(),
            pmkid: [0; 16],
        })
    }

    /// The commit message from its transaction sequence number on, as nl80211 takes it.
    pub fn commit(&self, token: Option<&[u8]>) -> Vec<u8> {
        let status = if self.hashed {
            STATUS_HASH_TO_ELEMENT
        } else {
            STATUS_SUCCESS
        };
        let mut out = Vec::new();
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(&GROUP.to_le_bytes());
        if let (false, Some(token)) = (self.hashed, token) {
            out.extend_from_slice(token);
        }
        out.extend_from_slice(&self.own_scalar.to_bytes());
        out.extend_from_slice(&self.own_element);
        if let (true, Some(token)) = (self.hashed, token) {
            out.extend_from_slice(&[EXTENDED, token.len() as u8 + 1, TOKEN_CONTAINER]);
            out.extend_from_slice(token);
        }
        out
    }

    /// The token that the answer to a commit asks to send along, from after its status.
    pub fn token(&self, body: &[u8]) -> Result<Vec<u8>, SaeError> {
        let rest = body.get(2..).ok_or(SaeError::Malformed)?;
        let token = if self.hashed {
            match rest {
                [EXTENDED, length, TOKEN_CONTAINER, token @ ..]
                    if usize::from(*length) == token.len() + 1 =>
                {
                    token
                }
                _ => return Err(SaeError::Malformed),
            }
        } else {
            rest
        };
        if token.is_empty() || token.len() > 254 {
            return Err(SaeError::Malformed);
        }
        Ok(token.to_vec())
    }

    /// Take the other side's commit message, from after its status, and derive the keys.
    pub fn receive_commit(&mut self, status: u16, body: &[u8]) -> Result<(), SaeError> {
        let expected = if self.hashed {
            STATUS_HASH_TO_ELEMENT
        } else {
            STATUS_SUCCESS
        };
        if status != expected {
            return Err(if status == STATUS_SUCCESS {
                SaeError::Malformed
            } else {
                SaeError::Refused(status)
            });
        }
        if body.len() < 98 || body[..2] != GROUP.to_le_bytes() {
            return Err(SaeError::Malformed);
        }
        let peer_scalar =
            scalar(body[2..34].try_into().expect("32 bytes")).ok_or(SaeError::Malformed)?;
        let peer_element: [u8; 64] = body[34..98].try_into().expect("64 bytes");
        // One's own message, sent back.
        let reflected = peer_scalar == self.own_scalar && peer_element == self.own_element;
        if peer_scalar == Scalar::ZERO || peer_scalar == Scalar::ONE || reflected {
            return Err(SaeError::Malformed);
        }
        let shared = (self.element * peer_scalar
            + point(&peer_element).ok_or(SaeError::Malformed)?)
            * self.random;
        if shared.is_identity().into() {
            return Err(SaeError::Malformed);
        }
        let seed = Zeroizing::new(hmac_sha256(&[0; 32], &[&shared.to_affine().x()]));
        let context = (self.own_scalar + peer_scalar).to_bytes();
        let keys = kdf_sha256(&seed[..], "SAE KCK and PMK", &context, 64);
        self.kck = Zeroizing::new(keys[..32].to_vec());
        self.pmk = Zeroizing::new(keys[32..].to_vec());
        self.pmkid.copy_from_slice(&context[..16]);
        self.peer = Some((peer_scalar, peer_element));
        Ok(())
    }

    fn confirmation(
        &self,
        count: [u8; 2],
        first: (&Scalar, &[u8; 64]),
        second: (&Scalar, &[u8; 64]),
    ) -> [u8; 32] {
        hmac_sha256(
            &self.kck,
            &[
                &count,
                &first.0.to_bytes(),
                first.1,
                &second.0.to_bytes(),
                second.1,
            ],
        )
    }

    /// The confirm message from its transaction sequence number on. Only after the commit.
    pub fn confirm(&self) -> Option<Vec<u8>> {
        let (scalar, element) = self.peer.as_ref()?;
        let count = 1u16.to_le_bytes();
        let mut out = vec![2, 0, 0, 0];
        out.extend_from_slice(&count);
        out.extend_from_slice(&self.confirmation(
            count,
            (&self.own_scalar, &self.own_element),
            (scalar, element),
        ));
        Some(out)
    }

    /// Check the other side's confirm message, from after its status; the PMK if it is right.
    pub fn receive_confirm(
        &self,
        status: u16,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SaeError> {
        if status != STATUS_SUCCESS {
            return Err(SaeError::Refused(status));
        }
        let (scalar, element) = self.peer.as_ref().ok_or(SaeError::Malformed)?;
        if body.len() < 34 {
            return Err(SaeError::Malformed);
        }
        let expected = self.confirmation(
            [body[0], body[1]],
            (scalar, element),
            (&self.own_scalar, &self.own_element),
        );
        if !same(&expected, &body[2..34]) {
            return Err(SaeError::Confirm);
        }
        Ok(self.pmk.clone())
    }

    pub fn pmkid(&self) -> &[u8; 16] {
        &self.pmkid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    // The values here come from a separate program written from the standard.
    const ONE: Mac = [2, 0, 0, 0, 1, 0];
    const TWO: Mac = [2, 0, 0, 0, 2, 0];
    const SSID: &[u8] = b"stormwifi";
    const PASSWORD: &str = "insert_password";

    /// The number whose decimal digits are this one 40 times.
    fn digits(digit: u64) -> Scalar {
        (0..40).fold(Scalar::ZERO, |sum, _| {
            sum * Scalar::from(10u64) + Scalar::from(digit)
        })
    }

    fn sides(hashed: bool, other: &str) -> (Sae, Sae) {
        (
            Sae::with(hashed, PASSWORD, SSID, &ONE, &TWO, digits(1), digits(2)).unwrap(),
            Sae::with(hashed, other, SSID, &TWO, &ONE, digits(3), digits(4)).unwrap(),
        )
    }

    #[test]
    fn the_token_of_the_standard() {
        // Annex J.10: the password and its identifier are hashed one after the other.
        assert_eq!(
            hex(&coordinates(&password_token(b"byteme", b"mekmitasdigoatpsk4internet"))),
            "b6e38c98750c684b5d17c3d8c9a4100b39931279187ca6cced5f37ef46ddfa975687e972e50f73e3898861e7edad21bea7d5f622df88243bb804920ae8e647fa"
        );
    }

    #[test]
    fn both_ways_to_the_password_element() {
        assert_eq!(
            hex(&coordinates(&hash_to_element(SSID, PASSWORD.as_bytes(), &TWO, &ONE))),
            "4a19c424560f8e4cbba7e95d38eb7163efdfa83a2f7f96794fb44a9ebf4469573dc4d870fad52ebca4a78ec1690ae7cdf76edc4b9a744c5a1a049ba34926d9f7"
        );
        assert_eq!(
            hex(&coordinates(&hunt(PASSWORD.as_bytes(), &ONE, &TWO).unwrap())),
            "20a803833efcee9c49cbdf252ee6922eb5c091c905a6a7475c7ff1d4d03dde486492c6d24315ba7611c563080ef9e46b41b2be73512c2039a6840a97b86ad23b"
        );
    }

    #[test]
    fn two_sides_with_one_password_get_the_same_key() {
        for (hashed, pmk, confirm) in [
            (
                true,
                "6ca28895db5fddaa252df504cb43af865cd678d91b111df2ed65c83e81481d5f",
                "270f19c5d48e3615e7928cafcf8d20290fbb1db3d98a3c21d953b16b40e775c9",
            ),
            (
                false,
                "5feaa5e6e0827e89386a465a7a7c8037ea07410739bf68966202242f0f71b238",
                "89b8094d21686df5be3ee281f9bf1cb377dbdfdad310a32c3f9ca2b56731421a",
            ),
        ] {
            let (mut one, mut two) = sides(hashed, PASSWORD);
            let status = if hashed {
                STATUS_HASH_TO_ELEMENT
            } else {
                STATUS_SUCCESS
            };
            assert!(one.confirm().is_none());
            one.receive_commit(status, &two.commit(None)[4..]).unwrap();
            two.receive_commit(status, &one.commit(None)[4..]).unwrap();
            let message = one.confirm().unwrap();
            assert_eq!(hex(&message), format!("020000000100{confirm}"));
            assert_eq!(hex(&two.receive_confirm(0, &message[4..]).unwrap()), pmk);
            assert_eq!(
                hex(&one
                    .receive_confirm(0, &two.confirm().unwrap()[4..])
                    .unwrap()),
                pmk
            );
            assert_eq!(hex(one.pmkid()), "00000000000000000000000000000020");
            assert_eq!(one.pmkid(), two.pmkid());
        }
    }

    #[test]
    fn a_wrong_password_shows_in_the_confirm_message() {
        let (mut one, mut two) = sides(true, "other_password");
        one.receive_commit(STATUS_HASH_TO_ELEMENT, &two.commit(None)[4..])
            .unwrap();
        two.receive_commit(STATUS_HASH_TO_ELEMENT, &one.commit(None)[4..])
            .unwrap();
        assert_eq!(
            one.receive_confirm(0, &two.confirm().unwrap()[4..])
                .unwrap_err(),
            SaeError::Confirm
        );
        assert_eq!(
            one.receive_confirm(STATUS_CHALLENGE_FAILURE, &[])
                .unwrap_err(),
            SaeError::Refused(STATUS_CHALLENGE_FAILURE)
        );
    }

    #[test]
    fn bad_commit_messages_are_refused() {
        let (mut one, two) = sides(false, PASSWORD);
        let good = two.commit(None)[4..].to_vec();
        let own = one.commit(None)[4..].to_vec();
        let mut off_the_curve = good.clone();
        off_the_curve[97] ^= 1;
        let mut zero = good.clone();
        zero[2..34].fill(0);
        let mut too_big = good.clone();
        too_big[2..34].fill(0xff);
        // The other scalar is right, and one coordinate is not below the prime.
        let mut above_the_prime = good.clone();
        above_the_prime[34..66].fill(0xff);
        let mut other_group = good.clone();
        other_group[0] = 20;
        for bad in [
            &own,
            &off_the_curve,
            &zero,
            &too_big,
            &above_the_prime,
            &other_group,
            &good[..97].to_vec(),
            &Vec::new(),
        ] {
            assert_eq!(one.receive_commit(0, bad), Err(SaeError::Malformed));
        }
        // An answer without hashing to a commit with it would be a downgrade.
        assert_eq!(
            sides(true, PASSWORD).0.receive_commit(0, &good),
            Err(SaeError::Malformed)
        );
        assert_eq!(
            one.receive_commit(STATUS_UNSUPPORTED_GROUP, &[]),
            Err(SaeError::Refused(STATUS_UNSUPPORTED_GROUP))
        );
        assert_eq!(one.receive_commit(0, &good), Ok(()));
    }

    #[test]
    fn a_token_goes_where_the_standard_has_it() {
        let (hunted, _) = sides(false, PASSWORD);
        let token = hunted.token(&[19, 0, 7, 8, 9]).unwrap();
        assert_eq!(token, [7, 8, 9]);
        let message = hunted.commit(Some(&token));
        assert_eq!(message[..9], [1, 0, 0, 0, 19, 0, 7, 8, 9]);
        assert_eq!(message.len(), 6 + 3 + 96);
        let (hashed, _) = sides(true, PASSWORD);
        let token = hashed.token(&[19, 0, 255, 4, 93, 7, 8, 9]).unwrap();
        assert_eq!(token, [7, 8, 9]);
        let message = hashed.commit(Some(&token));
        assert_eq!(message[..6], [1, 0, 126, 0, 19, 0]);
        assert_eq!(message[102..], [255, 4, 93, 7, 8, 9]);
        assert_eq!(hashed.token(&[19, 0, 7, 8, 9]), Err(SaeError::Malformed));
        assert_eq!(hunted.token(&[19]), Err(SaeError::Malformed));
    }

    #[test]
    fn addition_of_scalars_goes_around_at_the_order() {
        let last = scalar(&ORDER_LESS_ONE.to_be_byte_array().into()).unwrap();
        assert_eq!(last + Scalar::ONE, Scalar::ZERO);
        assert_eq!(last + last + Scalar::from(2u64), Scalar::ZERO);
        let order = ORDER_LESS_ONE.wrapping_add(&U256::ONE);
        assert!(scalar(&order.to_be_byte_array().into()).is_none());
    }

    #[test]
    fn random_sides_agree() {
        let mut one = Sae::new(true, PASSWORD, SSID, &ONE, &TWO).unwrap();
        let mut two = Sae::new(true, PASSWORD, SSID, &TWO, &ONE).unwrap();
        assert_ne!(
            one.commit(None),
            Sae::new(true, PASSWORD, SSID, &ONE, &TWO)
                .unwrap()
                .commit(None)
        );
        one.receive_commit(STATUS_HASH_TO_ELEMENT, &two.commit(None)[4..])
            .unwrap();
        two.receive_commit(STATUS_HASH_TO_ELEMENT, &one.commit(None)[4..])
            .unwrap();
        assert!(two.receive_confirm(0, &one.confirm().unwrap()[4..]).is_ok());
        assert_eq!(unhex(&hex(one.pmkid())).unwrap(), two.pmkid());
    }
}
