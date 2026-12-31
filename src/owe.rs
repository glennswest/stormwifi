//! Opportunistic wireless encryption (Enhanced Open), RFC 8110: a key from a Diffie-Hellman
//! exchange in the association, with group 19 (P-256), the one group that every station has
//! to support. It keeps out who only listens. It does not say who the access point is.

use crate::crypto::{hkdf_expand, hmac_sha256};
use crate::ie;
use crate::sae::{coordinates, random_scalar};
use p256::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use subtle::Choice;
use zeroize::Zeroizing;

const GROUP: [u8; 2] = 19u16.to_le_bytes();
/// The number of the Diffie-Hellman Parameter element after 255.
const PARAMETER: u8 = 32;

/// The public key that the elements carry: the horizontal coordinate alone.
fn public_key(elements: &[u8]) -> Option<[u8; 32]> {
    ie::elements(elements).find_map(|(number, body, _)| match (number, body) {
        (ie::EXTENDED, [PARAMETER, low, high, key @ ..]) if [*low, *high] == GROUP => {
            key.try_into().ok()
        }
        _ => None,
    })
}

/// Our side of one exchange.
pub struct Exchange {
    secret: Scalar,
    own: [u8; 32],
}

impl Exchange {
    pub fn begin() -> Self {
        Self::with(random_scalar())
    }

    fn with(secret: Scalar) -> Self {
        let public = coordinates(&(ProjectivePoint::GENERATOR * secret));
        Self {
            secret,
            own: public[..32].try_into().expect("32 of 64 bytes"),
        }
    }

    /// The element of our association request.
    pub fn element(&self) -> Vec<u8> {
        let mut out = vec![ie::EXTENDED, 35, PARAMETER];
        out.extend_from_slice(&GROUP);
        out.extend_from_slice(&self.own);
        out
    }

    /// The PMK, from the elements of the access point's answer.
    pub fn finish(self, answer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let peer = public_key(answer)?;
        // This checks that it is on the curve. Either of the two points does: what they
        // give differs in the coordinate that is not used.
        let point: Option<AffinePoint> =
            AffinePoint::decompress(FieldBytes::from_slice(&peer), Choice::from(0)).into();
        let shared = (ProjectivePoint::from(point?) * self.secret).to_affine();
        let shared = Zeroizing::new(<[u8; 32]>::from(shared.x()));
        let salt = [&self.own[..], &peer, &GROUP].concat();
        let key = Zeroizing::new(hmac_sha256(&salt, &[&shared[..]]));
        Some(hkdf_expand(&key[..], b"OWE Key Generation", 32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use p256::elliptic_curve::PrimeField;

    fn side(octet: u8) -> Exchange {
        let secret = Scalar::from_repr(*FieldBytes::from_slice(&[octet; 32]));
        Exchange::with(Option::from(secret).unwrap())
    }

    #[test]
    fn the_key_of_the_rfc() {
        // The values come from a separate program written from RFC 8110, 4.3 and 4.4.
        let (station, point) = (side(0x11), side(0x22));
        assert_eq!(
            hex(&station.own),
            "0217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed"
        );
        assert_eq!(
            hex(&point.own),
            "d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf3"
        );
        assert_eq!(station.element()[..5], [255, 35, 32, 19, 0]);
        let answer = [&[1, 1, 0x82][..], &point.element()].concat();
        assert_eq!(
            hex(&station.finish(&answer).unwrap()),
            "6b03b935036e08247653fe6fcd7b0916ef8f0c05c733f80564771cdd96d967c2"
        );
    }

    #[test]
    fn an_answer_that_is_no_key_is_not_taken() {
        let element = side(0x22).element();
        assert!(side(0x11).finish(&[]).is_none());
        for length in 0..element.len() {
            assert!(side(0x11).finish(&element[..length]).is_none());
        }
        let changed = |at: usize, value: u8| {
            let mut element = element.clone();
            element[at] = value;
            side(0x11).finish(&element)
        };
        assert!(changed(3, 20).is_none(), "another group");
        assert!(changed(2, 33).is_none(), "another element");
        // Above the prime of the field.
        let above = [&element[..5], &[0xff; 32]].concat();
        assert!(side(0x11).finish(&above).is_none());
        // Half of all numbers are not on the curve.
        let off = (0..=255).filter(|value| changed(36, *value).is_none());
        assert!((64..192).contains(&off.count()));
    }

    #[test]
    fn each_exchange_has_its_own_key() {
        assert_ne!(Exchange::begin().own, Exchange::begin().own);
    }
}
