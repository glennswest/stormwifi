//! The key derivations and integrity codes of IEEE 802.11, 12.7.

use aes_kw::{KwAes128, IV_LEN};
use cmac::Cmac;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// SHA-256 over the parts, one after the other.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// HMAC-SHA-256 over the parts, one after the other.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HMAC-SHA-1 over the parts, one after the other.
pub fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC takes any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// AES-128-CMAC.
pub fn aes_cmac(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut mac = Cmac::<aes::Aes128>::new(key.into());
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The PRF of 12.7.1.2, which the AKMs with SHA-1 use.
pub fn prf_sha1(key: &[u8], label: &str, context: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(length + 20));
    let mut counter = 0u8;
    while out.len() < length {
        out.extend_from_slice(&hmac_sha1(
            key,
            &[label.as_bytes(), &[0], context, &[counter]],
        ));
        counter += 1;
    }
    out.truncate(length);
    out
}

/// The KDF of 12.7.1.7.2 with SHA-256; `length` is in bytes.
pub fn kdf_sha256(key: &[u8], label: &str, context: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let bits = u16::try_from(length * 8)
        .expect("a derived key is short")
        .to_le_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(length + 32));
    let mut counter = 1u16;
    while out.len() < length {
        out.extend_from_slice(&hmac_sha256(
            key,
            &[&counter.to_le_bytes(), label.as_bytes(), context, &bits],
        ));
        counter += 1;
    }
    out.truncate(length);
    out
}

/// HKDF-Expand of RFC 5869 with SHA-256.
pub fn hkdf_expand(key: &[u8], info: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(length + 32));
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        block = hmac_sha256(key, &[&block, info, &[counter]]).to_vec();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}

/// The PSK of a passphrase (Annex J.4), or the 64 hexadecimal digits of the PSK itself.
pub fn psk(password: &str, ssid: &[u8]) -> Zeroizing<Vec<u8>> {
    if is_raw_psk(password) {
        return Zeroizing::new(crate::unhex(password).expect("64 hexadecimal digits"));
    }
    let mut out = Zeroizing::new(vec![0; 32]);
    pbkdf2::pbkdf2_hmac::<Sha1>(password.as_bytes(), ssid, 4096, &mut out);
    out
}

/// Whether the password is a PSK in hexadecimal, which SAE has no use for.
pub fn is_raw_psk(password: &str) -> bool {
    password.len() == 64 && password.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// AES key wrap of RFC 3394; `data` is a multiple of 8 bytes.
pub fn wrap(kek: &[u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0; data.len() + IV_LEN];
    KwAes128::new(kek.into()).wrap_key(data, &mut out).ok()?;
    Some(out)
}

/// The reverse of [`wrap`], or `None` if the data was not wrapped with this key.
pub fn unwrap(kek: &[u8; 16], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0; data.len().checked_sub(IV_LEN)?]);
    KwAes128::new(kek.into()).unwrap_key(data, &mut out).ok()?;
    Some(out)
}

/// Compare without telling by the time taken where they differ.
pub fn same(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, unhex};

    #[test]
    fn the_psk_of_the_standard() {
        // Annex J.4.2.
        assert_eq!(
            hex(&psk("password", b"IEEE")),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        ); // notsecret
        let raw = "0123456789abcdef".repeat(4);
        assert!(is_raw_psk(&raw));
        assert_eq!(hex(&psk(&raw, b"IEEE")), raw);
    }

    #[test]
    fn the_prf_of_the_standard() {
        // Annex J.3.2, test case 1.
        assert_eq!(
            hex(&prf_sha1(&[0x0b; 20], "prefix", b"Hi There", 64)),
            "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"
        );
    }

    #[test]
    fn cmac_and_key_wrap_of_their_rfcs() {
        // RFC 4493, example 1.
        let key: [u8; 16] = unhex("2b7e151628aed2a6abf7158809cf4f3c")
            .unwrap()
            .try_into()
            .unwrap(); // notsecret
        assert_eq!(
            hex(&aes_cmac(&key, b"")),
            "bb1d6929e95937287fa37d129b756746"
        );
        // RFC 3394, 4.1.
        let kek: [u8; 16] = std::array::from_fn(|at| at as u8);
        let data = unhex("00112233445566778899aabbccddeeff").unwrap();
        let wrapped = wrap(&kek, &data).unwrap();
        assert_eq!(
            hex(&wrapped),
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"
        );
        assert_eq!(unwrap(&kek, &wrapped).unwrap().to_vec(), data);
        assert!(unwrap(&[1; 16], &wrapped).is_none());
        // Lengths that no wrapped data has.
        for length in [0, 7, 9, wrapped.len() - 1] {
            assert!(unwrap(&kek, &wrapped[..length]).is_none());
        }
        assert!(wrap(&kek, &data[..15]).is_none());
    }
}
