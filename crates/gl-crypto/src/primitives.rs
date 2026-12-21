//! Thin wrappers around the primitives used throughout the crate.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, label};

/// 32 secret bytes: wiped on drop, never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub(crate) struct Secret32(pub(crate) [u8; 32]);

impl Secret32 {
    pub(crate) fn random() -> Self {
        Self(random())
    }

    /// X25519 public key for this private key.
    pub(crate) fn public(&self) -> [u8; 32] {
        x25519_dalek::x25519(self.0, x25519_dalek::X25519_BASEPOINT_BYTES)
    }
}

impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret32(..)")
    }
}

/// Fresh bytes from the operating system's random number generator.
///
/// # Panics
/// If the OS generator fails; continuing without randomness is never safe.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).expect("operating system random generator failed");
    out
}

/// X25519, rejecting low-order public keys that force a known result.
pub(crate) fn dh(secret: &Secret32, public: &[u8; 32]) -> Result<Secret32, CryptoError> {
    let shared = Secret32(x25519_dalek::x25519(secret.0, *public));
    if bool::from(shared.0.ct_eq(&[0; 32])) {
        return Err(CryptoError::BadKey);
    }
    Ok(shared)
}

/// HKDF-SHA256 with a domain-separated info string.
pub(crate) fn hkdf<const N: usize>(salt: &[u8], ikm: &[u8], purpose: &str) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0; N]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(label(purpose).as_bytes(), out.as_mut_slice())
        .expect("output length is a small constant");
    out
}

/// Like [`hkdf`] for a single 32-byte key.
pub(crate) fn hkdf32(salt: &[u8], ikm: &[u8], purpose: &str) -> Secret32 {
    Secret32(*hkdf::<32>(salt, ikm, purpose))
}

pub(crate) fn hmac(key: &Secret32, data: &[u8]) -> Secret32 {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key.0).expect("any key length works");
    mac.update(data);
    Secret32(mac.finalize().into_bytes().into())
}

pub(crate) fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(nonce.into(), Payload { msg, aad })
        .expect("message is far below the cipher's size limit")
}

pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    msg: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(nonce.into(), Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

/// Standard test vectors, so a dependency upgrade cannot silently change results.
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use hex_literal::hex;

    /// RFC 7748 section 6.1.
    #[test]
    fn x25519_vector() {
        let a = Secret32(hex!(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        ));
        let b = Secret32(hex!(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
        ));
        assert_eq!(
            a.public(),
            hex!("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let shared = hex!("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(dh(&a, &b.public()).unwrap().0, shared);
        assert_eq!(dh(&b, &a.public()).unwrap().0, shared);
    }

    #[test]
    fn low_order_points_are_rejected() {
        let mut one = [0; 32];
        one[0] = 1;
        for point in [[0; 32], one] {
            assert_eq!(
                dh(&Secret32::random(), &point).unwrap_err(),
                CryptoError::BadKey
            );
        }
    }

    /// RFC 8032 section 7.1, test 2.
    #[test]
    fn ed25519_vector() {
        let key = SigningKey::from_bytes(&hex!(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
        ));
        assert_eq!(
            key.verifying_key().to_bytes(),
            hex!("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        );
        assert_eq!(
            key.sign(&[0x72]).to_bytes(),
            hex!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            )
        );
    }

    /// RFC 5869 test case 1.
    #[test]
    fn hkdf_vector() {
        let mut okm = [0; 42];
        Hkdf::<Sha256>::new(Some(&hex!("000102030405060708090a0b0c")), &[0x0b; 22])
            .expand(&hex!("f0f1f2f3f4f5f6f7f8f9"), &mut okm)
            .unwrap();
        assert_eq!(
            okm,
            hex!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                "34007208d5b887185865"
            )
        );
    }

    /// draft-irtf-cfrg-xchacha-03 appendix A.3.1.
    #[test]
    fn xchacha20poly1305_vector() {
        let key = hex!("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = hex!("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = hex!("50515253c0c1c2c3c4c5c6c7");
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = seal(&key, &nonce, &aad, msg);
        assert_eq!(sealed[..16], hex!("bd6d179d3e83d43b9576579493c0e939"));
        assert_eq!(
            sealed[msg.len()..],
            hex!("c0875924c1c7987947deafd8780acf49")
        );
        assert_eq!(*open(&key, &nonce, &aad, &sealed).unwrap(), msg);
        assert!(open(&key, &nonce, b"", &sealed).is_err());
    }
}
