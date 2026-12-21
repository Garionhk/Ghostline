//! The passphrase-encrypted identity file.

use argon2::{Algorithm, Argon2, Params, Version};
use gl_proto::{from_bytes, to_bytes};
use serde::{Deserialize, Serialize};

use crate::{
    CryptoError, Identity, label,
    primitives::{Secret32, open, random, seal},
};

const VERSION: u8 = 1;

/// Argon2id cost settings, stored with the key store so they can be raised later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub passes: u32,
    /// Lanes.
    pub lanes: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            passes: 3,
            lanes: 4,
        }
    }
}

impl KdfParams {
    fn derive(self, passphrase: &str, salt: &[u8; 16]) -> Result<Secret32, CryptoError> {
        // Bound the cost so a damaged file cannot hang or exhaust the machine.
        if self.memory_kib > 1024 * 1024 || self.passes > 16 || self.lanes > 16 {
            return Err(CryptoError::BadKeystore);
        }
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(32))
            .map_err(|_| CryptoError::BadKeystore)?;
        let mut key = Secret32([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), salt, &mut key.0)
            .map_err(|_| CryptoError::BadKeystore)?;
        Ok(key)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Header {
    params: KdfParams,
    salt: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct Keystore {
    header: Header,
    nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

/// Lets the key store be re-written while unlocked without asking for the
/// passphrase again. Wiped on drop.
pub struct UnlockKey {
    header: Header,
    key: Secret32,
}

impl std::fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockKey(..)")
    }
}

impl UnlockKey {
    /// Encrypt the identity under this key.
    pub fn seal(&self, identity: &Identity) -> Result<Vec<u8>, CryptoError> {
        let nonce = random();
        let ciphertext = seal(
            &self.key.0,
            &nonce,
            &associated(&self.header)?,
            &identity.to_secret_bytes()?,
        );
        let mut out = vec![VERSION];
        out.extend(to_bytes(&Keystore {
            header: self.header.clone(),
            nonce,
            ciphertext,
        })?);
        Ok(out)
    }
}

fn associated(header: &Header) -> Result<Vec<u8>, CryptoError> {
    let mut aad = label("keystore").into_bytes();
    aad.extend([0, VERSION]);
    aad.extend(to_bytes(header)?);
    Ok(aad)
}

/// Encrypt an identity under a passphrase with a fresh salt. Also used to
/// change the passphrase.
pub fn create_keystore(
    identity: &Identity,
    passphrase: &str,
    params: KdfParams,
) -> Result<(Vec<u8>, UnlockKey), CryptoError> {
    let salt = random();
    let unlock = UnlockKey {
        key: params.derive(passphrase, &salt)?,
        header: Header { params, salt },
    };
    Ok((unlock.seal(identity)?, unlock))
}

/// Open a key store.
pub fn unlock_keystore(
    bytes: &[u8],
    passphrase: &str,
) -> Result<(Identity, UnlockKey), CryptoError> {
    let store: Keystore = match bytes.split_first() {
        Some((&VERSION, body)) => from_bytes(body).map_err(|_| CryptoError::BadKeystore)?,
        _ => return Err(CryptoError::BadKeystore),
    };
    let header = store.header;
    let key = header.params.derive(passphrase, &header.salt)?;
    let aad = associated(&header)?;
    let plain = open(&key.0, &store.nonce, &aad, &store.ciphertext)
        .map_err(|_| CryptoError::WrongPassphrase)?;
    let identity = Identity::from_secret_bytes(&plain).map_err(|_| CryptoError::BadKeystore)?;
    Ok((identity, UnlockKey { header, key }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    /// RFC 9106 section 5.3. It uses a secret and associated data that our
    /// wrapper does not expose, so this drives the library directly.
    #[test]
    fn argon2id_vector() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let mut out = [0; 32];
        Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap()
            .hash_password_into(&[1; 32], &[2; 16], &mut out)
            .unwrap();
        assert_eq!(
            out,
            hex!("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[test]
    fn absurd_cost_is_refused_without_running() {
        let params = KdfParams {
            memory_kib: u32::MAX,
            ..KdfParams::default()
        };
        assert_eq!(
            params.derive("x", &[0; 16]).unwrap_err(),
            CryptoError::BadKeystore
        );
    }
}
