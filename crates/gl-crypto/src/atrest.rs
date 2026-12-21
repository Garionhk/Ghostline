//! Encryption of data stored on this device.

use zeroize::Zeroizing;

use crate::{
    CryptoError, label,
    primitives::{Secret32, hkdf32, open, random, seal},
};

const VERSION: u8 = 1;
const NONCE: usize = 24;

/// What a stored value is. Each purpose has its own key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Database text: message bodies, names, addresses.
    Messages,
    /// Attachment files.
    Files,
    /// Ratchet sessions.
    Sessions,
}

/// Keys for local storage, derived from the identity's random data key. They
/// do not depend on the passphrase, so changing it re-encrypts nothing.
#[derive(Debug, Clone)]
pub struct AtRestKeys {
    messages: Secret32,
    files: Secret32,
    sessions: Secret32,
}

impl AtRestKeys {
    pub(crate) fn derive(data: &Secret32) -> Self {
        let key = |purpose| hkdf32(&[], &data.0, purpose);
        Self {
            messages: key("atrest/messages"),
            files: key("atrest/files"),
            sessions: key("atrest/sessions"),
        }
    }

    fn key(&self, purpose: Purpose) -> &[u8; 32] {
        match purpose {
            Purpose::Messages => &self.messages.0,
            Purpose::Files => &self.files.0,
            Purpose::Sessions => &self.sessions.0,
        }
    }

    /// Encrypt `plain`. `context` names where the value is stored (for example
    /// table, column and row id); opening it anywhere else fails.
    pub fn seal(&self, purpose: Purpose, context: &[u8], plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; NONCE] = random();
        let sealed = seal(self.key(purpose), &nonce, &associated(context), plain);
        [&[VERSION], &nonce[..], &sealed].concat()
    }

    /// Inverse of [`AtRestKeys::seal`].
    pub fn open(
        &self,
        purpose: Purpose,
        context: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let Some((&VERSION, rest)) = sealed.split_first() else {
            return Err(CryptoError::Decrypt);
        };
        let (nonce, ciphertext) = rest
            .split_first_chunk::<NONCE>()
            .ok_or(CryptoError::Decrypt)?;
        open(self.key(purpose), nonce, &associated(context), ciphertext)
    }
}

fn associated(context: &[u8]) -> Vec<u8> {
    [label("atrest").as_bytes(), &[0, VERSION], context].concat()
}
