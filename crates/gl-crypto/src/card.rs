//! Contact cards: how users exchange identities out of band.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gl_proto::{CARD_PREFIX, CardBody, KeyBundle, MAX_NAME_LEN, Signed, from_bytes, to_bytes};

use crate::{CryptoError, Identity, PeerKeys, identity::verify, onion::valid_onion};

const CARD_LABEL: &str = "sign/card";
const MAX_CARD_TEXT: usize = 4096;

/// A contact card whose signatures have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Name the owner chose. Anyone can claim any name.
    pub name: String,
    /// The owner's keys.
    pub keys: PeerKeys,
    /// The same keys with their signature, for storing.
    pub bundle: Signed<KeyBundle>,
    /// The owner's `.onion` address, if any.
    pub onion: Option<String>,
}

impl Card {
    /// Sign our own card. Leave the onion address out if Tor is turned off.
    pub fn sign(identity: &Identity, with_onion: bool) -> Result<Signed<CardBody>, CryptoError> {
        let onion = identity.onion().filter(|_| with_onion);
        let body = CardBody {
            name: identity.name().to_owned(),
            bundle: identity.bundle()?,
            onion: onion.map(|key| key.address().to_owned()),
        };
        if !valid(&body) {
            return Err(CryptoError::BadCard);
        }
        identity.sign(CARD_LABEL, &body)
    }

    /// Our own card as text (`GL1:...`).
    pub fn export(identity: &Identity, with_onion: bool) -> Result<String, CryptoError> {
        let bytes = to_bytes(&Self::sign(identity, with_onion)?)?;
        Ok(format!("{CARD_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Parse and verify a card. Whitespace, such as line breaks added by a mail
    /// program, is ignored.
    pub fn import(text: &str) -> Result<Self, CryptoError> {
        if text.len() > MAX_CARD_TEXT {
            return Err(CryptoError::BadCard);
        }
        let text: String = text.split_whitespace().collect();
        let encoded = text.strip_prefix(CARD_PREFIX).ok_or(CryptoError::BadCard)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CryptoError::BadCard)?;
        Self::verify(&from_bytes(&bytes).map_err(|_| CryptoError::BadCard)?)
    }

    /// Verify a card received in binary form.
    pub fn verify(signed: &Signed<CardBody>) -> Result<Self, CryptoError> {
        let claimed = signed.peek().map_err(|_| CryptoError::BadCard)?;
        let keys = PeerKeys::verify(&claimed.bundle)?;
        let body = verify(CARD_LABEL, &keys.bundle().verify_key, signed)?;
        if !valid(&body) {
            return Err(CryptoError::BadCard);
        }
        Ok(Self {
            name: body.name,
            keys,
            bundle: body.bundle,
            onion: body.onion,
        })
    }
}

fn valid(body: &CardBody) -> bool {
    valid_name(&body.name) && body.onion.as_deref().is_none_or(valid_onion)
}

/// Non-empty, short, and free of characters that could disguise other text.
pub fn valid_name(name: &str) -> bool {
    let deceptive = |c: char| {
        c.is_control()
            || matches!(c, '\u{200E}' | '\u{200F}')
            || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    };
    !name.trim().is_empty() && name.len() <= MAX_NAME_LEN && !name.chars().any(deceptive)
}
