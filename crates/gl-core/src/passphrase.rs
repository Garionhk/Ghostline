//! What counts as a good passphrase.

use zxcvbn::{Score, zxcvbn};

/// Fewest characters of a new passphrase.
pub const MIN_PASSPHRASE: usize = 12;

/// More does not make the estimate better, only slower.
const LONGEST_JUDGED: usize = 72;

/// Whether a passphrase protects the data if the device is stolen. The thief
/// can try as many as they like then, starting with words, names, dates and
/// patterns. Asked only when choosing one, so existing ones keep working.
pub fn passphrase_is_strong(passphrase: &str, name: &str) -> bool {
    let judged: String = passphrase.chars().take(LONGEST_JUDGED).collect();
    passphrase.chars().count() >= MIN_PASSPHRASE
        && zxcvbn(&judged, &[name, "ghostline"]).score() >= Score::Three
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guessable_passphrases_are_refused() {
        for weak in [
            "",
            "Xk9#vQ2$p",
            "passwordpassword",
            "123456789012",
            "aaaaaaaaaaaaaaaaaaaa",
            "qwertyuiop[]",
            "Samantha Chan",
            "ghostlineghostline",
        ] {
            assert!(!passphrase_is_strong(weak, "Samantha Chan"), "{weak}");
        }
        for strong in [
            "maple tractor violin kettle",
            "我家的貓喜歡在窗台上看雨",
            "Xk9#vQ2$pLw7",
        ] {
            assert!(passphrase_is_strong(strong, "Samantha Chan"), "{strong}");
        }
        assert!(passphrase_is_strong(
            &"maple tractor violin ".repeat(500),
            ""
        ));
    }
}
