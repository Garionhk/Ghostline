//! Hides message length by padding to a fixed set of sizes.

use zeroize::Zeroizing;

use crate::CryptoError;

const BUCKETS: [usize; 4] = [256, 1024, 4096, 16384];
const BLOCK: usize = 16384;
const PREFIX: usize = 4;

fn padded_len(len: usize) -> usize {
    BUCKETS
        .into_iter()
        .find(|&bucket| len <= bucket)
        .unwrap_or_else(|| len.next_multiple_of(BLOCK))
}

/// Prefix with the length and zero-fill to the next bucket.
///
/// # Panics
/// If `data` is 4 GiB or larger.
pub fn pad(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let len = u32::try_from(data.len()).expect("message smaller than 4 GiB");
    let total = padded_len(PREFIX + data.len());
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    out.resize(total, 0);
    out
}

/// Inverse of [`pad`].
pub fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (prefix, rest) = padded
        .split_first_chunk::<PREFIX>()
        .ok_or(CryptoError::BadPadding)?;
    let len = u32::from_be_bytes(*prefix) as usize;
    if len > rest.len() || padded_len(PREFIX + len) != padded.len() {
        return Err(CryptoError::BadPadding);
    }
    let (data, zeros) = rest.split_at(len);
    if zeros.iter().any(|&b| b != 0) {
        return Err(CryptoError::BadPadding);
    }
    Ok(Zeroizing::new(data.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_snap_to_buckets() {
        for (len, padded) in [
            (0, 256),
            (252, 256),
            (253, 1024),
            (4092, 4096),
            (16380, 16384),
            (16381, 32768),
            (32764, 32768),
            (32765, 49152),
        ] {
            let data = vec![0xAA; len];
            let out = pad(&data);
            assert_eq!(out.len(), padded, "len {len}");
            assert_eq!(*unpad(&out).unwrap(), data);
        }
    }

    #[test]
    fn malformed_padding_is_rejected() {
        let mut dirty = pad(b"hi").to_vec();
        dirty[200] = 1;
        let mut too_long = pad(b"hi").to_vec();
        too_long[0] = 0xFF;
        for bad in [&[][..], &[0, 0, 0], &[0; 100], &dirty, &too_long] {
            assert_eq!(unpad(bad).unwrap_err(), CryptoError::BadPadding);
        }
    }
}
