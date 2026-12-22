//! Removes what photos and videos say about their origin before they are sent:
//! the place, the time, the camera, comments and embedded previews.
//!
//! The picture itself is never decoded or changed. Nothing here trusts the
//! content: a file that is not understood completely is reported as such.

use std::{ops::Range, path::Path};

/// A file ready to be sent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Cleaned {
    pub(crate) bytes: Vec<u8>,
    /// It is of a kind that can carry hidden details, and we could not remove
    /// all of them.
    pub(crate) may_reveal: bool,
}

/// Kinds of files that often name their author, the device or a place, and that
/// we cannot clean.
const TELLING: &[&str] = &[
    "arw", "avi", "avif", "cr2", "cr3", "dng", "doc", "docm", "docx", "heic", "heif", "jxl", "mkv",
    "mts", "nef", "odp", "ods", "odt", "orf", "pages", "pdf", "ppt", "pptm", "pptx", "psd", "raf",
    "rtf", "rw2", "tif", "tiff", "webm", "wmv", "xls", "xlsm", "xlsx",
];

pub(crate) fn clean(mut bytes: Vec<u8>, name: &Path) -> Cleaned {
    let cleaned = if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        jpeg(&bytes)
    } else if bytes.starts_with(PNG) {
        png(&bytes)
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        webp(&bytes)
    } else if bytes.starts_with(b"GIF8") {
        gif(&bytes)
    } else if bytes.get(4..8) == Some(b"ftyp") {
        let complete = iso_media(&mut bytes);
        return Cleaned {
            bytes,
            may_reveal: complete != Some(true),
        };
    } else {
        let extension = name.extension().and_then(|e| e.to_str()).unwrap_or("");
        let extension = extension.to_ascii_lowercase();
        let mime = mime_guess::from_path(name).first_or_octet_stream();
        // A bitmap has no place for such details.
        let picture = matches!(mime.type_().as_str(), "image" | "video") && extension != "bmp";
        return Cleaned {
            bytes,
            may_reveal: picture || TELLING.contains(&extension.as_str()),
        };
    };
    match cleaned {
        Some(bytes) => Cleaned {
            bytes,
            may_reveal: false,
        },
        None => Cleaned {
            bytes,
            may_reveal: true,
        },
    }
}

fn number(bytes: &[u8], at: usize, len: usize) -> Option<u64> {
    let bytes = bytes.get(at..at.checked_add(len)?)?;
    Some(bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
}

fn size(bytes: &[u8], at: usize, len: usize) -> Option<usize> {
    usize::try_from(number(bytes, at, len)?).ok()
}

// ---- which way is up ----

/// How a picture has to be turned, from its Exif block. That is the one detail
/// worth keeping: without it many photos would lie on their side.
fn orientation(tiff: &[u8]) -> Option<u8> {
    let little = match tiff.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let read = |at: usize, len: usize| {
        let mut bytes = tiff.get(at..at.checked_add(len)?)?.to_vec();
        if little {
            bytes.reverse();
        }
        size(&bytes, 0, len)
    };
    let start = read(4, 4)?;
    let entries = read(start, 2)?;
    for i in 0..entries {
        let at = start.checked_add(2 + 12 * i)?;
        if read(at, 2)? == 0x0112 {
            let value = u8::try_from(read(at + 8, 2)?).ok()?;
            return Some(value).filter(|value| (2..=8).contains(value));
        }
    }
    None
}

/// An Exif block that says nothing but this.
fn only_orientation(value: u8) -> Vec<u8> {
    let mut tiff = b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0".to_vec();
    tiff.extend([value, 0, 0, 0, 0, 0, 0]);
    tiff
}

// ---- pictures ----

fn jpeg(bytes: &[u8]) -> Option<Vec<u8>> {
    let (mut head, mut rest) = (vec![0xFF, 0xD8], Vec::new());
    let mut turned = None;
    let mut at = 2;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        while *bytes.get(at + 1)? == 0xFF {
            at += 1;
        }
        let marker = bytes[at + 1];
        at += 2;
        match marker {
            0x00 | 0xD8 => return None,
            // The end. Some phones append more pictures, with their own details.
            0xD9 => break,
            0x01 | 0xD0..=0xD7 => {
                rest.extend([0xFF, marker]);
                continue;
            }
            _ => {}
        }
        let len = size(bytes, at, 2).filter(|len| *len >= 2)?;
        let segment = bytes.get(at..at + len)?;
        let body = &segment[2..];
        at += len;
        match marker {
            0xE0 => {
                // Without the preview it may contain.
                if body.starts_with(b"JFIF\0") && body.len() >= 14 {
                    head.extend([0xFF, 0xE0, 0, 16]);
                    head.extend(&body[..12]);
                    head.extend([0, 0]);
                }
                continue;
            }
            0xE1 => {
                if let Some(tiff) = body.strip_prefix(b"Exif\0\0") {
                    turned = turned.or(orientation(tiff));
                }
                continue;
            }
            // Colours would change without these two.
            0xE2 if body.starts_with(b"ICC_PROFILE\0") => {}
            0xEE if body.starts_with(b"Adobe") => {}
            0xE2..=0xEF | 0xFE => continue,
            _ => {}
        }
        rest.extend([0xFF, marker]);
        rest.extend(segment);
        if marker == 0xDA {
            let start = at;
            loop {
                match (bytes.get(at), bytes.get(at + 1)) {
                    (Some(0xFF), Some(0x00 | 0xD0..=0xD7)) => at += 2,
                    (Some(0xFF), Some(_)) => break,
                    (Some(_), _) => at += 1,
                    (None, _) => return None,
                }
            }
            rest.extend(&bytes[start..at]);
        }
    }
    if let Some(value) = turned {
        let tiff = only_orientation(value);
        head.extend([0xFF, 0xE1, 0, u8::try_from(tiff.len() + 8).ok()?]);
        head.extend(b"Exif\0\0");
        head.extend(tiff);
    }
    head.extend(rest);
    head.extend([0xFF, 0xD9]);
    Some(head)
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn png(bytes: &[u8]) -> Option<Vec<u8>> {
    /// Needed to show the picture correctly.
    const KEEP: [&[u8]; 16] = [
        b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT", b"bKGD", b"pHYs", b"hIST", b"sPLT",
        b"cICP", b"mDCV", b"cLLI", b"acTL", b"fcTL", b"fdAT",
    ];
    let mut out = PNG.to_vec();
    let mut at = PNG.len();
    loop {
        let len = size(bytes, at, 4)?;
        let chunk = bytes.get(at..at.checked_add(len)?.checked_add(12)?)?;
        at += chunk.len();
        let kind = &chunk[4..8];
        if kind[0].is_ascii_uppercase() || KEEP.contains(&kind) {
            out.extend(chunk);
        }
        if kind == b"IEND" {
            return Some(out);
        }
    }
}

fn webp(bytes: &[u8]) -> Option<Vec<u8>> {
    const KEEP: [&[u8]; 7] = [
        b"VP8 ", b"VP8L", b"VP8X", b"ANIM", b"ANMF", b"ALPH", b"ICCP",
    ];
    const HAS_EXIF: u8 = 0x08;
    const HAS_XMP: u8 = 0x04;
    let little = |at: usize| -> Option<usize> {
        let bytes: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(bytes)).ok()
    };
    let end = little(4)?.checked_add(8)?.min(bytes.len());
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    let (mut flags, mut turned) = (None, None);
    let mut at = 12;
    while at < end {
        let kind = bytes.get(at..at + 4)?;
        let len = little(at + 4)?;
        let body = bytes.get(at + 8..at.checked_add(8)?.checked_add(len)?)?;
        if KEEP.contains(&kind) {
            if kind == b"VP8X" {
                flags = Some(out.len() + 8);
            }
            out.extend(&bytes[at..at + 8]);
            out.extend(body);
            if len % 2 == 1 {
                out.push(0);
            }
        } else if kind == b"EXIF" {
            turned = orientation(body.strip_prefix(b"Exif\0\0").unwrap_or(body));
        }
        at += 8 + len + len % 2;
    }
    if let Some(flags) = flags {
        let flags = out.get_mut(flags)?;
        *flags &= !(HAS_EXIF | HAS_XMP);
        if let Some(value) = turned {
            *flags |= HAS_EXIF;
            let tiff = only_orientation(value);
            out.extend(b"EXIF");
            out.extend(u32::try_from(tiff.len()).ok()?.to_le_bytes());
            out.extend(tiff);
        }
    }
    let len = u32::try_from(out.len() - 8).ok()?;
    out[4..8].copy_from_slice(&len.to_le_bytes());
    Some(out)
}

fn gif(bytes: &[u8]) -> Option<Vec<u8>> {
    /// Where a run of sub-blocks starting at `at` ends.
    fn skip(bytes: &[u8], mut at: usize) -> Option<usize> {
        loop {
            let len = usize::from(*bytes.get(at)?);
            at += 1 + len;
            if len == 0 {
                return Some(at);
            }
        }
    }
    let table = |flags: u8| match flags & 0x80 {
        0 => 0,
        _ => 3 << ((flags & 7) + 1),
    };
    let mut at = 13 + table(*bytes.get(10)?);
    let mut out = bytes.get(..at)?.to_vec();
    loop {
        let start = at;
        let keep = match *bytes.get(at)? {
            0x3B => {
                out.push(0x3B);
                return Some(out);
            }
            0x21 => {
                let label = *bytes.get(at + 1)?;
                at = skip(bytes, at + 2)?;
                match label {
                    0xF9 | 0x01 => true,
                    // How often to repeat an animation.
                    0xFF => matches!(
                        bytes.get(start + 3..start + 14),
                        Some(b"NETSCAPE2.0" | b"ANIMEXTS1.0")
                    ),
                    _ => false,
                }
            }
            0x2C => {
                at = skip(bytes, at + 11 + table(*bytes.get(at + 9)?))?;
                true
            }
            _ => return None,
        };
        if keep {
            out.extend(bytes.get(start..at)?);
        }
    }
}

// ---- MP4, QuickTime, HEIC, AVIF ----

/// Overwrites the details in place, because other parts of the file refer to
/// positions in it. Returns whether nothing telling is left, or `None` if the
/// file is not understood.
fn iso_media(bytes: &mut [u8]) -> Option<bool> {
    const PHOTO: [&[u8]; 8] = [
        b"heic", b"heix", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis",
    ];
    let all = boxes(bytes, 0..bytes.len())?;
    let brands = &bytes[all.first()?.body.clone()];
    let mut brands = brands.chunks(4).enumerate().filter(|(i, _)| *i != 1);
    if brands.clone().any(|(_, brand)| brand == b"crx ") {
        return None; // a raw photo
    }
    let photo = brands.any(|(_, brand)| PHOTO.contains(&brand));
    let mut complete = true;
    let mut found = false;
    for part in all {
        match &part.kind {
            b"meta" if photo => {
                clean_items(bytes, &part)?;
                found = true;
            }
            b"meta" | b"udta" | b"uuid" => blank(bytes, &part),
            b"moov" => {
                complete &= clean_movie(bytes, &part)?;
                found = true;
            }
            _ => {}
        }
    }
    found.then_some(complete)
}

#[derive(Debug, Clone)]
struct Part {
    kind: [u8; 4],
    /// Where its name is.
    name: usize,
    body: Range<usize>,
}

/// The boxes within a part of the file.
fn boxes(bytes: &[u8], range: Range<usize>) -> Option<Vec<Part>> {
    let mut parts = Vec::new();
    let mut at = range.start;
    // Some programs end a list with a few zeros.
    while at + 8 <= range.end {
        let (len, header) = match size(bytes, at, 4)? {
            0 => (range.end - at, 8),
            1 => (size(bytes, at + 8, 8)?, 16),
            len => (len, 8),
        };
        let end = at.checked_add(len).filter(|end| *end <= range.end)?;
        if len < header {
            return None;
        }
        parts.push(Part {
            kind: bytes.get(at + 4..at + 8)?.try_into().ok()?,
            name: at + 4,
            body: at + header..end,
        });
        at = end;
    }
    Some(parts)
}

fn blank(bytes: &mut [u8], part: &Part) {
    bytes[part.name..part.name + 4].copy_from_slice(b"free");
    bytes[part.body.clone()].fill(0);
}

/// Returns whether nothing telling is left.
fn clean_movie(bytes: &mut [u8], movie: &Part) -> Option<bool> {
    let mut complete = true;
    for part in boxes(bytes, movie.body.clone())? {
        match &part.kind {
            b"udta" | b"meta" | b"uuid" => blank(bytes, &part),
            b"trak" | b"mdia" => complete &= clean_movie(bytes, &part)?,
            // When it was recorded.
            b"mvhd" | b"tkhd" | b"mdhd" => {
                let len = match bytes.get(part.body.start)? {
                    0 => 8,
                    _ => 16,
                };
                let start = part.body.start + 4;
                if start + len > part.body.end {
                    return None;
                }
                bytes[start..start + len].fill(0);
            }
            // A track of details recorded along with the video, for example
            // where the camera was at each moment.
            b"hdlr"
                if number(bytes, part.body.start + 8, 4)?
                    == u64::from(u32::from_be_bytes(*b"meta")) =>
            {
                complete = false;
            }
            _ => {}
        }
    }
    Some(complete)
}

/// HEIC and AVIF photos keep such details as separate items.
fn clean_items(bytes: &mut [u8], meta: &Part) -> Option<()> {
    let parts = boxes(bytes, meta.body.start + 4..meta.body.end)?;
    let find = |kind: &[u8; 4]| parts.iter().find(|p| p.kind == *kind);
    let mut telling = Vec::new();
    if let Some(list) = find(b"iinf") {
        let count = if bytes.get(list.body.start)? == &0 {
            2
        } else {
            4
        };
        for item in boxes(bytes, list.body.start + 4 + count..list.body.end)? {
            let at = item.body.start;
            let id_len = match bytes.get(at)? {
                2 => 2,
                3 => 4,
                _ => return None,
            };
            let kind = bytes.get(at + 6 + id_len..at + 10 + id_len)?;
            if matches!(kind, b"Exif" | b"mime" | b"uri ") {
                telling.push((number(bytes, at + 4, id_len)?, kind == b"Exif"));
            }
        }
    }
    if telling.is_empty() {
        return Some(());
    }
    let places = find(b"iloc")?;
    let inline = find(b"idat").map(|p| p.body.clone());
    let version = *bytes.get(places.body.start)?;
    if version > 2 {
        return None;
    }
    let mut at = places.body.start + 4;
    let mut next = |bytes: &[u8], len: usize| {
        let value = size(&bytes[..places.body.end], at, len);
        at += len;
        value
    };
    let sizes = next(bytes, 2)?;
    let (offset_len, length_len) = (sizes >> 12, sizes >> 8 & 15);
    let (base_len, index_len) = (sizes >> 4 & 15, if version == 0 { 0 } else { sizes & 15 });
    let id_len = if version == 2 { 4 } else { 2 };
    let mut found = 0;
    for _ in 0..next(bytes, id_len)? {
        let id = next(bytes, id_len)? as u64;
        let method = if version == 0 {
            0
        } else {
            next(bytes, 2)? & 15
        };
        next(bytes, 2)?;
        let base = next(bytes, base_len)?;
        let extents = next(bytes, 2)?;
        let item = telling.iter().find(|(telling, _)| *telling == id);
        for i in 0..extents {
            next(bytes, index_len)?;
            let offset = next(bytes, offset_len)?;
            let len = next(bytes, length_len)?;
            let Some((_, exif)) = item else { continue };
            let limit = match method {
                0 => 0..bytes.len(),
                1 => inline.clone()?,
                _ => return None,
            };
            let start = limit.start.checked_add(base)?.checked_add(offset)?;
            let end = match len {
                0 => limit.end,
                len => start.checked_add(len)?,
            };
            let content = bytes.get_mut(start..end).filter(|_| end <= limit.end)?;
            content.fill(0);
            // Leave an empty but valid block. The rotation is stored elsewhere.
            const EMPTY: &[u8] = b"\0\0\0\0MM\0*\0\0\0\x08\0\0\0\0\0\0";
            if *exif && i == 0 && content.len() >= EMPTY.len() {
                content[..EMPTY.len()].copy_from_slice(EMPTY);
            }
        }
        found += usize::from(item.is_some());
    }
    (found == telling.len()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"GPS 22.2819N 114.1589E";

    fn contains(bytes: &[u8], what: &[u8]) -> bool {
        bytes.windows(what.len()).any(|w| w == what)
    }

    fn check(bytes: &[u8], name: &str) -> Vec<u8> {
        assert!(contains(bytes, SECRET));
        let cleaned = clean(bytes.to_vec(), Path::new(name));
        assert!(!cleaned.may_reveal, "{name}");
        assert!(!contains(&cleaned.bytes, SECRET), "{name}");
        // Cleaning again changes nothing.
        assert_eq!(
            clean(cleaned.bytes.clone(), Path::new(name)).bytes,
            cleaned.bytes
        );
        // Whatever is cut off or damaged, nothing must panic.
        for end in 0..bytes.len() {
            clean(bytes[..end].to_vec(), Path::new(name));
            let mut damaged = bytes.to_vec();
            damaged[end] ^= 0xFF;
            clean(damaged, Path::new(name));
        }
        cleaned.bytes
    }

    /// Exif with a rotation and something private, little-endian.
    fn exif() -> Vec<u8> {
        let mut tiff = b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0".to_vec();
        tiff.extend(SECRET);
        tiff
    }

    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(body.len() + 2).unwrap().to_be_bytes();
        [&[0xFF, marker][..], &len, body].concat()
    }

    #[test]
    fn jpeg_photos_keep_only_picture_and_rotation() {
        let scan = [
            &segment(0xDA, &[1, 1, 0, 0, 63, 0])[..],
            &[5, 0xFF, 0, 6, 0xFF, 0xD0, 7],
        ]
        .concat();
        let photo = [
            &[0xFF, 0xD8][..],
            &segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"),
            &segment(0xE1, &[b"Exif\0\0", &exif()[..]].concat()),
            &segment(0xE1, &[b"http://ns.adobe.com/xap/1.0/\0", SECRET].concat()),
            &segment(0xE2, b"ICC_PROFILE\0colours"),
            &segment(0xED, SECRET),
            &segment(0xFE, SECRET),
            &segment(0xDB, &[9; 65]),
            &scan,
            &segment(0xC4, &[8; 20]),
            &scan,
            &[0xFF, 0xD9],
            SECRET,
        ]
        .concat();
        let cleaned = check(&photo, "photo.jpg");
        for kept in [&b"colours"[..], &[9; 65], &[8; 20], &scan] {
            assert!(contains(&cleaned, kept));
        }
        let at = cleaned.windows(6).position(|w| w == b"Exif\0\0").unwrap();
        assert_eq!(orientation(&cleaned[at + 6..]), Some(6));
        assert!(cleaned.ends_with(&[7, 0xFF, 0xD9]));
    }

    #[test]
    fn png_webp_and_gif_lose_their_comments() {
        let chunk = |kind: &[u8], body: &[u8]| {
            let len = u32::try_from(body.len()).unwrap().to_be_bytes();
            [&len[..], kind, body, &[1, 2, 3, 4]].concat()
        };
        let png = [
            PNG,
            &chunk(b"IHDR", &[1; 13]),
            &chunk(b"gAMA", &[2; 4]),
            &chunk(b"tEXt", SECRET),
            &chunk(b"eXIf", &exif()),
            &chunk(b"IDAT", b"pixels"),
            &chunk(b"IEND", b""),
            SECRET,
        ]
        .concat();
        let cleaned = check(&png, "a.png");
        assert!(contains(&cleaned, b"pixels") && contains(&cleaned, b"gAMA"));

        let chunk = |kind: &[u8], body: &[u8]| {
            let len = u32::try_from(body.len()).unwrap().to_le_bytes();
            let pad = vec![0; body.len() % 2];
            [kind, &len[..], body, &pad].concat()
        };
        let chunks = [
            chunk(b"VP8X", &[0x0C, 0, 0, 0, 1, 0, 0, 1, 0, 0]),
            chunk(b"VP8 ", b"pixel"),
            chunk(b"EXIF", &exif()),
            chunk(b"XMP ", SECRET),
        ]
        .concat();
        let len = u32::try_from(chunks.len() + 4).unwrap().to_le_bytes();
        let webp = [&b"RIFF"[..], &len, b"WEBP", &chunks].concat();
        let cleaned = check(&webp, "a.webp");
        assert_eq!(cleaned[20], 0x08); // Exif, but no XMP
        assert!(contains(&cleaned, b"pixel") && contains(&cleaned, &only_orientation(6)));

        let gif = [
            &b"GIF89a\x01\0\x01\0\x80\0\0"[..],
            &[1; 6],
            b"\x21\xFE\x16",
            SECRET,
            b"\0\x21\xFF\x0BNETSCAPE2.0\x03\x01\0\0\0",
            b"\x21\xFF\x0BXMP DataXMP\x16",
            SECRET,
            b"\0\x2C\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3B",
        ]
        .concat();
        let cleaned = check(&gif, "a.gif");
        assert!(
            contains(&cleaned, b"NETSCAPE2.0") && contains(&cleaned, &[2, 2, 0x44, 1, 0, 0x3B])
        );
    }

    fn part(kind: &[u8], body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len() + 8).unwrap().to_be_bytes();
        [&len[..], kind, body].concat()
    }

    fn movie(handler: &[u8]) -> Vec<u8> {
        let track = [
            part(b"tkhd", &[7; 40]),
            part(
                b"mdia",
                &part(b"hdlr", &[&[0; 8][..], handler, &[0; 13]].concat()),
            ),
            part(b"udta", SECRET),
        ]
        .concat();
        let moov = [
            part(b"mvhd", &[&[0; 4][..], &[7; 96]].concat()),
            part(b"trak", &track),
            part(b"udta", &part(b"\xA9xyz", SECRET)),
            part(b"meta", SECRET),
        ]
        .concat();
        [
            part(b"ftyp", b"qt  \0\0\0\0qt  "),
            part(b"mdat", b"frames"),
            part(b"moov", &moov),
        ]
        .concat()
    }

    #[test]
    fn videos_lose_place_and_time_but_nothing_moves() {
        let video = movie(b"vide");
        let cleaned = check(&video, "a.mov");
        assert_eq!(cleaned.len(), video.len());
        assert!(contains(&cleaned, b"frames"));
        let mvhd = cleaned.windows(4).position(|w| w == b"mvhd").unwrap();
        assert_eq!(
            cleaned[mvhd + 4..mvhd + 18],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7]
        );
        // Places recorded along with the video are not removed, so say so.
        assert!(clean(movie(b"meta"), Path::new("a.mov")).may_reveal);
    }

    #[test]
    fn heic_photos_are_cleaned_in_place() {
        let entry = |id: u8, kind: &[u8]| {
            part(
                b"infe",
                &[&[2, 0, 0, 0, 0, id, 0, 0][..], kind, b"\0"].concat(),
            )
        };
        let private = [&[0; 4][..], &exif()].concat();
        let ftyp = part(b"ftyp", b"heic\0\0\0\0mif1heic");
        // The positions are known only once the size of everything before is.
        let build = |base: usize| {
            let place = |id: u8, offset: usize, len: usize| {
                let (offset, len) = (offset as u32, len as u32);
                [
                    &[0, id, 0, 0, 0, 1][..],
                    &offset.to_be_bytes(),
                    &len.to_be_bytes(),
                ]
                .concat()
            };
            let iinf = [
                &[0, 0, 0, 0, 0, 3][..],
                &entry(1, b"hvc1"),
                &entry(2, b"Exif"),
                &entry(3, b"mime"),
            ]
            .concat();
            let iloc = [
                &[0, 0, 0, 0, 0x44, 0, 0, 3][..],
                &place(1, base, 6),
                &place(2, base + 6, private.len()),
                &place(3, base + 6 + private.len(), SECRET.len()),
            ]
            .concat();
            let meta = [&[0; 4][..], &part(b"iinf", &iinf), &part(b"iloc", &iloc)].concat();
            [ftyp.clone(), part(b"meta", &meta)].concat()
        };
        let base = build(0).len() + 8;
        let mdat = [b"pixels", &private[..], SECRET].concat();
        let photo = [build(base), part(b"mdat", &mdat)].concat();
        let cleaned = check(&photo, "IMG_0001.HEIC");
        assert_eq!(cleaned.len(), photo.len());
        assert!(contains(&cleaned, b"pixels"));
    }

    #[test]
    fn what_cannot_be_cleaned_is_reported() {
        let reveals = |bytes: &[u8], name: &str| {
            let cleaned = clean(bytes.to_vec(), Path::new(name));
            assert_eq!(cleaned.bytes, bytes);
            cleaned.may_reveal
        };
        for name in ["a.pdf", "a.DOCX", "a.tiff", "a.jpg", "a.mkv", "a.heic"] {
            assert!(reveals(b"something", name), "{name}");
        }
        for name in ["a.txt", "a.zip", "a.bmp", "a", "a.mp3"] {
            assert!(!reveals(b"something", name), "{name}");
        }
    }
}
