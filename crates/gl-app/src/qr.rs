//! QR codes for contact cards.

use std::{fs, path::Path};

use image::{ImageReader, Limits};
use qrcode::{Color, EcLevel, QrCode, types::QrError};
use serde::Serialize;

const PREFIX: &str = "GL1:";
const MAX_FILE: u64 = 30 * 1024 * 1024;

/// A QR code as rows of `1` (dark) and `0`.
#[derive(Debug, Serialize)]
pub struct Qr {
    size: usize,
    cells: String,
}

pub fn encode(text: &str) -> Result<Qr, QrError> {
    let code = QrCode::with_error_correction_level(text, EcLevel::L)?;
    let cell = |color| if color == Color::Dark { '1' } else { '0' };
    Ok(Qr {
        size: code.width(),
        cells: code.into_colors().into_iter().map(cell).collect(),
    })
}

/// Find a contact card in a text file or a picture of a QR code.
pub fn read_card(path: &Path) -> Option<String> {
    if fs::metadata(path).ok()?.len() > MAX_FILE {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        let start = text.find(PREFIX)?;
        return Some(text[start..].to_owned());
    }
    let mut reader = ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(12_000);
    limits.max_image_height = Some(12_000);
    reader.limits(limits);
    let picture = reader.decode().ok()?;
    // Large photos decode better at a moderate size.
    let sizes = [u32::MAX, 1600, 800];
    sizes.into_iter().find_map(|size| {
        let picture = if picture.width().max(picture.height()) > size {
            picture.thumbnail(size, size)
        } else {
            picture.clone()
        };
        let mut picture = rqrr::PreparedImage::prepare(picture.into_luma8());
        let codes = picture.detect_grids();
        let mut texts = codes.iter().filter_map(|code| Some(code.decode().ok()?.1));
        texts.find(|text| text.starts_with(PREFIX))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{GrayImage, Luma};

    #[test]
    fn cards_are_found_in_pictures_and_text() {
        let dir = tempfile::tempdir().unwrap();
        let card = format!("GL1:{}", "aB3_-x9Z".repeat(52));
        let qr = encode(&card).unwrap();
        let (scale, margin) = (5, 40);
        let side = qr.size as u32 * scale + 2 * margin;
        let picture = GrayImage::from_fn(side, side, |x, y| {
            let cell = |v: u32| Some((v.checked_sub(margin)? / scale) as usize);
            let dark = cell(x).zip(cell(y)).is_some_and(|(x, y)| {
                x < qr.size && y < qr.size && qr.cells.as_bytes()[y * qr.size + x] == b'1'
            });
            Luma([if dark { 20 } else { 235 }])
        });
        let path = dir.path().join("photo.png");
        picture.save(&path).unwrap();
        assert_eq!(read_card(&path), Some(card.clone()));

        let path = dir.path().join("card.txt");
        fs::write(&path, format!("My card: {card}")).unwrap();
        assert_eq!(read_card(&path), Some(card));
        fs::write(&path, "nothing here").unwrap();
        assert_eq!(read_card(&path), None);
        assert_eq!(read_card(&dir.path().join("missing")), None);
    }
}
