#![allow(clippy::unwrap_used)]

use gl_proto::*;
use proptest::prelude::*;

fn envelope(content: Content) -> Envelope {
    Envelope {
        id: [7; 16],
        ts: 1_800_000_000,
        ttl: Some(60),
        group: None,
        content,
    }
}

fn media(filename: &str, size: u64) -> Content {
    Content::Media(MediaInfo {
        kind: MediaKind::File,
        filename: filename.into(),
        mime: "application/pdf".into(),
        size,
        sha256: [1; 32],
    })
}

fn frame(ciphertext: Vec<u8>) -> Frame {
    Frame {
        from: [1; 32],
        session: [2; 16],
        initial: Some(Initial {
            ephemeral: [3; 32],
            prekey_id: 300,
        }),
        header: RatchetHeader {
            dh: [4; 32],
            pn: 5,
            n: 6,
        },
        ciphertext,
    }
}

/// Pins the byte layout: a failure here means the wire format changed.
#[test]
fn text_envelope_layout_is_stable() {
    let bytes = envelope(Content::Text("hé".into())).encode().unwrap();
    let mut expected = vec![7; 16];
    expected.extend([0x80, 0xa4, 0xa7, 0xda, 0x06]); // ts varint
    expected.extend([1, 60]); // Some(ttl)
    expected.push(0); // no group
    expected.extend([0, 3, b'h', 0xc3, 0xa9]); // Text, length, UTF-8
    assert_eq!(bytes, expected);
}

#[test]
fn frame_rejects_other_versions_trailing_bytes_and_truncation() {
    let good = frame(vec![9; 40]).encode().unwrap();
    assert_eq!(Frame::decode(&good).unwrap(), frame(vec![9; 40]));

    let mut other = good.clone();
    other[0] = 2;
    assert_eq!(Frame::decode(&other), Err(CodecError::Version(2)));

    let mut long = good.clone();
    long.push(0);
    assert_eq!(Frame::decode(&long), Err(CodecError::Trailing));

    for len in 0..good.len() {
        assert!(Frame::decode(&good[..len]).is_err());
    }
}

#[test]
fn oversized_frames_are_rejected() {
    assert_eq!(
        frame(vec![0; MAX_FRAME_SIZE]).encode(),
        Err(CodecError::TooLarge)
    );
    assert_eq!(
        Frame::decode(&vec![WIRE_VERSION; MAX_FRAME_SIZE + 1]),
        Err(CodecError::TooLarge)
    );
}

#[test]
fn media_metadata_is_validated() {
    assert!(envelope(media("報告.pdf", 10)).encode().is_ok());
    for bad in [
        "",
        "..",
        "a/b",
        "..\\evil.exe",
        "C:x",
        "nul\0",
        "line\nbreak",
    ] {
        assert!(envelope(media(bad, 10)).encode().is_err(), "{bad:?}");
    }
    assert_eq!(
        envelope(media("a", MAX_ATTACHMENT_SIZE + 1)).encode(),
        Err(CodecError::TooLarge)
    );
}

#[test]
fn received_chunks_are_size_checked() {
    let chunk = |len| {
        envelope(Content::Chunk {
            parent: [0; 16],
            index: 0,
            data: vec![0; len],
        })
    };
    assert!(chunk(CHUNK_SIZE).encode().is_ok());
    // Encode without validation to imitate a misbehaving peer.
    for len in [0, CHUNK_SIZE + 1] {
        assert!(Envelope::decode(&to_bytes(&chunk(len)).unwrap()).is_err());
    }
}

#[test]
fn chunk_count() {
    let count = |size| match media("a", size) {
        Content::Media(info) => info.chunks(),
        _ => unreachable!(),
    };
    assert_eq!(count(0), 0);
    assert_eq!(count(1), 1);
    assert_eq!(count(CHUNK_SIZE as u64), 1);
    assert_eq!(count(CHUNK_SIZE as u64 + 1), 2);
}

proptest! {
    #[test]
    fn text_round_trips(id: [u8; 16], ts: u64, ttl: Option<u32>, group: Option<[u8; 16]>, text: String) {
        let e = Envelope { id, ts, ttl, group, content: Content::Text(text) };
        prop_assert_eq!(Envelope::decode(&e.encode().unwrap()).unwrap(), e);
    }

    #[test]
    fn garbage_never_panics(mut bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = Envelope::decode(&bytes);
        if let Some(first) = bytes.first_mut() { *first = WIRE_VERSION; }
        let _ = Frame::decode(&bytes);
        let _ = from_bytes::<Signed<RosterBody>>(&bytes);
    }
}
