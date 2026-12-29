use qual_harness::frame::{
    FRAME_HEADER, Frame, FrameError, SequenceOracle, crc32c, decode_frame, encode_frame,
};

fn bitwise_crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

#[test]
fn crc32c_matches_the_published_vectors() {
    // RFC 3720, appendix B.4, and the conventional check value.
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(&[0; 32]), 0x8A91_36AA);
    assert_eq!(crc32c(&[0xFF; 32]), 0x62A8_AB43);
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn crc32c_matches_the_bitwise_definition() {
    let bytes: Vec<u8> = (0..300_u32).map(|i| (i * 167 + 13) as u8).collect();
    for length in 0..bytes.len() {
        assert_eq!(
            crc32c(&bytes[..length]),
            bitwise_crc32c(&bytes[..length]),
            "{length}"
        );
    }
}

#[test]
fn frames_round_trip_from_a_stream() -> Result<(), FrameError> {
    let mut stream = [0; 64];
    let first = encode_frame(&mut stream, 0, b"payload")?;
    let second = encode_frame(&mut stream[first..], 1, b"")?;
    assert_eq!((first, second), (FRAME_HEADER + 7, FRAME_HEADER));

    let frame = decode_frame(&stream)?;
    let expected = Frame {
        seq: 0,
        payload: b"payload",
    };
    assert_eq!((frame, frame.encoded_len()), (expected, first));
    assert_eq!(decode_frame(&stream[first..])?.seq, 1);
    Ok(())
}

#[test]
fn every_flipped_bit_is_detected() -> Result<(), FrameError> {
    let mut bytes = [0; FRAME_HEADER + 9];
    encode_frame(&mut bytes, 42, b"nine-byte")?;
    for bit in 0..bytes.len() * 8 {
        bytes[bit / 8] ^= 1 << (bit % 8);
        assert!(decode_frame(&bytes).is_err(), "bit {bit}");
        bytes[bit / 8] ^= 1 << (bit % 8);
    }
    Ok(())
}

#[test]
fn truncation_reports_the_missing_length() -> Result<(), FrameError> {
    let mut bytes = [0; FRAME_HEADER + 4];
    encode_frame(&mut bytes, 1, b"four")?;
    for length in 0..bytes.len() {
        let needed = if length < FRAME_HEADER {
            FRAME_HEADER
        } else {
            bytes.len()
        };
        assert_eq!(
            decode_frame(&bytes[..length]),
            Err(FrameError::Incomplete { needed })
        );
    }
    assert_eq!(
        encode_frame(&mut bytes[..19], 1, b"four"),
        Err(FrameError::TooLarge)
    );
    Ok(())
}

#[test]
fn oracle_refuses_gaps_and_repeats() {
    let mut oracle = SequenceOracle::default();
    assert_eq!(oracle.accept(0), Ok(()));
    for received in [0, 2] {
        assert_eq!(
            oracle.accept(received),
            Err(FrameError::OutOfOrder {
                expected: 1,
                received
            })
        );
    }
    assert_eq!(oracle.accept(1), Ok(()));
    assert_eq!(oracle.accepted(), 2);
}
