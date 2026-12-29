use super::*;

fn stream(sequence: &[u64]) -> Result<Vec<u8>, FrameError> {
    let mut bytes = Vec::new();
    for &seq in sequence {
        let mut frame = [0; BUFFER];
        let payload = vec![seq as u8; 100 + 700 * seq as usize];
        let length = frame::encode_frame(&mut frame, seq, &payload)?;
        bytes.extend_from_slice(&frame[..length]);
    }
    Ok(bytes)
}

fn receive(bytes: &[u8], piece: usize) -> Result<Tally, FrameError> {
    let mut inbox = Inbox::new();
    let mut tally = Tally::default();
    for part in bytes.chunks(piece) {
        inbox.accept(part, &mut tally)?;
    }
    Ok(tally)
}

#[test]
fn split_frames_are_reassembled() -> Result<(), FrameError> {
    let bytes = stream(&[0, 1, 2, 3])?;
    for piece in [1, 15, 16, 17, BUFFER] {
        let tally = receive(&bytes, piece)?;
        assert_eq!(tally.frames_verified, 4, "pieces of {piece}");
        assert_eq!(tally.bytes_verified, bytes.len() as u64);
    }
    Ok(())
}

#[test]
fn lost_repeated_and_reordered_frames_fail() -> Result<(), FrameError> {
    for sequence in [&[0, 2][..], &[0, 0], &[1, 0]] {
        let result = receive(&stream(sequence)?, 512);
        assert!(
            matches!(result, Err(FrameError::OutOfOrder { .. })),
            "{sequence:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn damage_anywhere_in_a_frame_fails() -> Result<(), FrameError> {
    let intact = stream(&[0])?;
    for index in 0..intact.len() {
        let mut bytes = intact.clone();
        bytes[index] ^= 0x80;
        let verified = receive(&bytes, BUFFER).map_or(0, |tally| tally.frames_verified);
        assert_eq!(verified, 0, "byte {index}");
    }
    Ok(())
}

#[test]
fn missing_traffic_is_named() {
    let tally = Tally {
        frames_verified: 1,
        zero_copy_releases: 1,
        receive_rearms: 1,
        file_writes: 1,
        file_reads_verified: 1,
        futex_handoffs: 1,
        ..Tally::default()
    };
    assert_eq!(tally.idle_kinds(), ["cancellations"]);
}
