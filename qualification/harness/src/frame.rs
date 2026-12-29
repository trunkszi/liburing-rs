//! Self-checking stream frames: sequence number, length and CRC32C ahead of the payload.
use std::{error::Error, fmt};

/// Bytes ahead of each payload: `seq: u64`, `len: u32`, `crc32c: u32`, all little-endian.
pub const FRAME_HEADER: usize = 16;

const CHECKED_PREFIX: usize = 12;
const POLYNOMIAL: u32 = 0x82F6_3B78;

const TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0; 256]; 8];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (POLYNOMIAL * (crc & 1));
            bit += 1;
        }
        tables[0][byte] = crc;
        byte += 1;
    }
    let mut slice = 1;
    while slice < 8 {
        let mut byte = 0;
        while byte < 256 {
            let previous = tables[slice - 1][byte];
            tables[slice][byte] = (previous >> 8) ^ tables[0][(previous & 0xFF) as usize];
            byte += 1;
        }
        slice += 1;
    }
    tables
};

fn update(mut crc: u32, bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<8>();
    for word in words {
        let mixed = (u64::from_le_bytes(*word) ^ u64::from(crc)).to_le_bytes();
        crc = 0;
        for (table, byte) in TABLES.iter().rev().zip(mixed) {
            crc ^= table[usize::from(byte)];
        }
    }
    for &byte in tail {
        crc = (crc >> 8) ^ TABLES[0][usize::from(crc as u8 ^ byte)];
    }
    crc
}

/// CRC-32C (Castagnoli), the checksum of iSCSI and ext4. It differs from the IEEE CRC-32.
pub fn crc32c(bytes: &[u8]) -> u32 {
    !update(!0, bytes)
}

fn checksum(prefix: &[u8], payload: &[u8]) -> u32 {
    !update(update(!0, prefix), payload)
}

/// Why a frame or its position in the stream was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The buffer ends before the frame does; `needed` is the length known so far.
    Incomplete { needed: usize },
    /// The destination cannot hold the frame, or the payload exceeds the length field.
    TooLarge,
    /// The checksum does not match the header and payload.
    Corrupt,
    /// A frame was lost, repeated or reordered.
    OutOfOrder { expected: u64, received: u64 },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed } => write!(f, "incomplete frame: {needed} bytes needed"),
            Self::TooLarge => f.write_str("frame exceeds its buffer or the length field"),
            Self::Corrupt => f.write_str("frame checksum mismatch"),
            Self::OutOfOrder { expected, received } => {
                write!(f, "expected frame {expected}, received {received}")
            }
        }
    }
}

impl Error for FrameError {}

/// A verified frame borrowed from the receive buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub seq: u64,
    pub payload: &'a [u8],
}

impl Frame<'_> {
    /// Bytes the frame occupied in the stream.
    pub fn encoded_len(&self) -> usize {
        FRAME_HEADER + self.payload.len()
    }
}

/// Writes one frame to the start of `out` and returns its length.
///
/// # Errors
///
/// Returns [`FrameError::TooLarge`] when `out` or the 32-bit length cannot hold the payload.
pub fn encode_frame(out: &mut [u8], seq: u64, payload: &[u8]) -> Result<usize, FrameError> {
    let length = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge)?;
    let total = FRAME_HEADER + payload.len();
    let frame = out.get_mut(..total).ok_or(FrameError::TooLarge)?;
    let (header, body) = frame.split_at_mut(FRAME_HEADER);
    header[..8].copy_from_slice(&seq.to_le_bytes());
    header[8..CHECKED_PREFIX].copy_from_slice(&length.to_le_bytes());
    let crc = checksum(&header[..CHECKED_PREFIX], payload);
    header[CHECKED_PREFIX..].copy_from_slice(&crc.to_le_bytes());
    body.copy_from_slice(payload);
    Ok(total)
}

/// Reads the frame at the start of `bytes`; later bytes may belong to the next frame.
///
/// # Errors
///
/// Returns [`FrameError::Incomplete`] until the whole frame has arrived, and
/// [`FrameError::Corrupt`] when its checksum fails. A corrupted length can also look incomplete, so
/// treat an incomplete frame at the end of a stream as corruption.
pub fn decode_frame(bytes: &[u8]) -> Result<Frame<'_>, FrameError> {
    let incomplete = FrameError::Incomplete {
        needed: FRAME_HEADER,
    };
    let (seq, rest) = bytes.split_first_chunk::<8>().ok_or(incomplete)?;
    let (length, rest) = rest.split_first_chunk::<4>().ok_or(incomplete)?;
    let (crc, rest) = rest.split_first_chunk::<4>().ok_or(incomplete)?;
    let length = u32::from_le_bytes(*length) as usize;
    let payload = rest.get(..length).ok_or(FrameError::Incomplete {
        needed: FRAME_HEADER + length,
    })?;
    if checksum(&bytes[..CHECKED_PREFIX], payload) != u32::from_le_bytes(*crc) {
        return Err(FrameError::Corrupt);
    }
    Ok(Frame {
        seq: u64::from_le_bytes(*seq),
        payload,
    })
}

/// Checks that frames arrive exactly once and in order, starting at sequence zero.
#[derive(Debug, Default)]
pub struct SequenceOracle {
    expected: u64,
}

impl SequenceOracle {
    /// Accepts the next frame of the stream.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::OutOfOrder`] for any other sequence number and keeps its position.
    pub fn accept(&mut self, seq: u64) -> Result<(), FrameError> {
        if seq != self.expected {
            return Err(FrameError::OutOfOrder {
                expected: self.expected,
                received: seq,
            });
        }
        self.expected += 1;
        Ok(())
    }

    /// Number of frames accepted so far.
    pub fn accepted(&self) -> u64 {
        self.expected
    }
}
