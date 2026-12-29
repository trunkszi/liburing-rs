//! A preallocated file whose every block names itself.
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process,
};

/// Bytes of one direct read.
pub const BLOCK: usize = 4096;
/// A power of two, so that an odd stride visits every block.
const BLOCKS: u64 = 1 << 14;
const STRIDE: u64 = 0x9E37_79B9_7F4A_7C15;
const WORD: usize = size_of::<u64>();

/// The file is removed when this value is dropped. Descriptors opened before stay valid.
#[derive(Debug)]
pub struct BlockFile {
    path: PathBuf,
}

/// File offset that operation `op` reads. Consecutive operations read distant blocks.
pub const fn offset(op: u64) -> u64 {
    op.wrapping_mul(STRIDE) % BLOCKS * BLOCK as u64
}

/// Checks that `bytes` is the complete block that operation `op` had to read.
///
/// # Errors
///
/// Returns `InvalidData` for a short read or another block.
pub fn check(op: u64, bytes: &[u8]) -> io::Result<()> {
    let name = (offset(op) / BLOCK as u64).to_le_bytes();
    if bytes.len() == BLOCK && bytes.starts_with(&name) && bytes.ends_with(&name) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "operation {op} did not read block {}",
            offset(op) / BLOCK as u64
        ),
    ))
}

impl BlockFile {
    /// Writes the file to `directory` and flushes it to the device.
    ///
    /// # Errors
    ///
    /// Returns the file system error.
    pub fn create(directory: &Path) -> io::Result<Self> {
        let created = Self {
            path: directory.join(format!("paced-blocks-{}.bin", process::id())),
        };
        let mut file = io::BufWriter::with_capacity(1 << 20, File::create(&created.path)?);
        let mut block = [0_u8; BLOCK];
        for index in 0..BLOCKS {
            block[..WORD].copy_from_slice(&index.to_le_bytes());
            block[BLOCK - WORD..].copy_from_slice(&index.to_le_bytes());
            file.write_all(&block)?;
        }
        file.into_inner()
            .map_err(|error| error.into_error())?
            .sync_all()?;
        Ok(created)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BlockFile {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.path) {
            eprintln!("cannot remove {}: {error}", self.path.display());
        }
    }
}
