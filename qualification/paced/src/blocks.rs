//! A preallocated file whose every block names itself.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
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

/// Memory for one direct read.
#[repr(C, align(4096))]
pub(crate) struct AlignedBlock(pub(crate) [u8; BLOCK]);

/// Finds out with one plain aligned read whether the file system of `directory` allows direct I/O.
///
/// It uses none of the measured engines, so that their own invalid requests stay failures.
///
/// # Errors
///
/// Returns any error other than the refusal of direct I/O.
pub fn direct_io_supported(directory: &Path) -> io::Result<bool> {
    let path = directory.join(format!("paced-direct-{}.bin", process::id()));
    fs::write(&path, [0; BLOCK])?;
    let read = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)
        .and_then(|file| file.read_exact_at(&mut AlignedBlock([0; BLOCK]).0, 0));
    fs::remove_file(&path)?;
    match read {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(false),
        Err(error) => Err(error),
    }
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
