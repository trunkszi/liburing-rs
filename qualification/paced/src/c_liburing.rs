//! Safe owners around the C `liburing` driver in `csrc/liburing_c_driver.c`.
use std::{
    ffi::{c_int, c_uchar, c_uint, c_void},
    fs::{File, OpenOptions},
    io,
    net::TcpStream,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    ptr::{self, NonNull},
    slice,
};

use liburing::futex2::FutexWord;

use crate::{
    DEPTH, blocks,
    handoff::Signal,
    pace::Engine,
    rust_liburing::{RECEIVE_BUFFERS, RECEIVE_LENGTH, SEND_BUFFERS, SEND_LENGTH},
    stream::StreamEngine,
};

const RING_ENTRIES: c_uint = 2 * DEPTH as c_uint;
/// `REAP_BATCH` of the driver.
const REAP_BATCH: usize = 64;

/// How the ring of the C driver still differs from the one of the Rust runtime.
pub const UNMATCHED_CONFIGURATION: &str =
    "no IORING_SETUP_NO_SQARRAY, because liburing 2.5 always writes the submission index array";

/// How the kernel learns of submissions and finds completions.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub enum Mode {
    EventDriven,
    SqPoll,
    IoPoll,
}

#[repr(C)]
struct RawRing {
    opaque: [u8; 0],
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct RawCompletion {
    op: u64,
    result: i32,
}

type Received = unsafe extern "C" fn(*mut c_void, *const c_uchar, usize);

unsafe extern "C" {
    fn qual_c_open(entries: c_uint, mode: c_int, sq_cpu: c_uint, out: *mut *mut RawRing) -> c_int;
    fn qual_c_close(ring: *mut RawRing);
    fn qual_c_register_buffers(ring: *mut RawRing, count: c_uint, length: c_uint) -> c_int;
    fn qual_c_nop(ring: *mut RawRing, op: u64) -> c_int;
    fn qual_c_read_fixed(ring: *mut RawRing, fd: c_int, index: c_uint, offset: u64) -> c_int;
    fn qual_c_buffer(ring: *const RawRing, index: c_uint) -> *const c_uchar;
    fn qual_c_reap(ring: *mut RawRing, out: *mut RawCompletion) -> c_int;
    fn qual_c_stream_open(
        ring: *mut RawRing,
        fd: c_int,
        group_entries: c_uint,
        received_length: c_uint,
        sends: c_uint,
        send_length: c_uint,
    ) -> c_int;
    fn qual_c_stream_transmit(ring: *mut RawRing, bytes: *const c_uchar, length: usize) -> c_int;
    fn qual_c_stream_drive(ring: *mut RawRing, received: Received, context: *mut c_void) -> c_int;
    fn qual_c_futex_turn(ring: *mut RawRing, wake: *mut u32, wait: *mut u32, seen: u32) -> c_int;
}

fn checked(result: c_int) -> io::Result<usize> {
    usize::try_from(result).map_err(|_| io::Error::from_raw_os_error(-result))
}

struct Ring(NonNull<RawRing>);

impl Ring {
    fn open(mode: Mode, sq_cpu: usize) -> io::Result<Self> {
        let mut ring = ptr::null_mut();
        // SAFETY: The driver stores a live ring in `ring` exactly when it returns zero.
        checked(unsafe { qual_c_open(RING_ENTRIES, mode as c_int, sq_cpu as c_uint, &mut ring) })?;
        NonNull::new(ring)
            .map(Self)
            .ok_or_else(|| io::Error::other("the C driver returned no ring"))
    }

    fn reap(&mut self, mut completed: impl FnMut(u64, i32) -> io::Result<()>) -> io::Result<()> {
        let mut completions = [RawCompletion::default(); REAP_BATCH];
        // SAFETY: The ring is live, and the array holds the driver's largest batch.
        let count = checked(unsafe { qual_c_reap(self.0.as_ptr(), completions.as_mut_ptr()) })?;
        completions[..count]
            .iter()
            .try_for_each(|completion| completed(completion.op, completion.result))
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: The ring is live and this is its only owner.
        unsafe { qual_c_close(self.0.as_ptr()) };
    }
}

/// NOPs through the submission and completion queues.
pub struct Nops {
    ring: Ring,
    in_flight: usize,
}

impl Nops {
    /// # Errors
    ///
    /// Returns the ring setup error.
    pub fn new(mode: Mode, sq_cpu: usize) -> io::Result<Self> {
        Ok(Self {
            ring: Ring::open(mode, sq_cpu)?,
            in_flight: 0,
        })
    }
}

impl Engine for Nops {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        if self.in_flight == DEPTH {
            return Ok(false);
        }
        // SAFETY: The ring is live.
        checked(unsafe { qual_c_nop(self.ring.0.as_ptr(), op) })?;
        self.in_flight += 1;
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        let in_flight = &mut self.in_flight;
        self.ring.reap(|op, result| {
            checked(result)?;
            *in_flight -= 1;
            finished(op);
            Ok(())
        })
    }
}

/// Direct reads into registered buffers.
pub struct DirectReads {
    ring: Ring,
    file: File,
    operations: [u64; DEPTH],
    free: Vec<c_uint>,
}

impl DirectReads {
    /// # Errors
    ///
    /// Returns the error of the ring, the buffer registration or the direct open.
    pub fn new(mode: Mode, path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)?;
        let ring = Ring::open(mode, 0)?;
        // SAFETY: The ring is live and has no buffers yet.
        checked(unsafe {
            qual_c_register_buffers(ring.0.as_ptr(), DEPTH as c_uint, blocks::BLOCK as c_uint)
        })?;
        Ok(Self {
            ring,
            file,
            operations: [0; DEPTH],
            free: (0..DEPTH as c_uint).collect(),
        })
    }
}

impl Engine for DirectReads {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        let Some(index) = self.free.pop() else {
            return Ok(false);
        };
        // SAFETY: The ring is live, and the free list proves that no read uses this buffer.
        checked(unsafe {
            qual_c_read_fixed(
                self.ring.0.as_ptr(),
                self.file.as_raw_fd(),
                index,
                blocks::offset(op),
            )
        })?;
        self.operations[index as usize] = op;
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        let Self {
            ring,
            operations,
            free,
            ..
        } = self;
        let raw = ring.0.as_ptr();
        ring.reap(|index, result| {
            let read = checked(result)?;
            let op = operations[index as usize];
            // SAFETY: The read into this registered buffer has finished, and the next one starts
            // only after the index is back on the free list.
            let bytes = unsafe { slice::from_raw_parts(qual_c_buffer(raw, index as c_uint), read) };
            blocks::check(op, bytes)?;
            free.push(index as c_uint);
            finished(op);
            Ok(())
        })
    }
}

/// Echo server side: registered socket, provided-buffer ring and zero-copy sends.
pub struct ZeroCopyStream {
    ring: Ring,
    _socket: TcpStream,
}

impl ZeroCopyStream {
    /// Takes a blocking socket: the kernel would fail instead of waiting on a nonblocking one.
    ///
    /// # Errors
    ///
    /// Returns the ring setup or registration error.
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        let ring = Ring::open(Mode::EventDriven, 0)?;
        // SAFETY: The ring is live and unused, and the socket stays open as long as the ring.
        checked(unsafe {
            qual_c_stream_open(
                ring.0.as_ptr(),
                socket.as_raw_fd(),
                c_uint::from(RECEIVE_BUFFERS),
                RECEIVE_LENGTH as c_uint,
                c_uint::from(SEND_BUFFERS),
                SEND_LENGTH as c_uint,
            )
        })?;
        Ok(Self {
            ring,
            _socket: socket,
        })
    }
}

unsafe extern "C" fn forward<F: FnMut(&[u8])>(
    context: *mut c_void,
    bytes: *const c_uchar,
    length: usize,
) {
    // SAFETY: `receive` passes its exclusive callback as the context of this instantiation, and the
    // driver passes initialized bytes that it leaves alone during the call.
    let (received, bytes) = unsafe {
        (
            &mut *context.cast::<F>(),
            slice::from_raw_parts(bytes, length),
        )
    };
    received(bytes);
}

fn forward_to<F: FnMut(&[u8])>(_: &F) -> Received {
    forward::<F>
}

impl StreamEngine for ZeroCopyStream {
    fn receive(&mut self, received: &mut impl FnMut(&[u8])) -> io::Result<bool> {
        let callback = forward_to(received);
        // SAFETY: The ring is live, and the callback matches the type of its context.
        let open = checked(unsafe {
            qual_c_stream_drive(
                self.ring.0.as_ptr(),
                callback,
                ptr::from_mut(received).cast(),
            )
        })?;
        Ok(open != 0)
    }

    fn transmit(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: The ring is live, and the driver copies the bytes before it returns.
        checked(unsafe {
            qual_c_stream_transmit(self.ring.0.as_ptr(), bytes.as_ptr(), bytes.len())
        })
    }
}

/// Futex wake-up and wait in one submission.
pub struct RingSignal(Ring);

impl RingSignal {
    /// # Errors
    ///
    /// Returns the ring setup error.
    pub fn new() -> io::Result<Self> {
        Ring::open(Mode::EventDriven, 0).map(Self)
    }
}

impl Signal for RingSignal {
    fn turn(&mut self, wake: Option<&FutexWord>, wait: &FutexWord, seen: u32) -> io::Result<()> {
        let wake = wake.map_or(ptr::null_mut(), |word| word.0.as_ptr());
        // SAFETY: The ring is live. The words outlive the call, which returns only after its waits
        // have ended; an error ends the process.
        checked(unsafe { qual_c_futex_turn(self.0.0.as_ptr(), wake, wait.0.as_ptr(), seen) })?;
        Ok(())
    }
}
