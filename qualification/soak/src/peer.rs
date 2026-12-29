//! A thread that answers every request through a pair of futex words.
use std::{
    io, process,
    sync::{Arc, atomic::Ordering},
    thread::{self, JoinHandle},
};

use liburing::{
    FUTEX_BITSET_MATCH_ANY, UringError,
    futex2::{self, FutexFlags, FutexWord, IsolatedFutexWord},
};
use qual_harness::cpu::pin_current_thread;

/// The peer leaves when it reads this request.
const STOP: u32 = u32::MAX;
pub(crate) const FLAGS: FutexFlags = FutexFlags::PRIVATE_U32;

/// Request and answer counters, each with one writer and its own cache lines.
pub struct Words {
    pub request: IsolatedFutexWord,
    pub answer: IsolatedFutexWord,
}

/// Owns the answering thread. Dropping it stops and joins the thread.
pub struct Peer {
    words: Arc<Words>,
    thread: Option<JoinHandle<()>>,
}

fn wake(word: &FutexWord) -> liburing::Result<()> {
    futex2::futex_wake_u32(word, FUTEX_BITSET_MATCH_ANY, 1, FLAGS).map(|_| ())
}

/// Spins `spins` times and then sleeps until `word` differs from `seen`. Returns its value.
///
/// # Errors
///
/// Returns the `futex_wait` error.
pub fn await_change(word: &FutexWord, seen: u32, spins: u32) -> liburing::Result<u32> {
    for _ in 0..spins {
        let value = word.0.load(Ordering::Acquire);
        if value != seen {
            return Ok(value);
        }
        std::hint::spin_loop();
    }
    loop {
        let value = word.0.load(Ordering::Acquire);
        if value != seen {
            return Ok(value);
        }
        match futex2::futex_wait_u32(
            word,
            seen,
            FUTEX_BITSET_MATCH_ANY,
            FLAGS,
            None,
            libc::CLOCK_MONOTONIC,
        ) {
            Ok(())
            | Err(UringError::Syscall {
                errno: libc::EAGAIN | libc::EINTR,
                ..
            }) => {}
            Err(error) => return Err(error),
        }
    }
}

fn answer(words: &Words, spins: u32) -> liburing::Result<()> {
    let mut seen = 0;
    while seen != STOP {
        seen = await_change(&words.request, seen, spins)?;
        words.answer.0.store(seen, Ordering::Release);
        wake(&words.answer)?;
    }
    Ok(())
}

impl Peer {
    /// Starts the thread on `cpu`. It spins `spins` times before each sleep.
    ///
    /// # Errors
    ///
    /// Returns the thread creation error.
    pub fn start(cpu: usize, spins: u32) -> io::Result<Self> {
        let words = Arc::new(Words {
            request: IsolatedFutexWord::new(FutexWord::new(0)),
            answer: IsolatedFutexWord::new(FutexWord::new(0)),
        });
        let shared = Arc::clone(&words);
        let thread = thread::Builder::new().spawn(move || {
            let served = pin_current_thread(cpu)
                .and_then(|()| answer(&shared, spins).map_err(io::Error::other));
            if let Err(error) = served {
                // The requester would wait for its answer forever.
                eprintln!("the futex peer failed: {error}");
                process::exit(1);
            }
        })?;
        Ok(Self {
            words,
            thread: Some(thread),
        })
    }

    pub fn words(&self) -> &Arc<Words> {
        &self.words
    }

    /// Publishes a request and wakes the peer.
    ///
    /// # Errors
    ///
    /// Returns the `futex_wake` error.
    pub fn request(words: &Words, value: u32) -> liburing::Result<()> {
        words.request.0.store(value, Ordering::Release);
        wake(&words.request)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let stopped = Self::request(&self.words, STOP).is_ok();
        if let Some(thread) = self.thread.take()
            && (!stopped || thread.join().is_err())
        {
            eprintln!("the futex peer did not stop");
        }
    }
}
