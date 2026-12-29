//! Round trip between two pinned threads that block on each other.
use std::{
    io,
    sync::{Arc, atomic::Ordering},
};

use liburing::futex2::{FutexWord, IsolatedFutexWord};

use crate::pace::BlockingOperation;

/// Tells the responder to answer once more and leave.
const STOP: u32 = u32::MAX;

/// The words both threads watch. Each has one writer and its own cache lines.
pub struct Words {
    request: IsolatedFutexWord,
    answer: IsolatedFutexWord,
}

impl Words {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            request: IsolatedFutexWord::new(FutexWord::new(0)),
            answer: IsolatedFutexWord::new(FutexWord::new(0)),
        })
    }
}

/// One thread's way to wake the other and to sleep until it is woken.
pub trait Signal {
    /// Wakes the other thread if it sleeps on `wake`, then returns once `wait` differs from `seen`.
    ///
    /// # Errors
    ///
    /// Returns the system error.
    fn turn(&mut self, wake: Option<&FutexWord>, wait: &FutexWord, seen: u32) -> io::Result<()>;
}

/// The paced side. One operation is one request and its answer.
pub struct Requester<S> {
    signal: S,
    words: Arc<Words>,
    last: u32,
}

impl<S: Signal> Requester<S> {
    pub const fn new(signal: S, words: Arc<Words>) -> Self {
        Self {
            signal,
            words,
            last: 0,
        }
    }

    fn request(&mut self, value: u32) -> io::Result<()> {
        self.words.request.0.store(value, Ordering::Release);
        self.signal
            .turn(Some(&self.words.request), &self.words.answer, self.last)?;
        if self.words.answer.0.load(Ordering::Acquire) != value {
            return Err(io::Error::other("the answer belongs to another request"));
        }
        self.last = value;
        Ok(())
    }

    /// Ends the responder.
    ///
    /// # Errors
    ///
    /// Returns the system error.
    pub fn stop(mut self) -> io::Result<()> {
        self.request(STOP)
    }
}

impl<S: Signal> BlockingOperation for Requester<S> {
    fn perform(&mut self, _: u64) -> io::Result<()> {
        // A run is far too short to reach STOP.
        self.request(self.last + 1)
    }
}

/// Answers requests until [`Requester::stop`].
///
/// # Errors
///
/// Returns the system error.
pub fn respond(mut signal: impl Signal, words: &Words) -> io::Result<()> {
    let mut seen = 0;
    let mut wake = None;
    loop {
        signal.turn(wake, &words.request, seen)?;
        let request = words.request.0.load(Ordering::Acquire);
        words.answer.0.store(request, Ordering::Release);
        wake = Some(&*words.answer);
        if request == STOP {
            // The request already differs from `seen`, so this only wakes the requester.
            return signal.turn(wake, &words.request, seen);
        }
        seen = request;
    }
}
