//! Heap allocation counting around a steady-state window.
use std::{
    alloc::{GlobalAlloc, Layout},
    hint::black_box,
    io,
    sync::atomic::{AtomicU64, Ordering},
};

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

/// A global allocator that counts every allocation and reallocation of the process.
///
/// Install it over the allocator under test:
/// `static GLOBAL: CountingAllocator<MiMalloc> = CountingAllocator(MiMalloc);`
pub struct CountingAllocator<A>(pub A);

// SAFETY: Every call is forwarded unchanged; counting neither allocates nor touches the memory.
unsafe impl<A: GlobalAlloc> GlobalAlloc for CountingAllocator<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller upholds the contract of the inner allocator.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller upholds the contract of the inner allocator.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: The caller upholds the contract of the inner allocator.
        unsafe { self.0.realloc(block, layout, size) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: The caller upholds the contract of the inner allocator.
        unsafe { self.0.dealloc(block, layout) }
    }
}

/// Allocations made by all threads since the window opened.
#[derive(Debug)]
pub struct AllocationWindow {
    start: u64,
}

impl AllocationWindow {
    /// Opens a window after a trial allocation has proved that counting works.
    ///
    /// # Errors
    ///
    /// Returns an error when [`CountingAllocator`] is not the global allocator, because the window
    /// would then report zero for any workload.
    pub fn open() -> io::Result<Self> {
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        drop(black_box(Box::new(0_u64)));
        let start = ALLOCATIONS.load(Ordering::Relaxed);
        if start == before {
            return Err(io::Error::other(
                "CountingAllocator is not the global allocator",
            ));
        }
        Ok(Self { start })
    }

    /// Number of allocations and reallocations so far.
    pub fn count(&self) -> u64 {
        ALLOCATIONS.load(Ordering::Relaxed) - self.start
    }
}
