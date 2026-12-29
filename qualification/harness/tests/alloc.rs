use std::{alloc::System, hint::black_box, io};

use qual_harness::alloc::{AllocationWindow, CountingAllocator};

#[global_allocator]
static GLOBAL: CountingAllocator<System> = CountingAllocator(System);

#[test]
fn window_counts_each_heap_request() -> io::Result<()> {
    let window = AllocationWindow::open()?;
    let sum: u64 = black_box([1_u64, 2, 3]).iter().sum();
    let steady = window.count();

    let mut grown = black_box(vec![0_u8; 64]);
    grown.reserve_exact(4096);
    drop(black_box(grown));
    let total = window.count();

    assert_eq!((sum, steady, total), (6, 0, 2));
    Ok(())
}
