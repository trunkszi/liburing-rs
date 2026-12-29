use qual_harness::alloc::AllocationWindow;

#[test]
fn window_needs_the_counting_allocator() {
    assert!(AllocationWindow::open().is_err());
}
