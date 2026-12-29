//! Protocol replicas: Loom cannot instrument the native ring's standard atomics.
use loom::{
    sync::{
        Arc,
        atomic::{
            AtomicUsize,
            Ordering::{self, Acquire, Relaxed, Release, SeqCst},
            fence,
        },
    },
    thread,
};

fn publish_tail(store: Ordering, descriptor: bool) {
    loom::model(move || {
        let data = Arc::new([
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ]);
        let producer = data.clone();
        let task = thread::spawn(move || {
            producer[0].store(1, Relaxed);
            if descriptor {
                producer[1].store(4096, Relaxed);
            }
            producer[2].store(1, store);
        });
        if data[2].load(Acquire) == 1 {
            assert_eq!(data[0].load(Relaxed), 1, "tail visible before payload");
            if descriptor {
                assert_eq!(data[1].load(Relaxed), 4096);
            }
        }
        task.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
    });
}

#[test]
fn sq_tail_release() {
    publish_tail(Release, false);
}

#[test]
#[should_panic(expected = "tail visible before payload")]
fn neg_missing_sq_release_loom() {
    publish_tail(Relaxed, false);
}

#[test]
fn pbuf_ring_tail_release() {
    publish_tail(Release, true);
}

#[test]
fn cq_head_release() {
    loom::model(|| {
        // The CQE is ordinary memory. Loom must check the read happens before slot reuse,
        // even when the application happens to observe the old value.
        let slot = Arc::new((loom::cell::Cell::new(1), AtomicUsize::new(0)));
        let kernel = slot.clone();
        let task = thread::spawn(move || {
            if kernel.1.load(Acquire) == 1 {
                kernel.0.set(2);
            }
        });
        let cqe = slot.0.get();
        slot.1.store(1, Release);
        task.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        assert_eq!(cqe, 1);
    });
}

fn check_wakeup(futex: bool) {
    loom::model(move || {
        let pair = Arc::new((
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ));
        let sender = pair.clone();
        let task = thread::spawn(move || {
            if futex {
                sender.2.store(42, Relaxed);
            }
            sender.0.store(1, Release);
            fence(SeqCst);
            sender.1.load(Relaxed)
        });
        pair.1.swap(1, SeqCst);
        fence(SeqCst);
        let published = pair.0.load(Acquire);
        if futex && published == 1 {
            assert_eq!(pair.2.load(Relaxed), 42);
        }
        let notified = task.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        assert_ne!((published, notified), (0, 0));
    });
}

#[test]
fn sqpoll_wakeup_dekker() {
    check_wakeup(false);
}

#[test]
fn futex2_wait_wake() {
    check_wakeup(true);
}
