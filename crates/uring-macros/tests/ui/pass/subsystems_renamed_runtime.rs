use uring_macros::define_subsystems;
use uring_runtime::CompletionDispatcher;

define_subsystems! {
    /// Names that only resemble the generated routing items stay available.
    enum Routes { All = 1, FromId = 2, r#Network = (255) }
}

#[cfg(any())]
define_subsystems! { enum Routes { Disabled = 3 } }

fn accepts<D: CompletionDispatcher>(_: D) {}

fn main() {
    assert_eq!(Routes::ALL, &[Routes::All, Routes::FromId, Routes::Network]);
    assert_eq!(Routes::try_from(255), Ok(Routes::Network));
    let mut seen = 0_u32;
    accepts(Routes::dispatcher(&mut seen, |_, count, _, _| {
        *count += 1;
        Ok(())
    }));
    assert_eq!(seen, 0);
}
