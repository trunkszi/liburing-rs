use liburing::{ProactorBuilder, UringError};

#[test]
fn invalid_queue_shapes_fail_before_setup() {
    for builder in [
        ProactorBuilder::new().entries(0),
        ProactorBuilder::new().entries(32).cq_entries(16),
        ProactorBuilder::new().staged_capacity(0),
        ProactorBuilder::new().max_cqe_batch(0),
    ] {
        assert!(matches!(
            builder.build_config(),
            Err(UringError::InvalidConfig(_))
        ));
    }
}
