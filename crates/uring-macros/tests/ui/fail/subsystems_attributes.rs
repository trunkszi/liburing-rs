use uring_macros::define_subsystems;

define_subsystems! {
    #[cfg(any())]
    enum ConditionalEnum { Network = 1 }
}

define_subsystems! {
    enum ConditionalVariant {
        #[cfg(any())]
        Network = 1,
    }
}

define_subsystems! {
    #[cfg_attr(any(), repr(u16))]
    enum ConditionalEnumAttribute { Network = 1 }
}

define_subsystems! {
    enum ConditionalVariantAttribute {
        #[cfg_attr(any(), doc = "network")]
        Network = 1,
    }
}

define_subsystems! {
    #[derive(Clone)]
    #[repr(u16)]
    enum SuppliedAttributes { Network = 1 }
}

fn main() {}
