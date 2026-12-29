use uring_macros::define_subsystems;

define_subsystems! { enum Empty {} }
define_subsystems! { struct NotEnum; }
define_subsystems! { enum Generic<T> { Dns = 1 } }
define_subsystems! { enum Payload { Dns(u8) = 1 } }

fn main() {}
