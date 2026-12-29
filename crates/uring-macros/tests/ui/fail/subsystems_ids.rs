use uring_macros::define_subsystems;

define_subsystems! { enum Reserved { Internal = 0 } }
define_subsystems! { enum Duplicated { Dns = 1, Http = 1 } }
define_subsystems! { enum Overflow { Dns = 256 } }
define_subsystems! { enum Implicit { Dns = 1, Http } }
define_subsystems! { enum Computed { Dns = 1 + 1 } }

fn main() {}
