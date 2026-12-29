use uring_macros::define_subsystems;

define_subsystems! { enum Plain0 { ALL = 1 } }
define_subsystems! { enum Raw0 { r#ALL = 1 } }
define_subsystems! { enum Plain1 { id = 1 } }
define_subsystems! { enum Raw1 { r#id = 1 } }
define_subsystems! { enum Plain2 { from_id = 1 } }
define_subsystems! { enum Raw2 { r#from_id = 1 } }
define_subsystems! { enum Plain3 { dispatcher = 1 } }
define_subsystems! { enum Raw3 { r#dispatcher = 1 } }
define_subsystems! { enum Plain4 { try_from = 1 } }
define_subsystems! { enum Raw4 { r#try_from = 1 } }

fn main() {}
