#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|input: &[u8]| euripos::__fuzz::check("dns_message", input));

// Without `cargo fuzz` there is nothing to run, but an editor and the commit
// hook check this crate all the same.
#[cfg(not(fuzzing))]
fn main() {}
