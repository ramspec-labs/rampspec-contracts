#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../shared/web_auth_arguments.rs"]
mod web_auth_arguments;

fuzz_target!(|data: &[u8]| {
    web_auth_arguments::run(data, false);
});
