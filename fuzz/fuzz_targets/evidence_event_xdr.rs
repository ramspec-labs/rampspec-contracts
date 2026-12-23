#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_sdk::Env;

#[path = "../shared/evidence_event_xdr.rs"]
mod evidence_event_xdr;

fuzz_target!(|data: &[u8]| {
    evidence_event_xdr::check_decode(data);
    let _ = evidence_event_xdr::evidence_events(&Env::default(), data);
});
