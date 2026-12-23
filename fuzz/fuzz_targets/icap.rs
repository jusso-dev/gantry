//! Requests from the network must never crash the ICAP server, and rebuilding an upload form must
//! not change the parts that were not touched.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| gantry_server::icap::fuzz_request(data));
