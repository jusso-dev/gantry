//! Large files are scanned like others, and one that is too large is refused with the reason.
//! The limit counts for the whole program, so this is one test.

#[path = "support/server.rs"]
mod server;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_services::cdr::set_largest_file;
use serde_json::{json, Value};
use server::Server;

/// A sound that takes this many MiB.
fn sound(mib: u32) -> Vec<u8> {
    let size = mib << 20;
    let mut file = Vec::from(*b"RIFF");
    file.extend((size + 36).to_le_bytes());
    file.extend(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    file.extend(8000u32.to_le_bytes());
    file.extend(16000u32.to_le_bytes());
    file.extend(b"\x02\0\x10\0data");
    file.extend(size.to_le_bytes());
    file.resize(file.len() + size as usize, 0);
    file
}

async fn send(file: &[u8]) -> (u16, Value) {
    let server = Server::new();
    let ada = server.person("ada", true);
    let policy = json!({
        "name": "any", "allow_low_to_high": true, "allow_lateral": true,
        "max_target_classification": "TLP:RED",
    });
    let path = "/api/v4/transfer/policy/any";
    let (status, reply) = server.call(&ada, "put", path, &policy).await;
    assert_eq!(status, 200, "{reply}");
    let sent = json!({
        "filename": "call.wav", "content_base64": STANDARD.encode(file), "policy": "any",
        "classification": "TLP:CLEAR", "target_classification": "TLP:AMBER",
    });
    let path = "/api/v4/transfer/submit";
    let (status, reply) = server.call(&ada, "post", path, &sent).await;
    let reply = serde_json::from_str(&reply).unwrap_or(Value::Null);
    (status, reply)
}

#[tokio::test]
async fn large_files_are_scanned_and_too_large_ones_refused() {
    let (status, reply) = send(&sound(12)).await;
    let transfer = &reply["api_response"]["transfer"];
    assert_eq!(status, 200, "{}", reply["api_error_message"]);
    assert_eq!(transfer["status"], "approved_released", "{transfer}");

    set_largest_file(2 << 20);
    let (status, reply) = send(&sound(4)).await;
    assert_eq!(status, 413, "{reply}");
    let message = reply["api_error_message"].as_str().unwrap();
    assert!(message.contains("files of up to 2 MiB"), "{message}");
}
