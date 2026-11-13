//! One JSON writer for every command. Keys are whatever the caller builds.
//! The password, when the caller has it, is scrubbed from the encoded text.

use crate::conntest::scrub_secret;
use serde::Serialize;
use std::io::Write;

pub fn write_json(out: &mut dyn Write, value: &impl Serialize, secret: &str) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|e| format!("could not encode JSON: {e}"))?;
    let text = scrub_secret(&text, secret);
    writeln!(out, "{text}").map_err(|e| format!("output error: {e}"))
}
