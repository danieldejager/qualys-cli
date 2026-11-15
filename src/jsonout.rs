//! One JSON writer for every command. Keys are whatever the caller builds.
//! The password, when the caller has it, is scrubbed from the encoded text.

use crate::conntest::scrub_secret;
use serde::Serialize;
use std::io::Write;
use std::path::Path;

/// One JSON object for stderr: `{"error":"..."}`.
pub fn error_line(message: &str) -> String {
    let text = serde_json::json!({ "error": message }).to_string();
    format!("{text}\n")
}

/// Write already-encoded text. `path` replaces stdout.
pub fn write_text_to(out: &mut dyn Write, path: Option<&Path>, text: &str) -> Result<(), String> {
    if let Some(path) = path {
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
    } else {
        out.write_all(text.as_bytes())
            .map_err(|e| format!("output error: {e}"))
    }
}

/// Write one JSON document. `path` replaces stdout so a file does not also
/// print the document.
pub fn write_json_to(
    out: &mut dyn Write,
    path: Option<&Path>,
    value: &impl Serialize,
    secret: &str,
) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|e| format!("could not encode JSON: {e}"))?;
    let text = scrub_secret(&text, secret);
    if let Some(path) = path {
        std::fs::write(path, format!("{text}\n"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(())
    } else {
        writeln!(out, "{text}").map_err(|e| format!("output error: {e}"))
    }
}
