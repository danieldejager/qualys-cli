//! OSC 52 clipboard sequence. The terminal copies the text; there is no
//! native clipboard crate. Unit tests check the payload, not a real terminal.

use std::io::{self, Write};

/// `\x1b]52;c;<base64>\x07` for `text`.
pub fn payload(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", crate::conntest::base64(text.as_bytes()))
}

pub fn write(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "{}", payload(text))?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_osc52_base64() {
        assert_eq!(payload("192.0.2.10"), "\x1b]52;c;MTkyLjAuMi4xMA==\x07");
        let many = payload("192.0.2.10\n192.0.2.11");
        assert!(many.starts_with("\x1b]52;c;"));
        assert!(many.ends_with('\u{7}'));
        assert!(!many.contains("192.0.2.10"));
    }
}
