//! The Qualys-style picture built from `docs/design/banner-70.ans` and
//! `banner-100.ans`. Each cell is a half block (▀) with a 24-bit foreground
//! and background. Printed only on a terminal, and never with `--json`,
//! `--plain`, `--no-banner` or `NO_COLOR`. After it has been shown once,
//! it stays hidden until `--banner`.

pub const ART_70: &str = include_str!("../docs/design/banner-70.ans");
pub const ART_100: &str = include_str!("../docs/design/banner-100.ans");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pix {
    pub ch: char,
    pub fg: (u8, u8, u8),
    pub bg: (u8, u8, u8),
}

/// Empty file in the config directory. Present means the picture was shown.
pub const FIRST_RUN_FLAG: &str = "first_run_done";

/// True when a picture may be written. `--json`, `--plain`, `--no-banner`,
/// `NO_COLOR` and a non-terminal all refuse, including when `--banner` is set.
pub fn allow(no_banner: bool, plain: bool, json: bool, tty: bool, no_color: bool) -> bool {
    tty && !no_banner && !plain && !json && !no_color
}

/// Show on the first run, or whenever `--banner` forces it. `allowed` is
/// the result of [`allow`]. A refused picture is never shown, and the
/// caller must not write the flag in that case.
pub fn show(allowed: bool, force: bool, already_done: bool) -> bool {
    allowed && (force || !already_done)
}

/// `config.toml`'s sibling `first_run_done`.
pub fn flag_path(config_file: &std::path::Path) -> std::path::PathBuf {
    match config_file.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(FIRST_RUN_FLAG),
        _ => std::path::PathBuf::from(FIRST_RUN_FLAG),
    }
}

/// Record that the picture was printed. Creates the config directory.
pub fn mark_done(path: &std::path::Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    std::fs::write(path, b"")
}

/// 100 columns when the terminal is wide enough, otherwise 70.
pub fn art_for_width(cols: u16) -> &'static str {
    if cols >= 100 {
        ART_100
    } else {
        ART_70
    }
}

/// Parse the ANSI art into rows of cells. Unknown SGR sequences are skipped.
pub fn parse(ans: &str) -> Vec<Vec<Pix>> {
    let mut rows: Vec<Vec<Pix>> = vec![Vec::new()];
    let mut fg = (255, 255, 255);
    let mut bg = (0, 0, 0);
    let bytes = ans.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            if let Some(rel) = bytes[i + 2..].iter().position(|c| *c == b'm') {
                let params = &ans[i + 2..i + 2 + rel];
                apply_sgr(params, &mut fg, &mut bg);
                i += 3 + rel;
                continue;
            }
        }
        let ch = ans[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        if ch == '\n' {
            rows.push(Vec::new());
        } else if ch != '\r' {
            rows.last_mut().unwrap().push(Pix { ch, fg, bg });
        }
    }
    if rows.last().is_some_and(|r| r.is_empty()) {
        rows.pop();
    }
    rows
}

fn apply_sgr(params: &str, fg: &mut (u8, u8, u8), bg: &mut (u8, u8, u8)) {
    let n: Vec<u8> = params.split(';').filter_map(|p| p.parse().ok()).collect();
    if n.first() == Some(&0) {
        *fg = (255, 255, 255);
        *bg = (0, 0, 0);
        return;
    }
    if n.len() == 5 && n[1] == 2 {
        let rgb = (n[2], n[3], n[4]);
        if n[0] == 38 {
            *fg = rgb;
        } else if n[0] == 48 {
            *bg = rgb;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banners_parse_to_the_design_size() {
        let a = parse(ART_70);
        assert_eq!(a.len(), 15);
        assert_eq!(a[0].len(), 70);
        assert!(a.iter().all(|r| r.len() <= 70));
        assert_eq!(a[0][0].ch, '▀');
        let b = parse(ART_100);
        assert_eq!(b.len(), 20);
        assert_eq!(b[0].len(), 100);
        assert!(b.iter().all(|r| r.len() <= 100));
    }

    #[test]
    fn allow_rules() {
        assert!(allow(false, false, false, true, false));
        assert!(!allow(true, false, false, true, false));
        assert!(!allow(false, true, false, true, false));
        assert!(!allow(false, false, true, true, false));
        assert!(!allow(false, false, false, false, false));
        assert!(!allow(false, false, false, true, true));
    }

    #[test]
    fn width_picks_the_art() {
        assert_eq!(art_for_width(80).len(), ART_70.len());
        assert_eq!(art_for_width(99).len(), ART_70.len());
        assert_eq!(art_for_width(100).len(), ART_100.len());
    }

    #[test]
    fn show_only_on_the_first_run_unless_forced() {
        assert!(show(true, false, false));
        assert!(!show(true, false, true));
        assert!(show(true, true, true));
        // --json, --no-banner, --plain, NO_COLOR and a non-terminal refuse
        // even when --banner is set, so the flag is not written.
        assert!(!show(false, true, false));
    }

    #[test]
    fn mark_done_writes_the_flag_beside_config() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        let flag = flag_path(&cfg);
        assert_eq!(flag.file_name().unwrap(), FIRST_RUN_FLAG);
        assert!(!flag.exists());
        mark_done(&flag).unwrap();
        assert_eq!(std::fs::read(&flag).unwrap(), b"");
        assert!(!show(true, false, flag.is_file()));
    }
}
