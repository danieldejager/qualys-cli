//! `qualys docs api` and `qualys docs cli`: write the offline pages that
//! are compiled into the binary, then open the HTML in a browser.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const API_HTML: &str = include_str!("../docs/api/index.html");
const API_YAML: &str = include_str!("../docs/api/qualys-api.yaml");
const SWAGGER_JS: &[u8] = include_bytes!("../docs/api/vendor/swagger-ui-bundle.js");
const SWAGGER_CSS: &[u8] = include_bytes!("../docs/api/vendor/swagger-ui.css");
const CLI_MD: &str = include_str!("../docs/cli/qualys.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Api,
    Cli,
}

/// Directory under the per-user cache (or the temp dir when that cannot be
/// found) where a page is written.
pub fn page_dir(page: Page) -> PathBuf {
    let name = match page {
        Page::Api => "docs-api",
        Page::Cli => "docs-cli",
    };
    cache_root().join(name)
}

fn cache_root() -> PathBuf {
    directories::ProjectDirs::from("", "", crate::config::APP_NAME)
        .map(|d| d.cache_dir().to_path_buf())
        .unwrap_or_else(std::env::temp_dir)
}

/// Write the page and return the HTML path. Does not launch a browser.
pub fn write_page(page: Page, dir: &Path) -> Result<PathBuf, String> {
    match page {
        Page::Api => write_api(dir),
        Page::Cli => write_cli(dir),
    }
}

fn write_api(dir: &Path) -> Result<PathBuf, String> {
    let vendor = dir.join("vendor");
    std::fs::create_dir_all(&vendor).map_err(|e| format!("{}: {e}", vendor.display()))?;
    write_text(&dir.join("index.html"), API_HTML)?;
    write_text(&dir.join("qualys-api.yaml"), API_YAML)?;
    write_bytes(&vendor.join("swagger-ui-bundle.js"), SWAGGER_JS)?;
    write_bytes(&vendor.join("swagger-ui.css"), SWAGGER_CSS)?;
    Ok(dir.join("index.html"))
}

fn write_cli(dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    write_text(&dir.join("qualys.md"), CLI_MD)?;
    write_text(&dir.join("index.html"), &cli_html(CLI_MD))?;
    Ok(dir.join("index.html"))
}

fn cli_html(md: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>qualys CLI reference</title>
  <style>
    body {{ font: 16px/1.45 ui-sans-serif, sans-serif; max-width: 52rem; margin: 2rem auto; padding: 0 1rem; }}
    pre {{ white-space: pre-wrap; font: 14px/1.4 ui-monospace, monospace; }}
  </style>
</head>
<body>
<pre>{}</pre>
</body>
</html>
"#,
        escape_html(md)
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write the page, print its path when asked, and open it unless `path_only`.
/// `output` replaces stdout for the JSON document (`{"path":...}`).
pub fn show(
    page: Page,
    path_only: bool,
    json: bool,
    output: Option<&Path>,
    dir: &Path,
    open: impl FnOnce(&Path) -> Result<(), String>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let index = write_page(page, dir)?;
    let path_text = index.display().to_string();
    if json {
        let doc = serde_json::json!({ "path": path_text });
        crate::jsonout::write_json_to(out, output, &doc, "")?;
    } else if path_only {
        writeln!(out, "{path_text}").map_err(|e| format!("output error: {e}"))?;
    }
    if path_only {
        return Ok(());
    }
    if let Err(e) = open(&index) {
        if !json {
            writeln!(out, "{path_text}").map_err(|e| format!("output error: {e}"))?;
        }
        return Err(format!(
            "could not open a browser: {e}. The page is at {path_text}"
        ));
    }
    Ok(())
}

/// xdg-open, open, or cmd start. The error is the reason it did not launch.
pub fn open_in_browser(path: &Path) -> Result<(), String> {
    let shown = path.display().to_string();
    let status = if cfg!(windows) {
        Command::new("cmd")
            .arg("/C")
            .arg(format!("start \"\" \"{}\"", shown.replace('"', "\"\"")))
            .status()
    } else if cfg!(target_os = "macos") {
        Command::new("open").arg(&shown).status()
    } else {
        Command::new("xdg-open").arg(&shown).status()
    };
    match status {
        Ok(code) if code.success() => Ok(()),
        Ok(code) => Err(format!("the opener exited {code}")),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes_contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn embedded_api_assets_match_the_repo_files() {
        assert!(API_HTML.contains("SwaggerUIBundle"));
        assert!(API_HTML.contains("vendor/swagger-ui-bundle.js"));
        assert!(API_HTML.contains("vendor/swagger-ui.css"));
        assert!(API_YAML.contains("openapi:"));
        assert!(API_YAML.contains("tag_set_include"));
        assert!(API_YAML.contains("/api/2.0/fo/asset/host/vm/detection/"));
        assert!(bytes_contains(SWAGGER_JS, b"SwaggerUIBundle"));
        assert!(bytes_contains(SWAGGER_CSS, b".swagger-ui"));
        assert!(CLI_MD.contains("# qualys CLI reference"));
    }

    #[test]
    fn path_only_writes_the_pages_and_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let api = dir.path().join("api");
        let mut out = Vec::new();
        show(
            Page::Api,
            true,
            false,
            None,
            &api,
            |_| panic!("browser must not launch"),
            &mut out,
        )
        .unwrap();
        let printed = String::from_utf8(out).unwrap();
        let index = api.join("index.html");
        assert_eq!(printed.trim(), index.display().to_string());
        assert_eq!(std::fs::read_to_string(&index).unwrap(), API_HTML);
        assert_eq!(
            std::fs::read_to_string(api.join("qualys-api.yaml")).unwrap(),
            API_YAML
        );
        assert_eq!(
            std::fs::read(api.join("vendor/swagger-ui-bundle.js")).unwrap(),
            SWAGGER_JS
        );
        assert_eq!(
            std::fs::read(api.join("vendor/swagger-ui.css")).unwrap(),
            SWAGGER_CSS
        );

        let cli = dir.path().join("cli");
        let mut out = Vec::new();
        show(
            Page::Cli,
            true,
            true,
            None,
            &cli,
            |_| panic!("browser must not launch"),
            &mut out,
        )
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&out).unwrap()).unwrap();
        assert_eq!(v["path"], cli.join("index.html").display().to_string());
        let html = std::fs::read_to_string(cli.join("index.html")).unwrap();
        assert!(html.contains("qualys CLI reference"));
        assert!(html.contains("&lt;"));
        assert!(std::fs::read_to_string(cli.join("qualys.md"))
            .unwrap()
            .contains("Exit codes"));
    }

    #[test]
    fn a_missing_browser_still_prints_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        let err = show(
            Page::Api,
            false,
            false,
            None,
            dir.path(),
            |_| Err("No application is registered".into()),
            &mut out,
        )
        .unwrap_err();
        let printed = String::from_utf8(out).unwrap();
        let index = dir.path().join("index.html");
        assert_eq!(printed.trim(), index.display().to_string());
        assert!(err.contains("could not open a browser"), "{err}");
        assert!(err.contains(&index.display().to_string()), "{err}");
        assert!(index.is_file());
    }
}
