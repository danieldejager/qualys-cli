# qualys-cli

A terminal tool for looking up a Qualys QID, showing its CVEs and the affected hosts, with a retro DOS look and a hacking-tool style banner.

## Status

Design phase. Nothing is built yet.

## Design decisions so far

- Command shape: `qualys --list --qid 6600963`
- Works on Ubuntu and macOS.
- Endpoints and API settings are fully configurable: config file, then environment variable overrides, then command line flags (lowest to highest precedence).
- Secrets are stored properly in the OS keychain (macOS Keychain, Linux Secret Service/libsecret), with an environment variable fallback for headless use. Secrets are never stored in the config file or the repo, and never logged.
- Highly configurable: colours/theme, columns, banner on/off, plain output mode for piping, export to CSV.
- Retro DOS blue theme with double-line borders and a banner built from the logo.
- One screen interactive view, plus a `--plain` mode.

All hosts and CVEs shown in the mockups under `docs/design/` are example data only.

## Open questions

- Data source: Qualys API vs CSV exports.
- Qualys platform/region URL.
- Language choice: Rust with ratatui is the leading option (same style as McParser).
- Licence: undecided.
