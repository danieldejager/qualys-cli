# qualys-cli

A terminal tool for looking up a Qualys QID, showing its CVEs and the affected hosts, with a retro DOS look and a hacking-tool style banner.

## Status

Early build. `qualys configure` (settings, credentials and a connection test) `qualys kb` (plain text Knowledge Base lookup by QID) and `qualys hosts` (plain text list of hosts with a detection for a QID) are implemented. No DOS styling or banner yet.

## Design decisions so far

- Command shape: `qualys --list --qid 6600963`
- Works on Ubuntu, macOS and Windows x64 (x86_64-pc-windows-msvc).
- Endpoints and API settings are fully configurable: config file, then environment variable overrides, then command line flags (lowest to highest precedence).
- Secrets are stored properly in the OS keychain (macOS Keychain, Linux Secret Service/libsecret, Windows Credential Manager), with an environment variable fallback for headless use. Secrets are never stored in the config file or the repo, and never logged.
- Highly configurable: colours/theme, columns, banner on/off, plain output mode for piping, export to CSV.
- Retro DOS blue theme with double-line borders and a banner built from the logo.
- One screen interactive view, plus a `--plain` mode.

All hosts and CVEs shown in the mockups under `docs/design/` are example data only.

## Open questions

- Data source: Qualys API vs CSV exports.
- Qualys platform/region URL.
- Language: Rust (chosen). ratatui is the leading option for the screen view.
- Licence: undecided.

## Help and examples (rule for every command)

Every command and subcommand must support help in all forms (`qualys help <cmd>`, `qualys <cmd> help`, `qualys <cmd> --help` and `-h`) from the day it is added, and its long help must end with an `Examples:` section of realistic, copy-paste commands that use only options that exist. This is enforced by tests: `every_command_has_examples` walks the whole command tree and fails if any command lacks examples, `every_example_parses` checks each example against the real CLI definition, and `tests/help.rs` checks every help form exits 0 and prints Usage plus Examples. When you add a command, add it to `SUBCOMMANDS` in `tests/help.rs` and give it an `after_long_help` examples block.

## Build and configure

Requires a Rust toolchain (stable). On Linux, Secret Service support needs the D-Bus development files (`sudo apt install libdbus-1-dev pkg-config` on Ubuntu).

```
cargo build --release
./target/release/qualys configure
```

`qualys configure` asks for, showing current values as defaults on a re-run:

- API URL (default `https://qualysapi.qualys.com`, must be https, trailing slash removed)
- Username
- Password (hidden input, shown as `(stored)` when one already exists; press Enter to keep it)
- Request timeout in seconds (default 60)
- Verify TLS certificates (default yes)
- Proxy URL (optional, http or https proxy)

It then runs a connection test and only saves if the test passes. If the test fails, the reason is printed, nothing is stored and the exit code is non-zero.

Authentication is HTTP Basic only for now. Gateway (JWT) authentication is planned for a later change.

### Connection test

One read-only request that cannot modify anything:

```
POST {url}/api/2.0/fo/knowledge_base/vuln/
Content-Type: application/x-www-form-urlencoded
X-Requested-With: qualys-cli
User-Agent: qualys-cli/<version>

action=list&ids=1
```

HTTP 200 is success. 401 means authentication failed, 403 means the account is authorised but forbidden (check API access on the account), 429 means a rate or concurrency limit was hit. Other statuses, network and TLS errors are reported with a clear message. Redirects are not followed. The response body is not parsed yet.

### Flags

| Flag | Meaning |
| --- | --- |
| `--profile NAME` | Profile to configure (default `QUALYS_PROFILE` or `default`) |
| `--url URL` | API base URL (https only) |
| `--username NAME` | API username |
| `--password-stdin` | Read the password from the first line of stdin |
| `--timeout SECONDS` | Request timeout |
| `--no-verify-tls` | Do not verify TLS certificates (not recommended) |
| `--proxy URL` | HTTP or HTTPS proxy |
| `--no-test` | Skip the connection test |
| `--show` | Print the non-secret settings; the password is shown only as `(stored)` or `(not stored)` |
| `--delete` | Remove the profile from the config file and its password from the secret store |

There is deliberately no flag that takes the password as an argument. Passing any of `--url`, `--username` or `--password-stdin`, or running without a terminal, switches to non-interactive mode. In that mode the password comes from `--password-stdin`, else `QUALYS_PASSWORD`, else the stored one.

Example: `printf '%s\n' "$PW" | qualys configure --url https://qualysapi.qualys.com --username alice --password-stdin`

### Environment variables

Precedence, lowest to highest: config file, environment variables, command line flags.

| Variable | Meaning |
| --- | --- |
| `QUALYS_URL` | API base URL |
| `QUALYS_USERNAME` | Username |
| `QUALYS_PASSWORD` | Password (used when no password is stored; never written anywhere by configure) |
| `QUALYS_PROFILE` | Profile name |
| `QUALYS_TIMEOUT` | Timeout in seconds |
| `QUALYS_VERIFY_TLS` | `true`/`false` (also `yes`/`no`, `1`/`0`) |
| `QUALYS_PROXY` | Proxy URL (empty clears a proxy from the file) |

### Where things are stored

Non-secret settings go to `config.toml` in the platform config directory (file mode 0600 on Linux and macOS):

- Linux: `~/.config/qualys-cli/config.toml` (or `$XDG_CONFIG_HOME/qualys-cli/config.toml`)
- macOS: `~/Library/Application Support/qualys-cli/config.toml`
- Windows: `%APPDATA%\qualys-cli\config\config.toml`

The password is stored only in the OS secret store, service `qualys-cli`, account = profile name:

- macOS: macOS Keychain
- Linux: Secret Service (GNOME Keyring, KWallet and similar, over D-Bus)
- Windows: Windows Credential Manager

If no secret store is available (for example headless Linux), the password is not written to any file. `configure` says so, still saves the non-secret settings, and you supply the password with `QUALYS_PASSWORD`. The password is never written to the config file, never accepted on the command line, and never printed or logged, including in error messages.

## Look up QIDs: `qualys kb`

```
qualys kb --qid 6600963
qualys kb --list --qid 6600963        # same thing; --list is optional
qualys kb --qid 6600963,38170 --qid 105
qualys kb --qid 6600963 --raw         # print the raw XML response
```

Uses the profile (`--profile NAME`, else `QUALYS_PROFILE`, else `default`) and the password from `QUALYS_PASSWORD` or the OS secret store, as saved by `qualys configure`.

Request, with the same client as the connection test (https only, HTTP Basic auth, `X-Requested-With: qualys-cli`, no redirects followed):

```
POST {url}/api/2.0/fo/knowledge_base/vuln/

action=list&details=All&ids=<comma separated QIDs>
```

- QIDs must be whole numbers; they are checked before any request is made. Duplicates are removed.
- At most 100 QIDs per call (`details=All` responses are large). Split bigger lists into several calls.
- Output is plain text per QID: QID, title, severity, type, category, published and last modified dates, patchable, PCI flag, CVEs (one per line with URL), diagnosis, consequence and solution (HTML tags stripped). Missing fields are shown blank.
- A requested QID that is not in the response is reported as not found and the exit code is non-zero (found QIDs are still printed).
- A Qualys `SIMPLE_RETURN` error response is shown as its code and text, exit code non-zero.
- 401, 403, 429 and other statuses give the same clear messages as `configure`. Response bodies of failed requests are never printed. The password and Authorization header are never printed.
- `--raw` prints the XML body as received (password scrubbed just in case). No files are written.

Note: the XML element names the parser expects (`*VULN_LIST_OUTPUT/RESPONSE/VULN_LIST/VULN` with `QID`, `TITLE`, `SEVERITY_LEVEL`, `CVE_LIST/CVE/ID` and so on, errors as `SIMPLE_RETURN/RESPONSE/CODE` and `TEXT`) are based on general Qualys knowledge and are unconfirmed until a real response has been seen. Tests use synthetic fixtures in `src/testdata/`. If a field shows blank unexpectedly, run with `--raw` to check the real element names.

## Find hosts with a QID: `qualys hosts`

```
qualys hosts --qid 6600963
qualys hosts --qid 6600963 --status Fixed
qualys hosts --qid 6600963 --status New,Active,Re-Opened,Fixed
qualys hosts --qid 6600963 --limit 200          # hosts per page
qualys hosts --qid 6600963 --ips 192.0.2.1-192.0.2.50
qualys hosts --qid 6600963 --ids 1001,1002
qualys hosts --qid 6600963 --raw                # raw XML of every page, labelled
```

Same profile, password, client and headers as `qualys kb`. Request:

```
POST {url}/api/2.0/fo/asset/host/vm/detection/

action=list&qids=<QIDs>&status=<statuses>&truncation_limit=<limit>[&ips=...][&ids=...][&id_min=...]
```

- QIDs: same validation and cap as `kb` (numbers above 0, duplicates removed, at most 100 per call).
- `--status`: any of New, Active, Re-Opened, Fixed (case insensitive). Default New,Active,Re-Opened.
- `--limit`: `truncation_limit`, 1 to 10000, default 1000.
- Output per host: IP, name (DNS, else NetBIOS), OS, host ID, last scan, and for each queried QID the status, severity, type, first found, last found and times found. Then a count line. No hosts gives a clear message and exit 0.
- Pagination: a truncated response carries a WARNING with a next-batch URL. The URL is only accepted if it is https on the same host as the configured API URL (otherwise the command stops with an error and sends nothing further). The next page is then requested as the same POST plus `id_min` (taken from the URL, else last host ID + 1). At most 100 pages and 10000 hosts per run; beyond that a TRUNCATED notice is printed.
- API errors, 401, 403, 429 and 5xx behave like `kb`. No files are written.

Note: host data is sensitive. The element names parsed (`HOST_LIST_VM_DETECTION_OUTPUT/RESPONSE/HOST_LIST/HOST`, `DETECTION_LIST/DETECTION`, `WARNING/URL`) are unconfirmed; tests use SYNTHETIC fixtures with invented values (192.0.2.x, example.invalid).
