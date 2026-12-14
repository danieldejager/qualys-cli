# qualys-cli

A terminal tool for looking up a Qualys QID, showing its CVEs and the affected hosts, with a retro DOS look and a hacking-tool style banner.

## Status

Version 1.2.1. `qualys --version` prints the version from Cargo.toml. `qualys configure`, `qualys kb`, `qualys hosts` (QID, CVE, asset tag and `--status`), `qualys findings` (open findings for a host or asset tag; all severities by default, optional `--sev` and `--patchable`) and `qualys gui` are implemented. The command reference is `docs/cli/qualys.md`. The Qualys calls this program makes are described in `docs/api/qualys-api.yaml`, with an offline page at `docs/api/index.html`. `qualys docs api` (or `qualys swagger show`) writes that page from the binary and opens it. `qualys docs cli` does the same for the command reference. `--path-only` prints the HTML path and does not open a browser. A picture banner from `docs/design/` is printed on a terminal on the first run only. Later runs hide it. `--banner` shows it again. `--no-banner`, `--plain`, `--json` and `NO_COLOR` still hide it, and those runs do not count as the first run. The flag is an empty file named `first_run_done` in the config directory.

## Design decisions so far

- Command shape: `qualys --list --qid 6600963`
- Works on Ubuntu, macOS and Windows x64 (x86_64-pc-windows-msvc).
- Endpoints and API settings are fully configurable: config file, then environment variable overrides, then command line flags (lowest to highest precedence).
- Secrets are stored properly in the OS keychain (macOS Keychain, Linux Secret Service/libsecret, Windows Credential Manager), with an environment variable fallback for headless use. Secrets are never stored in the config file or the repo, and never logged.
- Highly configurable: colours/theme, columns, banner on/off, plain output mode for piping, export to CSV or JSON.
- Retro DOS blue theme with double-line borders and a banner built from the logo.
- One screen interactive view, plus a `--plain` mode.

All hosts and CVEs shown in the mockups under `docs/design/` are example data only.

## Open questions

- Data source: Qualys API vs CSV exports.
- Qualys platform/region URL.
- Language: Rust (chosen). ratatui is the leading option for the screen view.

## Licence

MIT. See `LICENSE`. The bundled Swagger UI under `docs/api/vendor/` keeps its own Apache-2.0 licence (`docs/api/vendor/LICENSE`). The crate is not published to crates.io (`publish = false`).

Qualys is a trademark of its owner. This is an independent, unofficial tool and is not affiliated with, endorsed by or sponsored by Qualys, Inc. It only calls the documented Qualys API.

## Contributing and security

See `CONTRIBUTING.md` and `SECURITY.md`.

## Release archives

A push of a `v*` tag builds the archives and installers below plus `SHA256SUMS`, then publishes a GitHub release:

- `qualys-<tag>-linux-x86_64.tar.gz`: Linux x86_64 `qualys`, plus `LICENSE` and `README.md`. The binary links libdbus for Secret Service.
- `qualys-<tag>-windows-x86_64.msi`: Windows installer. Places `qualys.exe` under `Program Files\qualys-cli` and appends that folder to the system `PATH`.
- `qualys-<tag>-windows-x86_64.zip`: Windows x86_64 (MSVC) `qualys.exe`, plus `LICENSE` and `README.md` (portable; no PATH change).
- `qualys-<tag>-macos-universal.dmg`: macOS installer disk image. Open it and run `Install qualys-cli.pkg` to place `qualys` at `/usr/local/bin/qualys` (replacing any existing `qualys` or `qualys-cli` there).
- `qualys-<tag>-macos-universal.tar.gz`: one macOS `qualys` binary with arm64 and x86_64 slices, plus `LICENSE` and `README.md` (portable).
- `SHA256SUMS`: SHA-256 of those archives and installers.

## Help and examples (rule for every command)

Every command and subcommand must support help in all forms (`qualys help <cmd>`, `qualys <cmd> help`, `qualys <cmd> --help` and `-h`) from the day it is added, and its long help must end with an `Examples:` section of realistic, copy-paste commands that use only options that exist. This is enforced by tests: `every_command_has_examples` walks the whole command tree and fails if any command lacks examples, `every_example_parses` checks each example against the real CLI definition, and `tests/help.rs` checks every help form exits 0 and prints Usage plus Examples. When you add a command, add it to `SUBCOMMANDS` in `tests/help.rs` and give it an `after_long_help` examples block.

## Exit codes

Data and help go to stdout. Errors go to stderr and start with `error:`.

| Code | Meaning |
| --- | --- |
| 0 | Success. This includes a host list with no hosts, an empty detection body, and `qualys uninstall` when you decline the prompt. |
| 1 | Operational failure: authentication, HTTP errors, a QID or CVE that was not found, network and TLS errors, a bad value such as an invalid QID, and a partial uninstall. |
| 2 | Usage. Clap reports an unknown flag or a missing required flag. `qualys uninstall` also exits 2 when it is not on a terminal and `--yes` was not passed, and it does so before deleting anything. |

## JSON output

`--json` works on every command. Stdout is one JSON document and nothing else (no banner). `--output FILE` or `-o FILE` writes that document to a file and leaves stdout empty; it implies `--json`. Errors go to stderr. With `--json` they are objects `{"error":"..."}`. `--json` cannot be combined with `--raw`. `qualys gui --json` exits with that error object because the screen is interactive.

`qualys kb --json`, `qualys hosts --qid` or `--cve` or `--status --json`, `qualys findings --json`, `qualys configure --show --json`, and `qualys uninstall` or `logout --json` are the documents. Uninstall and logout report a status object (`command`, `outcome`, `dry_run`, what was found and removed). `qualys hosts --export csv` or `--export json` also writes the host table to a new file (`qid-<QID>-hosts.csv` or `.json`). In the screen, E then C exports CSV and E then J exports JSON.

The keys are the fields the parsers read today (`qid`, `title`, `severity`, `vuln_type`, `cves`, host `ip` / `dns` / `detections`, and the status-trend figures). `severity_label` is the Qualys name for levels 1 to 5: Minimal, Medium, Serious, Critical, Urgent. `configure --show --json` sets `credential_stored` to `stored` or `not stored` and never includes the secret. These keys may change after the API collection is checked against the parsers.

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
- 401, 403, 429 and other statuses give the same clear messages as `configure`. A `SIMPLE_RETURN` body adds its code and text. The rest of a failed body is not printed unless `--verbose` is set. The password and Authorization header are never printed.
- An empty HTTP 200 or 204 body is reported as an empty body, not as a parse error. A body that fails to download (timeout, size cap, dropped connection) is reported as a read error.
- `--verbose` prints the request URL and form parameters, then the response status, content type and size, to stderr. It never prints the password. Parse errors then include the first 200 characters of the body.
- `--raw` prints the XML body as received (password scrubbed just in case). No files are written.

The request parameters were checked against Qualys API Collection v4.0. See `docs/api-collection-v4-check.md`. That collection has no sample XML, so the element names the parser expects (`*VULN_LIST_OUTPUT/RESPONSE/VULN_LIST/VULN` with `QID`, `TITLE`, `SEVERITY_LEVEL`, `CVE_LIST/CVE/ID` and so on, errors as `SIMPLE_RETURN/RESPONSE/CODE` and `TEXT`) are still unchecked against a real body. Tests use synthetic fixtures in `src/testdata/`. If a field shows blank unexpectedly, run with `--raw` to check the real element names. JSON keys may still change if a real body uses different child names.

## Find hosts with a QID or CVE: `qualys hosts`

```
qualys hosts --qid 6600963
qualys hosts --qid 6600963 --status Fixed
qualys hosts --qid 6600963 --status New,Active,Re-Opened,Fixed
qualys hosts --qid 6600963 --limit 200          # hosts per page
qualys hosts --qid 6600963 --ips 192.0.2.1-192.0.2.50
qualys hosts --qid 6600963 --ids 1001,1002
qualys hosts --qid 6600963 --raw                # raw XML of every page, labelled
qualys hosts --cve CVE-2024-12345               # CVE resolved to QIDs first
qualys hosts --cve CVE-2024-12345,CVE-2023-4567 --status Fixed
qualys hosts --qid 6600963 --verbose            # request URL and size on stderr
qualys hosts --tag Web                          # detections on hosts with that tag
qualys hosts --tag Web,Database --tag Linux     # any of these tags (the default)
qualys hosts --tag Web,Database --tag-match all # every listed tag
qualys hosts --qid 6600963 --tag Web            # that QID, only on tagged hosts
qualys hosts --status --tag Web                 # status trend for tagged hosts
qualys hosts --tag Web --json                   # one JSON document
qualys hosts --tag Web --export csv             # also write the host table
```

One of `--qid`, `--cve`, `--tag` or `--status` (with no value) is required. `--qid` and `--cve` cannot be used together. `--tag` can stand alone or be combined with `--qid`, `--cve` or `--status`.

`--cve`: each id must be `CVE-YYYY-NNNN` with 4 or more digits in the last part (any case, normalised to upper case); anything else is rejected before any network call. Each CVE is resolved with the same Knowledge Base CVE lookup as `qualys gui` (`POST {url}/api/2.0/fo/knowledge_base/vuln/` with `action=list&details=Basic&cve=<CVE>`), and a line such as `CVE-2024-12345 -> QIDs 123, 456` goes to stderr. The QIDs of all CVEs are deduplicated and then listed exactly as with `--qid` (same statuses, limit, pagination and output). If any CVE matches no QID the command exits 1 and Host List Detection is not called. The resolved QIDs must fit the same cap as `--qid` (100 per call); more is an error rather than silent batching.

Same profile, password, client and headers as `qualys kb`. Request:

```
POST {url}/api/2.0/fo/asset/host/vm/detection/

action=list&qids=<QIDs>&status=<statuses>&output_format=XML&truncation_limit=<limit>[&ips=...][&ids=...][&id_min=...][&use_tags=1&tag_set_by=name&tag_include_selector=any|all&tag_set_include=<tags>]
```

`--tag` is repeatable and comma-separated. Names are case sensitive. `--tag-match any` (the default) sends `tag_include_selector=any` (a host with any listed tag). `--tag-match all` sends `all` (a host with every listed tag). The request also sends `use_tags=1`, `tag_set_by=name` and `tag_set_include` with the names. A search that is only tags omits `qids`, so the list is every detection on those hosts (still filtered by `--status`, default New, Active, Re-Opened). Those four parameters are on the Host List Detection examples in Qualys API Collection v4.0.

- QIDs: same validation and cap as `kb` (numbers above 0, duplicates removed, at most 100 per call).
- `--status`: any of New, Active, Re-Opened, Fixed (case insensitive). Default New,Active,Re-Opened.
- `--limit`: `truncation_limit`, 1 to 10000, default 1000.
- Output per host: IP, name (DNS, else NetBIOS), OS, host ID, last scan, and for each queried QID the status, severity, type, first found, last found and times found. Then a count line. No hosts gives a clear message and exit 0.
- Pagination: a truncated response carries a WARNING with a next-batch URL. The URL is only accepted if it is https on the same host as the configured API URL (otherwise the command stops with an error and sends nothing further). The next page is then requested as the same POST plus `id_min` (taken from the URL, else last host ID + 1). At most 100 pages and 10000 hosts per run; beyond that a TRUNCATED notice is printed.
- API errors, 401, 403, 429 and 5xx behave like `kb`. No files are written.
- An empty HTTP 200 or 204 body is "no detections" (exit 0), not a parse error. A later empty page ends paging. `--verbose` works as on `kb`.

Note: host data is sensitive. Parameter names were checked against Qualys API Collection v4.0 (`docs/api-collection-v4-check.md`). That collection has no sample XML, so the element names parsed (`HOST_LIST_VM_DETECTION_OUTPUT/RESPONSE/HOST_LIST/HOST`, `DETECTION_LIST/DETECTION`, `WARNING/URL`) are still unchecked against a real body. Tests use SYNTHETIC fixtures with invented values (192.0.2.x, example.invalid).

## Severity trend by status: `qualys hosts --status`

`qualys hosts --status` with no value is its own mode. It reports, per severity, how many detections were New, Re-opened and Fixed over the last N days, what is still not patched, the fix rate, the average days to fix, and the growth of the open count. Qualys names the severities Minimal, Medium, Serious, Critical and Urgent.

```
qualys hosts --status                                   # summary, severity 4 and 5, last 90 days
qualys hosts --status --sev 4,5 --days 90 --trend       # plus weekly tables and sparklines
qualys hosts --status --sev 5 --days 30 --json          # machine output
qualys hosts --status --verbose
```

| Flag | Meaning |
| --- | --- |
| `--status` | Start status trend mode when given no value. With a value it stays the `--qid` / `--cve` / `--tag` status filter |
| `--tag` | Limit the trend to hosts with these asset tags (`--tag-match any` or `all`) |
| `--sev` | Severities 1 to 5, comma separated (default 4,5) |
| `--days` | Window length in days ending now, 1 to 3650 (default 90) |
| `--trend` | Weekly tables and a sparkline per severity |
| `--json` | The same figures as JSON. `--raw` is not available in this mode |
| `--verbose`, `-v` | Request URL, form parameters and response size on stderr. A short body snippet is added to errors only with this flag |

`--status` with no value cannot be combined with `--qid` or `--cve`. It can take `--tag`. `--status Fixed` needs `--qid`, `--cve` or `--tag`. `--sev`, `--days`, `--trend` and `--json` need status mode. Those mistakes exit 2.

One Host List Detection query uses `severities`, `status=New,Active,Re-Opened,Fixed`, `show_reopened_info=1`, `show_results=0` and `output_format=XML`, with the same paging caps as `qualys hosts`. Per detection it reads `FIRST_FOUND_DATETIME`, `LAST_FOUND_DATETIME`, `LAST_FIXED_DATETIME`, `LAST_REOPENED_DATETIME`, `STATUS`, `QID` and `SEVERITY`. A detection without `SEVERITY` is filled from the Knowledge Base, once per QID. Weekly values are a reconstruction from those datetimes, not a stored history. The computation is covered by tests on `src/testdata/hosts_trend_synthetic.xml` (invented values only).

## Open findings: `qualys findings`

```
qualys findings --host 192.0.2.10
qualys findings --ip 192.0.2.10
qualys findings --host 192.0.2.10 --sev 3,4,5
qualys findings --host 192.0.2.10 --patchable
qualys findings --host host-a.example.invalid
qualys findings --tag SDC
qualys findings --host host-a.example.invalid --tag SDC
qualys findings --tag Web,Database --tag-match all
qualys findings --host 192.0.2.10 --json
qualys findings --tag SDC -o findings.json
```

Lists open vulnerability findings for a host or asset tag. By default every open detection is shown (all severities). `--sev` narrows the list; `--patchable` keeps only KnowledgeBase records with a fix available. It does not deploy patches, and it does not call the Qualys Patch Management module. One of `--host` / `--ip` or `--tag` is required. They can be combined.

Open means the Host List Detection status is New, Active or Re-Opened. With `--patchable`, the KnowledgeBase request also sends `is_patchable=1` and a row is kept only when `PATCHABLE` is 1.

```
POST {url}/api/2.0/fo/asset/host/vm/detection/

action=list&status=New,Active,Re-Opened&output_format=XML&truncation_limit=<limit>[&severities=<list>][&ips=<ipv4>][&ipv6=<ipv6>][&use_tags=1&tag_set_by=name&tag_include_selector=any|all&tag_set_include=<tags>]
```

```
POST {url}/api/2.0/fo/knowledge_base/vuln/

action=list&details=All&ids=<QIDs>[&is_patchable=1]
```

QIDs from the detections are looked up in batches of at most 100. The text layout is per host, then QID, title, severity, status, CVEs, description (the KnowledgeBase diagnosis) and solution. Severity is the KnowledgeBase severity, or the detection severity when that field is blank. `--json` and `-o` write one document through the shared JSON writer, with the password scrubbed.

`--host` and `--ip` are the same flag: one IPv4 address (sent as `ips`), one IPv6 address, or one DNS or NetBIOS name. An IPv6 address is sent as `ipv6` only when `--tag` is absent, because that API rejects other target filters together with `ipv6`; with a tag, the address is matched on the hosts the tag returns. A hostname is not a detection parameter. It is matched, ignoring case, against DNS, `DNS_DATA/HOSTNAME`, `DNS_DATA/FQDN` and NetBIOS. A name with no dot also matches the first label of a longer DNS name (`host-a` matches `host-a.example.invalid`). Combine `--host` with `--tag` so a hostname search does not page the whole subscription. The same page and host caps as `qualys hosts` apply.

Neither API exposes whether a fix needs a reboot. This command does not guess that from the solution text, and it has no reboot filter.

## Full-screen lookup: `qualys gui`

```
qualys gui
qualys gui --profile eu
NO_COLOR=1 qualys gui          # same layout, no colours
```

Type a QID, a CVE id (CVE-YYYY-NNNN), an IP, a hostname, an asset tag, or a findings search and press Enter. A tag search is `tag:Web`, `tag:Web,Database` (any of those tags) or `tag:all:Web,Database` (every tag). A findings search is an IPv4/IPv6 address or hostname, or `findings:192.0.2.10`, `findings:host-a.example.invalid`, `findings:tag:SDC` or `findings:host-a.example.invalid tag:SDC`. The GUI lists open findings severity 3 to 5 as host, QID and title; Enter shows severity, CVEs, description and solution. There is no reboot checkbox. A QID shows its title, severity, CVEs and an AFFECTED HOSTS table (IP, hostname, OS, last detected in UTC). A CVE lists the QIDs that reference it; pick one with Enter (a single match opens straight away). A tag search lists the hosts and their detections, and E then C or J exports that table. The findings list exports the same way, as `findings-<host-or-tag>.csv` or `.json`.

Keys: UP/DOWN, PGUP/PGDN, HOME/END move; ENTER host detail; ESC back (or cancel a lookup); `/` or S new search; E export; C copies the selected IP on the host table and every IP on the host detail screen (OSC 52, through the terminal); Q quits from any screen (Ctrl+C too).

- Same profile, password, client and headers as `kb` and `hosts`. The password is read from the OS credential store and never shown.
- Requests: QID uses the `kb` request (`details=All&ids=<QID>`) then the `hosts` detection request with the default statuses and limit, including the same pagination rules and caps. CVE uses `POST {url}/api/2.0/fo/knowledge_base/vuln/` with `action=list&details=Basic&cve=<CVE>` (added in Qualys Cloud Platform 10.25).
- Requests run on a background thread, so keys keep working while a lookup is in progress. A reply to an old search is ignored.
- E asks for a format: C writes `qid-<QID>-hosts.csv`, J writes `qid-<QID>-hosts.json`. Columns are IP, HOSTNAME, OS, LAST_DETECTED, STATUS and HOST_ID (JSON uses those names as keys, plus QID). An existing file is never overwritten: `-1`, `-2` and so on are added. CSV fields are quoted, and values starting with `=`, `+`, `-`, `@`, tab or CR get a leading apostrophe (OWASP CSV injection guidance). The file holds host data, so treat it as sensitive.
- Needs an interactive terminal of at least 80x24; otherwise it exits with an error (not a TTY) or shows a resize message. The terminal is restored on exit, on error and on panic. On a terminal at least 70 columns and 42 rows the search screen draws the picture banner, on the first run or with `--banner`. `--no-banner` hides it. `--plain` exits and names `qualys kb` and `qualys hosts`. `NO_COLOR` hides the picture as well as the colours. `--json` never shows it.
- Severity labels on screen and in JSON: 1 Minimal, 2 Medium, 3 Serious, 4 Critical, 5 Urgent. These are the Qualys names.

## Uninstall: `qualys uninstall` and `qualys logout`

What the CLI stores on a computer:

| Item | Where |
|---|---|
| Password per profile | OS keystore, service `qualys-cli`, account = profile name (Windows Credential Manager, macOS Keychain, Linux Secret Service) |
| Settings (no secrets) | `config.toml` in the config directory: Linux `~/.config/qualys-cli/`, macOS `~/Library/Application Support/qualys-cli/`, Windows `%APPDATA%\qualys-cli\config\` |
| Cache | None on disk today (the KB lookup cache lives in memory for one run). Uninstall still removes the cache and data directories if they exist: Linux `~/.cache/qualys-cli` and `~/.local/share/qualys-cli`, macOS `~/Library/Caches/qualys-cli`, Windows `%LOCALAPPDATA%\qualys-cli` |
| CSV exports from `qualys gui` | Wherever you saved them; not removed |

```
qualys uninstall --dry-run   # list only, change nothing
qualys uninstall             # list, ask y/N, remove
qualys uninstall --yes       # no prompt (required when not in a terminal)
qualys logout                # remove stored credentials only, no prompt
qualys logout --dry-run
```

Keystores cannot be listed, so the CLI checks the account of every profile in `config.toml`, the `default` profile and `QUALYS_PROFILE`. Secret values are never shown. Uninstall continues past an item it cannot remove and exits 1 with a summary; a second run prints "Nothing to remove". Without a terminal and without `--yes` it refuses (exit 2) before touching anything.

Logout does not prompt because it removes only credentials that `qualys configure` can store again.

The program itself is never deleted. Uninstall prints the command for your platform, for example `rm '/usr/local/bin/qualys'` (also the path used by the macOS `.pkg` installer), or on Windows uninstall the MSI from Apps & features (or `Remove-Item` for a portable `.exe`). A running `.exe` is locked, so stop it first. The MSI removes its system `PATH` entry on uninstall.

On Linux without a Secret Service daemon (headless servers) the keystore cannot be checked; uninstall lists it as "could not check", removes the files and exits 1. A password given only through `QUALYS_PASSWORD` is not stored, so unset it in your shell.
