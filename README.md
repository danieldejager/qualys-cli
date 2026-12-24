# qualys-cli

A terminal tool for Qualys. Look up QIDs and CVEs, list affected hosts and open findings, follow severity trends, browse it all in a full-screen terminal UI, and build a patch remediation workbook (Excel) for a site or a set of asset tags.

Version 1.4.0. Works on Linux x86_64, macOS (Apple Silicon and Intel) and Windows x86_64.

Qualys is a trademark of its owner. This is an independent, unofficial tool and is not affiliated with, endorsed by or sponsored by Qualys, Inc. It only calls the documented Qualys API.

All hosts, IPs, tags and sites in this file are invented examples (`host01.example.test`, `192.0.2.x`, `Web-Tier`, `SITE-A`).

## Contents

- [Install](#install)
- [Configure and credentials](#configure-and-credentials)
- [Commands at a glance](#commands-at-a-glance)
- [Global options, JSON output and exit codes](#global-options-json-output-and-exit-codes)
- [qualys kb](#qualys-kb-look-up-qids)
- [qualys hosts](#qualys-hosts-hosts-with-a-qid-cve-or-tag)
- [qualys hosts --status](#qualys-hosts---status-severity-trend)
- [qualys findings](#qualys-findings-open-findings-for-a-host-or-tag)
- [qualys runbook](#qualys-runbook-patch-remediation-workbook)
- [qualys auscert](#qualys-auscert-auscert-bulletins-and-sla)
- [qualys gui](#qualys-gui-terminal-ui)
- [qualys docs and qualys swagger](#qualys-docs-and-qualys-swagger)
- [qualys uninstall and qualys logout](#qualys-uninstall-and-qualys-logout)
- [Build from source](#build-from-source)
- [Licence, contributing and security](#licence-contributing-and-security)

## Install

Download from the [v1.4.0 release](https://github.com/danieldejager/qualys-cli/releases/tag/v1.4.0). A later tag adds the Windows MSI and the macOS DMG. Until that release is published, use the archives below.

| Asset | Contents |
| --- | --- |
| `qualys-<tag>-macos-universal.dmg` | macOS installer disk image. Open it and run `Install qualys-cli.pkg` to place `qualys` at `/usr/local/bin/qualys` (replacing any existing `qualys` or `qualys-cli` there). Signed and notarised. |
| `qualys-<tag>-macos-universal.tar.gz` | One macOS `qualys` binary with arm64 and x86_64 slices, signed with a Developer ID Application certificate and notarised by Apple, plus `LICENSE` and `README.md` |
| `qualys-<tag>-linux-x86_64.tar.gz` | Linux x86_64 `qualys` (links libdbus for Secret Service), plus `LICENSE` and `README.md` |
| `qualys-<tag>-windows-x86_64.msi` | Windows installer. Places `qualys.exe` under `Program Files\qualys-cli` and appends that folder to the system `PATH`. |
| `qualys-<tag>-windows-x86_64.zip` | Windows x86_64 (MSVC) `qualys.exe`, plus `LICENSE` and `README.md` (portable; no PATH change) |
| `SHA256SUMS` | SHA-256 of those archives and installers |

Each portable archive unpacks to a folder with the same name as the archive.

### macOS (signed and notarised)

```
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/qualys-v1.4.0-macos-universal.tar.gz
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.4.0/SHA256SUMS
grep 'macos-universal.tar.gz' SHA256SUMS | shasum -a 256 -c -
tar -xzf qualys-v1.4.0-macos-universal.tar.gz
cd qualys-v1.4.0-macos-universal
codesign --verify --strict --verbose=2 ./qualys
lipo -info ./qualys
./qualys --version
```

What to expect:

- `shasum` prints `qualys-v1.4.0-macos-universal.tar.gz: OK`.
- `codesign --verify --strict --verbose=2 ./qualys` prints `valid on disk` and `satisfies its Designated Requirement`. `codesign --display --verbose=4 ./qualys` shows the Developer ID Application authority and the hardened runtime.
- `lipo -info` lists `x86_64 arm64`.
- `./qualys --version` prints `qualys 1.4.0`.

A bare executable cannot hold a stapled ticket, so Gatekeeper checks the notarisation ticket online the first time a downloaded copy runs. Move the binary somewhere on your PATH, for example `sudo mv ./qualys /usr/local/bin/`.

To install from the DMG instead: download `qualys-<tag>-macos-universal.dmg`, check it against `SHA256SUMS`, open the disk image, and run `Install qualys-cli.pkg`. The package writes `/usr/local/bin/qualys`, replacing any existing `qualys` or `qualys-cli` in that directory. Open a new Terminal window and run `qualys --version`.

### Linux

```
grep linux-x86_64 SHA256SUMS | sha256sum -c -
tar -xzf qualys-v1.4.0-linux-x86_64.tar.gz
./qualys-v1.4.0-linux-x86_64/qualys --version
```

The binary needs libdbus at run time (present on desktop distributions). Without a Secret Service daemon, supply the password with `QUALYS_PASSWORD`.

### Windows

Run `qualys-<tag>-windows-x86_64.msi` (Administrator). It installs `qualys.exe` under `Program Files\qualys-cli` and adds that folder to the system `PATH`, so `qualys` works in a new PowerShell or Windows Terminal window without a manual PATH edit. Uninstall from Apps & features; that also removes the PATH entry.

Or unpack `qualys-v1.4.0-windows-x86_64.zip` and run `qualys.exe` from PowerShell or Windows Terminal. Check the archive with `Get-FileHash .\qualys-v1.4.0-windows-x86_64.zip -Algorithm SHA256` against `SHA256SUMS`. If SmartScreen appears, choose More info, then Run anyway.

## Configure and credentials

```
qualys configure
```

`qualys configure` asks for the API URL (default `https://qualysapi.qualys.com`, https only), username, password (hidden), timeout (default 60 s), TLS verification (default on) and an optional proxy. It runs a read-only connection test (`POST {url}/api/2.0/fo/knowledge_base/vuln/` with `action=list&ids=1`) and saves only when the test passes. On a re-run the current values are the defaults; press Enter to keep the stored password.

| Flag | Meaning |
| --- | --- |
| `--profile <PROFILE>` | Profile to configure (default `QUALYS_PROFILE` or `default`) |
| `--url <URL>` | API base URL, must be https |
| `--username <USERNAME>` | API username |
| `--password-stdin` | Read the password from the first line of stdin. There is no flag that takes the password as an argument |
| `--timeout <SECONDS>` | Request timeout in seconds (default 60) |
| `--no-verify-tls` | Do not verify TLS certificates (not recommended) |
| `--proxy <PROXY>` | HTTP(S) proxy URL, for example `http://proxy.example.test:3128` |
| `--no-test` | Skip the connection test |
| `--show` | Print the non-secret settings for the profile (password shown only as stored or not stored) |
| `--delete` | Remove the profile and its stored password |

Passing `--url`, `--username` or `--password-stdin`, or running without a terminal, switches to non-interactive mode:

```
printf '%s\n' "$PW" | qualys configure --url https://qualysapi.qualys.com --username alice --password-stdin
```

Authentication is HTTP Basic. Every request sends `X-Requested-With: qualys-cli` and does not follow redirects.

### Environment variables

Precedence, lowest to highest: config file, environment variables, command line flags.

| Variable | Meaning |
| --- | --- |
| `QUALYS_URL` | API base URL |
| `QUALYS_USERNAME` | Username |
| `QUALYS_PASSWORD` | Password, used when none is stored; never written anywhere |
| `QUALYS_PROFILE` | Profile name |
| `QUALYS_TIMEOUT` | Timeout in seconds |
| `QUALYS_VERIFY_TLS` | `true`/`false` (also `yes`/`no`, `1`/`0`) |
| `QUALYS_PROXY` | Proxy URL (empty clears a proxy from the file) |
| `NO_COLOR` | Any non-empty value turns off colour and the picture banner |

### Where things are stored

Non-secret settings are in `config.toml` in the config directory (file mode 0600 on Linux and macOS):

- Linux: `~/.config/qualys-cli/` (or `$XDG_CONFIG_HOME/qualys-cli/`)
- macOS: `~/Library/Application Support/qualys-cli/`
- Windows: `%APPDATA%\qualys-cli\config\`

The same directory holds the optional runbook files: `sites.toml` and the `runbook/` rules folder (see [qualys runbook](#qualys-runbook-patch-remediation-workbook)), and an empty `first_run_done` file that records that the picture banner was shown once.

The password is stored only in the OS secret store, service `qualys-cli`, account = profile name: macOS Keychain, Linux Secret Service (GNOME Keyring, KWallet and similar), or Windows Credential Manager. If no secret store is available, nothing is written to disk and you supply the password with `QUALYS_PASSWORD`. The password is never written to the config file, never accepted on the command line, and never printed or logged, including in errors, `--verbose` output and JSON.

## Commands at a glance

| Command | What it does |
| --- | --- |
| `qualys configure` | Set up API settings and credentials, test the connection, then save |
| `qualys kb` | Look up QIDs in the Qualys Knowledge Base (plain text) |
| `qualys hosts` | List hosts with a detection for QIDs or CVEs, or a severity trend by status |
| `qualys findings` | List open findings for a host or an asset tag |
| `qualys runbook` | Build a patch remediation workbook (Excel) for a site or asset tags |
| `qualys auscert` | Collect AusCert bulletins, compare them with Qualys assets, and report remediation SLA |
| `qualys gui` | Full-screen lookup by QID, CVE, IP, hostname or tag, plus the Runbook and AusCert screens |
| `qualys uninstall` | Remove stored credentials, config and cache from this computer |
| `qualys logout` | Remove only the stored credentials (keeps config and cache) |
| `qualys docs api` / `qualys docs cli` | Write the offline API page or the CLI reference and open it |
| `qualys swagger show` | Same as `qualys docs api` |

Help works in every form: `qualys help <cmd>`, `qualys <cmd> help`, `qualys <cmd> --help` and `-h`. Every command's long help ends with copy-paste examples. The full generated reference is `docs/cli/qualys.md`, and the JSON schemas are in `docs/cli/schema/`.

## Global options, JSON output and exit codes

These options work on every command:

| Option | Meaning |
| --- | --- |
| `--json` | One JSON document on stdout, or in `--output`. No banner or other text on stdout. Errors on stderr are JSON objects `{"error":"..."}` |
| `-o, --output <FILE>` | Write that JSON to a file instead of stdout. Implies `--json` |
| `--banner` | Print the picture banner even after the first run |
| `--no-banner` | Do not print the picture banner |
| `--plain` | No picture and no colour. On `gui`, exit and use `kb`, `hosts` or `findings` instead |
| `-h, --help` / `-V, --version` | Help and version |

The picture banner is printed on a terminal on the first run only. `--no-banner`, `--plain`, `--json` and `NO_COLOR` hide it, and those runs do not count as the first run. `--json` cannot be combined with `--raw`. `qualys gui --json` exits with an error object because the screen is interactive.

| Exit code | Meaning |
| --- | --- |
| 0 | Success, including an empty result |
| 1 | Operational failure: authentication, HTTP, network or TLS error, a QID or CVE not found, a partial uninstall, or a runbook QA check that failed |
| 2 | Usage: an unknown, missing or conflicting flag or a bad value |

## qualys kb: look up QIDs

```
qualys kb --qid 900001
qualys kb --qid 900001,900002 --qid 900003
qualys kb --qid 900001 --raw
qualys kb --qid 900001 --json
```

| Flag | Meaning |
| --- | --- |
| `--qid <QID[,QID...]>` | QID or comma separated QIDs (repeatable, required, at most 100 per call) |
| `--list` | List the given QIDs (optional; same as without it) |
| `--profile <PROFILE>` | Profile name (default `QUALYS_PROFILE` or `default`) |
| `--raw` | Print the raw XML response instead of the parsed view |
| `-v, --verbose` | Request URL, form parameters, response status, content type and size on stderr (never credentials) |

Request: `POST {url}/api/2.0/fo/knowledge_base/vuln/` with `action=list&details=All&ids=<QIDs>`. Output per QID: title, severity, type, category, dates, patchable, PCI flag, CVEs with URLs, diagnosis, consequence and solution. A QID that is not returned is reported as not found (exit 1).

## qualys hosts: hosts with a QID, CVE or tag

```
qualys hosts --qid 900001
qualys hosts --qid 900001 --status Fixed --limit 500
qualys hosts --qid 900001 --ips 192.0.2.1-192.0.2.9
qualys hosts --cve CVE-2099-0001
qualys hosts --tag Web-Tier
qualys hosts --tag Web-Tier,SITE-A --tag-match all
qualys hosts --qid 900001 --tag Web-Tier --export csv
```

| Flag | Meaning |
| --- | --- |
| `--qid <QID[,QID...]>` | QIDs (repeatable, at most 100 per call). Not with `--cve` |
| `--cve <CVE[,CVE...]>` | CVE ids, resolved to QIDs in the Knowledge Base first (printed to stderr) |
| `--status [<STATUS[,STATUS...]>]` | With `--qid`, `--cve` or `--tag`: New, Active, Re-Opened, Fixed (default New,Active,Re-Opened). Alone with no value: status trend mode |
| `--tag <NAME[,NAME...]>` | Asset tag names (repeatable, case sensitive). Alone, or with `--qid`, `--cve` or `--status` |
| `--tag-match <any|all>` | A host with any listed tag (default) or every listed tag |
| `--ips <IPS>` / `--ids <IDS>` | Restrict to IPs or ranges, or host IDs |
| `--limit <LIMIT>` | Hosts per page (`truncation_limit`), 1 to 10000 (default 1000) |
| `--export <csv|json>` | Also write the host table to a new file (never overwrites; `-1`, `-2` are added) |
| `--sev`, `--days`, `--trend` | Status trend mode only (see below) |
| `--profile`, `--raw`, `-v/--verbose` | As on `kb` |

Request: `POST {url}/api/2.0/fo/asset/host/vm/detection/` with `action=list`, the QIDs, status and limit, and for tags `use_tags=1&tag_set_by=name&tag_include_selector=any|all&tag_set_include=<tags>`. Paging follows the WARNING next-batch URL only when it is https on the configured API host, using `id_min`, with caps of 100 pages and 10000 hosts per run.

## qualys hosts --status: severity trend

```
qualys hosts --status
qualys hosts --status --sev 4,5 --days 90 --trend
qualys hosts --status --tag Web-Tier --json
```

Per severity: how many detections were New, Re-Opened and Fixed in the window, what is still open, the fix rate, average days to fix and the growth of the open count. `--sev` takes 1 to 5 (default 4,5), `--days` 1 to 3650 (default 90), and `--trend` adds weekly tables and a sparkline per severity. Weekly values are reconstructed from the detection datetimes, not a stored history.

## qualys findings: open findings for a host or tag

```
qualys findings --host 192.0.2.10
qualys findings --host host01.example.test --sev 3,4,5
qualys findings --tag SITE-A --patchable
qualys findings --host host01.example.test --tag Web-Tier --json
```

| Flag | Meaning |
| --- | --- |
| `--host <HOST>` (alias `--ip`) | One IPv4 address, IPv6 address, or DNS or NetBIOS name |
| `--tag <NAME[,NAME...]>` | Asset tag names (repeatable). Alone, or with `--host` |
| `--tag-match <any|all>` | Any listed tag (default) or every listed tag |
| `--sev <SEV[,SEV...]>` | Severities to list, 1 to 5 (default: all) |
| `--patchable` | Only Knowledge Base records with a patch available (PATCHABLE 1) |
| `--limit`, `--profile`, `-v/--verbose` | As on `hosts` |

Open means status New, Active or Re-Opened. Uses Host List Detection and the Knowledge Base only; it does not deploy patches. A hostname is matched locally (DNS, FQDN and NetBIOS, ignoring case), so combine `--host` with `--tag` to avoid paging the whole subscription.

## qualys runbook: patch remediation workbook

`qualys runbook` pulls open findings for a site or a set of asset tags, classifies every finding on every server (a host-action) with local rules, and writes an Excel workbook that a patching team can work from: who owns each fix, how it is deployed, in which phase and ring, the exact configured commands, and what needs a decision. Every count in the workbook is checked by built-in QA before the file is saved.

v1 is API only: findings are always pulled live from the Qualys API, and there is no offline or file input.

```
qualys runbook --site SITE-A
qualys runbook --site all
qualys runbook --tag Web-Tier --tag SITE-B
qualys runbook --tag Web-Tier,SITE-B --tag-match all
qualys runbook --site SITE-A --sev 5 --include-reopened --scores
qualys runbook --site SITE-A --xlsx runbook-site-a.xlsx --force
qualys runbook --site all --out-dir reports
qualys runbook --init-rules
qualys runbook --list-sites
qualys runbook --site SITE-A --json
```

### Choosing the hosts: sites are tags

A site code is exactly the Qualys asset tag name. There is no mapping layer.

- `--site SITE-A` selects hosts carrying the tag `SITE-A`, exactly like `--tag SITE-A`, and also labels the workbook and its file name with the site. `--site` is repeatable and comma separated; each site gets its own workbook. A site does not have to be listed in `sites.toml`.
- `--site all` writes one workbook per site listed in `sites.toml`. If a site fails (for example an API error), the other sites are still saved, the failed sites are reported (and listed under `failures` with `--json`), and the command exits 1. An authentication failure (HTTP 401) stops the run at once, so the same credentials are not retried for every remaining site; the remaining sites are listed as not attempted.
- `--tag` is repeatable and comma separated and builds one workbook for all hosts with any of the tags (`--tag-match all` for hosts with every tag).
- `--site` and `--tag` cannot be combined.

The request sends `use_tags=1`, `tag_set_by=name`, `tag_include_selector=any` (or `all`) and `tag_set_include=<names>`. Tag names are case sensitive.

### What is in scope

- Severity 3 to 5 only (Serious, Critical, Urgent). `--sev` narrows it (`5`, `4,5`, `4-5`); anything below 3 is rejected. Nothing lower is fetched or written.
- Statuses New and Active. Re-Opened findings are counted and listed in their own section of the Master Run Sheet but excluded from the totals; `--include-reopened` counts them.
- Confirmed vulnerabilities by default (`--type potential`, or `--type both` for confirmed and potential; `all` is accepted as an alias for `both`).
- Superseded QIDs and findings on non-running kernels never reach a workbook. Every Host List Detection request sends `filter_superseded_qids=1`, which removes QIDs superseded by another QID on the same host, and `arf_kernel_filter=1`, which removes kernel vulnerabilities found on non-running Linux kernels. Both parameters are documented on the Qualys [Host List Detection](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm) API page. As a second guard, any detection that still comes back with `AFFECT_RUNNING_KERNEL` 0 is dropped before the workbook is built. The Summary tab and the JSON `exclusions` object show both: superseded QIDs as applied at source (Qualys does not report a count), and non-running kernel findings with the number this run dropped.
- Duplicate rows (same host and QID) are dropped and counted.

### Flags

| Flag | Meaning |
| --- | --- |
| `--site <TAG|all>` | Site code, which is the Qualys asset tag name (repeatable, comma separated), or `all` for every site in `sites.toml`. One workbook per site |
| `--tag <NAME[,NAME...]>` | Asset tag names (repeatable, comma separated). One workbook |
| `--tag-match <any|all>` | How several `--tag` names match a host: any (default) or all |
| `--sev <SEV[,SEV...]|3-5>` | Severities to include, 3 to 5 only: list or range (default 3-5) |
| `--include-reopened` | Count Re-Opened findings (default: listed but excluded) |
| `--type <confirmed|potential|both>` | Detection type (default confirmed) |
| `--scores` | Add ARS, ACS and TruRisk columns (one extra Host List call per 500 hosts) |
| `--rules-dir <DIR>` | Folder with the rule files (default: `runbook/` beside `config.toml`) |
| `--doc-ref <TEXT>` | Document reference for the footer and file name (default from `programme.toml`) |
| `--xlsx <FILE>` | Workbook file to write (one selection only) |
| `--out-dir <DIR>` | Folder for the workbooks (default: current folder) |
| `--force` | Replace an existing workbook, or with `--init-rules` existing rule files. Without it, `-1`, `-2` are added to the name |
| `--allow-qa-fail` | Save the workbook even when a QA check fails (exit code is still 1) |
| `--limit <LIMIT>` | Hosts per detection page, 1 to 10000 (default 1000) |
| `--profile <PROFILE>` | Profile name |
| `--list-sites` | Print the site tags from `sites.toml` and exit |
| `--init-rules` | Write the example rule files and `sites.toml` for editing, then exit |
| `-v, --verbose` | Each request and the rate-limit headers on stderr (never credentials) |

The default file name is `<doc ref>-<YYYYMMDD>.xlsx`, for example `RUNBOOK-SITE-A-001-20261201.xlsx`. With `--json` the command prints one summary document per run (headline counts, category, owner and method, phase and severity tables, QA results and the workbook path); its schema is `docs/cli/schema/runbook.json`.

### sites.toml (optional)

`sites.toml` sits beside `config.toml`. It is only a list of site tag names, used to expand `--site all` and to fill the site picker in `qualys gui`. `owner` and `team` are optional and shown on the Summary tab.

```toml
[[site]]
tag = "SITE-A"
owner = "Example Infrastructure Lead"
team = "Infrastructure Team"

[[site]]
tag = "SITE-B"
```

A tag must not be empty, contain a comma or a control character, or be the word `all`. Unknown keys are rejected so typos are caught.

### Rule files

All decisions live in local files in the rules folder (default `runbook/` beside `config.toml`). `qualys runbook --init-rules` writes the generic examples from `examples/runbook/` there for editing (mode 0600 on Linux and macOS). A missing file falls back to the built-in example, and the workbook and the terminal output carry a loud warning naming every file that fell back.

The examples include a generic starter rule pack for common frameworks and runtimes: .NET and ASP.NET, Java runtimes, Tomcat, Node.js, Python, PHP, Ruby and Perl, common application libraries and servers, Silverlight and database client drivers go to the Application Team; Windows, IIS and the HTTP stack, Linux distribution packages, hypervisor guest tools, SQL Server Management Studio and desktop third-party apps go to the Infrastructure Team. SQL Server database engines and their services go to the Application Team, flagged for review, after the earlier rules have taken the client drivers and the admin tool. Linux distribution packages are matched first, so a distribution update for a runtime (for example openjdk or python from the distribution) stays with infrastructure. The pack is generic: it is not tuned to any estate. Review and edit every file locally before relying on the workbook. EOL decisions in `eol.toml` stay `PROPOSED` until an owner confirms them, and EOL items stay on the formal track (FT).

Application Team findings never land in an infrastructure phase: app-owned `Standard OS patching` or `Standard, app-managed` items go to P5, other app-owned items to P6, and only EOL, no-patch and OT items share the formal track. A `phase_override` in `rules.csv` still wins, but an Application Team rule may only override to P5, P6 or FT: any other override is rejected when the rules load, with an error naming the rule.

Urgent application fixes still have a route without an infrastructure phase: flag the rule for review so it stands out in P5, send it to the formal track (FT), or make the rule Infrastructure Team owned when infrastructure applies the fix.

QA warnings do not block saving, but they appear as callouts at the top of the Summary tab, in the QA section, in the terminal output and under `warnings` in the JSON:

- built-in example rules are in use for one or more files;
- the Application Team has no findings (the warning lists any files that fell back to the examples);
- more than 25% of the distinct QIDs matched no rule.

| File | What it controls |
| --- | --- |
| `rules.csv` | Classification rules, first match by priority: title regex, Results regex or QID list, then product family, owner, deployment method, summary category, optional phase override, reboot, and review flag and reason |
| `eol.toml` | End-of-life decisions by product regex: owner, decision, target and compensating control |
| `commands.toml` | The only commands allowed in run sheets, per OS group (matched on the host OS), with stage and status. Anything without a configured command shows `NO VERIFIED COMMAND - owner to confirm` |
| `registry.toml` | Configuration change blocks for specific QIDs: current and target state, check, back up, audit, apply, verify, rollback and caution |
| `programme.toml` | Document reference, footer, severity labels, palette, fonts, zero-day text pattern, phase definitions, governance roles, lifecycle notes and product family notes |
| `hosts.toml` | Confirmed OT hosts (never inferred) and per-host ring and role. Hosts with no ring get a proposed ring from hostname tokens |

### The workbook

Tabs, in order (a tab is left out when it has nothing to show):

1. Summary: estate figures, ownership and method, category, server view, OT, Re-Opened and review notes, governance roles, notes and the QA results.
2. Patching Workflow: one row per phase (P0 to P8 and FT) with owner and tool, action, validation gate and host-action counts.
3. RunSheet-<OS group>: approach, rings, configured execution steps and the advisory inventory, one tab per OS group.
4. Application Runbook.
5. EOL Runbook.
6. Zero-Day Mitigations.
7. Registry Change Guide (OT hosts are removed from every affected list).
8. Master Run Sheet: one row per QID with autofilter, plus the flagged and Re-Opened sections.
9. Vuln-to-Host Pivot: each QID with its servers grouped underneath (collapsed outline).
10. Infrastructure Team and 11. Application Team.

Every tab has a title and subtitle, headers on row 4 with frozen panes, landscape fit-to-width printing, a footer and a tab colour. Percentages and totals are formulas. Narrative cells that need a human decision say `PROPOSED - owner to confirm`. Any text value starting with `=`, `+`, `-`, `@`, tab or CR is written as text with a leading apostrophe, so no cell taken from scan data can run as a formula. With no open findings the workbook has only the Summary tab, which says so.

### QA checks

Fifteen checks run on the workbook model before it is saved: totals match across Summary, phases, OS run sheets, team tabs and pivot; severity fills match their labels; no OT host in a registry affected list; every command comes from the rule files and carries a status; no placeholder text other than the two approved markers; no en or em dashes; unconfirmed role names are italic; every sheet has its freeze panes, tab colour, footer, landscape and fit-to-width settings; and the results are complete, so a run cut short at the page or host limit fails QA. If a check fails, the workbook is not saved and the command exits 1, unless `--allow-qa-fail` is given.

### API calls and limits

1. Host List Detection, as above, with `show_tags=1`, `show_results=1`, `show_qds=1`, `show_qds_factors=1`, `show_reopened_info=1` and `show_asset_id=1`, paged with `id_min` under the same rules and caps as `qualys hosts`.
2. Knowledge Base, `details=All`, in batches of 100 QIDs.
3. With `--scores` only: Host List (`/api/2.0/fo/asset/host/`) with `show_trurisk=1`, 500 host IDs per call.

Requests are sequential. On HTTP 409 or 429 the client reads `X-RateLimit-ToWait-Sec`, waits (30 s when absent, at most 120 s) and retries once.

## qualys auscert: AusCert bulletins and SLA

`qualys auscert` downloads the public AusCert bulletin RSS feed, keeps its own SQLite store, compares those bulletins with Qualys assets, and reports remediation SLA. The feed needs no key and returns the latest items. Each fetch adds new bulletins and keeps ones already stored, so history grows past the latest feed.

```
qualys auscert configure
qualys auscert fetch
qualys auscert agent
qualys auscert status
qualys auscert list
qualys auscert show ESB-2099.0001
qualys auscert compare
qualys auscert compare --bulletin ESB-2099.0001
qualys auscert sla
qualys auscert sla --bulletin ESB-2099.0001
qualys auscert init-policy
```

| Subcommand | What it does |
| --- | --- |
| `configure` | Show the fetch schedule, or set it with `--interval` (default 1 hour) |
| `fetch` | Download the public RSS feed once and store the bulletins |
| `agent` | Fetch now, then again on the configured interval |
| `status` | Bulletin count and freshness |
| `list` | Stored bulletins, newest published date first. Local store only |
| `show` | One stored bulletin, including CVEs, product and link. Local store only |
| `compare` | Match stored bulletins to Qualys hosts and detections |
| `sla` | Remediation SLA for each matched Qualys detection on each asset |
| `init-policy` | Write example `sla.toml` and `outside-policy.toml` for the analyst to edit |

On macOS the store is `~/Library/Application Support/qualys-cli/auscert/bulletins.db`, beside the schedule file `config.toml` in that same `auscert` folder. `QUALYS_AUSCERT_HOME` overrides the folder. `--database` overrides the SQLite file. Top-level `qualys configure` is unchanged and still sets Qualys API credentials.

### Schedule and agent

`qualys auscert configure` with no `--interval` prints the current settings. `--interval` accepts seconds or a suffix such as `30m` or `1h`. The value must be at least 60 seconds and at most 7 days.

`qualys auscert agent` fetches immediately, then waits for the configured interval. `qualys auscert agent --once` fetches once and exits. A launchd agent on macOS can run the binary with argument `auscert agent`. This tool does not install that agent. Example, with the binary path adjusted to the machine:

```
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>qualys-cli.auscert</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/qualys</string>
    <string>auscert</string>
    <string>agent</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
```

### Freshness

When `status`, `compare` or `sla` runs, the store is stale if it has never been fetched successfully, or if the last successful fetch is older than the configured interval. The CLI then fetches once and says so on stderr. If that fetch fails, the command exits 1, reports the real error, and does not present stale bulletin data as current. `--no-fetch` skips the fetch and fails when the data is not current. Qualys credentials are never printed.

### List and show

`qualys auscert list` and `qualys auscert show` read the local store only. They do not fetch the RSS feed and they do not call Qualys. `list` prints bulletin ID, published date, title, CVSS and CVE count, newest parsed date first. Published dates are the RSS text, for example `Wed, 23 Dec 2026 00:31:08 +0000`. A bulletin with a missing or unparseable date is listed last. Equal dates, and undated bulletins, stay in bulletin ID order. `show` needs the bulletin ID. An unknown ID is an error.

### Matching

`--bulletin` on `compare` and `sla` selects one or more bulletin IDs, repeatable or comma separated. Only those bulletins are compared, so only their CVEs are looked up. Without `--bulletin`, every stored bulletin is compared. An unknown ID is an error that names the ID. Matching is by bulletin ID, not by list position. IDs are matched without regard to case. Stored IDs are the ESB or ASB identifiers from the feed.

Each CVE to QID result is cached by CVE, including CVEs with no Knowledge Base match. The cache is kept in the bulletin store and stays until you refresh. `--refresh` on `compare` and `sla` ignores the cache for the CVEs in that run and replaces those entries. Host lists are looked up fresh every time.

Bulletins have CVE names and no host. Each CVE is resolved to QIDs with the Knowledge Base (`cve=`), then Host List Detection is called for those QIDs with status New, Active, Re-Opened and Fixed. A bulletin matches a Qualys detection when the detection QID is one of those QIDs and the Knowledge Base CVEs overlap the bulletin CVEs. Qualys severity is taken from the detection, or from the Knowledge Base when the detection has none. The Qualys PATCHABLE flag is shown separately from severity. `--tag` uses the same Host List Detection tag filter as `qualys hosts --tag`.

### SLA

The clock starts at Qualys `FIRST_FOUND_DATETIME` for that QID on that asset. When the detection is Fixed, the clock ends at `LAST_FIXED_DATETIME`. Open findings are measured to now, or to `--as-of`. Elapsed whole days less than or equal to the SLA days are `within SLA`; more days are `breached`.

SLA days are not built in. Run `qualys auscert init-policy` and set:

| Key | Used for |
| --- | --- |
| `severity_5_outside_policy_days` | Severity 5 findings that are not patchable, and patchable severity 5 findings listed in `outside-policy.toml` |
| `severity_5_patchable_days` | Severity 5 findings with Qualys PATCHABLE 1 that are not on the outside-policy list |
| `severity_4_days` | Severity 4 |
| `severity_3_days` | Severity 3 |

The SLA class names the rule that applied: `severity 5 patchable`, `severity 5 not patchable`, or `severity 5 listed outside policy`. Severity 1 and 2 are shown as `No SLA set`. If a needed day count is missing, the verdict is `SLA days not configured`.

The analyst lists QIDs and CVEs in `outside-policy.toml` for patchable severity 5 findings that sit outside the patching policy. A finding is listed when its QID is listed or any of its CVEs is listed. A severity 5 finding that Qualys marks not patchable uses `severity_5_outside_policy_days` even when it is not listed, because those findings often need an upgrade rather than a short patch window.

Policy files live in `auscert/` beside `config.toml`, or in `--policy-dir`.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store |
| `--bulletin <ID[,ID...]>` | On `compare` and `sla`: compare only these bulletin IDs |
| `--refresh` | On `compare` and `sla`: look the selected CVEs up again and replace the cache |
| `--policy-dir <DIR>` | Folder with `sla.toml` and `outside-policy.toml` |
| `--interval <INTERVAL>` | On `configure`: set the fetch interval |
| `--once` | On `agent`: fetch once and exit |
| `--tag` / `--tag-match` | Limit Qualys hosts by asset tag |
| `--as-of <DATE>` | Clock end for open findings |
| `--export <csv\|json>` | Write a new table file (never overwrites; CSV formula guard applied) |
| `--no-fetch` | Do not fetch; fail if the bulletin data is not current |
| `--profile`, `-v/--verbose` | As on `hosts` |

`--json` and `-o` work as on other commands.

## qualys gui: terminal UI

```
qualys gui
qualys gui --profile eu
NO_COLOR=1 qualys gui
```

A full-screen, DOS-style terminal UI (not a desktop app). Needs an interactive terminal of at least 80x24.

### Search

Type and press Enter:

- a QID: title, severity, CVEs and an AFFECTED HOSTS table;
- a CVE id (`CVE-YYYY-NNNN`): the QIDs that reference it, pick one with Enter;
- `tag:Web-Tier`, `tag:Web-Tier,SITE-A` (any) or `tag:all:Web-Tier,SITE-A` (every tag): the tagged hosts and their detections;
- an IP or hostname, or `findings:192.0.2.10`, `findings:host01.example.test`, `findings:tag:SITE-A`: open findings severity 3 to 5.

#### TAG field

The search screen has an optional TAG field under SEARCH. TAB and SHIFT+TAB move between the two fields, and ENTER runs the search from either field.

- SEARCH is a QID or a CVE id and TAG is filled: the affected hosts are limited to hosts that carry that Qualys asset tag (the same Host List Detection tag filter as `qualys hosts --tag`). A CVE that maps to several QIDs keeps the tag for every QID you pick. The detection status stays New, Active and Re-Opened, as for a QID search without a tag.
- TAG empty: the search behaves exactly as before.
- SEARCH is an IP, a hostname, `findings:host` or `tag:Name` and TAG is filled: the tag is ignored, the search runs as normal, and a one-line note says that a tag only applies to QID or CVE searches.
- `tag:Name` in SEARCH keeps working as before.
- If the tag is unknown, or hosts carry it but none has an open detection for the QID, the status line says so.

The command line equivalent is `qualys hosts --qid 900001 --tag SITE-A` or `qualys hosts --cve CVE-2099-0001 --tag SITE-A`, which already existed. When no host matches, it now names the tag.

Keys: UP/DOWN, PGUP/PGDN, HOME/END move; ENTER opens detail; ESC goes back or cancels a lookup; `/` or S starts a new search; E then C or J exports CSV or JSON (never overwrites; formula-injection guard applied); C copies IPs through the terminal (OSC 52); F2 opens the Runbook screen; F3 opens the AusCert screen; Q or Ctrl+C quits.

### Runbook screen

Press F2 on the search screen. The form has:

| Field | Values |
| --- | --- |
| Build for | One site, All sites or Tags (LEFT/RIGHT) |
| Site | The site tags from `sites.toml` (LEFT/RIGHT) |
| Tags | Tag names, comma separated (typed) |
| Severity | 3-5, 4-5 or 5 |
| Re-Opened | Include Re-Opened findings (SPACE) |
| Scores | Add ARS, ACS and TruRisk (SPACE) |
| Output | Folder for the workbooks (typed, default the current folder) |

The rules folder is shown read-only, with a note when built-in examples are in use. UP/DOWN moves between fields, ENTER builds. The form is validated exactly like the command line. The build runs in the background with progress lines, then shows each workbook path and any QA failure. ESC returns to search and F2 brings the same form back.

### AusCert screen

Press F3 on the search screen. The list reads the same local bulletin store as `qualys auscert list`, including `QUALYS_AUSCERT_HOME`. It does not fetch the RSS feed and does not call Qualys until Enter. If the store is missing or empty, the status line says to run `qualys auscert fetch`. Columns match `qualys auscert list`, newest parsed published time first. Type to filter by bulletin ID, title or CVE. Enter looks up that bulletin's CVEs in the Knowledge Base, one request per CVE, and lists QID, title, severity and the matched CVE. Cached CVEs are reused, and the status line says when those results were saved. A CVE with no Knowledge Base match is shown as a note and is cached too. R on the QID list looks that bulletin's CVEs up again and replaces the cache. Enter on a QID lists hosts with status New, Active or Re-Opened. Fixed is excluded. Host lists stay in memory only while the GUI is running, and the host screen says whether they came from the cache. R on the host screen looks that QID up again and replaces the cached hosts. The lookup runs in the background. While CVEs are checked, the progress line counts cached CVEs and looked up CVEs separately. ESC cancels a running lookup and returns one level: hosts to QIDs, QIDs to the bulletin list, bulletin list to search. CVEs that finished before a cancel or failure stay in the cache.

## qualys docs and qualys swagger

```
qualys docs api
qualys docs cli
qualys docs api --path-only
qualys swagger show
```

`qualys docs api` (or `qualys swagger show`) writes the offline Swagger page for the Qualys calls this tool makes (source `docs/api/qualys-api.yaml`) and opens it. `qualys docs cli` does the same for the command reference. `--path-only` prints the HTML path and does not open a browser.

## qualys uninstall and qualys logout

```
qualys uninstall --dry-run
qualys uninstall
qualys uninstall --yes
qualys logout
qualys logout --dry-run
```

| Flag | Meaning |
| --- | --- |
| `--dry-run` | List what would be removed and change nothing |
| `-y, --yes` | Uninstall: do not ask (required when not in a terminal). Logout: accepted for scripts; logout never prompts |

Uninstall removes the stored password of every known profile, the config directory (including `sites.toml` and the `runbook/` rules folder) and any cache or data directories. Logout removes only the stored passwords. Exported files and workbooks are not touched. The program itself is never deleted; uninstall prints the command to remove it. After the macOS `.pkg`, that path is `/usr/local/bin/qualys`. After the Windows MSI, remove `qualys-cli` from Apps & features (the installer also drops its system `PATH` entry). A portable `.exe` is locked while it is running, so stop it first.

## Build from source

Requires a stable Rust toolchain. On Linux, Secret Service support needs `libdbus-1-dev` and `pkg-config`.

```
cargo build --release --locked
./target/release/qualys --version
```

The checks CI runs on Ubuntu, macOS and Windows:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run --locked --bin gen-docs -- --check
```

When you add a command, give it an `after_long_help` examples block (each example is parsed by a test) and add it to `SUBCOMMANDS` in `tests/help.rs`. Regenerate `docs/cli/` with `cargo run --bin gen-docs`. Tests use synthetic fixtures in `src/testdata/` and `examples/runbook/` only.

## Licence, contributing and security

MIT. See `LICENSE`. The bundled Swagger UI under `docs/api/vendor/` keeps its own Apache-2.0 licence. The crate is not published to crates.io. See `CONTRIBUTING.md` and `SECURITY.md`.
