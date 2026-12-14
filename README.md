# qualys-cli

A terminal tool for Qualys. Look up QIDs and CVEs, list affected hosts and open findings, follow severity trends, browse it all in a full-screen terminal UI, and build a patch remediation workbook (Excel) for a site or a set of asset tags.

Version 1.2.1. Works on Linux x86_64, macOS (Apple Silicon and Intel) and Windows x86_64.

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
- [qualys gui](#qualys-gui-terminal-ui)
- [qualys docs and qualys swagger](#qualys-docs-and-qualys-swagger)
- [qualys uninstall and qualys logout](#qualys-uninstall-and-qualys-logout)
- [Build from source](#build-from-source)
- [Licence, contributing and security](#licence-contributing-and-security)

## Install

Download from the [v1.2.1 release](https://github.com/danieldejager/qualys-cli/releases/tag/v1.2.1). It has four assets:

| Asset | Contents |
| --- | --- |
| `qualys-v1.2.1-macos-universal.tar.gz` | One macOS `qualys` binary with arm64 and x86_64 slices, signed with a Developer ID Application certificate and notarised by Apple, plus `LICENSE` and `README.md` |
| `qualys-v1.2.1-linux-x86_64.tar.gz` | Linux x86_64 `qualys` (links libdbus for Secret Service), plus `LICENSE` and `README.md` |
| `qualys-v1.2.1-windows-x86_64.zip` | Windows x86_64 (MSVC) `qualys.exe`, plus `LICENSE` and `README.md` |
| `SHA256SUMS` | SHA-256 of the three archives |

Each archive unpacks to a folder with the same name as the archive.

### macOS (signed and notarised)

```
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.2.1/qualys-v1.2.1-macos-universal.tar.gz
curl -LO https://github.com/danieldejager/qualys-cli/releases/download/v1.2.1/SHA256SUMS
grep macos-universal SHA256SUMS | shasum -a 256 -c -
tar -xzf qualys-v1.2.1-macos-universal.tar.gz
cd qualys-v1.2.1-macos-universal
codesign --verify --strict --verbose=2 ./qualys
lipo -info ./qualys
./qualys --version
```

What to expect:

- `shasum` prints `qualys-v1.2.1-macos-universal.tar.gz: OK`.
- `codesign --verify --strict --verbose=2 ./qualys` prints `valid on disk` and `satisfies its Designated Requirement`. `codesign --display --verbose=4 ./qualys` shows the Developer ID Application authority and the hardened runtime.
- `lipo -info` lists `x86_64 arm64`.
- `./qualys --version` prints `qualys 1.2.1`.

A bare executable cannot hold a stapled ticket, so Gatekeeper checks the notarisation ticket online the first time a downloaded copy runs. Move the binary somewhere on your PATH, for example `sudo mv ./qualys /usr/local/bin/`.

### Linux

```
grep linux-x86_64 SHA256SUMS | sha256sum -c -
tar -xzf qualys-v1.2.1-linux-x86_64.tar.gz
./qualys-v1.2.1-linux-x86_64/qualys --version
```

The binary needs libdbus at run time (present on desktop distributions). Without a Secret Service daemon, supply the password with `QUALYS_PASSWORD`.

### Windows

Unpack `qualys-v1.2.1-windows-x86_64.zip` and run `qualys.exe` from PowerShell or Windows Terminal. Check the archive with `Get-FileHash .\qualys-v1.2.1-windows-x86_64.zip -Algorithm SHA256` against `SHA256SUMS`. If SmartScreen appears, choose More info, then Run anyway.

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
| `qualys gui` | Full-screen lookup by QID, CVE, IP, hostname or tag, plus the Runbook screen |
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

```
qualys runbook --site SITE-A
qualys runbook --site all
qualys runbook --tag Web-Tier --tag SITE-B
qualys runbook --tag Web-Tier,SITE-B --tag-match all
qualys runbook --site SITE-A --sev 5 --include-reopened --scores
qualys runbook --from-csv scan_report.csv --site SITE-A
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
- Two exclusions are always on and never reach a workbook: `filter_superseded_qids=1` removes QIDs superseded by another QID on the same host, and `arf_kernel_filter=1` removes kernel vulnerabilities found on non-running Linux kernels. Both parameters are documented on the Qualys [Host List Detection](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm) API page. With `--from-csv` the file must prove both, or the run stops (see Offline: --from-csv). The Summary tab and the JSON `exclusions` object show, for each reason, whether it was applied at source by Qualys (which does not report a count) or in this run (with the count).
- Duplicate rows (same host and QID) are dropped and counted.

### Flags

| Flag | Meaning |
| --- | --- |
| `--site <TAG|all>` | Site code, which is the Qualys asset tag name (repeatable, comma separated), or `all` for every site in `sites.toml`. One workbook per site |
| `--tag <NAME[,NAME...]>` | Asset tag names (repeatable, comma separated). One workbook |
| `--tag-match <any|all>` | How several `--tag` names match a host: any (default) or all |
| `--from-csv <FILE>` | Build from a Qualys CSV export instead of the API. The file must prove that superseded QIDs and non-running kernel findings are left out, or the run stops. With `--tag` or `--site`, rows are kept by the Associated Tags column |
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

All decisions live in local files in the rules folder (default `runbook/` beside `config.toml`). `qualys runbook --init-rules` writes the generic examples from `examples/runbook/` there for editing (mode 0600 on Linux and macOS). A missing file falls back to the built-in example and the workbook says so.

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

### Offline: --from-csv

`--from-csv` reads a Qualys CSV export (UTF-8, with or without BOM, or Windows-1252). Missing required columns (IP, DNS, OS, QID, Title, Severity, Vuln Status, First Detected) are reported by name.

Superseded QIDs and non-running kernel findings must never reach a workbook, so the file has to prove both exclusions. If it cannot, the run stops with an error that says what is missing, and nothing is saved. There is no override, and `--allow-qa-fail` does not apply.

- Superseded QIDs: a line above the column header must echo `filter_superseded_qids=1` (as `"filter_superseded_qids","1"` or `filter_superseded_qids=1`). Qualys decides supersession per host, from the QIDs detected on that host, and marks no superseded rows; the KnowledgeBase API has no supersession field. So superseded rows cannot be removed after export.
- Non-running kernels: an `Affect Running Kernel` (or `AFFECT_RUNNING_KERNEL`) column, where rows with 0 are removed and counted, rows with 1 are kept, and empty means not kernel related; or an echoed `arf_kernel_filter=1` or `3`, which return no non-running kernel findings.

A Host List Detection export with `output_format=CSV`, `echo_request=1` (which lists the request parameters in the header), `filter_superseded_qids=1` and `arf_kernel_filter=4` meets both. Scan report CSVs exported from a report template do not carry either signal in a documented form, so they are refused; run without `--from-csv` to pull from the API instead. See `examples/runbook/scan_report_synthetic.csv`.

Sources: [Host List Detection](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm), [Cloud Platform 10.8 API release notes](https://cdn2.qualys.com/docs/release-notes/qualys-cloud-platform-10.8-api-release-notes.pdf), [patch supersedence](https://docs.qualys.com/en/vm/latest/search_lists/search_lists_exclude_superseded_patches.htm), [KnowledgeBase](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/kbase/knowledgebase.htm).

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

Keys: UP/DOWN, PGUP/PGDN, HOME/END move; ENTER opens detail; ESC goes back or cancels a lookup; `/` or S starts a new search; E then C or J exports CSV or JSON (never overwrites; formula-injection guard applied); C copies IPs through the terminal (OSC 52); F2 opens the Runbook screen; Q or Ctrl+C quits.

### Runbook screen

Press F2 on the search screen. The form has:

| Field | Values |
| --- | --- |
| Build for | One site, All sites or Tags (LEFT/RIGHT) |
| Site | The site tags from `sites.toml` (LEFT/RIGHT) |
| Tags | Tag names, comma separated (typed) |
| CSV file | Optional CSV export for offline mode (typed) |
| Severity | 3-5, 4-5 or 5 |
| Re-Opened | Include Re-Opened findings (SPACE) |
| Scores | Add ARS, ACS and TruRisk (SPACE) |
| Output | Folder for the workbooks (typed, default the current folder) |

The rules folder is shown read-only, with a note when built-in examples are in use. UP/DOWN moves between fields, ENTER builds. The form is validated exactly like the command line. The build runs in the background with progress lines, then shows each workbook path and any QA failure. ESC returns to search and F2 brings the same form back.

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

Uninstall removes the stored password of every known profile, the config directory (including `sites.toml` and the `runbook/` rules folder) and any cache or data directories. Logout removes only the stored passwords. Exported files and workbooks are not touched. The program itself is never deleted; uninstall prints the command to remove it.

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
