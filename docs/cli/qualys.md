# qualys CLI reference

Generated from the clap command and the JSON schemas. Do not edit by hand.
Refresh with `cargo run --bin gen-docs`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success, including an empty result and a cancelled uninstall |
| 1 | Operational error: network, API, credentials, a QID that was not found, a removal that failed |
| 2 | Usage error: unknown flag, missing required flag, conflicting flags |

With `--json` or `-o` / `--output`, a failure is one JSON object on stderr: `{"error":"..."}`.
Stdout is empty. The schema is [error](schema/error.json).

## JSON output

| Command | Schema |
| --- | --- |
| `qualys kb --json` | [kb](schema/kb.json) |
| `qualys hosts --qid` or `--cve` or `--tag` `--json` | [hosts](schema/hosts.json) |
| `qualys findings --json` | [findings](schema/findings.json) |
| GUI findings export (E then J) | [findings-export](schema/findings-export.json) (a JSON array of rows) |
| `qualys hosts --export json` and the GUI JSON export | [host-export](schema/host-export.json) (a JSON array of rows) |
| `qualys hosts --status --json` | [hosts-status](schema/hosts-status.json) |
| `qualys configure --show --json` | [configure-show](schema/configure-show.json) |
| `qualys uninstall --json` and `qualys logout --json` | [uninstall](schema/uninstall.json) |
| `qualys gui --json` | no success document; stderr is [error](schema/error.json) and the exit code is 2 |
| `qualys auscert status --json` | [auscert-status](schema/auscert-status.json) |
| `qualys auscert compare --json` | [auscert-compare](schema/auscert-compare.json) |
| `qualys auscert sla --json` | [auscert-sla](schema/auscert-sla.json) |
| `qualys auscert init-policy --json` | [auscert-init-policy](schema/auscert-init-policy.json) |
| `qualys auscert configure --json` | [auscert-configure](schema/auscert-configure.json) |
| `qualys auscert list --json` | [auscert-list](schema/auscert-list.json) |
| `qualys auscert show --json` | [auscert-show](schema/auscert-show.json) |

`--output FILE` writes that document to the file and leaves stdout empty. It implies `--json`.

## `qualys`

Terminal tool for Qualys

### Global flags

| Flag | Meaning |
| --- | --- |
| `--banner` | Print the picture banner even after the first run |
| `--no-banner` | Do not print the picture banner |
| `--plain` | No picture and no colour. On gui, exit and use kb, hosts or findings instead |
| `--json` | One JSON document on stdout, or in --output. No banner or other text on stdout. Errors on stderr are JSON objects |
| `-o, --output <FILE>` | Write that JSON to a file instead of stdout. Implies --json |

### Examples

Examples:
  # Set up the default profile (prompts, tests the connection, then saves)
  qualys configure

  # Look up a QID in the Knowledge Base
  qualys kb --qid 6600963

  # List hosts with an open detection for that QID
  qualys hosts --qid 6600963

  # Open findings for one host (all severities), or for an asset tag
  qualys findings --host 192.0.2.10
  qualys findings --ip 192.0.2.10
  qualys findings --tag SITE-B

  # List hosts affected by a CVE (resolved to QIDs first)
  qualys hosts --cve CVE-2024-12345

  # Severity 4 and 5 trend over the last 90 days by status
  qualys hosts --status --sev 4,5 --days 90 --trend

  # Remove stored credentials only, or everything the CLI stores
  qualys logout
  qualys uninstall --dry-run

  # Full-screen lookup by QID or CVE
  qualys gui

  # The picture is shown on the first run only. Force it again with --banner
  qualys --banner kb --qid 6600963

  # Text output with no picture
  qualys --no-banner kb --qid 6600963

  # No picture and no colour. gui refuses this and names kb, hosts and findings
  qualys --plain hosts --qid 6600963

  # Compare AusCert bulletins with Qualys assets
  qualys auscert compare
  qualys auscert sla
  qualys auscert status
  qualys auscert configure

  # Help for any command, either form
  qualys help hosts
  qualys hosts help

  # Offline Swagger page, or the CLI reference, without opening a browser
  qualys docs api --path-only
  qualys docs cli --path-only

## `qualys configure`

Set up API settings and credentials, test the connection, then save

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `--url <URL>` | API base URL, must be https (default https://qualysapi.qualys.com) |
| `--username <USERNAME>` | API username |
| `--password-stdin` | Read the password from stdin (first line). Never pass it as an argument |
| `--timeout <SECONDS>` | Request timeout in seconds (default 60) |
| `--no-verify-tls` | Do not verify TLS certificates (not recommended) |
| `--proxy <PROXY>` | HTTP(S) proxy URL, for example http://proxy.example:3128 |
| `--no-test` | Skip the connection test |
| `--show` | Print the non-secret settings for the profile |
| `--delete` | Remove the profile and its stored password |

### Examples

Examples:
  # Interactive setup: prompts for URL, username, password (hidden),
  # timeout, TLS and proxy, tests the connection, saves only on success
  qualys configure

  # Non-interactive setup, password read from stdin (never as an argument)
  printf '%s\n' "$QUALYS_PASSWORD" | qualys configure --url https://qualysapi.qualys.com --username myuser --password-stdin

  # A second profile for another platform, behind a proxy
  qualys configure --profile eu --url https://qualysapi.qualys.eu --proxy http://proxy.example:3128

  # Show the saved settings (password only as (stored) or (not stored))
  qualys configure --show
  qualys configure --profile eu --show

  # Remove a profile and its stored password
  qualys configure --profile eu --delete

  # Settings as JSON. credential_stored is "stored" or "not stored", never the secret
  qualys configure --show --json

  # The same JSON written to a file; stdout stays empty
  qualys configure --show --output settings.json

## `qualys kb`

Look up QIDs in the Qualys Knowledge Base (plain text)

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--list` | List the given QIDs (optional; same as without it) |
| `--qid <QID[,QID...]>` | QID or comma separated QIDs (repeatable, at most 100 per call) Required. |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `--raw` | Print the raw XML response instead of the parsed view |
| `-v, --verbose` | Print the request URL and form parameters (never credentials) and the response status, content type and size to stderr. Parse errors then include a short response snippet |

### Examples

Examples:
  # One QID
  qualys kb --qid 6600963

  # Several QIDs, comma separated or repeated (at most 100 per call)
  qualys kb --qid 6600963,38170
  qualys kb --qid 6600963 --qid 38170

  # Same lookup with the explicit --list form
  qualys kb --list --qid 6600963

  # Another profile, raw XML response
  qualys kb --profile eu --qid 6600963 --raw

  # Show the request URL and response size on stderr (never the password)
  qualys kb --qid 6600963 --verbose

  # One JSON document on stdout. Keys follow the current parser and may change
  qualys kb --qid 6600963 --json

  # Write that JSON to a file instead of stdout
  qualys kb --qid 6600963 --output qid.json

## `qualys hosts`

List hosts with a detection for QIDs or CVEs, or a severity trend by status

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--qid <QID[,QID...]>` | QID or comma separated QIDs (repeatable, at most 100 per call) |
| `--cve <CVE[,CVE...]>` | CVE id or comma separated CVE ids (repeatable), resolved to QIDs in the Knowledge Base; the resolved QIDs must fit in one call (at most 100) |
| `--status <STATUS[,STATUS...]>` | With --qid or --cve: detection status list New, Active, Re-Opened, Fixed (default New,Active,Re-Opened). On its own, with no value: status trend mode (see --sev, --days, --trend, --json) |
| `--sev <SEV[,SEV...]>` | Status mode: severities to report, 1 to 5, comma separated (default 4,5) |
| `--days <N>` | Status mode: window length in days ending now, 1 to 3650 (default 90) |
| `--trend` | Status mode: add weekly tables and a sparkline per severity |
| `--export <csv|json>` | Write the host table to a new file: csv or json |
| `--limit <LIMIT>` | Hosts per page (truncation_limit), 1 to 10000 (default 1000) |
| `--ips <IPS>` | Restrict to these IPs or ranges, for example 192.0.2.1-192.0.2.9 |
| `--ids <IDS>` | Restrict to these host IDs (comma list or ranges) |
| `--tag <NAME[,NAME...]>` | Asset tag name (repeatable, comma separated). Alone, lists detections on hosts with those tags. Also combines with --qid, --cve and --status |
| `--tag-match <any|all>` | How several --tag names match a host: any (default) or all |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `--raw` | Print the raw XML of every page instead of the parsed view |
| `-v, --verbose` | Print each request URL and form parameters (never credentials) and the response status, content type and size to stderr. Parse errors then include a short response snippet |

### Examples

Examples:
  # Hosts with a New, Active or Re-Opened detection for one QID
  qualys hosts --qid 6600963

  # Several QIDs, comma separated or repeated (at most 100 per call)
  qualys hosts --qid 6600963,38170
  qualys hosts --qid 6600963 --qid 38170

  # Only fixed detections, 500 hosts per page
  qualys hosts --qid 6600963 --status Fixed --limit 500

  # Restrict to an IP range or to host IDs
  qualys hosts --qid 6600963 --ips 192.0.2.1-192.0.2.9
  qualys hosts --qid 6600963 --ids 12345,12350-12360

  # Hosts affected by a CVE: the CVE is resolved to its QIDs in the
  # Knowledge Base first (printed to stderr), then listed as with --qid
  qualys hosts --cve CVE-2024-12345

  # Several CVEs, comma separated or repeated; QIDs are deduplicated
  qualys hosts --cve CVE-2024-12345,CVE-2023-4567
  qualys hosts --cve cve-2024-12345 --status Fixed --limit 500

  # Another profile, raw XML of every page
  qualys hosts --profile eu --qid 6600963 --raw

  # Show the request URL and response size on stderr (never the password)
  qualys hosts --qid 6600963 --verbose

  # Status mode: severity 4 and 5 summary for the last 90 days
  qualys hosts --status

  # Weekly trend tables and sparklines
  qualys hosts --status --sev 4,5 --days 90 --trend

  # Severity 5 only over 30 days, as JSON for scripts
  qualys hosts --status --sev 5 --days 30 --json

  # All severities over a year, weekly trend, one IP range
  qualys hosts --status --sev 1,2,3,4,5 --days 365 --trend --ips 192.0.2.1-192.0.2.254

  # Same troubleshooting flag in status mode
  qualys hosts --status --verbose

  # Host list as one JSON document. Keys follow the current parser
  qualys hosts --qid 6600963 --json

  # Write that JSON to a file. -o implies --json
  qualys hosts --qid 6600963 -o hosts.json

  # Also write the host table to a new file (csv or json)
  qualys hosts --qid 6600963 --export csv
  qualys hosts --cve CVE-2024-12345 --export json

  # Hosts that have the asset tag Web (any detection, default statuses)
  qualys hosts --tag Web

  # Several tags: repeated or comma separated. any is the default
  qualys hosts --tag Web,Database --tag Linux
  qualys hosts --tag Web --tag Database --tag-match any

  # Only hosts that have every listed tag
  qualys hosts --tag Web,Database --tag-match all

  # Tags narrow a QID, a CVE or a status trend
  qualys hosts --qid 6600963 --tag Web
  qualys hosts --cve CVE-2024-12345 --tag Web,Database --tag-match all
  qualys hosts --status Fixed --tag Web
  qualys hosts --status --tag Web --json

  # Tag list as JSON, in a file, or exported
  qualys hosts --tag Web --json
  qualys hosts --tag Web -o hosts.json
  qualys hosts --tag Web --export json

One of --qid, --cve, --tag or --status (with no value) is required.
--tag may be used alone or with --qid, --cve or --status.
--tag-match any (the default) or all selects hosts with any tag or every tag.
--status with a value (for example --status Fixed) filters --qid, --cve or --tag.
--sev, --days and --trend work only in status mode.
--json is the machine-readable form of a host list and of status mode.

## `qualys findings`

List open findings for a host or an asset tag

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--host <HOST>` | One host: an IPv4 address, an IPv6 address, or a DNS or NetBIOS name |
| `--tag <NAME[,NAME...]>` | Asset tag name (repeatable, comma separated). Alone, or with --host |
| `--tag-match <any|all>` | How several --tag names match a host: any (default) or all |
| `--sev <SEV[,SEV...]>` | Severities to list, 1 to 5, comma separated (default: all) |
| `--patchable` | Only KnowledgeBase records with a patch available (PATCHABLE 1) |
| `--limit <LIMIT>` | Hosts per page (truncation_limit), 1 to 10000 (default 1000) |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `-v, --verbose` | Print each request URL and form parameters (never credentials) and the response status, content type and size to stderr. Parse errors then include a short response snippet |

### Examples

Examples:
  # Open findings on one host, by IP (all severities, including non-patchable)
  qualys findings --host 192.0.2.10
  qualys findings --ip 192.0.2.10

  # The same host by DNS name, short hostname or NetBIOS name
  qualys findings --host host-a.example.invalid

  # Severity 3 to 5 only (Serious, Critical, Urgent)
  qualys findings --host 192.0.2.10 --sev 3,4,5

  # Only KnowledgeBase records with a patch available
  qualys findings --host 192.0.2.10 --patchable

  # Every host with the asset tag SITE-B
  qualys findings --tag SITE-B

  # One host, and only if it has that tag
  qualys findings --host host-a.example.invalid --tag SITE-B

  # Several tags: repeated or comma separated. any is the default
  qualys findings --tag Web,Database --tag Linux
  qualys findings --tag Web --tag Database --tag-match all

  # One JSON document on stdout. Keys follow the current parser and may change
  qualys findings --host 192.0.2.10 --json

  # Write that JSON to a file. -o implies --json
  qualys findings --tag SITE-B -o findings.json

  # Another profile, with the request URL on stderr (never the password)
  qualys findings --profile eu --tag SITE-B --verbose

Host List Detection is called with status New, Active, Re-Opened.
By default every open detection is listed (all severities). --sev
narrows to those levels and is also sent as severities on the detection
request. --patchable keeps only KnowledgeBase records with PATCHABLE 1
and sends is_patchable=1, in batches of at most 100 QIDs. An IPv4
address is sent as ips (--host and --ip are the same flag). An IPv6
address is sent as ipv6 when no --tag is set, and matched locally when
--tag is set, because the detection API rejects other target filters
together with ipv6. A hostname is matched against DNS, DNS_DATA
hostname, FQDN and NetBIOS after the detection list returns: Host List
Detection has no hostname filter. Combine --host with --tag to narrow
that list.

This command lists findings. It does not deploy patches.
Whether a fix needs a reboot is not in these APIs. Reboot information
belongs to the Qualys Patch Management module, which this command does
not call.

One of --host/--ip or --tag is required. --tag-match needs --tag.
--json is the machine-readable form.

## `qualys runbook`

Build a patch remediation workbook (Excel) for a site or asset tags

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--tag <NAME[,NAME...]>` | Asset tag name (repeatable, comma separated). Hosts with any of the tags are included (see --tag-match) |
| `--site <TAG|all>` | Site code, which is the Qualys asset tag name (repeatable, comma separated), or "all" for every site in sites.toml. One workbook per site |
| `--tag-match <any|all>` | How several --tag names match a host: any (default) or all |
| `--sev <SEV[,SEV...]|3-5>` | Severities to include, 3 to 5 only: list or range (default 3-5) |
| `--include-reopened` | Count Re-Opened findings in the workbook (default: listed but excluded) |
| `--type <confirmed|potential|both>` | Detection type: confirmed (default), potential or both |
| `--scores` | Add ARS, ACS and TruRisk columns (one extra Host List call per 500 hosts) |
| `--rules-dir <DIR>` | Folder with the rule files (default: runbook folder beside config.toml) |
| `--doc-ref <TEXT>` | Document reference for the footer and file name (default from programme.toml) |
| `--xlsx <FILE>` | Workbook file to write (one selection only) |
| `--out-dir <DIR>` | Folder for the workbooks (default: current folder) |
| `--force` | Replace an existing workbook, or with --init-rules existing rule files |
| `--allow-qa-fail` | Save the workbook even when a QA check fails (exit code is still 1) |
| `--limit <LIMIT>` | Hosts per detection page (truncation_limit), 1 to 10000 (default 1000) |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `--list-sites` | Print the site tags from sites.toml and exit |
| `--init-rules` | Write the example rule files and sites.toml for editing, then exit |
| `-v, --verbose` | Print each request and the rate-limit headers to stderr (never credentials) |

### Examples

Examples:
  # Workbook for one site. A site code is the Qualys asset tag name
  qualys runbook --site SITE-A

  # One workbook per site listed in sites.toml (beside config.toml)
  qualys runbook --site all
  qualys runbook --list-sites

  # Hosts with any of these tags (repeatable, comma separated)
  qualys runbook --tag Web-Tier --tag SITE-B
  qualys runbook --tag Web-Tier,SITE-B --tag-match all

  # Only severity 5, include Re-Opened findings, add ARS, ACS and TruRisk
  qualys runbook --site SITE-A --sev 5 --include-reopened --scores

  # Choose the file or folder; never overwrites unless --force
  qualys runbook --site SITE-A --xlsx runbook-site-a.xlsx --force
  qualys runbook --site all --out-dir reports

  # Copy the example rule files to edit them (in the config folder)
  qualys runbook --init-rules

  # Summary as one JSON document, workbook path included
  qualys runbook --site SITE-A --json

## `qualys auscert`

Compare AusCert alerts with Qualys assets and report remediation SLA

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Examples

Examples:
  # Show the bulletin store and fetch schedule
  qualys auscert status

  # Set the agent fetch interval (default 1 hour)
  qualys auscert configure --interval 1h

  # List stored bulletins, newest first
  qualys auscert list

  # Compare stored bulletins with Qualys assets
  qualys auscert compare
  qualys auscert compare --bulletin ESB-2099.0001

  # Remediation SLA for matched Qualys detections
  qualys auscert sla

  # Fetch the public RSS feed once
  qualys auscert fetch

  # Run the fetch agent in the foreground
  qualys auscert agent

  # Write example SLA and outside-policy files for the analyst to edit
  qualys auscert init-policy

  # Help for a subcommand
  qualys auscert compare help
  qualys help auscert sla

## `qualys auscert status`

Show bulletin count and freshness

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |
| `--no-fetch` | Do not fetch. Fails if the bulletin data is not current |

### Examples

Examples:
  # Show bulletin count and freshness
  qualys auscert status

  # A store outside the default auscert directory
  qualys auscert status --database /tmp/bulletins.db

  # JSON freshness document
  qualys auscert status --json

## `qualys auscert configure`

Show or set the bulletin fetch schedule

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--interval <INTERVAL>` | Fetch interval, for example 1h, 30m or 3600 (default 1h) |

### Examples

Examples:
  # Show the current schedule (default 1 hour)
  qualys auscert configure

  # Fetch every hour
  qualys auscert configure --interval 1h

  # Fetch every 30 minutes
  qualys auscert configure --interval 30m

  # Settings as JSON
  qualys auscert configure --json

## `qualys auscert fetch`

Download the public bulletin RSS feed once

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |

### Examples

Examples:
  # Download the public bulletin RSS feed once
  qualys auscert fetch

  # Store the feed in a chosen database
  qualys auscert fetch --database /tmp/bulletins.db

## `qualys auscert agent`

Fetch bulletins on the configured schedule

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |
| `--once` | Fetch once and exit |

### Examples

Examples:
  # Fetch now, then again on the configured interval
  qualys auscert agent

  # Fetch once and exit
  qualys auscert agent --once

  # Use a chosen database
  qualys auscert agent --database /tmp/bulletins.db

## `qualys auscert list`

List stored bulletins, newest first

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |

### Examples

Examples:
  # Stored bulletins, newest published date first
  qualys auscert list

  # JSON list
  qualys auscert list --json

  # A store outside the default auscert directory
  qualys auscert list --database /tmp/bulletins.db

## `qualys auscert show`

Show one stored bulletin

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `id <ID>` | AusCert bulletin ID, for example ESB-2099.0001 Required. |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |

### Examples

Examples:
  # One stored bulletin, including its CVEs
  qualys auscert show ESB-2099.0001

  # JSON detail
  qualys auscert show ESB-2099.0001 --json

  # A store outside the default auscert directory
  qualys auscert show ESB-2099.0001 --database /tmp/bulletins.db

## `qualys auscert compare`

Compare AusCert bulletins with Qualys assets

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |
| `--policy-dir <DIR>` | Folder with sla.toml and outside-policy.toml (default: auscert/ beside config.toml) |
| `--bulletin <ID[,ID...]>` | AusCert bulletin ID (repeatable, comma separated). Default: every stored bulletin |
| `--tag <NAME[,NAME...]>` | Asset tag name (repeatable, comma separated) |
| `--tag-match <any|all>` | How several --tag names match a host: any (default) or all |
| `--limit <LIMIT>` | Hosts per page (truncation_limit), 1 to 10000 (default 1000) |
| `--as-of <DATE>` | Measure open findings to this date (default: now). YYYY-MM-DD or RFC 3339 |
| `--export <csv|json>` | Write the table to a new file: csv or json |
| `--no-fetch` | Do not fetch. Fails if the bulletin data is not current |
| `--refresh` | Ignore the CVE cache and look the selected CVEs up again |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `-v, --verbose` | Print each request URL and form parameters (never credentials) to stderr |

### Examples

Examples:
  # Compare stored bulletins with Qualys
  qualys auscert compare

  # Compare one bulletin, or several IDs
  qualys auscert compare --bulletin ESB-2099.0001
  qualys auscert compare --bulletin ESB-2099.0001,ESB-2099.0002

  # Look the selected CVEs up again and replace the cache
  qualys auscert compare --bulletin ESB-2099.0001 --refresh

  # Limit Qualys hosts to an asset tag
  qualys auscert compare --tag SITE-A

  # JSON, or write that JSON to a file
  qualys auscert compare --json
  qualys auscert compare --output compare.json

  # Also write a CSV table (formula cells are guarded)
  qualys auscert compare --export csv

  # Read a fixture store and do not fetch
  qualys auscert compare --database /tmp/bulletins.db --no-fetch

## `qualys auscert sla`

Report remediation SLA for matched Qualys detections

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--database <FILE>` | Bulletin SQLite store (default: auscert/bulletins.db beside config.toml) |
| `--policy-dir <DIR>` | Folder with sla.toml and outside-policy.toml (default: auscert/ beside config.toml) |
| `--bulletin <ID[,ID...]>` | AusCert bulletin ID (repeatable, comma separated). Default: every stored bulletin |
| `--tag <NAME[,NAME...]>` | Asset tag name (repeatable, comma separated) |
| `--tag-match <any|all>` | How several --tag names match a host: any (default) or all |
| `--limit <LIMIT>` | Hosts per page (truncation_limit), 1 to 10000 (default 1000) |
| `--as-of <DATE>` | Measure open findings to this date (default: now). YYYY-MM-DD or RFC 3339 |
| `--export <csv|json>` | Write the table to a new file: csv or json |
| `--no-fetch` | Do not fetch. Fails if the bulletin data is not current |
| `--refresh` | Ignore the CVE cache and look the selected CVEs up again |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |
| `-v, --verbose` | Print each request URL and form parameters (never credentials) to stderr |

### Examples

Examples:
  # SLA for every matched Qualys detection
  qualys auscert sla

  # SLA for one bulletin only
  qualys auscert sla --bulletin ESB-2099.0001

  # Look the selected CVEs up again and replace the cache
  qualys auscert sla --bulletin ESB-2099.0001 --refresh

  # Measure open findings to a chosen as-of date
  qualys auscert sla --as-of 2026-12-23

  # JSON or CSV
  qualys auscert sla --json
  qualys auscert sla --export csv

  # Policy files in a chosen folder
  qualys auscert sla --policy-dir /tmp/auscert-policy

## `qualys auscert init-policy`

Write example SLA and outside-policy files

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--policy-dir <DIR>` | Folder for sla.toml and outside-policy.toml (default: auscert/ beside config.toml) |
| `--force` | Replace existing policy files |

### Examples

Examples:
  # Write sla.toml and outside-policy.toml beside config.toml
  qualys auscert init-policy

  # Replace existing example files
  qualys auscert init-policy --force

  # Paths as JSON
  qualys auscert init-policy --json

## `qualys gui`

Full-screen lookup by QID, CVE, IP, hostname or tag, plus AusCert

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--profile <PROFILE>` | Profile name (default: QUALYS_PROFILE or "default") |

### Examples

Examples:
  # Open the screen. Type a QID, a CVE id, an IP, a hostname, tag:Web,
  # or tag:all:Web,Database
  qualys gui

  # Inside the screen, type an IPv4/IPv6 address or hostname and press
  # Enter for open findings severity 3 to 5. findings:192.0.2.10 or
  # findings:tag:SITE-B does the same. findings:host-a.example.invalid
  # tag:SITE-B combines a host and a tag. There is no reboot checkbox.

  # Use another profile
  qualys gui --profile eu

  # Same layout without colours (any non-empty NO_COLOR)
  NO_COLOR=1 qualys gui

  # Full-screen lookup without the picture
  qualys gui --no-banner

  # Show the picture again after the first run
  qualys gui --banner

  # No picture and no colour: gui exits and names the text commands
  qualys gui --plain

  # The screen is not JSON; this exits with a JSON error on stderr
  qualys gui --json

  # Inside the screen, F3 opens stored AusCert bulletins. Enter looks
  # up one bulletin. This does not fetch the RSS feed.

Keys: UP/DOWN, PGUP/PGDN, HOME/END move; ENTER host detail or finding
detail; ESC back; / or S new search; E then C exports CSV, E then J
exports JSON (qid-<QID>-hosts.csv or .json, or findings-<host>.csv,
never overwrites); C copies the selected IP on a host or findings
table, and every IP on the host detail screen, through the terminal
(OSC 52); F2 Runbook; F3 AusCert; Q quits. Needs an interactive
terminal of at least 80x24.

F3 opens the AusCert bulletin list from the local store. It does not
fetch until Enter on a bulletin. Type to filter. ESC goes back one
level and cancels a running lookup. R on the QID list refreshes that
bulletin and replaces the CVE cache. R on the host screen refreshes
that QID. Host results stay in memory only while the GUI is running.

A findings search is an IP or hostname, findings:<host>,
findings:tag:Name, findings:tag:all:A,B, or findings:<host> tag:Name.
The GUI lists severity 3 to 5. The table is host, QID, severity and
title. Enter shows the description, CVEs and solution. Reboot state
is not available here.

## `qualys uninstall`

Remove stored credentials, config and cache from this computer

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--dry-run` | List what would be removed and change nothing |
| `-y, --yes` | Do not ask for confirmation (required when not in a terminal) |

### Examples

Examples:
  # List what would be removed, change nothing
  qualys uninstall --dry-run

  # Remove everything after a y/N prompt
  qualys uninstall

  # Remove everything without a prompt (needed in scripts and pipes)
  qualys uninstall --yes

  # One JSON status object on stdout, or in a file
  qualys uninstall --dry-run --json
  qualys uninstall --dry-run --output remove.json

Removes every keystore entry (service qualys-cli, one account per profile),
the config directory and any cache or data directory. It never deletes the
program itself; it prints the command to do that. Exit 0 when done or
nothing to remove, 1 if any item could not be removed, 2 on bad usage.

## `qualys logout`

Remove only the stored credentials (keeps config and cache)

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--dry-run` | List the stored credentials that would be removed, change nothing |
| `-y, --yes` | Accepted for scripts; logout never prompts |

### Examples

Examples:
  # Show which stored credentials would be removed
  qualys logout --dry-run

  # Remove the stored credentials of every profile (no prompt)
  qualys logout

  # One JSON status object
  qualys logout --json

Only keystore entries are removed; config.toml stays, so qualys configure
can store a password again. Logout does not prompt because nothing else is
touched; --yes is accepted for scripts.

## `qualys docs`

Open the offline API page or the CLI reference

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Examples

Examples:
  # Open the offline Swagger page
  qualys docs api

  # Open the CLI reference
  qualys docs cli

  # Print the HTML path and do not launch a browser
  qualys docs api --path-only
  qualys docs cli --json --path-only

## `qualys docs api`

Write the Swagger page and open it in the browser

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--path-only` | Print the HTML path and do not launch a browser |

### Examples

Examples:
  # Open the Swagger page in the default browser
  qualys docs api

  # Same page under the other name
  qualys swagger show

  # Headless: print the path of the written index.html
  qualys docs api --path-only

  # The path as one JSON object
  qualys docs api --json --path-only

The page, the OpenAPI file and the Swagger UI scripts are compiled into
the program. They are written under the per-user cache directory and
opened with xdg-open, open, or start. Nothing is downloaded.
--path-only does not launch a browser. If no browser can be launched,
the path is printed and the exit code is 1.

## `qualys docs cli`

Write the CLI reference and open it in the browser

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--path-only` | Print the HTML path and do not launch a browser |

### Examples

Examples:
  # Open the CLI reference in the browser
  qualys docs cli

  # Print the HTML path only
  qualys docs cli --path-only

  # The path as JSON
  qualys docs cli --json

## `qualys swagger`

Open the offline Swagger page (`qualys docs api`)

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Examples

Examples:
  # Open the offline Swagger page
  qualys swagger show

  # Print the path and do not launch a browser
  qualys swagger show --path-only

## `qualys swagger show`

Write the Swagger page and open it in the browser

Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.

### Flags

| Flag | Meaning |
| --- | --- |
| `--path-only` | Print the HTML path and do not launch a browser |

### Examples

Examples:
  # Open the Swagger page. Same files as qualys docs api
  qualys swagger show

  # Headless: print the path of index.html
  qualys swagger show --path-only

  # The path as one JSON object
  qualys swagger show --json --path-only

