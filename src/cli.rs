use crate::{
    auscert, banner, config, configure, conntest, docsview, findings, gui, hosts, jsonout, kb,
    runbook, secrets, trend, uninstall,
};
use clap::{Args as ClapArgs, CommandFactory, Parser, Subcommand};
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "qualys",
    version,
    about = "Terminal tool for Qualys",
    after_long_help = TOP_EXAMPLES
)]
struct Cli {
    /// Print the picture banner even after the first run
    #[arg(long, global = true)]
    banner: bool,
    /// Do not print the picture banner
    #[arg(long, global = true)]
    no_banner: bool,
    /// No picture and no colour. On gui, exit and use kb, hosts or findings instead
    #[arg(long, global = true)]
    plain: bool,
    /// One JSON document on stdout, or in --output. No banner or other text
    /// on stdout. Errors on stderr are JSON objects.
    #[arg(long, global = true)]
    json: bool,
    /// Write that JSON to a file instead of stdout. Implies --json.
    #[arg(short = 'o', long, global = true, value_name = "FILE")]
    output: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Set up API settings and credentials, test the connection, then save
    #[command(after_long_help = CONFIGURE_EXAMPLES)]
    Configure(ConfigureCmd),
    /// Look up QIDs in the Qualys Knowledge Base (plain text)
    #[command(after_long_help = KB_EXAMPLES)]
    Kb(KbCmd),
    /// List hosts with a detection for QIDs or CVEs, or a severity trend by status
    #[command(after_long_help = HOSTS_EXAMPLES)]
    Hosts(HostsCmd),
    /// List open findings for a host or an asset tag
    #[command(after_long_help = FINDINGS_EXAMPLES)]
    Findings(FindingsCmd),
    /// Build a patch remediation workbook (Excel) for a site or asset tags
    #[command(after_long_help = RUNBOOK_EXAMPLES)]
    Runbook(RunbookCmd),
    /// Compare AusCert alerts with Qualys assets and report remediation SLA
    #[command(after_long_help = AUSCERT_EXAMPLES)]
    Auscert(AuscertCmd),
    /// Full-screen lookup by QID, CVE, IP, hostname or tag, plus AusCert
    #[command(after_long_help = GUI_EXAMPLES)]
    Gui(GuiCmd),
    /// Remove stored credentials, config and cache from this computer
    #[command(after_long_help = UNINSTALL_EXAMPLES)]
    Uninstall(UninstallCmd),
    /// Remove only the stored credentials (keeps config and cache)
    #[command(after_long_help = LOGOUT_EXAMPLES)]
    Logout(LogoutCmd),
    /// Open the offline API page or the CLI reference
    #[command(after_long_help = DOCS_EXAMPLES)]
    Docs(DocsArgs),
    /// Open the offline Swagger page (`qualys docs api`)
    #[command(after_long_help = SWAGGER_EXAMPLES)]
    Swagger(SwaggerArgs),
}

#[derive(ClapArgs)]
struct DocsArgs {
    #[command(subcommand)]
    command: DocsCmd,
}

#[derive(ClapArgs)]
struct SwaggerArgs {
    #[command(subcommand)]
    command: SwaggerCmd,
}

#[derive(Subcommand)]
enum DocsCmd {
    /// Write the Swagger page and open it in the browser
    #[command(after_long_help = DOCS_API_EXAMPLES)]
    Api(DocsOpenCmd),
    /// Write the CLI reference and open it in the browser
    #[command(after_long_help = DOCS_CLI_EXAMPLES)]
    Cli(DocsOpenCmd),
}

#[derive(Subcommand)]
enum SwaggerCmd {
    /// Write the Swagger page and open it in the browser
    #[command(after_long_help = SWAGGER_SHOW_EXAMPLES)]
    Show(DocsOpenCmd),
}

#[derive(ClapArgs)]
struct DocsOpenCmd {
    /// Print the HTML path and do not launch a browser
    #[arg(long)]
    path_only: bool,
}

const TOP_EXAMPLES: &str = "\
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
  qualys docs cli --path-only";

const CONFIGURE_EXAMPLES: &str = "\
Examples:
  # Interactive setup: prompts for URL, username, password (hidden),
  # timeout, TLS and proxy, tests the connection, saves only on success
  qualys configure

  # Non-interactive setup, password read from stdin (never as an argument)
  printf '%s\\n' \"$QUALYS_PASSWORD\" | qualys configure --url https://qualysapi.qualys.com --username myuser --password-stdin

  # A second profile for another platform, behind a proxy
  qualys configure --profile eu --url https://qualysapi.qualys.eu --proxy http://proxy.example:3128

  # Show the saved settings (password only as (stored) or (not stored))
  qualys configure --show
  qualys configure --profile eu --show

  # Remove a profile and its stored password
  qualys configure --profile eu --delete

  # Settings as JSON. credential_stored is \"stored\" or \"not stored\", never the secret
  qualys configure --show --json

  # The same JSON written to a file; stdout stays empty
  qualys configure --show --output settings.json";

const KB_EXAMPLES: &str = "\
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
  qualys kb --qid 6600963 --output qid.json";

const RUNBOOK_EXAMPLES: &str = "\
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
  qualys runbook --site SITE-A --json";

const HOSTS_EXAMPLES: &str = "\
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
--json is the machine-readable form of a host list and of status mode.";

const FINDINGS_EXAMPLES: &str = "\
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
--json is the machine-readable form.";

const GUI_EXAMPLES: &str = "\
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
is not available here.";

const UNINSTALL_EXAMPLES: &str = "\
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
nothing to remove, 1 if any item could not be removed, 2 on bad usage.";

const LOGOUT_EXAMPLES: &str = "\
Examples:
  # Show which stored credentials would be removed
  qualys logout --dry-run

  # Remove the stored credentials of every profile (no prompt)
  qualys logout

  # One JSON status object
  qualys logout --json

Only keystore entries are removed; config.toml stays, so qualys configure
can store a password again. Logout does not prompt because nothing else is
touched; --yes is accepted for scripts.";

const DOCS_EXAMPLES: &str = "\
Examples:
  # Open the offline Swagger page
  qualys docs api

  # Open the CLI reference
  qualys docs cli

  # Print the HTML path and do not launch a browser
  qualys docs api --path-only
  qualys docs cli --json --path-only";

const DOCS_API_EXAMPLES: &str = "\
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
the path is printed and the exit code is 1.";

const DOCS_CLI_EXAMPLES: &str = "\
Examples:
  # Open the CLI reference in the browser
  qualys docs cli

  # Print the HTML path only
  qualys docs cli --path-only

  # The path as JSON
  qualys docs cli --json";

const SWAGGER_EXAMPLES: &str = "\
Examples:
  # Open the offline Swagger page
  qualys swagger show

  # Print the path and do not launch a browser
  qualys swagger show --path-only";

const AUSCERT_EXAMPLES: &str = "\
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
  qualys help auscert sla";

const AUSCERT_STATUS_EXAMPLES: &str = "\
Examples:
  # Show bulletin count and freshness
  qualys auscert status

  # A store outside the default auscert directory
  qualys auscert status --database /tmp/bulletins.db

  # JSON freshness document
  qualys auscert status --json";

const AUSCERT_COMPARE_EXAMPLES: &str = "\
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
  qualys auscert compare --database /tmp/bulletins.db --no-fetch";

const AUSCERT_LIST_EXAMPLES: &str = "\
Examples:
  # Stored bulletins, newest published date first
  qualys auscert list

  # JSON list
  qualys auscert list --json

  # A store outside the default auscert directory
  qualys auscert list --database /tmp/bulletins.db";

const AUSCERT_SHOW_EXAMPLES: &str = "\
Examples:
  # One stored bulletin, including its CVEs
  qualys auscert show ESB-2099.0001

  # JSON detail
  qualys auscert show ESB-2099.0001 --json

  # A store outside the default auscert directory
  qualys auscert show ESB-2099.0001 --database /tmp/bulletins.db";

const AUSCERT_CONFIGURE_EXAMPLES: &str = "\
Examples:
  # Show the current schedule (default 1 hour)
  qualys auscert configure

  # Fetch every hour
  qualys auscert configure --interval 1h

  # Fetch every 30 minutes
  qualys auscert configure --interval 30m

  # Settings as JSON
  qualys auscert configure --json";

const AUSCERT_FETCH_EXAMPLES: &str = "\
Examples:
  # Download the public bulletin RSS feed once
  qualys auscert fetch

  # Store the feed in a chosen database
  qualys auscert fetch --database /tmp/bulletins.db";

const AUSCERT_AGENT_EXAMPLES: &str = "\
Examples:
  # Fetch now, then again on the configured interval
  qualys auscert agent

  # Fetch once and exit
  qualys auscert agent --once

  # Use a chosen database
  qualys auscert agent --database /tmp/bulletins.db";

const AUSCERT_SLA_EXAMPLES: &str = "\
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
  qualys auscert sla --policy-dir /tmp/auscert-policy";

const AUSCERT_INIT_EXAMPLES: &str = "\
Examples:
  # Write sla.toml and outside-policy.toml beside config.toml
  qualys auscert init-policy

  # Replace existing example files
  qualys auscert init-policy --force

  # Paths as JSON
  qualys auscert init-policy --json";

const SWAGGER_SHOW_EXAMPLES: &str = "\
Examples:
  # Open the Swagger page. Same files as qualys docs api
  qualys swagger show

  # Headless: print the path of index.html
  qualys swagger show --path-only

  # The path as one JSON object
  qualys swagger show --json --path-only";

#[derive(ClapArgs)]
struct UninstallCmd {
    /// List what would be removed and change nothing
    #[arg(long)]
    dry_run: bool,
    /// Do not ask for confirmation (required when not in a terminal)
    #[arg(long, short = 'y')]
    yes: bool,
}

#[derive(ClapArgs)]
struct LogoutCmd {
    /// List the stored credentials that would be removed, change nothing
    #[arg(long)]
    dry_run: bool,
    /// Accepted for scripts; logout never prompts
    #[arg(long, short = 'y')]
    yes: bool,
}

fn run_remove(
    mode: uninstall::Mode,
    dry_run: bool,
    yes: bool,
    json: bool,
    output: Option<PathBuf>,
) -> ExitCode {
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |key: &str| std::env::var(key).ok();
    let store = secrets::KeyringStore;
    let mut out = io::stdout();
    let mut confirm = |q: &str| {
        eprint!("{q}");
        let _ = io::Write::flush(&mut io::stderr());
        let mut line = String::new();
        io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    };
    let mut ctx = uninstall::Ctx {
        config_path,
        state_dirs: config::state_dirs(),
        env: &env,
        store: &store,
        out: &mut out,
        is_tty: io::stdin().is_terminal(),
        confirm: &mut confirm,
        exe: std::env::current_exe().ok(),
    };
    match uninstall::run(
        mode,
        &uninstall::Args {
            dry_run,
            yes,
            json,
            output,
        },
        &mut ctx,
    ) {
        Ok(uninstall::Outcome::Done) | Ok(uninstall::Outcome::Cancelled) => ExitCode::SUCCESS,
        Ok(uninstall::Outcome::Failed(_)) => ExitCode::FAILURE,
        Err(e) => {
            if json {
                eprint!("{}", jsonout::error_line(&e));
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(2)
        }
    }
}

#[derive(ClapArgs)]
struct FindingsCmd {
    /// One host: an IPv4 address, an IPv6 address, or a DNS or NetBIOS name
    #[arg(long, visible_alias = "ip", value_name = "HOST")]
    host: Option<String>,
    /// Asset tag name (repeatable, comma separated). Alone, or with --host.
    #[arg(long, value_name = "NAME[,NAME...]")]
    tag: Vec<String>,
    /// How several --tag names match a host: any (default) or all
    #[arg(long, value_name = "any|all")]
    tag_match: Option<String>,
    /// Severities to list, 1 to 5, comma separated (default: all)
    #[arg(long, value_name = "SEV[,SEV...]")]
    sev: Option<String>,
    /// Only KnowledgeBase records with a patch available (PATCHABLE 1)
    #[arg(long)]
    patchable: bool,
    /// Hosts per page (truncation_limit), 1 to 10000 (default 1000)
    #[arg(long)]
    limit: Option<u32>,
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// Print each request URL and form parameters (never credentials) and
    /// the response status, content type and size to stderr. Parse errors
    /// then include a short response snippet.
    #[arg(long, short = 'v')]
    verbose: bool,
}

#[derive(ClapArgs)]
struct GuiCmd {
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
}

#[derive(ClapArgs)]
struct HostsCmd {
    /// QID or comma separated QIDs (repeatable, at most 100 per call)
    #[arg(long, value_name = "QID[,QID...]", conflicts_with = "cve")]
    qid: Vec<String>,
    /// CVE id or comma separated CVE ids (repeatable), resolved to QIDs in
    /// the Knowledge Base; the resolved QIDs must fit in one call (at most 100)
    #[arg(long, value_name = "CVE[,CVE...]", conflicts_with = "qid")]
    cve: Vec<String>,
    /// With --qid or --cve: detection status list New, Active, Re-Opened,
    /// Fixed (default New,Active,Re-Opened). On its own, with no value:
    /// status trend mode (see --sev, --days, --trend, --json)
    #[arg(long, value_name = "STATUS[,STATUS...]", num_args = 0..=1)]
    status: Option<Option<String>>,
    /// Status mode: severities to report, 1 to 5, comma separated (default 4,5)
    #[arg(long, value_name = "SEV[,SEV...]", requires = "status")]
    sev: Option<String>,
    /// Status mode: window length in days ending now, 1 to 3650 (default 90)
    #[arg(long, value_name = "N", requires = "status")]
    days: Option<u32>,
    /// Status mode: add weekly tables and a sparkline per severity
    #[arg(long, requires = "status")]
    trend: bool,
    /// Write the host table to a new file: csv or json
    #[arg(long, value_name = "csv|json")]
    export: Option<String>,
    /// Hosts per page (truncation_limit), 1 to 10000 (default 1000)
    #[arg(long)]
    limit: Option<u32>,
    /// Restrict to these IPs or ranges, for example 192.0.2.1-192.0.2.9
    #[arg(long)]
    ips: Option<String>,
    /// Restrict to these host IDs (comma list or ranges)
    #[arg(long)]
    ids: Option<String>,
    /// Asset tag name (repeatable, comma separated). Alone, lists detections
    /// on hosts with those tags. Also combines with --qid, --cve and --status.
    #[arg(long, value_name = "NAME[,NAME...]")]
    tag: Vec<String>,
    /// How several --tag names match a host: any (default) or all
    #[arg(long, value_name = "any|all")]
    tag_match: Option<String>,
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// Print the raw XML of every page instead of the parsed view
    #[arg(long)]
    raw: bool,
    /// Print each request URL and form parameters (never credentials) and
    /// the response status, content type and size to stderr. Parse errors
    /// then include a short response snippet.
    #[arg(long, short = 'v')]
    verbose: bool,
}

#[derive(ClapArgs)]
struct RunbookCmd {
    /// Asset tag name (repeatable, comma separated). Hosts with any of the
    /// tags are included (see --tag-match)
    #[arg(long, value_name = "NAME[,NAME...]", conflicts_with = "site")]
    tag: Vec<String>,
    /// Site code, which is the Qualys asset tag name (repeatable, comma
    /// separated), or "all" for every site in sites.toml. One workbook per site
    #[arg(long, value_name = "TAG|all")]
    site: Vec<String>,
    /// How several --tag names match a host: any (default) or all
    #[arg(long, value_name = "any|all")]
    tag_match: Option<String>,
    /// Severities to include, 3 to 5 only: list or range (default 3-5)
    #[arg(long, value_name = "SEV[,SEV...]|3-5")]
    sev: Option<String>,
    /// Count Re-Opened findings in the workbook (default: listed but excluded)
    #[arg(long)]
    include_reopened: bool,
    /// Detection type: confirmed (default), potential or both
    #[arg(long = "type", value_name = "confirmed|potential|both")]
    vtype: Option<String>,
    /// Add ARS, ACS and TruRisk columns (one extra Host List call per 500 hosts)
    #[arg(long)]
    scores: bool,
    /// Folder with the rule files (default: runbook folder beside config.toml)
    #[arg(long, value_name = "DIR")]
    rules_dir: Option<PathBuf>,
    /// Document reference for the footer and file name (default from
    /// programme.toml)
    #[arg(long, value_name = "TEXT")]
    doc_ref: Option<String>,
    /// Workbook file to write (one selection only)
    #[arg(long, value_name = "FILE", conflicts_with = "out_dir")]
    xlsx: Option<PathBuf>,
    /// Folder for the workbooks (default: current folder)
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,
    /// Replace an existing workbook, or with --init-rules existing rule files
    #[arg(long)]
    force: bool,
    /// Save the workbook even when a QA check fails (exit code is still 1)
    #[arg(long)]
    allow_qa_fail: bool,
    /// Hosts per detection page (truncation_limit), 1 to 10000 (default 1000)
    #[arg(long)]
    limit: Option<u32>,
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// Print the site tags from sites.toml and exit
    #[arg(long)]
    list_sites: bool,
    /// Write the example rule files and sites.toml for editing, then exit
    #[arg(long)]
    init_rules: bool,
    /// Print each request and the rate-limit headers to stderr (never
    /// credentials)
    #[arg(long, short = 'v')]
    verbose: bool,
}

#[derive(ClapArgs)]
struct KbCmd {
    /// List the given QIDs (optional; same as without it)
    #[arg(long)]
    list: bool,
    /// QID or comma separated QIDs (repeatable, at most 100 per call)
    #[arg(long, value_name = "QID[,QID...]", required = true)]
    qid: Vec<String>,
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// Print the raw XML response instead of the parsed view
    #[arg(long)]
    raw: bool,
    /// Print the request URL and form parameters (never credentials) and the
    /// response status, content type and size to stderr. Parse errors then
    /// include a short response snippet.
    #[arg(long, short = 'v')]
    verbose: bool,
}

#[derive(ClapArgs)]
struct AuscertCmd {
    #[command(subcommand)]
    command: AuscertSub,
}

#[derive(Subcommand)]
enum AuscertSub {
    /// Show bulletin count and freshness
    #[command(after_long_help = AUSCERT_STATUS_EXAMPLES)]
    Status(AuscertStatusCmd),
    /// Show or set the bulletin fetch schedule
    #[command(after_long_help = AUSCERT_CONFIGURE_EXAMPLES)]
    Configure(AuscertConfigureCmd),
    /// Download the public bulletin RSS feed once
    #[command(after_long_help = AUSCERT_FETCH_EXAMPLES)]
    Fetch(AuscertFetchCmd),
    /// Fetch bulletins on the configured schedule
    #[command(after_long_help = AUSCERT_AGENT_EXAMPLES)]
    Agent(AuscertAgentCmd),
    /// List stored bulletins, newest first
    #[command(after_long_help = AUSCERT_LIST_EXAMPLES)]
    List(AuscertListCmd),
    /// Show one stored bulletin
    #[command(after_long_help = AUSCERT_SHOW_EXAMPLES)]
    Show(AuscertShowCmd),
    /// Compare AusCert bulletins with Qualys assets
    #[command(after_long_help = AUSCERT_COMPARE_EXAMPLES)]
    Compare(AuscertCompareCmd),
    /// Report remediation SLA for matched Qualys detections
    #[command(after_long_help = AUSCERT_SLA_EXAMPLES)]
    Sla(AuscertCompareCmd),
    /// Write example SLA and outside-policy files
    #[command(name = "init-policy", after_long_help = AUSCERT_INIT_EXAMPLES)]
    InitPolicy(AuscertInitCmd),
}

#[derive(ClapArgs)]
struct AuscertStatusCmd {
    /// Bulletin SQLite store (default: auscert/bulletins.db beside config.toml)
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,
    /// Do not fetch. Fails if the bulletin data is not current
    #[arg(long)]
    no_fetch: bool,
}

#[derive(ClapArgs)]
struct AuscertConfigureCmd {
    /// Fetch interval, for example 1h, 30m or 3600 (default 1h)
    #[arg(long, value_name = "INTERVAL")]
    interval: Option<String>,
}

#[derive(ClapArgs)]
struct AuscertFetchCmd {
    /// Bulletin SQLite store (default: auscert/bulletins.db beside config.toml)
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,
}

#[derive(ClapArgs)]
struct AuscertAgentCmd {
    /// Bulletin SQLite store (default: auscert/bulletins.db beside config.toml)
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,
    /// Fetch once and exit
    #[arg(long)]
    once: bool,
}

#[derive(ClapArgs)]
struct AuscertListCmd {
    /// Bulletin SQLite store (default: auscert/bulletins.db beside config.toml)
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,
}

#[derive(ClapArgs)]
struct AuscertShowCmd {
    /// AusCert bulletin ID, for example ESB-2099.0001
    id: String,
    /// Bulletin SQLite store (default: auscert/bulletins.db beside config.toml)
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,
}

#[derive(ClapArgs)]
struct AuscertCompareCmd {
    /// Bulletin SQLite store (default: auscert/bulletins.db beside config.toml)
    #[arg(long, value_name = "FILE")]
    database: Option<PathBuf>,
    /// Folder with sla.toml and outside-policy.toml (default: auscert/ beside config.toml)
    #[arg(long, value_name = "DIR")]
    policy_dir: Option<PathBuf>,
    /// AusCert bulletin ID (repeatable, comma separated). Default: every stored bulletin
    #[arg(long, value_name = "ID[,ID...]")]
    bulletin: Vec<String>,
    /// Asset tag name (repeatable, comma separated)
    #[arg(long, value_name = "NAME[,NAME...]")]
    tag: Vec<String>,
    /// How several --tag names match a host: any (default) or all
    #[arg(long, value_name = "any|all")]
    tag_match: Option<String>,
    /// Hosts per page (truncation_limit), 1 to 10000 (default 1000)
    #[arg(long)]
    limit: Option<u32>,
    /// Measure open findings to this date (default: now). YYYY-MM-DD or RFC 3339
    #[arg(long, value_name = "DATE")]
    as_of: Option<String>,
    /// Write the table to a new file: csv or json
    #[arg(long, value_name = "csv|json")]
    export: Option<String>,
    /// Do not fetch. Fails if the bulletin data is not current
    #[arg(long)]
    no_fetch: bool,
    /// Ignore the CVE cache and look the selected CVEs up again
    #[arg(long)]
    refresh: bool,
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// Print each request URL and form parameters (never credentials) to stderr
    #[arg(long, short = 'v')]
    verbose: bool,
}

#[derive(ClapArgs)]
struct AuscertInitCmd {
    /// Folder for sla.toml and outside-policy.toml (default: auscert/ beside config.toml)
    #[arg(long, value_name = "DIR")]
    policy_dir: Option<PathBuf>,
    /// Replace existing policy files
    #[arg(long)]
    force: bool,
}

#[derive(ClapArgs)]
struct ConfigureCmd {
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// API base URL, must be https (default https://qualysapi.qualys.com)
    #[arg(long, conflicts_with_all = ["show", "delete"])]
    url: Option<String>,
    /// API username
    #[arg(long, conflicts_with_all = ["show", "delete"])]
    username: Option<String>,
    /// Read the password from stdin (first line). Never pass it as an argument
    #[arg(long, conflicts_with_all = ["show", "delete"])]
    password_stdin: bool,
    /// Request timeout in seconds (default 60)
    #[arg(long, value_name = "SECONDS", conflicts_with_all = ["show", "delete"])]
    timeout: Option<u64>,
    /// Do not verify TLS certificates (not recommended)
    #[arg(long, conflicts_with_all = ["show", "delete"])]
    no_verify_tls: bool,
    /// HTTP(S) proxy URL, for example http://proxy.example:3128
    #[arg(long, conflicts_with_all = ["show", "delete"])]
    proxy: Option<String>,
    /// Skip the connection test
    #[arg(long, conflicts_with_all = ["show", "delete"])]
    no_test: bool,
    /// Print the non-secret settings for the profile
    #[arg(long, conflicts_with = "delete")]
    show: bool,
    /// Remove the profile and its stored password
    #[arg(long)]
    delete: bool,
}

/// If the arguments are `<cmd> [<sub>...] help [...]`, return the path of
/// the command whose help was asked for. This lets `qualys hosts help` work
/// for commands without subcommands, ahead of required flags like --qid.
fn help_request(args: &[String]) -> Option<Vec<String>> {
    let mut cmd = Cli::command();
    let mut path = Vec::new();
    for a in args.iter().skip(1) {
        if a == "help" {
            return if path.is_empty() { None } else { Some(path) };
        }
        let sub = cmd.find_subcommand(a)?.clone();
        path.push(sub.get_name().to_string());
        cmd = sub;
    }
    None
}

/// Print the long help (same as --help) for the command at `path`.
fn print_help_for(path: &[String]) {
    let mut cmd = Cli::command();
    cmd.build();
    for name in path {
        cmd = cmd
            .find_subcommand(name)
            .expect("path comes from help_request")
            .clone();
    }
    cmd = cmd.bin_name(format!("qualys {}", path.join(" ")));
    let _ = cmd.print_long_help();
}

fn run_docs(
    page: docsview::Page,
    path_only: bool,
    json: bool,
    output: Option<PathBuf>,
) -> ExitCode {
    let dir = docsview::page_dir(page);
    let mut out = io::stdout();
    match docsview::show(
        page,
        path_only,
        json,
        output.as_deref(),
        &dir,
        docsview::open_in_browser,
        &mut out,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(json, &e),
    }
}

fn fail(json: bool, msg: &str) -> ExitCode {
    report(json, msg);
    ExitCode::FAILURE
}

fn usage(json: bool, msg: &str) -> ExitCode {
    report(json, msg);
    ExitCode::from(2)
}

fn report(json: bool, msg: &str) {
    if json {
        eprint!("{}", jsonout::error_line(msg));
    } else {
        eprintln!("error: {msg}");
    }
}

/// The clap command tree, including examples in the long help.
pub fn command() -> clap::Command {
    Cli::command()
}

pub fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    if let Some(path) = help_request(&argv) {
        print_help_for(&path);
        return ExitCode::SUCCESS;
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind::{DisplayHelp, DisplayVersion};
            if matches!(e.kind(), DisplayHelp | DisplayVersion) {
                e.exit();
            }
            let json = std::env::args().any(|a| a == "--json" || a == "--output" || a == "-o");
            if json {
                eprint!("{}", jsonout::error_line(&e.to_string()));
                return ExitCode::from(e.exit_code().try_into().unwrap_or(2));
            }
            e.exit();
        }
    };
    let no_banner = cli.no_banner;
    let force_banner = cli.banner;
    let plain = cli.plain;
    let output = cli.output.clone();
    let json = cli.json || output.is_some();
    let no_color = std::env::var("NO_COLOR")
        .ok()
        .is_some_and(|v| !v.is_empty());
    let flag = config::default_config_path()
        .ok()
        .map(|p| banner::flag_path(&p));
    let already_done = flag.as_ref().is_some_and(|p| p.is_file());
    let show_cli = banner::show(
        banner::allow(no_banner, plain, json, io::stdout().is_terminal(), no_color),
        force_banner,
        already_done,
    );
    if !matches!(cli.command, Command::Gui(_)) && show_cli {
        let cols = crossterm::terminal::size().map(|(w, _)| w).unwrap_or(80);
        print!("{}", banner::art_for_width(cols));
        let _ = io::Write::flush(&mut io::stdout());
        if let Some(path) = &flag {
            let _ = banner::mark_done(path);
        }
    }
    let c = match cli.command {
        Command::Configure(c) => c,
        Command::Kb(k) => return run_kb(k, json, output),
        Command::Hosts(h) => return run_hosts(h, json, output),
        Command::Findings(f) => return run_findings(f, json, output),
        Command::Runbook(r) => return run_runbook(r, json, output),
        Command::Auscert(a) => return run_auscert(a, json, output),
        Command::Gui(g) => {
            // The picture is drawn inside the screen. gui checks the TTY.
            // --json, --plain, --no-banner and NO_COLOR still hide it, and
            // those runs do not count as the first run.
            let show_gui = banner::show(
                banner::allow(no_banner, plain, json, true, no_color),
                force_banner,
                already_done,
            );
            return run_gui(g, plain, !show_gui, json);
        }
        Command::Uninstall(u) => {
            return run_remove(uninstall::Mode::Uninstall, u.dry_run, u.yes, json, output)
        }
        Command::Logout(l) => {
            return run_remove(uninstall::Mode::Logout, l.dry_run, l.yes, json, output)
        }
        Command::Docs(DocsArgs {
            command: DocsCmd::Api(o),
        }) => return run_docs(docsview::Page::Api, o.path_only, json, output),
        Command::Docs(DocsArgs {
            command: DocsCmd::Cli(o),
        }) => return run_docs(docsview::Page::Cli, o.path_only, json, output),
        Command::Swagger(SwaggerArgs {
            command: SwaggerCmd::Show(o),
        }) => return run_docs(docsview::Page::Api, o.path_only, json, output),
    };
    let any_value_flag = c.url.is_some() || c.username.is_some() || c.password_stdin;
    let interactive = io::stdin().is_terminal() && !any_value_flag;
    let args = configure::Args {
        profile: c.profile,
        url: c.url,
        username: c.username,
        password_stdin: c.password_stdin,
        timeout: c.timeout,
        no_verify_tls: c.no_verify_tls,
        proxy: c.proxy,
        no_test: c.no_test,
        show: c.show,
        delete: c.delete,
        json,
        output: output.clone(),
    };
    if json && !c.show {
        return usage(
            true,
            "--json and --output on configure apply to --show; the setup prompts stay text",
        );
    }
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |k: &str| std::env::var(k).ok();
    let store = secrets::KeyringStore;
    let mut out = io::stdout();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut read_secret = |label: &str| rpassword::prompt_password(label);
    let mut ctx = configure::Ctx {
        config_path,
        env: &env,
        store: &store,
        tester: &conntest::test_connection,
        out: &mut out,
        input: &mut input,
        read_secret: &mut read_secret,
        interactive,
    };
    match configure::run(&args, &mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(json, &e),
    }
}

fn run_kb(k: KbCmd, json: bool, output: Option<PathBuf>) -> ExitCode {
    let _ = k.list; // accepted for `qualys kb --list --qid N`; same behaviour
    if json && k.raw {
        return usage(true, "--raw cannot be used with --json");
    }
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |key: &str| std::env::var(key).ok();
    let store = secrets::KeyringStore;
    let mut out = io::stdout();
    let fetch = |s: &config::Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form(&s.url, s, u, p, f)
    };
    let mut ctx = kb::Ctx {
        config_path,
        env: &env,
        store: &store,
        fetch: &fetch,
        out: &mut out,
    };
    let args = kb::Args {
        profile: k.profile,
        qids: k.qid,
        raw: k.raw,
        verbose: k.verbose,
        json,
        output,
    };
    match kb::run(&args, &mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(json, &e),
    }
}

fn run_gui(g: GuiCmd, plain: bool, hide_banner: bool, json: bool) -> ExitCode {
    if json {
        return usage(
            true,
            "qualys gui is interactive; use qualys kb, qualys hosts or qualys findings --json",
        );
    }
    if plain {
        eprintln!(
            "error: --plain turns the picture and colours off; use qualys kb, qualys hosts or qualys findings for plain output"
        );
        return ExitCode::FAILURE;
    }
    match gui::run(&gui::Args {
        profile: g.profile,
        show_banner: !hide_banner,
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(false, &e),
    }
}

/// Decide the hosts mode and reject conflicting flags with a clap style
/// error (exit 2). Ok(true) is status trend mode, Ok(false) is list mode.
fn hosts_mode(h: &HostsCmd) -> Result<bool, (clap::error::ErrorKind, String)> {
    use clap::error::ErrorKind::{ArgumentConflict, MissingRequiredArgument};
    if h.tag_match.is_some() && h.tag.is_empty() {
        return Err((
            ArgumentConflict,
            "--tag-match needs at least one --tag".into(),
        ));
    }
    let vuln = !h.qid.is_empty() || !h.cve.is_empty();
    let tagged = !h.tag.is_empty();
    let trend_only = h.sev.is_some() || h.days.is_some() || h.trend;
    match (&h.status, vuln, tagged) {
        (Some(None), true, _) => Err((
            ArgumentConflict,
            "--status with no value starts status trend mode and cannot be used with --qid or --cve; to filter --qid or --cve by status give a list, for example --status Fixed. --tag may be added to status trend mode on its own".into(),
        )),
        (Some(Some(_)), false, false) => Err((
            MissingRequiredArgument,
            "--status with a value filters --qid, --cve or --tag, so one of them is required; for the severity trend use --status with no value, for example: qualys hosts --status --sev 4,5 --trend".into(),
        )),
        (None, false, false) => Err((
            MissingRequiredArgument,
            "the following required arguments were not provided: one of --qid <QID[,QID...]>, --cve <CVE[,CVE...]>, --tag <NAME[,NAME...]> or --status".into(),
        )),
        (Some(Some(_)), _, _) if trend_only => Err((
            ArgumentConflict,
            "--sev, --days and --trend work only in status mode (--status with no value) and cannot be used with --qid or --cve".into(),
        )),
        (Some(None), false, _) if h.raw => Err((
            ArgumentConflict,
            "--raw cannot be used with status mode; use --json for machine output".into(),
        )),
        (Some(None), false, _) => Ok(true),
        _ => Ok(false),
    }
}

fn run_runbook(r: RunbookCmd, json: bool, output: Option<PathBuf>) -> ExitCode {
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |key: &str| std::env::var(key).ok();
    let store = secrets::KeyringStore;
    let post = runbook::api::live_poster;
    let sleep = |d: std::time::Duration| std::thread::sleep(d);
    let renv = runbook::Env {
        config_path,
        env: &env,
        store: &store,
        post: &post,
        sleep: &sleep,
    };
    let args = runbook::Args {
        profile: r.profile,
        tags: r.tag,
        sites: r.site,
        tag_match: r.tag_match,
        sev: r.sev,
        include_reopened: r.include_reopened,
        vtype: r.vtype,
        scores: r.scores,
        rules_dir: r.rules_dir,
        doc_ref: r.doc_ref,
        xlsx: r.xlsx,
        out_dir: r.out_dir,
        force: r.force,
        allow_qa_fail: r.allow_qa_fail,
        limit: r.limit,
        list_sites: r.list_sites,
        init_rules: r.init_rules,
        verbose: r.verbose,
        json,
        output,
    };
    match runbook::run(&args, &renv, &mut io::stdout()) {
        Ok(runbook::Exit::Ok) => ExitCode::SUCCESS,
        Ok(runbook::Exit::QaFailed | runbook::Exit::Failed) => ExitCode::FAILURE,
        Err(e) => match e.strip_prefix("usage: ") {
            Some(m) => usage(json, m),
            None => fail(json, &e),
        },
    }
}

fn run_auscert(a: AuscertCmd, json: bool, output: Option<PathBuf>) -> ExitCode {
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |key: &str| std::env::var(key).ok();
    let store = secrets::KeyringStore;
    let mut out = io::stdout();
    let mut err = io::stderr();
    let det = |s: &config::Settings, u: &str, p: &str, form: &[(&str, &str)]| {
        conntest::post_form_to(&s.url, conntest::DETECTION_PATH, s, u, p, form)
    };
    let kb_fetch = |s: &config::Settings, u: &str, p: &str, form: &[(&str, &str)]| {
        conntest::post_form(&s.url, s, u, p, form)
    };
    let mut ctx = auscert::AuscertCtx {
        config_path,
        env: &env,
        store: &store,
        det_fetch: &det,
        kb_fetch: &kb_fetch,
        out: &mut out,
        err: &mut err,
        now_unix: trend::now_unix(),
        rss_fetch: None,
    };
    let result = match a.command {
        AuscertSub::Status(s) => auscert::run_status(
            &auscert::Common {
                database: s.database,
                no_fetch: s.no_fetch,
                json,
                output: output.clone(),
                ..auscert::Common::default()
            },
            &mut ctx,
        ),
        AuscertSub::Configure(c) => auscert::run_configure(
            &auscert::ConfigureArgs {
                interval: c.interval,
                json,
                output: output.clone(),
            },
            &mut ctx,
        ),
        AuscertSub::Fetch(f) => auscert::run_fetch_cmd(f.database.as_deref(), &mut ctx),
        AuscertSub::Agent(g) => auscert::run_agent(
            &auscert::AgentArgs {
                database: g.database,
                once: g.once,
            },
            &mut ctx,
        ),
        AuscertSub::List(l) => auscert::run_list(
            &auscert::ListArgs {
                database: l.database,
                json,
                output: output.clone(),
            },
            &mut ctx,
        ),
        AuscertSub::Show(s) => auscert::run_show(
            &auscert::ShowArgs {
                database: s.database,
                id: s.id,
                json,
                output: output.clone(),
            },
            &mut ctx,
        ),
        AuscertSub::Compare(c) => {
            auscert::run_compare(&compare_args(c, json, output.clone()), &mut ctx, false)
        }
        AuscertSub::Sla(c) => {
            auscert::run_compare(&compare_args(c, json, output.clone()), &mut ctx, true)
        }
        AuscertSub::InitPolicy(i) => auscert::run_init(
            &auscert::InitArgs {
                policy_dir: i.policy_dir,
                force: i.force,
                json,
                output,
            },
            &mut ctx,
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(json, &e),
    }
}

fn compare_args(c: AuscertCompareCmd, json: bool, output: Option<PathBuf>) -> auscert::CompareArgs {
    auscert::CompareArgs {
        common: auscert::Common {
            database: c.database,
            policy_dir: c.policy_dir,
            no_fetch: c.no_fetch,
            profile: c.profile,
            verbose: c.verbose,
            json,
            output,
            export: c.export,
        },
        tags: c.tag,
        tag_match: c.tag_match,
        limit: c.limit,
        as_of: c.as_of,
        bulletins: c.bulletin,
        refresh: c.refresh,
    }
}

fn run_findings(f: FindingsCmd, json: bool, output: Option<PathBuf>) -> ExitCode {
    if f.tag_match.is_some() && f.tag.is_empty() {
        return usage(json, "--tag-match needs at least one --tag");
    }
    if f.host.is_none() && f.tag.is_empty() {
        return usage(
            json,
            "one of --host/--ip <HOST> or --tag <NAME[,NAME...]> is required",
        );
    }
    if !f.tag.is_empty() {
        if let Err(e) = hosts::parse_tag_names(&f.tag) {
            return usage(json, &e);
        }
        if let Err(e) = hosts::parse_tag_match(f.tag_match.as_deref()) {
            return usage(json, &e);
        }
    }
    if let Err(e) = findings::parse_sev_filter(f.sev.as_deref()) {
        return usage(json, &e);
    }
    conntest::set_verbose(f.verbose);
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |key: &str| std::env::var(key).ok();
    let store = secrets::KeyringStore;
    let mut out = io::stdout();
    let fetch = |s: &config::Settings, u: &str, p: &str, form: &[(&str, &str)]| {
        conntest::post_form_to(&s.url, conntest::DETECTION_PATH, s, u, p, form)
    };
    let mut ctx = kb::Ctx {
        config_path,
        env: &env,
        store: &store,
        fetch: &fetch,
        out: &mut out,
    };
    let kb_fetch = |s: &config::Settings, u: &str, p: &str, form: &[(&str, &str)]| {
        conntest::post_form(&s.url, s, u, p, form)
    };
    let args = findings::Args {
        profile: f.profile,
        host: f.host,
        tags: f.tag,
        tag_match: f.tag_match,
        sev: f.sev,
        patchable: f.patchable,
        limit: f.limit,
        verbose: f.verbose,
        json,
        output,
    };
    match findings::run(&args, &mut ctx, &kb_fetch) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(json, &e),
    }
}

fn run_hosts(h: HostsCmd, json: bool, output: Option<PathBuf>) -> ExitCode {
    let trend_mode = match hosts_mode(&h) {
        Ok(m) => m,
        Err((_, msg)) => {
            if json {
                eprint!("{}", jsonout::error_line(&msg));
                return ExitCode::from(2);
            }
            let mut cmd = Cli::command();
            cmd.build();
            let sub = cmd
                .find_subcommand_mut("hosts")
                .expect("hosts exists")
                .clone();
            sub.bin_name("qualys hosts")
                .error(clap::error::ErrorKind::ArgumentConflict, msg)
                .exit();
        }
    };
    if json && h.raw {
        return usage(true, "--raw cannot be used with --json");
    }
    if !h.tag.is_empty() {
        if let Err(e) = hosts::parse_tag_names(&h.tag) {
            return usage(json, &e);
        }
        if let Err(e) = hosts::parse_tag_match(h.tag_match.as_deref()) {
            return usage(json, &e);
        }
    }
    if h.export.is_some() && trend_mode {
        return usage(
            json,
            "--export writes a host table and is not used with status mode",
        );
    }
    if let Some(fmt) = h.export.as_deref() {
        let f = fmt.to_ascii_lowercase();
        if f != "csv" && f != "json" {
            return usage(json, &format!("invalid --export '{fmt}': use csv or json"));
        }
    }
    conntest::set_verbose(h.verbose);
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => return fail(json, &e),
    };
    let env = |key: &str| std::env::var(key).ok();
    let store = secrets::KeyringStore;
    let mut out = io::stdout();
    let fetch = |s: &config::Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form_to(&s.url, conntest::DETECTION_PATH, s, u, p, f)
    };
    let mut ctx = kb::Ctx {
        config_path,
        env: &env,
        store: &store,
        fetch: &fetch,
        out: &mut out,
    };
    let kb_fetch = |s: &config::Settings, u: &str, p: &str, f: &[(&str, &str)]| {
        conntest::post_form(&s.url, s, u, p, f)
    };
    if trend_mode {
        let args = trend::Args {
            profile: h.profile,
            sev: h.sev,
            days: h.days,
            trend: h.trend,
            json,
            output: output.clone(),
            limit: h.limit,
            ips: h.ips,
            ids: h.ids,
            tags: h.tag.clone(),
            tag_match: h.tag_match.clone(),
        };
        return match trend::run(&args, &mut ctx, &kb_fetch, trend::now_unix()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(json, &e),
        };
    }
    let args = hosts::Args {
        profile: h.profile,
        qids: h.qid,
        cves: h.cve,
        status: h.status.flatten(),
        limit: h.limit,
        ips: h.ips,
        ids: h.ids,
        raw: h.raw,
        verbose: h.verbose,
        json,
        output,
        export: h.export,
        tags: h.tag,
        tag_match: h.tag_match,
    };
    match hosts::run(&args, &mut ctx, &kb_fetch) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(json, &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every command, at every depth, must carry an Examples section in its
    /// long help. Add `after_long_help` with examples to any new command.
    #[test]
    fn every_command_has_examples() {
        fn walk(cmd: &mut clap::Command, path: &str, missing: &mut Vec<String>) {
            let help = cmd.render_long_help().to_string();
            if !help.contains("Examples:") || !help.contains("  qualys ") {
                missing.push(path.to_string());
            }
            for sub in cmd.get_subcommands_mut() {
                if sub.get_name() == "help" {
                    continue;
                }
                let p = format!("{path} {}", sub.get_name());
                walk(sub, &p, missing);
            }
        }
        let mut cmd = Cli::command();
        cmd.build();
        let mut missing = Vec::new();
        walk(&mut cmd, "qualys", &mut missing);
        assert!(missing.is_empty(), "commands without examples: {missing:?}");
    }

    #[test]
    fn help_request_paths() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            help_request(&v(&["qualys", "hosts", "help"])),
            Some(v(&["hosts"]))
        );
        assert_eq!(
            help_request(&v(&["qualys", "kb", "help", "x"])),
            Some(v(&["kb"]))
        );
        assert_eq!(
            help_request(&v(&["qualys", "gui", "help"])),
            Some(v(&["gui"]))
        );
        assert_eq!(help_request(&v(&["qualys", "help"])), None);
        assert_eq!(
            help_request(&v(&["qualys", "hosts", "--qid", "help"])),
            None
        );
        assert_eq!(help_request(&v(&["qualys", "nope", "help"])), None);
    }

    /// Every example line must parse with the real CLI definition, so
    /// examples cannot drift from the options that exist.
    #[test]
    fn every_example_parses() {
        for ex in [
            TOP_EXAMPLES,
            CONFIGURE_EXAMPLES,
            KB_EXAMPLES,
            HOSTS_EXAMPLES,
            FINDINGS_EXAMPLES,
            RUNBOOK_EXAMPLES,
            AUSCERT_EXAMPLES,
            AUSCERT_STATUS_EXAMPLES,
            AUSCERT_CONFIGURE_EXAMPLES,
            AUSCERT_FETCH_EXAMPLES,
            AUSCERT_AGENT_EXAMPLES,
            AUSCERT_LIST_EXAMPLES,
            AUSCERT_SHOW_EXAMPLES,
            AUSCERT_COMPARE_EXAMPLES,
            AUSCERT_SLA_EXAMPLES,
            AUSCERT_INIT_EXAMPLES,
            GUI_EXAMPLES,
            UNINSTALL_EXAMPLES,
            LOGOUT_EXAMPLES,
            DOCS_EXAMPLES,
            DOCS_API_EXAMPLES,
            DOCS_CLI_EXAMPLES,
            SWAGGER_EXAMPLES,
            SWAGGER_SHOW_EXAMPLES,
        ] {
            for line in ex.lines().map(str::trim) {
                let cmd = line.rsplit("| ").next().unwrap_or(line);
                if !cmd.starts_with("qualys ") {
                    continue;
                }
                let argv: Vec<&str> = cmd.split_whitespace().collect();
                if help_request(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>()).is_some() {
                    continue;
                }
                match Cli::try_parse_from(&argv) {
                    Ok(_) => {}
                    Err(e) if e.kind() == clap::error::ErrorKind::DisplayHelp => {}
                    Err(e) => panic!("example does not parse: {cmd}\n{e}"),
                }
            }
        }
    }

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn findings_has_no_reboot_switch() {
        let mut cmd = Cli::command();
        cmd.build();
        let sub = cmd.find_subcommand("findings").expect("findings");
        let names: Vec<String> = sub
            .get_arguments()
            .map(|a| a.get_id().as_str().to_string())
            .collect();
        assert!(!names.iter().any(|n| n.contains("reboot")), "{names:?}");
        let help = {
            let mut sub = sub.clone();
            sub.build();
            sub.render_long_help().to_string()
        };
        assert!(help.contains("Patch Management"));
        assert!(help.contains("is_patchable"));
        assert!(!help.contains("--no-reboot"));
    }
}
