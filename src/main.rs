//! qualys: terminal tool for Qualys: `qualys configure`, `qualys kb` and `qualys hosts`.

mod config;
mod configure;
mod conntest;
mod hosts;
mod kb;
mod secrets;

use clap::{Args as ClapArgs, Parser, Subcommand};
use std::io::{self, IsTerminal};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "qualys", version, about = "Terminal tool for Qualys")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Set up API settings and credentials, test the connection, then save
    Configure(ConfigureCmd),
    /// Look up QIDs in the Qualys Knowledge Base (plain text)
    Kb(KbCmd),
    /// List hosts with a detection for QIDs (Host List Detection, plain text)
    Hosts(HostsCmd),
}

#[derive(ClapArgs)]
struct HostsCmd {
    /// QID or comma separated QIDs (repeatable, at most 100 per call)
    #[arg(long, value_name = "QID[,QID...]", required = true)]
    qid: Vec<String>,
    /// Detection status list: New, Active, Re-Opened, Fixed (default New,Active,Re-Opened)
    #[arg(long, value_name = "STATUS[,STATUS...]")]
    status: Option<String>,
    /// Hosts per page (truncation_limit), 1 to 10000 (default 1000)
    #[arg(long)]
    limit: Option<u32>,
    /// Restrict to these IPs or ranges, for example 192.0.2.1-192.0.2.9
    #[arg(long)]
    ips: Option<String>,
    /// Restrict to these host IDs (comma list or ranges)
    #[arg(long)]
    ids: Option<String>,
    /// Profile name (default: QUALYS_PROFILE or "default")
    #[arg(long)]
    profile: Option<String>,
    /// Print the raw XML of every page instead of the parsed view
    #[arg(long)]
    raw: bool,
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let c = match cli.command {
        Command::Configure(c) => c,
        Command::Kb(k) => return run_kb(k),
        Command::Hosts(h) => return run_hosts(h),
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
    };
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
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
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_kb(k: KbCmd) -> ExitCode {
    let _ = k.list; // accepted for `qualys kb --list --qid N`; same behaviour
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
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
    };
    match kb::run(&args, &mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_hosts(h: HostsCmd) -> ExitCode {
    let config_path = match config::default_config_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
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
    let args = hosts::Args {
        profile: h.profile,
        qids: h.qid,
        status: h.status,
        limit: h.limit,
        ips: h.ips,
        ids: h.ids,
        raw: h.raw,
    };
    match hosts::run(&args, &mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
