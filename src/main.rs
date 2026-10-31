//! qualys: terminal tool for Qualys. Only `qualys configure` exists so far.

mod config;
mod configure;
mod conntest;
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
    let Command::Configure(c) = cli.command;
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
