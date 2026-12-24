//! Write `docs/cli/` from the clap command and the JSON schemas.
//! `cargo run --bin gen-docs -- --check` fails when the files are stale.

use crate::jsonschema;
use clap::{Arg, ArgAction, Command};
use std::fs;
use std::path::PathBuf;

pub fn generate(check: bool) -> Result<(), String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cli_dir = root.join("docs/cli");
    let reference = render_reference();
    let mut files: Vec<(PathBuf, String)> = vec![(cli_dir.join("qualys.md"), reference)];
    let schema_dir = cli_dir.join("schema");
    for (name, value) in jsonschema::schemas() {
        let text = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())? + "\n";
        files.push((schema_dir.join(format!("{name}.json")), text));
    }
    let yaml = fs::read_to_string(root.join("docs/api/qualys-api.yaml"))
        .map_err(|e| format!("docs/api/qualys-api.yaml: {e}"))?;
    files.push((root.join("docs/api/index.html"), swagger_page(&yaml)?));
    if check {
        for (path, text) in &files {
            let on_disk = fs::read_to_string(path).map_err(|_| {
                format!(
                    "{} is missing; run cargo run --bin gen-docs",
                    path.display()
                )
            })?;
            // A Windows checkout may store LF files as CRLF.
            if on_disk.replace("\r\n", "\n") != text.replace("\r\n", "\n") {
                return Err(format!(
                    "{} is stale; run cargo run --bin gen-docs",
                    path.display()
                ));
            }
        }
        return Ok(());
    }
    for (path, text) in files {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn render_reference() -> String {
    let mut cmd = crate::command();
    cmd.build();
    let mut out = String::new();
    out.push_str("# qualys CLI reference\n\n");
    out.push_str("Generated from the clap command and the JSON schemas. Do not edit by hand.\n");
    out.push_str("Refresh with `cargo run --bin gen-docs`.\n\n");
    out.push_str("## Exit codes\n\n");
    out.push_str("| Code | Meaning |\n| --- | --- |\n");
    out.push_str("| 0 | Success, including an empty result and a cancelled uninstall |\n");
    out.push_str("| 1 | Operational error: network, API, credentials, a QID that was not found, a removal that failed |\n");
    out.push_str("| 2 | Usage error: unknown flag, missing required flag, conflicting flags |\n\n");
    out.push_str("With `--json` or `-o` / `--output`, a failure is one JSON object on stderr: `{\"error\":\"...\"}`.\n");
    out.push_str("Stdout is empty. The schema is [error](schema/error.json).\n\n");
    out.push_str("## JSON output\n\n");
    out.push_str("| Command | Schema |\n| --- | --- |\n");
    out.push_str("| `qualys kb --json` | [kb](schema/kb.json) |\n");
    out.push_str(
        "| `qualys hosts --qid` or `--cve` or `--tag` `--json` | [hosts](schema/hosts.json) |\n",
    );
    out.push_str("| `qualys findings --json` | [findings](schema/findings.json) |\n");
    out.push_str("| GUI findings export (E then J) | [findings-export](schema/findings-export.json) (a JSON array of rows) |\n");
    out.push_str("| `qualys hosts --export json` and the GUI JSON export | [host-export](schema/host-export.json) (a JSON array of rows) |\n");
    out.push_str("| `qualys hosts --status --json` | [hosts-status](schema/hosts-status.json) |\n");
    out.push_str(
        "| `qualys configure --show --json` | [configure-show](schema/configure-show.json) |\n",
    );
    out.push_str("| `qualys uninstall --json` and `qualys logout --json` | [uninstall](schema/uninstall.json) |\n");
    out.push_str("| `qualys gui --json` | no success document; stderr is [error](schema/error.json) and the exit code is 2 |\n");
    out.push_str(
        "| `qualys auscert status --json` | [auscert-status](schema/auscert-status.json) |\n",
    );
    out.push_str(
        "| `qualys auscert compare --json` | [auscert-compare](schema/auscert-compare.json) |\n",
    );
    out.push_str("| `qualys auscert sla --json` | [auscert-sla](schema/auscert-sla.json) |\n");
    out.push_str("| `qualys auscert init-policy --json` | [auscert-init-policy](schema/auscert-init-policy.json) |\n");
    out.push_str("| `qualys auscert configure --json` | [auscert-configure](schema/auscert-configure.json) |\n");
    out.push_str("| `qualys auscert list --json` | [auscert-list](schema/auscert-list.json) |\n");
    out.push_str("| `qualys auscert show --json` | [auscert-show](schema/auscert-show.json) |\n\n");
    out.push_str("`--output FILE` writes that document to the file and leaves stdout empty. It implies `--json`.\n\n");
    walk(&mut cmd, "qualys", &mut out);
    out
}

fn walk(cmd: &mut Command, path: &str, out: &mut String) {
    let about = cmd.get_about().map(|s| s.to_string()).unwrap_or_default();
    let long = cmd
        .get_long_about()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let examples = cmd
        .get_after_long_help()
        .map(|s| s.to_string())
        .unwrap_or_default();
    out.push_str(&format!("## `{path}`\n\n"));
    if !about.is_empty() {
        out.push_str(&about);
        out.push_str("\n\n");
    }
    if !long.is_empty() && long != about {
        out.push_str(&long);
        out.push_str("\n\n");
    }
    let args: Vec<Arg> = cmd
        .get_arguments()
        .filter(|a| {
            let id = a.get_id().as_str();
            id != "help" && id != "version"
        })
        .cloned()
        .collect();
    let own: Vec<&Arg> = args.iter().filter(|a| !a.is_global_set()).collect();
    let global: Vec<&Arg> = args.iter().filter(|a| a.is_global_set()).collect();
    if path == "qualys" {
        write_flags(out, "Global flags", &global);
    } else if !global.is_empty() {
        out.push_str("Global flags (`--json`, `-o` / `--output`, `--banner`, `--no-banner`, `--plain`) apply to this command.\n\n");
    }
    write_flags(out, "Flags", &own);
    if !examples.trim().is_empty() {
        out.push_str("### Examples\n\n");
        out.push_str(&examples);
        if !examples.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    let names: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .filter(|n| n != "help")
        .collect();
    for name in names {
        let sub = cmd.find_subcommand_mut(&name).expect("subcommand");
        walk(sub, &format!("{path} {name}"), out);
    }
}

fn write_flags(out: &mut String, title: &str, args: &[&Arg]) {
    if args.is_empty() {
        return;
    }
    out.push_str(&format!("### {title}\n\n"));
    out.push_str("| Flag | Meaning |\n| --- | --- |\n");
    for arg in args {
        let mut flag = String::new();
        if let Some(s) = arg.get_short() {
            flag.push('-');
            flag.push(s);
            if arg.get_long().is_some() {
                flag.push_str(", ");
            }
        }
        if let Some(l) = arg.get_long() {
            flag.push_str("--");
            flag.push_str(l);
        }
        if flag.is_empty() {
            flag.push_str(arg.get_id().as_str());
        }
        if let Some(names) = arg.get_value_names() {
            if !names.is_empty()
                && !matches!(arg.get_action(), ArgAction::SetTrue | ArgAction::SetFalse)
            {
                flag.push_str(" <");
                flag.push_str(
                    &names
                        .iter()
                        .map(|n| n.as_str())
                        .collect::<Vec<_>>()
                        .join("> <"),
                );
                flag.push('>');
            }
        }
        let mut meaning = arg.get_help().map(|s| s.to_string()).unwrap_or_default();
        meaning = meaning.replace('|', "\\|").replace('\n', " ");
        if arg.is_required_set() {
            meaning.push_str(" Required.");
        }
        out.push_str(&format!("| `{flag}` | {meaning} |\n"));
    }
    out.push('\n');
}

fn swagger_page(yaml: &str) -> Result<String, String> {
    let value: serde_json::Value =
        serde_yaml::from_str(yaml).map_err(|e| format!("openapi yaml: {e}"))?;
    let spec = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    Ok(format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>qualys API</title>
  <link rel="stylesheet" href="vendor/swagger-ui.css">
  <style>body {{ margin: 0; }}</style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="vendor/swagger-ui-bundle.js"></script>
  <script>
    window.ui = SwaggerUIBundle({{
      spec: {spec},
      dom_id: "#swagger-ui",
      deepLinking: true,
      presets: [SwaggerUIBundle.presets.apis],
      layout: "BaseLayout"
    }});
  </script>
</body>
</html>
"##
    ))
}
