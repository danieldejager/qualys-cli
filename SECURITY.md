# Security policy

## Supported versions

Security fixes go into the latest release only.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting for this repository (Security tab, "Report a vulnerability"). Include the version (`qualys --version`), your operating system, and steps to reproduce. Do not include real Qualys credentials, subscription data or host data in a report.

You can expect an acknowledgement within a few working days.

## Handling credentials

The tool stores the Qualys password in the operating system keystore, or reads it from `QUALYS_PASSWORD`. It is never written to the config file and is scrubbed from output. If you find a path where it is logged or stored in plain text, please report it as above.
