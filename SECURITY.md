# Security policy

## Reporting a problem

Please report security problems privately. Open this repository's **Security** tab on GitHub and choose **Report a vulnerability**. Don't open a public issue.

The reports I most want:

- A real address, host, key, password or file hash from the logs, anywhere in this repository or on the website. Say where it is, and don't repeat the value.
- A log line that makes ThreatLoom run, fetch or print something it shouldn't.
- Attacker text that runs as code on the website.
- A way to stall or crash the reader that its size limits don't catch.

**Never attach malware, raw logs, or real addresses, keys or passwords.** A description or a made-up example is enough.

## Supported versions

There are no releases yet. Fixes go to the latest code on the default branch.

## What this repository contains

- No raw logs, no malware samples and no databases. The tests use made-up data.
- The public dataset has a separate file, `transferred_files.zip`, that holds real malware. ThreatLoom never needs it, so don't download it.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#threats-and-what-stops-them) lists each threat with the tests that cover it.
