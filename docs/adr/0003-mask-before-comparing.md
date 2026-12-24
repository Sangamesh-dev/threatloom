# ADR 0003: Mask before comparing

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Attack scripts often carry values that change on every run, such as a random password. One script with a random password looked like 25,585 different scripts.

## Decision

Replace addresses, links, file names, keys and common ways of passing a password with labels before any script is compared. Hosts, file hashes and keys are kept separately, as evidence.

## Alternatives considered

- **Compare raw text.** Rejected. Copies of one script look unrelated, and passwords would end up in the script table.

## Consequences

- Those 25,585 scripts became one.
- Masking too much could make different scripts look alike, so each new rule was checked on the full data to see exactly what it changed.
- Common ways of passing a password are masked, but not all. Known gaps are `useradd -p`, `mysql -p`, `wget --password`, some `echo` or `printf` piped into `chpasswd`, and a password written in two parts for `sudo -S`. [What this data holds](../ARCHITECTURE.md#known-masking-gaps).
- A download host written without `http://` isn't counted as evidence, unless it is an IP address.
- There can be other gaps I don't know about.
