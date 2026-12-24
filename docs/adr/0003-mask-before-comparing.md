# ADR 0003: Mask before comparing

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Attack scripts often carry values that change on every run, such as a random password. One script with a random password looked like 25,585 different scripts.

## Decision

Replace addresses, links, file names, keys and passwords with labels before any script is compared. Hosts, file hashes and keys are kept separately, as evidence.

## Alternatives considered

- **Compare raw text.** Rejected. Copies of one script look unrelated, and passwords would end up in the script table.

## Consequences

- Those 25,585 scripts became one.
- Masking too much could make different scripts look alike, so each new rule was checked on the full data to see exactly what it changed.
- Masking covers the kinds of private value I know about. It can miss others.
