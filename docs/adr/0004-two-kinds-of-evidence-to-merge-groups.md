# ADR 0004: Two kinds of evidence to merge groups

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

A script can name two download hosts. If that alone joined them, every script with two addresses in it would merge groups.

## Decision

Two pieces of evidence join a group only if all three hold:

1. They are different kinds, for example a file and a host.
2. At least 2 IPs used both.
3. Those IPs are at least half of the ones that used the rarer piece.

A link that is the only thing holding two groups together is also cut.

## Alternatives considered

- **Join any two pieces seen together.** Rejected. It gives 200 groups instead of 218, by joining hosts that only appear in the same script.
- **Require only one shared IP.** Rejected. One machine could then merge any two groups by itself.

## Consequences

- In the [false-link test](../EVALUATION.md#false-link-test), no two groups were merged.
- Some real links may stay apart.
- 199 of the 218 groups hold a single piece, so for them "group" says little more than "shared artefact".
