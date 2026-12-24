# ADR 0002: Store evidence, not session pairs

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

About 97 billion pairs of sessions from different IPs share an artefact. One very common SSH key makes 99.67% of them, and says almost nothing.

## Decision

Store which sessions used each piece of evidence, and never a list of pairs. That is 1,403,333 rows. Pieces used by more than 1% of all IPs are marked as common and never link anything.

## Alternatives considered

- **Store every pair.** Rejected. It is far too big, and nearly all of it is one key.

## Consequences

- Linking the full dataset takes about 5 seconds, and the database is about 30 MB.
- The review draws distinct pieces of evidence, because a plain random 100 pairs would be expected to hold 99 or 100 from that one key. Its result is therefore not a share of session pairs.
- Comparing two particular sessions takes an extra lookup.
