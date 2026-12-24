# ADR 0005: Static site, no backend

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The project handles attacker data, and the public demo has to stay safe without anyone watching it. The databases hold real hosts and keys.

## Decision

Publish plain HTML files built from one approved export. There is no server code, no database and no link back to the computer that holds the data.

## Alternatives considered

- **A live backend with an API.** Rejected. It would put a service that reads raw attacker data on the internet, and it costs money to run.

## Consequences

- There is far less to attack, and hosting is free.
- Every page is complete without JavaScript.
- Nothing updates by itself. Every change to the data needs a new export and a new approval.
