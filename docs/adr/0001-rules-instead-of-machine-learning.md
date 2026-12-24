# ADR 0001: Rules instead of machine learning

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

A trained model needs separate examples to learn from and separate ones to test on. Sessions from one attack aren't separate, however many there are. I set a bar of 50 independent groups before counting the 160-sensor data. The first count was 20, and it fell to 18 once masking improved.

## Decision

Link sessions with fixed rules and plain script similarity. No model is trained or used.

## Alternatives considered

- **Train a model anyway.** Rejected. With 18 groups, a good score would mostly show that the model remembers them.
- **Lower the bar.** Rejected. A bar that moves after the count proves nothing.

## Consequences

- Every link can be explained in a sentence, and the same input always gives the same result.
- The cut-offs are my choices, and I have to defend them. Examples are 80% alike for a cluster and 1% of IPs for "common".
- Nobody knows whether a model would do better. That was never tested.
