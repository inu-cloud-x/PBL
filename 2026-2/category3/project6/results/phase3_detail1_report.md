# Phase 3 — PASS

`Enforcer.install` registers a Java 17 JEP 415 filter factory. `Enforcer.scoped` attaches the explicitly reviewed class/graph policy to ObjectInputStreams created synchronously by the unchanged SDK. Existing JVM/stream filters are merged with reject dominance. Scope exits in finally; nested restoration is forbidden. A dedicated startup refuses to proceed if the factory cannot initialize or the policy is invalid. `boundedRead` rejects oversized bytes before deserialization.

Actual SDK results: normal A/B each restore with 187 callbacks and zero rejected classes. Data-only unauthorized fixture is rejected on callback 1. Benign LinkedList nesting rejects at depth 9 for test bound 8; repeated references reject at 21 for bound 20; a 4096-byte array rejects for test length bound 128; oversized complete input is rejected before SDK entry. Real protected transactions succeed.

Profiles include two-peer A/B and an initialized single-peer A configuration; the approved policy was authored separately from the candidate and has a rationale in `policies/deserialization/REVIEW.md`. Evidence: `results/profile-final.log`, `evaluation/raw/e1-*.json`, `results/d1-transactions.log`, `client/target/surefire-reports/`. This is a scoped prototype, not automated semantic policy synthesis or comprehensive JVM containment.
