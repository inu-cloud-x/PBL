# Final presentation summary

English slide titles and 2–4 bullets; all numbers are measured project observations. Detailed figures remain separate.

## 1. Background

- Legacy Fabric clients retain serialized Channel objects.
- Native Java filtering and Kubernetes admission are available building blocks.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 2. Motivating Example

- CVE-2026-41586: legacy SDK readObject precedes the Channel cast.
- Real source, bytecode and benign runtime paths verified; no RCE experiment.

Representative figure: `../figures/P1_motivating_example.png` (SVG available).

## 3. Problems P1, P2 and P3

- P1: unsafe object processing; P2: unapproved state.
- P3: deployment configuration omissions; P2/P3 are not new CVEs.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 4. Scope and Threat Model

- Trusted control plane, approved image/bundle and static signing/policy principals.
- Dedicated local test identities; no public blockchain or exploit-chain execution.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 5. Approaches A1, A2 and A3

- Scoped native filters; signed state/context approval.
- Namespace-scoped admission plus service startup gating.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 6. Overall Architecture

- The SDK and production bundle are unchanged.
- Same verified bytes enter the guarded SDK path before the service binds.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 7. Details D1, D2 and D3

- Manual class review; Ed25519/SHA-256 with exact context/revision.
- Real TLS mutation/validation and runtime ledger-based readiness.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 8. Experimental Environment

- Fabric 2.5.12, SDK 2.2.26, Java 17, Kubernetes 1.32.2.
- Fixed 1 CPU/512MiB client containers; same real A/B ledgers and contract.

Representative figure: `../figures/P2_architecture.png` (SVG available).

## 9. Evaluation 1: Benign Object Corpus

- 25 distinct inputs: 20 models, four graphs and a concrete String.
- 72/75 native blocks; String roots yield three post-read type errors.
- All 25 input families return no Channel; no RCE blocking-rate claim.

Representative figure: `../figures/E1-1_object_enforcement.png` (SVG available).

## 10. Evaluation 1: Compatibility and Boundaries

- Frozen v1 supports six of seven legitimate configurations.
- Integer-only reviewed variant passes all seven; it is evaluation-only.
- 12 conditions × 3 actual Enforcer boundary checks pass.

Representative figure: `../figures/E1-2_normal_compatibility.png` (SVG available).

## 11. Evaluation 2: Artifact Approval

- B0/B2 restore 50/50 unapproved bundles; B3/B4/B5 restore 0/50.
- All 15 approved attempts/group access the intended ledger and transact.
- Static revision-2 approval is tested; no distributed rollback guarantee.

Representative figure: `../figures/E2-1_integrity.png` (SVG available).

## 12. Evaluation 2: Actual Ledger Access

- The test identity legitimately accesses both channels.
- D1 alone reaches the wrong channel ledger; D2 rejects application mismatch.

Representative figure: `../figures/E2-2_ledger_access.png` (SVG available).

## 13. Evaluation 3: Lifecycle and Omission

- Nine scenarios × five paired repetitions; 100 snapshots.
- Omission: B4 5/10 protected observations; B5 10/10.
- Failed-start Running Pods stay in the denominator and never serve.

Representative figure: `../figures/E3-1_lifecycle_coverage.png` (SVG available).

## 14. Evaluation 3: Availability and Recovery

- 25/25 policy-invalid requests reject; five scoped outages block valid new Pods.
- Outside-namespace dry-runs remain allowed; post-recovery Pods transact.
- No continuous-time coverage claim from two-second sampling.

Representative figure: `../figures/E3-3_recovery_and_success.png` (SVG available).

## 15. Evaluation 4: Restoration Cost

- B5 additional restoration: 8.027 ms (186.10%).
- 10 fresh Pod/JVM runs × 50 measured restores/configuration.
- Direct stage timers and separate overlapping diagnostics; no noisy subtraction.

Representative figure: `../figures/E4-1_restoration.png` (SVG available).

## 16. Evaluation 4: Sequential and Concurrent Transactions

- B5 sequential mean transfer: 247.374 ms; TPS 3.822.
- B0/B5 closed-loop workers 1/2/4/8; three fresh runs per level.
- Independent assets and valid-commit counts; no peak-capacity claim.

Representative figure: `../figures/E4-4_concurrent_throughput.png` (SVG available).

## 17. Deployment and Resource Costs

- 100 measured admission requests/configuration; handler and API costs separated.
- Pod Ready timestamps resolve to one second.
- Sampled memory, kernel peak and controller/client CPU are separately scoped.

Representative figure: `../figures/E4-6_admission_startup.png` (SVG available).

## 18. Functional Validation

- B0/B5 semantic matrix 20/20; normalized ledgers agree.
- 11 Java and five Go tests pass; seven original integration invocations rerun.
- Final 16-step live flow verifies D1/D2/D3 and actual transactions.

Representative figure: `../figures/E3-2_auto_and_serving.png` (SVG available).

## 19. Related Work

- DeseriGuard synthesizes policies; native Java provides filtering primitives.
- in-toto verifies broader provenance; FLASH studies gadget discovery.
- Scopes are compared descriptively; Gateway migration remains fundamental remediation.

Representative figure: `../figures/P8_related_work.png` (SVG available).

## 20. Conclusion

- Frozen production code and previous evaluation are preserved.
- New evidence expands coverage and exposes the Integer-policy/String limitations.
- Scoped integration and real functional preservation are supported; universal compatibility is not.

Representative figure: `../figures/P2_architecture.png` (SVG available).
