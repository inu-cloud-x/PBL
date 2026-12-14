# Presentation summary

English titles and bullets; all numbers below are actual project observations. No generated PPT is claimed.

## 1. Background

- Legacy Fabric clients persist serialized Channel configuration.
- The prototype keeps real Fabric ledger transactions.

Figure/evidence placement: `docs/architecture.md`.

## 2. Motivating Example

- CVE-2026-41586 affects legacy Java SDK versions through 2.2.26.
- Verified source and benign runtime observations; no RCE experiment.

Figure/evidence placement: `docs/motivating_example.md`.

## 3. Problem 1: Unsafe Channel Deserialization

- readObject executes before the final Channel cast.
- A data-only fixture reaches a baseline ClassCastException.

Figure/evidence placement: `evaluation/figures/E1_deserialization.png`.

## 4. Problem 2: Untrusted Channel State

- Correct object types do not establish application approval.
- D1 alone restores Channel B and reads its independent ledger.

Figure/evidence placement: `evaluation/figures/E2_integrity.png`.

## 5. Problem 3: Lifecycle Configuration Omissions

- Correct manual templates retain protection across normal lifecycle changes.
- A newly omitted startup configuration creates one unprotected serving Pod.

Figure/evidence placement: `evaluation/figures/E3_lifecycle.png`.

## 6. Scope and Threat Model

- Isolated project namespaces, static test identities and trusted policy storage.
- Host/admin/consensus compromise and exploit-chain execution are excluded.

Figure/evidence placement: `docs/threat_model.md`.

## 7. Approach 1: Context-Aware Filtering

- Use Java 17 filter factories around the unchanged synchronous SDK API.
- Review an explicit 25-class allowlist and graph/input bounds.

Figure/evidence placement: `docs/architecture.md`.

## 8. Approach 2: Verified Channel Restoration

- Sign a canonical manifest with Ed25519 and bind SHA-256 artifact bytes.
- Compare independent trusted context and exact approved revision.

Figure/evidence placement: `docs/architecture.md`.

## 9. Approach 3: Lifecycle-Aware Enforcement

- Mutate and validate real Pod admission in one exact namespace.
- Initialize D1/D2 before binding the service socket.

Figure/evidence placement: `docs/architecture.md`.

## 10. Overall Architecture

- Trusted preparation → signed artifact → admission → guarded startup.
- Legacy SDK communicates with real TLS peers and ordering service.

Figure/evidence placement: `docs/architecture.md`.

## 11. Detail 1: Deserialization Enforcer

- 187 native callbacks per normal two-peer artifact.
- Fixture, depth, references, array length and total input bounds reject.

Figure/evidence placement: `evaluation/figures/E1_deserialization.png`.

## 12. Detail 2: Integrity Verifier

- Forward the exact verified in-memory byte array.
- Check restored Channel identity after deserialization; reject 9/9 negative cases.

Figure/evidence placement: `evaluation/figures/E2_integrity.png`.

## 13. Detail 3: Kubernetes Controller

- Digest-pinned base image plus hash-verified read-only application bundle.
- 6/6 deliberate admission negatives reject; failed protection startup never serves.

Figure/evidence placement: `evaluation/figures/E3_lifecycle.png`.

## 14. Experimental Environment

- Fabric 2.5.12, Java SDK 2.2.26, Java 17, Kubernetes 1.32.2.
- Two organizations, two channels, real Asset Transfer Basic chaincode.

Figure/evidence placement: `results/version_manifest.json`.

## 15. Evaluation 1: Object Policy Enforcement

- B0/B1: 0/1 native fixture filter rejections; B2: 1/1.
- Normal restoration: 2/2 in each group; no RCE-blocking-rate claim.

Figure/evidence placement: `evaluation/figures/E1_deserialization.png`.

## 16. Evaluation 2: Channel Approval

- B0/B2 restore 9/9 negative cases; B3/B4 restore 0/9.
- Approved restoration succeeds and expected ledger agreement is preserved.

Figure/evidence placement: `evaluation/figures/E2_integrity.png`.

## 17. Evaluation 3: Lifecycle Coverage

- B4 normal lifecycle coverage: 100%; omission scenario: 50%.
- B5 coverage: 100% across five snapshots; zero unprotected serving Pods.

Figure/evidence placement: `evaluation/figures/E3_lifecycle.png`.

## 18. Performance Evaluation

- B5 transfer p50/p95/p99: 244.53/311.32/314.95 ms.
- B5 sequential workload TPS: 3.692; three runs, 60 measured transfers/config.
- Report mean/SD, warm-up separation and shared-cluster limits.

Figure/evidence placement: `evaluation/figures/E4_restoration.png; E5_startup.png; E6_transactions.png; E7_resources.png`.

## 19. Related Work

- DeseriGuard synthesizes semantic policies; native filtering supplies enforcement primitives.
- FLASH mines gadget chains; in-toto verifies supply-chain provenance.
- ChannelGuard integrates reviewed filtering, state approval and lifecycle enforcement.

Figure/evidence placement: `docs/related_work.md`.

## 20. Conclusion

- Real legacy SDK transactions remain functional under D1+D2+D3.
- Final live regression passed; all measurements and implementation are preserved.
- Prototype scope: manual class review, static keys/revisions, local storage and small sequential workload.

Figure/evidence placement: `results/final_evaluation_report.md`.
